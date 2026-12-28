//! A certificate authority made on this machine, and the per-host certificates it signs.

use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

pub struct Ca {
    pub pem: String,
    pub path: PathBuf,
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn params(common_name: &str, days: i64) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, common_name);
    p.not_before = OffsetDateTime::now_utc() - Duration::days(1);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(days);
    p
}

fn ca_params() -> CertificateParams {
    let mut p = params("SharkHook local CA", 3650);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    p
}

impl Ca {
    /// Each install has its own CA; the key is readable by this user only.
    pub fn load_or_create(home: &Path) -> io::Result<Ca> {
        crate::store::private_dir(home)?;
        let (key_path, path) = (home.join("ca.key"), home.join("ca.pem"));
        if !key_path.exists() {
            let key = KeyPair::generate().map_err(other)?;
            let mut file = crate::store::private_file().write(true).create_new(true).open(&key_path)?;
            file.write_all(key.serialize_pem().as_bytes())?;
            let _ = fs::remove_file(&path);
        }
        let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?).map_err(other)?;
        if !path.exists() {
            fs::write(&path, ca_params().self_signed(&key).map_err(other)?.pem())?;
        }
        let pem = fs::read_to_string(&path)?;
        Ok(Ca {
            der: CertificateDer::from_pem_slice(pem.as_bytes()).map_err(other)?,
            pem,
            path,
            issuer: Issuer::new(ca_params(), key),
            leaf_key: KeyPair::generate().map_err(other)?,
            cache: Mutex::default(),
        })
    }

    /// Server settings that present a certificate for `host`, offering HTTP/1.1.
    pub fn server_config(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        if let Some(c) = self.cache.lock().unwrap().get(host) {
            return Ok(c.clone());
        }
        let mut p = params(if host.len() <= 64 { host } else { "sharkhook" }, 390);
        p.subject_alt_names = CertificateParams::new(vec![host.to_string()]).map_err(other)?.subject_alt_names;
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = p.signed_by(&self.leaf_key, &self.issuer).map_err(other)?;
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone(), self.der.clone()],
                PrivateKeyDer::Pkcs8(self.leaf_key.serialize_der().into()),
            )
            .map_err(other)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        let mut cache = self.cache.lock().unwrap();
        // A page can ask for any number of random names.
        if cache.len() >= 1000 {
            cache.clear();
        }
        cache.insert(host.to_string(), config.clone());
        Ok(config)
    }

    /// Base64 SHA-256 of the CA key, which is in every chain we hand out. A Chromium test browser
    /// started with it accepts them without installing anything on the system, and still does
    /// when SharkHook is restarted (the leaf key is new each time).
    pub fn key_hash(&self) -> String {
        let spki = self.issuer.key().subject_public_key_info();
        base64(ring::digest::digest(&ring::digest::SHA256, &spki).as_ref())
    }
}

fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= c.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_pads() {
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
    }
}
