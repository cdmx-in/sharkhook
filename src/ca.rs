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

/// What every CA was called before each got a name of its own. Installs from then keep theirs.
const OLD_NAME: &str = "SharkHook local CA";

pub struct Ca {
    pub path: PathBuf,
    leaf_key: KeyPair,
    now: Mutex<Current>,
}

/// The CA in use, and what it has signed.
struct Current {
    pem: String,
    name: String,
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    cache: HashMap<String, Arc<ServerConfig>>,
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

fn ca_params(name: &str) -> CertificateParams {
    let mut p = params(name, 3650);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    p
}

/// SHA-256 of the public key.
fn digest(key: &KeyPair) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA256, &key.subject_public_key_info())
}

/// Tells one CA from another.
fn short_id(key: &KeyPair) -> String {
    digest(key).as_ref()[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Written beside it and renamed over it, so that `path` never holds half a file. For this user only.
pub(crate) fn replace(path: &Path, text: &str) -> io::Result<()> {
    // Named after the whole file name and this process: `ca.key` and `ca.pem`, or two processes, never share it.
    let mut new = path.as_os_str().to_owned();
    new.push(format!(".{}.new", std::process::id()));
    let new = PathBuf::from(new);
    let _ = fs::remove_file(&new);
    let mut file = crate::store::private_file().write(true).create_new(true).open(&new)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, path)
}

impl Current {
    /// With the certificate at `path` when that is for this key, or else a new one written there. The key is
    /// what counts: a certificate left from another key is replaced.
    fn load(key: KeyPair, path: &Path) -> io::Result<Current> {
        let holds = |der: &[u8], part: &[u8]| der.windows(part.len()).any(|w| w == part);
        let mut name = format!("SharkHook CA {}", short_id(&key));
        let spki = key.subject_public_key_info();
        let found = match fs::read_to_string(path) {
            Ok(pem) => CertificateDer::from_pem_slice(pem.as_bytes()).ok().map(|der| (pem, der)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let (pem, der) = match found.filter(|(_, der)| holds(der, &spki)) {
            Some((pem, der)) => {
                if !holds(&der, name.as_bytes()) {
                    name = OLD_NAME.into();
                }
                (pem, der)
            }
            None => {
                let cert = ca_params(&name).self_signed(&key).map_err(other)?;
                replace(path, &cert.pem())?;
                (cert.pem(), cert.der().clone())
            }
        };
        // Not a secret, unlike the key: a copy made for an app that runs as another user must be readable by
        // it. 0.3.0 and 0.3.1 left it for its owner only, so this is set every time.
        #[cfg(unix)]
        let _ = fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o644));
        Ok(Current { issuer: Issuer::new(ca_params(&name), key), name, pem, der, cache: HashMap::new() })
    }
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
        }
        let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?).map_err(other)?;
        let now = Mutex::new(Current::load(key, &path)?);
        Ok(Ca { path, leaf_key: KeyPair::generate().map_err(other)?, now })
    }

    /// Makes a new CA and signs with it from the next handshake on. On an error the old one stays.
    pub fn renew(&self) -> io::Result<()> {
        // Held throughout: two of these must not cross, and handshakes wait the moment it takes.
        let mut now = self.now.lock().unwrap();
        let key = KeyPair::generate().map_err(other)?;
        let key_path = self.path.with_extension("key");
        replace(&key_path, &key.serialize_pem())?;
        // The certificate on disk is for the old key, so this writes a new one.
        match Current::load(key, &self.path) {
            Ok(new) => *now = new,
            Err(e) => {
                replace(&key_path, &now.issuer.key().serialize_pem())?;
                return Err(e);
            }
        }
        Ok(())
    }

    /// The certificate to trust.
    pub fn pem(&self) -> String {
        self.now.lock().unwrap().pem.clone()
    }

    /// The name a trust store shows for it, with its short id.
    pub fn title(&self) -> String {
        let now = self.now.lock().unwrap();
        let id = short_id(now.issuer.key());
        if now.name.ends_with(&id) { now.name.clone() } else { format!("{} ({id})", now.name) }
    }

    /// Puts a copy to install elsewhere in `dir`, named so that several can be told apart.
    pub fn save(&self, dir: &Path) -> io::Result<PathBuf> {
        let now = self.now.lock().unwrap();
        fs::create_dir_all(dir)?;
        let file = dir.join(format!("sharkhook-ca-{}.crt", short_id(now.issuer.key())));
        fs::write(&file, &now.pem)?;
        Ok(file)
    }

    /// Server settings that present a certificate for `host`, offering HTTP/1.1.
    pub fn server_config(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        let mut now = self.now.lock().unwrap();
        if let Some(c) = now.cache.get(host) {
            return Ok(c.clone());
        }
        let mut p = params(if host.len() <= 64 { host } else { "sharkhook" }, 390);
        p.subject_alt_names = CertificateParams::new(vec![host.to_string()]).map_err(other)?.subject_alt_names;
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = p.signed_by(&self.leaf_key, &now.issuer).map_err(other)?;
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone(), now.der.clone()],
                PrivateKeyDer::Pkcs8(self.leaf_key.serialize_der().into()),
            )
            .map_err(other)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        // A page can ask for any number of random names.
        if now.cache.len() >= 1000 {
            now.cache.clear();
        }
        now.cache.insert(host.to_string(), config.clone());
        Ok(config)
    }

    /// Base64 SHA-256 of the CA key, which is in every chain we hand out. A Chromium test browser
    /// started with it accepts them without installing anything on the system, and still does
    /// when SharkHook is restarted (the leaf key is new each time).
    pub fn key_hash(&self) -> String {
        base64(digest(self.now.lock().unwrap().issuer.key()).as_ref())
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
    use tokio_rustls::rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};

    use super::*;

    /// Whether a TLS client that trusts only `pem` finishes a handshake with `server`.
    fn accepts(pem: &str, server: Arc<ServerConfig>) -> bool {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()).unwrap();
        let client = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let mut client = ClientConnection::new(Arc::new(client), "a.test".try_into().unwrap()).unwrap();
        let mut server = ServerConnection::new(server).unwrap();
        while client.is_handshaking() {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            server.read_tls(&mut &wire[..]).unwrap();
            server.process_new_packets().unwrap();
            wire.clear();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            client.read_tls(&mut &wire[..]).unwrap();
            if client.process_new_packets().is_err() {
                return false;
            }
        }
        true
    }

    #[test]
    fn a_new_ca_replaces_the_old_one_every_time() {
        let dir = std::env::temp_dir().join(format!("sharkhook-ca-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::store::private_dir(&dir).unwrap();
        // As an earlier version left it.
        let key = KeyPair::generate().unwrap();
        fs::write(dir.join("ca.key"), key.serialize_pem()).unwrap();
        let first = ca_params(OLD_NAME).self_signed(&key).unwrap().pem();
        fs::write(dir.join("ca.pem"), &first).unwrap();
        let ca = Ca::load_or_create(&dir).unwrap();
        assert_eq!(ca.pem(), first);
        assert!(ca.title().starts_with("SharkHook local CA ("), "{}", ca.title());
        assert!(accepts(&first, ca.server_config("a.test").unwrap()));

        let mut before = vec![(first, ca.title())];
        for _ in 0..3 {
            ca.renew().unwrap();
            let server = ca.server_config("a.test").unwrap();
            assert!(accepts(&ca.pem(), server.clone()));
            for (pem, title) in &before {
                assert!(!accepts(pem, server.clone()), "{title} still works");
                assert_ne!(&ca.title(), title);
            }
            // After a restart, the same one.
            let again = Ca::load_or_create(&dir).unwrap();
            assert_eq!((again.pem(), again.title(), again.key_hash()), (ca.pem(), ca.title(), ca.key_hash()));
            assert!(accepts(&ca.pem(), again.server_config("a.test").unwrap()));
            before.push((ca.pem(), ca.title()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(dir.join("ca.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }

        let copy = ca.save(&dir.join("Downloads")).unwrap();
        assert_eq!(fs::read_to_string(&copy).unwrap(), ca.pem());
        let id = ca.title().rsplit(' ').next().unwrap().to_string();
        assert_eq!(copy.file_name().unwrap().to_str().unwrap(), format!("sharkhook-ca-{id}.crt"));

        // A certificate that cannot be written: key and certificate stay as they were.
        let (key, pem) = (fs::read_to_string(dir.join("ca.key")).unwrap(), ca.pem());
        fs::remove_file(&ca.path).unwrap();
        fs::create_dir(&ca.path).unwrap();
        assert!(ca.renew().is_err());
        assert_eq!((fs::read_to_string(dir.join("ca.key")).unwrap(), ca.pem()), (key, pem.clone()));
        fs::remove_dir(&ca.path).unwrap();

        // Stopped between writing the key and its certificate: the key counts.
        fs::write(&ca.path, &pem).unwrap();
        fs::write(dir.join("ca.key"), KeyPair::generate().unwrap().serialize_pem()).unwrap();
        let ca = Ca::load_or_create(&dir).unwrap();
        assert_ne!(ca.pem(), pem);
        assert!(accepts(&ca.pem(), ca.server_config("a.test").unwrap()));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `cp` keeps the mode, and the app that has to trust the certificate may be another user.
    #[cfg(unix)]
    #[test]
    fn the_certificate_can_be_read_by_others_and_the_key_cannot() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = std::env::temp_dir().join(format!("sharkhook-ca-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let modes = || ["ca.pem", "ca.key"].map(|f| fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777);
        super::Ca::load_or_create(&dir).unwrap();
        assert_eq!(modes(), [0o644, 0o600]);
        // As 0.3.1 left it.
        fs::set_permissions(dir.join("ca.pem"), fs::Permissions::from_mode(0o600)).unwrap();
        let ca = super::Ca::load_or_create(&dir).unwrap();
        assert_eq!(modes(), [0o644, 0o600]);
        ca.renew().unwrap();
        assert_eq!(modes(), [0o644, 0o600]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn base64_pads() {
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
    }
}
