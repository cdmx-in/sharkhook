//! Offline reading of a JSON Web Token: its header and claims, whether it claims algorithm "none", and whether its
//! signature matches one of a short list of common placeholder secrets. Nothing here ever reaches the network: a
//! match only says the token could have been made with that secret, not that any server accepts it.

use serde_json::Value;

use crate::codec::{self, Op};

/// A token taken apart.
pub struct Token {
    pub header: Value,
    pub claims: Value,
    header_part: String,
    claims_part: String,
    signature: Vec<u8>,
}

/// `text` with "Bearer " stripped, if it has three dot-separated parts whose header and claims are both JSON.
pub fn parse(text: &str) -> Option<Token> {
    let text = text.trim().trim_start_matches("Bearer ").trim();
    let mut parts = text.split('.');
    let (header_part, claims_part, signature_part) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || header_part.is_empty() || claims_part.is_empty() {
        return None;
    }
    let json = |part: &str| serde_json::from_slice(&codec::apply(Op::Base64Decode, part.as_bytes()).ok()?).ok();
    let (header, claims) = (json(header_part)?, json(claims_part)?);
    let signature = codec::apply(Op::Base64Decode, signature_part.as_bytes()).unwrap_or_default();
    Some(Token { header, claims, header_part: header_part.into(), claims_part: claims_part.into(), signature })
}

/// The first token-looking run of text in `haystack`. `None` when there is none.
pub fn find(haystack: &str) -> Option<String> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
    haystack
        .split(|c: char| !is_part(c))
        .find(|word| word.matches('.').count() == 2 && parse(word).is_some())
        .map(Into::into)
}

/// Standard base64, without padding and with the URL-safe letters a JWT is written with.
fn base64url(data: &[u8]) -> String {
    codec::base64(data).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::sign(&key, data).as_ref().to_vec()
}

/// A short, hand-picked list of placeholder secrets that sometimes end up in example code or are left in by
/// mistake. Not a wordlist: just the handful that keep showing up.
const COMMON_SECRETS: &[&str] = &[
    "secret",
    "Secret",
    "SECRET",
    "secretkey",
    "secret_key",
    "jwtsecret",
    "jwt_secret",
    "jwtSecret",
    "your-256-bit-secret",
    "changeme",
    "changeit",
    "password",
    "Password1",
    "123456",
    "qwerty",
    "letmein",
    "admin",
    "test",
    "testing",
    "development",
    "production",
    "key",
    "apikey",
    "api_key",
    "mysecretkey",
    "supersecret",
    "topsecret",
    "shhhhh",
    "keyboardcat",
    "default",
    "s3cr3t",
    "verysecretkey",
    "signingkey",
    "jwt",
];

impl Token {
    pub fn alg(&self) -> Option<&str> {
        self.header.get("alg").and_then(Value::as_str)
    }

    pub fn alg_is_none(&self) -> bool {
        self.alg().is_some_and(|a| a.eq_ignore_ascii_case("none"))
    }

    fn signing_input(&self) -> Vec<u8> {
        format!("{}.{}", self.header_part, self.claims_part).into_bytes()
    }

    /// The first of `COMMON_SECRETS` whose HMAC-SHA256 reproduces this token's signature. Only tried for an
    /// HS256/384/512 token, since for anything else there is no secret to guess at.
    pub fn guess_secret(&self) -> Option<&'static str> {
        if !self.alg().is_some_and(|a| a.to_ascii_uppercase().starts_with("HS")) || self.signature.is_empty() {
            return None;
        }
        let input = self.signing_input();
        COMMON_SECRETS.iter().copied().find(|s| hmac_sha256(s.as_bytes(), &input) == self.signature)
    }

    /// This token with its header's `alg` set to `none` and its signature taken away: a server that still accepts
    /// it is not checking the signature at all.
    pub fn as_alg_none(&self) -> String {
        let mut header = self.header.clone();
        header["alg"] = Value::String("none".into());
        format!("{}.{}.", base64url(&serde_json::to_vec(&header).unwrap()), self.claims_part)
    }

    /// This token, with a marker claim added and signed again with `secret`: proof that the secret really is the
    /// signing key, not just a value that happens to match offline.
    pub fn as_resigned(&self, secret: &str) -> String {
        let mut claims = self.claims.clone();
        if let Value::Object(map) = &mut claims {
            map.insert("sharkhook_check".into(), Value::Bool(true));
        }
        let input = format!("{}.{}", self.header_part, base64url(&serde_json::to_vec(&claims).unwrap()));
        let signature = hmac_sha256(secret.as_bytes(), input.as_bytes());
        format!("{input}.{}", base64url(&signature))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(header: &str, claims: &str, secret: Option<&str>) -> String {
        let (header, claims) = (base64url(header.as_bytes()), base64url(claims.as_bytes()));
        let input = format!("{header}.{claims}");
        let signature = secret.map_or(String::new(), |s| base64url(&hmac_sha256(s.as_bytes(), input.as_bytes())));
        format!("{input}.{signature}")
    }

    #[test]
    fn a_token_claiming_no_algorithm_is_flagged() {
        let token = parse(&made(r#"{"alg":"none","typ":"JWT"}"#, r#"{"sub":"7"}"#, None)).unwrap();
        assert!(token.alg_is_none() && token.guess_secret().is_none());
        let signed = parse(&made(r#"{"alg":"HS256"}"#, r#"{"sub":"7"}"#, Some("x"))).unwrap();
        assert!(!signed.alg_is_none());
    }

    #[test]
    fn a_signature_made_with_a_common_secret_is_matched_and_others_are_not() {
        let token = parse(&made(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"7"}"#, Some("changeme"))).unwrap();
        assert_eq!(token.guess_secret(), Some("changeme"));
        let other = parse(&made(r#"{"alg":"HS256"}"#, r#"{"sub":"7"}"#, Some("a very particular key"))).unwrap();
        assert_eq!(other.guess_secret(), None);
        // Nothing is tried for an algorithm that is not HMAC: there is no secret to find.
        let rs = parse(&made(r#"{"alg":"RS256"}"#, r#"{"sub":"7"}"#, None)).unwrap();
        assert_eq!(rs.guess_secret(), None);
    }

    #[test]
    fn the_modified_tokens_can_be_told_apart_from_the_servers_answer() {
        let token = parse(&made(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"7"}"#, Some("changeme"))).unwrap();
        let none = parse(&token.as_alg_none()).unwrap();
        assert!(none.alg_is_none() && none.claims == token.claims);

        let resigned = token.as_resigned("changeme");
        let again = parse(&resigned).unwrap();
        assert_eq!(again.claims["sharkhook_check"], Value::Bool(true));
        assert_eq!(again.guess_secret(), Some("changeme"));
        // Signed with the wrong secret, it no longer matches.
        assert_ne!(resigned, token.as_resigned("something else"));
    }

    #[test]
    fn a_token_is_found_among_other_text() {
        let token = made(r#"{"alg":"HS256"}"#, r#"{"sub":"7"}"#, Some("x"));
        let text = format!("Authorization: Bearer {token}\r\nHost: a.test\r\n\r\n");
        assert_eq!(find(&text).as_deref(), Some(token.as_str()));
        assert_eq!(find("Host: a.test\r\n\r\n"), None);
    }
}
