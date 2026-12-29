//! Encoding, decoding and hashing, for the Decoder, for payload rules and for MCP.

use std::io::Read;

/// Most bytes an unpacking may make.
const MAX_OUT: u64 = 16 * 1024 * 1024;
const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Op {
    UrlEncode,
    Base64Encode,
    HexEncode,
    HtmlEncode,
    UrlDecode,
    Base64Decode,
    HexDecode,
    HtmlDecode,
    Jwt,
    Gunzip,
    Sha1,
    Sha256,
    Sha512,
    Upper,
    Lower,
}

/// Each with the name people pick it by, on screen and in commands.
pub const OPS: [(Op, &str, &str); 15] = [
    (Op::UrlEncode, "url-encode", "URL"),
    (Op::Base64Encode, "base64-encode", "Base64"),
    (Op::HexEncode, "hex-encode", "Hex"),
    (Op::HtmlEncode, "html-encode", "HTML"),
    (Op::UrlDecode, "url-decode", "URL"),
    (Op::Base64Decode, "base64-decode", "Base64"),
    (Op::HexDecode, "hex-decode", "Hex"),
    (Op::HtmlDecode, "html-decode", "HTML"),
    (Op::Jwt, "jwt", "JWT"),
    (Op::Gunzip, "gunzip", "Gzip"),
    (Op::Sha1, "sha1", "SHA-1"),
    (Op::Sha256, "sha256", "SHA-256"),
    (Op::Sha512, "sha512", "SHA-512"),
    (Op::Upper, "upper", "UPPER"),
    (Op::Lower, "lower", "lower"),
];

pub fn named(name: &str) -> Option<Op> {
    OPS.iter().find(|o| o.1 == name).map(|o| o.0)
}

pub fn apply(op: Op, input: &[u8]) -> Result<Vec<u8>, String> {
    let text = || std::str::from_utf8(input).map_err(|_| "This is not text".to_string());
    Ok(match op {
        Op::UrlEncode => url_encode(input).into_bytes(),
        Op::UrlDecode => url_decode(input),
        Op::Base64Encode => base64(input).into_bytes(),
        Op::Base64Decode => unbase64(input)?,
        Op::HexEncode => hex(input).into_bytes(),
        Op::HexDecode => unhex(text()?)?,
        Op::HtmlEncode => html_encode(text()?).into_bytes(),
        Op::HtmlDecode => html_decode(text()?).into_bytes(),
        Op::Jwt => jwt(text()?)?.into_bytes(),
        Op::Gunzip => {
            let mut out = Vec::new();
            let read = flate2::read::MultiGzDecoder::new(input).take(MAX_OUT).read_to_end(&mut out);
            read.map_err(|e| format!("This is not gzip: {e}"))?;
            out
        }
        Op::Sha1 => digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, input),
        Op::Sha256 => digest(&ring::digest::SHA256, input),
        Op::Sha512 => digest(&ring::digest::SHA512, input),
        Op::Upper => text()?.to_uppercase().into_bytes(),
        Op::Lower => text()?.to_lowercase().into_bytes(),
    })
}

fn digest(how: &'static ring::digest::Algorithm, input: &[u8]) -> Vec<u8> {
    hex(ring::digest::digest(how, input).as_ref()).into_bytes()
}

/// Everything but letters, digits and `-._~` as `%XX`.
pub fn url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `%XX` back to bytes, and `+` to a space. What is not a code stays as it is.
pub fn url_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let code = |at: usize| input.get(at).and_then(|&b| (b as char).to_digit(16));
        match (input[i], code(i + 1), code(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        i += 1;
    }
    out
}

pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= c.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// Standard or URL-safe letters, with or without `=` and line breaks.
fn unbase64(data: &[u8]) -> Result<Vec<u8>, String> {
    let (mut out, mut bits, mut held) = (Vec::new(), 0u32, 0);
    for &b in data.iter().filter(|b| !b.is_ascii_whitespace() && **b != b'=') {
        let value = match b {
            b'-' => 62,
            b'_' => 63,
            _ => ABC.iter().position(|&a| a == b).ok_or("This is not Base64")? as u32,
        };
        bits = bits << 6 | value;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    Ok(out)
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u32> = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_digit(16).ok_or("This is not hex"))
        .collect::<Result<_, _>>()?;
    if !digits.len().is_multiple_of(2) {
        return Err("Hex needs two digits for every byte".into());
    }
    Ok(digits.chunks(2).map(|d| (d[0] * 16 + d[1]) as u8).collect())
}

fn html_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn html_decode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // The longest name we know, or a character's number, fits in this.
        let end = rest.bytes().take(12).position(|b| b == b';');
        let found = end.and_then(|end| {
            let name = &rest[1..end];
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => '\u{a0}',
                _ => {
                    let number = name.strip_prefix('#')?;
                    let code = match number.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, end + 1))
        });
        let (c, len) = found.unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[len..];
    }
    out + rest
}

/// The header and the claims of a JSON Web Token. The signature is shown, not checked.
fn jwt(text: &str) -> Result<String, String> {
    let token = text.trim().trim_start_matches("Bearer ").trim();
    let mut parts = token.split('.');
    let mut read = |name: &str| {
        let part = parts.next().filter(|p| !p.is_empty()).ok_or("This is not a token: it needs three parts")?;
        let json: serde_json::Value = serde_json::from_slice(&unbase64(part.as_bytes())?)
            .map_err(|_| format!("The {name} of this token is not JSON"))?;
        serde_json::to_string_pretty(&json).map_err(|e| e.to_string())
    };
    let (header, claims) = (read("header")?, read("claims")?);
    let signature = parts.next().unwrap_or_default();
    Ok(format!("Header\n{header}\n\nClaims\n{claims}\n\nSignature (not checked)\n{signature}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_encoded_decodes_back() {
        let odd: &[u8] = b"a b&c=d+e/f?\x00\xff<\"'>";
        for (encode, decode) in
            [(Op::UrlEncode, Op::UrlDecode), (Op::Base64Encode, Op::Base64Decode), (Op::HexEncode, Op::HexDecode)]
        {
            let there = apply(encode, odd).unwrap();
            assert_eq!(apply(decode, &there).unwrap(), odd, "{encode:?}");
        }
        assert_eq!(apply(Op::HtmlDecode, &apply(Op::HtmlEncode, b"<a b='&'>").unwrap()).unwrap(), b"<a b='&'>");
        assert_eq!(apply(Op::HtmlDecode, "&#x41;&#66;&nope;&é".as_bytes()).unwrap(), "AB&nope;&é".as_bytes());
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(apply(Op::Base64Decode, b"Zm9v\nYmFy").unwrap(), b"foobar");
        assert_eq!(apply(Op::Sha256, b"abc").unwrap()[..16], *b"ba7816bf8f01cfea");
        assert!(apply(Op::HexDecode, b"abc").is_err() && apply(Op::Base64Decode, b"!!!").is_err());
    }

    #[test]
    fn a_token_shows_its_claims() {
        let token = format!("Bearer {}.{}.sig", base64(br#"{"alg":"none"}"#), base64(br#"{"sub":"7"}"#));
        let shown = String::from_utf8(apply(Op::Jwt, token.as_bytes()).unwrap()).unwrap();
        assert!(shown.contains("\"alg\": \"none\"") && shown.contains("\"sub\": \"7\"") && shown.ends_with("sig"));
        assert!(apply(Op::Jwt, b"not.a.token").is_err());
    }
}
