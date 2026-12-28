//! Protocol Buffers as text that can be edited and turned back into the same bytes. There is no schema, so
//! each line has a field number and what is on the wire: `1: varint 150`.

use crate::{
    decode::{text as plain, varint},
    intercept::put_varint,
};

/// More text than the editor can show smoothly.
pub const MAX_TEXT: usize = 256 * 1024;
const MAX_DEPTH: usize = 24;

/// The message as text, if that text gives exactly these bytes again.
pub fn to_text(data: &[u8]) -> Option<String> {
    let mut out = String::new();
    write(data, 0, &mut out)?;
    (!data.is_empty() && out.len() <= MAX_TEXT && to_bytes(&out).as_deref() == Ok(data)).then_some(out)
}

/// A varint, unless it is written longer than needed: that would be lost in the text.
fn shortest(data: &[u8], pos: &mut usize) -> Option<u64> {
    let start = *pos;
    let n = varint(data, pos)?;
    let mut again = Vec::new();
    put_varint(&mut again, n);
    (again == data[start..*pos]).then_some(n)
}

/// A float that someone may have meant, not an integer that happens to be four or eight bytes long.
fn likely(f: f64) -> bool {
    (1e-6..1e12).contains(&f.abs())
}

fn write(data: &[u8], depth: usize, out: &mut String) -> Option<()> {
    let mut pos = 0;
    while pos < data.len() {
        let key = shortest(data, &mut pos)?;
        let field = key >> 3;
        if field == 0 || field > 0x1fff_ffff || out.len() > MAX_TEXT {
            return None;
        }
        out.extend(std::iter::repeat_n("  ", depth));
        out.push_str(&format!("{field}: "));
        match key & 7 {
            0 => out.push_str(&format!("varint {}", shortest(data, &mut pos)?)),
            1 => {
                let b: [u8; 8] = data.get(pos..pos + 8)?.try_into().ok()?;
                pos += 8;
                let (n, f) = (u64::from_le_bytes(b), f64::from_le_bytes(b));
                out.push_str(&if likely(f) { format!("double {f:?}") } else { format!("fixed64 {n}") });
            }
            5 => {
                let b: [u8; 4] = data.get(pos..pos + 4)?.try_into().ok()?;
                pos += 4;
                let (n, f) = (u32::from_le_bytes(b), f32::from_le_bytes(b));
                out.push_str(&if likely(f.into()) { format!("float {f:?}") } else { format!("fixed32 {n}") });
            }
            2 => {
                let len = usize::try_from(shortest(data, &mut pos)?).ok()?;
                let value = data.get(pos..pos.checked_add(len)?)?;
                pos += len;
                let string = plain(value);
                let start = out.len();
                // The same guesses, in the same order, as in the decoded view.
                if let Some(s) = string.filter(|s| !s.contains(['\r', '\n', '\t'])) {
                    out.push_str(&format!("string {s:?}"));
                } else {
                    out.push_str("message {\n");
                    if depth < MAX_DEPTH && write(value, depth + 1, out).is_some() {
                        out.extend(std::iter::repeat_n("  ", depth));
                        out.push('}');
                    } else {
                        out.truncate(start);
                        match string {
                            Some(s) => out.push_str(&format!("string {s:?}")),
                            None => {
                                out.push_str("bytes ");
                                value.iter().for_each(|b| out.push_str(&format!("{b:02x}")));
                            }
                        }
                    }
                }
            }
            // Groups are too rare to be worth a syntax; hex still works.
            _ => return None,
        }
        out.push('\n');
    }
    Some(())
}

/// The bytes for text in the form above. The error names the line.
pub fn to_bytes(text: &str) -> Result<Vec<u8>, String> {
    // Messages being written, each with its field number; the outermost has none.
    let mut open = vec![(0, Vec::new())];
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        let wrong = |what: &str| format!("Line {}: {what}.", i + 1);
        if line.is_empty() {
            continue;
        }
        if line == "}" {
            let (field, body) = open.pop().unwrap_or_default();
            let Some((_, out)) = open.last_mut() else { return Err(wrong("this } has no { before it")) };
            put_bytes(out, field, &body);
            continue;
        }
        let (field, rest) =
            line.split_once(':').ok_or_else(|| wrong("write a field number, a type and a value, like 1: varint 7"))?;
        let field = field.trim().parse().ok().filter(|n| (1..=0x1fff_ffff_u64).contains(n));
        let field = field.ok_or_else(|| wrong("field numbers go from 1 to 536870911"))?;
        let rest = rest.trim_start();
        let (kind, value) = rest.split_once(' ').unwrap_or((rest, ""));
        let value = value.trim();
        if kind == "message" && value == "{" {
            open.push((field, Vec::new()));
            continue;
        }
        let Some((_, out)) = open.last_mut() else { return Err(wrong("there is a } too many above")) };
        let number = || wrong(&format!("{value:?} is not a value for {kind}"));
        match kind {
            "varint" => {
                let n = value.parse::<u64>().or_else(|_| value.parse::<i64>().map(|n| n as u64));
                put_varint(out, field << 3);
                put_varint(out, n.map_err(|_| number())?);
            }
            "fixed64" | "double" => {
                put_varint(out, field << 3 | 1);
                out.extend(match kind {
                    "double" => value.parse::<f64>().map_err(|_| number())?.to_le_bytes(),
                    _ => value.parse::<u64>().map_err(|_| number())?.to_le_bytes(),
                });
            }
            "fixed32" | "float" => {
                put_varint(out, field << 3 | 5);
                out.extend(match kind {
                    "float" => value.parse::<f32>().map_err(|_| number())?.to_le_bytes(),
                    _ => value.parse::<u32>().map_err(|_| number())?.to_le_bytes(),
                });
            }
            "string" => put_bytes(out, field, unquoted(value).map_err(|e| wrong(&e))?.as_bytes()),
            "bytes" => put_bytes(out, field, &from_hex(value).map_err(|e| wrong(&e))?),
            _ => {
                return Err(wrong(
                    "the type can be varint, fixed32, fixed64, float, double, string, bytes or message {",
                ));
            }
        }
    }
    match open.pop() {
        Some((_, out)) if open.is_empty() => Ok(out),
        _ => Err(format!("A message {{ is not closed with a }}. Missing: {}.", open.len())),
    }
}

fn put_bytes(out: &mut Vec<u8>, field: u64, value: &[u8]) {
    put_varint(out, field << 3 | 2);
    put_varint(out, value.len() as u64);
    out.extend(value);
}

/// Reverses the escapes of Rust's `{:?}`.
fn unquoted(s: &str) -> Result<String, String> {
    let inner = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')).ok_or("a string needs \" around it")?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '"' => return Err("write \\\" for a quote inside a string".into()),
            '\\' => match chars.next() {
                Some('n') => '\n',
                Some('r') => '\r',
                Some('t') => '\t',
                Some('0') => '\0',
                Some(c @ ('\\' | '"' | '\'')) => c,
                Some('u') if chars.next() == Some('{') => {
                    let code: String = chars.by_ref().take_while(|&c| c != '}').collect();
                    let c = u32::from_str_radix(&code, 16).ok().and_then(char::from_u32);
                    c.ok_or_else(|| format!("\\u{{{code}}} is not a character"))?
                }
                _ => return Err("write \\\\ for a backslash".into()),
            },
            c => c,
        });
    }
    Ok(out)
}

/// Bytes from hex digits. Spaces and line ends may stand between bytes.
pub fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() / 3);
    for word in text.split_whitespace() {
        if word.len() % 2 != 0 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
            let word: String = word.chars().take(20).collect();
            return Err(format!("{word:?} is not made of pairs of hex digits, like 0a ff."));
        }
        let digit = |b: u8| (b as char).to_digit(16).unwrap_or_default() as u8;
        out.extend(word.as_bytes().chunks(2).map(|p| digit(p[0]) << 4 | digit(p[1])));
    }
    Ok(out)
}

/// Sixteen bytes a line.
pub fn to_hex(data: &[u8]) -> String {
    let lines = data.chunks(16).map(|l| l.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "));
    lines.collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1: 150, 2: "hi", 3: {1: 150, 4: {2: "deep"}}, 5: float 1.5, 6: bytes, 7: double 2.5, 8: fixed32 7
    const NESTED: &[u8] = b"\x08\x96\x01\x12\x02hi\x1a\x0b\x08\x96\x01\x22\x06\x12\x04deep\x2d\0\0\xc0\x3f\
        \x32\x02\xff\xfe\x39\0\0\0\0\0\0\x04\x40\x45\x07\0\0\0";

    #[test]
    fn a_nested_message_can_be_read_edited_and_sent() {
        let text = to_text(NESTED).unwrap();
        let expected = "1: varint 150\n2: string \"hi\"\n3: message {\n  1: varint 150\n  4: message {\n    \
            2: string \"deep\"\n  }\n}\n5: float 1.5\n6: bytes fffe\n7: double 2.5\n8: fixed32 7\n";
        assert_eq!(text, expected);
        assert_eq!(to_bytes(&text).unwrap(), NESTED);
        // Every length around the edit follows.
        let edited = to_bytes(&text.replace("deep", "deeper")).unwrap();
        assert!(edited.starts_with(b"\x08\x96\x01\x12\x02hi\x1a\x0d\x08\x96\x01\x22\x08\x12\x06deeper"));
        assert_eq!(to_bytes("1: varint -1").unwrap(), b"\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01");
    }

    #[test]
    fn strings_keep_every_character() {
        for s in
            ["", "a\"b\\", "tab\tline\r\nend", " spaces ", "\u{202e}right to left\u{200b}", "日本 é", "}", "\\u{41}"]
        {
            let mut data = Vec::new();
            put_bytes(&mut data, 1, s.as_bytes());
            assert_eq!(to_bytes(&to_text(&data).unwrap()).unwrap(), data, "{s:?}");
        }
        // Text that could pass for something else on screen is written out.
        assert!(!to_text(b"\x0a\x03\xe2\x80\xae").unwrap().contains('\u{202e}'));
    }

    #[test]
    fn what_the_text_would_change_gets_no_text() {
        // A varint longer than needed: as a value, a key, a length, and past 64 bits.
        for odd in
            [&b"\x08\x96\x81\0"[..], b"\x88\0\x01", b"\x0a\x81\0a", b"\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f"]
        {
            assert_eq!(to_text(odd), None, "{odd:x?}");
        }
        // Inside a field, that field becomes plain bytes and the rest stays readable.
        assert_eq!(to_text(b"\x08\x01\x12\x03\x08\x81\0").unwrap(), "1: varint 1\n2: bytes 088100\n");
        // Nothing, field 0, a group, and data cut short.
        for odd in [&b""[..], b"\0\x01", b"\x0b\x0c", b"\x0a\x05ab", b"\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"] {
            assert_eq!(to_text(odd), None, "{odd:x?}");
        }
        // Not a number keeps its bits.
        let nan = b"\x0d\x01\0\xc0\x7f";
        assert_eq!(to_bytes(&to_text(nan).unwrap()).unwrap(), nan);
    }

    #[test]
    fn hostile_messages_and_text_never_panic_or_change_bytes() {
        let mut deep = b"\x08\x01".to_vec();
        for _ in 0..2000 {
            let mut outer = Vec::new();
            put_bytes(&mut outer, 1, &deep);
            deep = outer;
        }
        let wide = [8, 1].repeat(1 << 20);
        assert_eq!(to_text(&wide), None);
        let mut seed = 1u64;
        let mut noise = Vec::new();
        for _ in 0..20_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            // Mostly small numbers, so that fields and lengths often make sense.
            noise.push((seed >> 33) as u8 & if seed >> 60 < 12 { 0x1f } else { 0xff });
        }
        let mut readable = 0;
        let samples = noise.windows(24).chain([&deep[..]]).chain((0..NESTED.len()).map(|n| &NESTED[..n]));
        for data in samples {
            if let Some(text) = to_text(data) {
                readable += 1;
                assert_eq!(to_bytes(&text).unwrap(), data);
            }
        }
        assert!(readable > 10, "only {readable} samples were messages");

        for bad in [
            "x",
            "}",
            "1: message {",
            "0: varint 1",
            "536870912: varint 1",
            "1: varint",
            "1: varint 99999999999999999999",
            "1: string \"a",
            "1: string \"",
            "1: string \"a\"b\"",
            "1: string \"\\",
            "1: string \"\\u{d800}\"",
            "1: string \"\\u{\"",
            "1: bytes abc",
            "1: bytes é0",
            "1: fixed32 -1",
            "1: float x",
            "1: group {",
            "1:",
            ":",
        ] {
            assert!(to_bytes(bad).is_err(), "{bad}");
        }
        assert!(to_bytes("1: varint 1\n2: nope").unwrap_err().starts_with("Line 2:"));
    }

    #[test]
    fn hex_goes_both_ways() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(from_hex(&to_hex(&all)).unwrap(), all);
        assert_eq!(from_hex(" DEad\n be ").unwrap(), b"\xde\xad\xbe");
        assert!(from_hex("0 1").is_err() && from_hex("é").is_err() && from_hex("+1").is_err());
    }
}
