//! A message as people like to read it: coloured and set out, as sent, or in bytes. The editors colour what is typed
//! the same way.

use std::{
    fmt::Write,
    hash::{DefaultHasher, Hash, Hasher},
    ops::Range,
    sync::Arc,
};

use eframe::egui::{
    self, Color32, FontId, Galley, Margin, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit, TextFormat, Ui, pos2,
    text::{CCursor, LayoutJob},
    vec2,
};

use super::{
    detail::hex,
    theme::{Colors, colors, icon, tint},
    widgets::{Look, button, field, heading, segmented, soft},
};
use crate::{decode, intruder::MARK};

const FONT: f32 = 13.0;
/// More of a body than this is not set out.
pub const MOST: usize = 2 * 1024 * 1024;
/// More of a message than this is not drawn: every letter of the text box is laid out, and every selected row is
/// made again on each frame.
const SHOWN: usize = 256 * 1024;
const LINES: usize = 20_000;
const MORE: &str = "\n(more is not shown)";

/// What a line is, which decides its colours.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    /// The request line or the status line.
    Start,
    Header,
    Json,
    Form,
    Markup,
    Plain,
}

/// What each line of a message is, or of a body alone.
fn kinds<'a>(lines: impl Iterator<Item = &'a str>, mut in_body: bool) -> Vec<Kind> {
    let (mut out, mut body, mut content_type) = (Vec::new(), None, String::new());
    for (i, line) in lines.enumerate() {
        let line = line.trim_end_matches(['\n', '\r']);
        out.push(match (i, in_body) {
            (0, false) => Kind::Start,
            (_, false) if line.is_empty() => {
                in_body = true;
                Kind::Plain
            }
            (_, false) => {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-type")
                {
                    content_type = value.to_ascii_lowercase();
                }
                Kind::Header
            }
            _ => *body.get_or_insert_with(|| {
                let first = line.trim_start();
                if content_type.contains("x-www-form-urlencoded") {
                    Kind::Form
                } else if content_type.contains("json") || first.starts_with(['{', '[']) {
                    Kind::Json
                } else if content_type.contains("html") || content_type.contains("xml") || first.starts_with('<') {
                    Kind::Markup
                } else {
                    Kind::Plain
                }
            }),
        });
    }
    out
}

pub fn method_ink(c: &Colors, method: &str) -> Color32 {
    match method {
        "GET" | "HEAD" | "OPTIONS" => c.info,
        "POST" | "PUT" | "PATCH" => c.mark,
        "DELETE" => c.bad,
        _ => c.accent,
    }
}

fn status_ink(c: &Colors, status: &str) -> Color32 {
    match status.as_bytes().first() {
        Some(b'2') => c.good,
        Some(b'3') => c.info,
        Some(b'4') => c.warn,
        Some(b'5') => c.bad,
        _ => c.accent,
    }
}

/// The parts of a line that are not in the plain colour, in order.
fn spans(line: &str, kind: Kind, c: &Colors) -> Vec<(Range<usize>, Color32)> {
    let mut out = Vec::new();
    // `name=value` pairs from `from` to `to`.
    let pairs = |out: &mut Vec<_>, from: usize, to: usize, between: char| {
        let mut at = from;
        for pair in line[from..to].split(between) {
            let name = pair.find('=').unwrap_or(pair.len());
            out.push((at..at + name, c.accent));
            if name < pair.len() {
                out.push((at + name..at + name + 1, c.soft));
                out.push((at + name + 1..at + pair.len(), c.good));
            }
            at += pair.len() + between.len_utf8();
            if at <= to {
                out.push((at - between.len_utf8()..at, c.soft));
            }
        }
    };
    match kind {
        Kind::Start => {
            let first = line.find(' ').unwrap_or(line.len());
            let second =
                line[first..].trim_start().find(' ').map(|i| line.len() - line[first..].trim_start().len() + i);
            if line.starts_with("HTTP/") {
                out.push((0..first, c.soft));
                out.push((first..line.len(), status_ink(c, line[first..].trim_start())));
            } else {
                out.push((0..first, method_ink(c, &line[..first])));
                let end = second.unwrap_or(line.len());
                if let Some(q) = line[..end].find('?').filter(|&q| q > first) {
                    out.push((q..q + 1, c.soft));
                    pairs(&mut out, q + 1, end, '&');
                }
                if let Some(version) = second {
                    out.push((version..line.len(), c.soft));
                }
            }
        }
        Kind::Header => {
            if let Some(colon) = line.find(':') {
                out.push((0..colon, c.info));
                out.push((colon..colon + 1, c.soft));
                if line[..colon].eq_ignore_ascii_case("cookie") {
                    pairs(&mut out, colon + 1, line.len(), ';');
                }
            }
        }
        Kind::Form => pairs(&mut out, 0, line.len(), '&'),
        Kind::Json => {
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let start = i;
                match bytes[i] {
                    b'"' => {
                        i += 1;
                        while i < bytes.len() && bytes[i] != b'"' {
                            i += if bytes[i] == b'\\' { 2 } else { 1 };
                        }
                        i = (i + 1).min(bytes.len());
                        // An escape at the end of a cut line can step into a character.
                        while !line.is_char_boundary(i) {
                            i += 1;
                        }
                        let name = line[i..].trim_start().starts_with(':');
                        out.push((start..i, if name { c.accent } else { c.good }));
                    }
                    b'{' | b'}' | b'[' | b']' | b':' | b',' => {
                        i += 1;
                        out.push((start..i, c.soft));
                    }
                    b'0'..=b'9' | b'-' | b'a'..=b'z' => {
                        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || b"+-.".contains(&bytes[i])) {
                            i += 1;
                        }
                        let word = matches!(&line[start..i], "true" | "false" | "null");
                        out.push((start..i, if word { c.mark } else { c.warn }));
                    }
                    _ => i += 1,
                }
            }
        }
        Kind::Markup => {
            let mut at = 0;
            while let Some(open) = line[at..].find('<').map(|i| at + i) {
                let close = line[open..].find('>').map_or(line.len(), |i| open + i + 1);
                let mut from = open;
                // Quoted values in a tag.
                while let Some(quote) = line[from..close].find('"').map(|i| from + i) {
                    let end = line[quote + 1..close].find('"').map_or(close, |i| quote + i + 2);
                    out.push((from..quote, c.accent));
                    out.push((quote..end, c.good));
                    from = end;
                }
                out.push((from..close, c.accent));
                at = close;
            }
        }
        Kind::Plain => {}
    }
    out
}

/// Where `needle` stands in `line`, whatever the case of the letters.
fn found(line: &str, needle: &str) -> Vec<Range<usize>> {
    if needle.is_empty() {
        return Vec::new();
    }
    // ASCII only, so that places stay the same.
    let (hay, needle) = (line.to_ascii_lowercase(), needle.to_ascii_lowercase());
    hay.match_indices(&needle).map(|(i, m)| i..i + m.len()).take(100).collect()
}

/// Appends a line with its colours, the marked positions and what was searched for.
fn append(job: &mut LayoutJob, line: &str, kind: Kind, c: &Colors, marked: &[Range<usize>], lit: &[Range<usize>]) {
    let colored = spans(line, kind, c);
    let mut cuts = vec![0, line.len()];
    for range in colored.iter().map(|s| &s.0).chain(marked).chain(lit) {
        cuts.extend([range.start.min(line.len()), range.end.min(line.len())]);
    }
    cuts.sort_unstable();
    cuts.dedup();
    // All three are in order and do not overlap, so a long line is searched, not read through at every cut.
    let inside = |ranges: &[Range<usize>], at: usize| {
        ranges.get(ranges.partition_point(|r| r.end <= at)).is_some_and(|r| r.start <= at)
    };
    for pair in cuts.windows(2) {
        let (from, to) = (pair[0], pair[1]);
        if !line.is_char_boundary(from) || !line.is_char_boundary(to) {
            continue;
        }
        let span = colored.get(colored.partition_point(|s| s.0.end <= from));
        let color = span.filter(|s| s.0.start <= from).map_or(c.text, |s| s.1);
        let mut format = TextFormat::simple(FontId::monospace(FONT), color);
        if inside(lit, from) {
            format.background = tint(c.warn, 0.4);
            format.color = c.text;
        } else if inside(marked, from) {
            format.background = tint(c.mark, 0.28);
            format.color = c.text;
        }
        job.append(&line[from..to], 0.0, format);
    }
}

/// The byte ranges between a `§` and the next, the signs included.
fn marks(text: &str) -> Vec<Range<usize>> {
    let at: Vec<usize> = text.match_indices(MARK).map(|m| m.0).collect();
    at.chunks(2).map(|p| p[0]..p.get(1).map_or(text.len(), |end| end + MARK.len_utf8())).collect()
}

/// Colours for an editor holding a request.
pub fn highlight(ui: &Ui, text: &str, wrap: f32) -> Arc<Galley> {
    let c = colors(ui);
    let mut job = LayoutJob::default();
    job.wrap.max_width = wrap;
    // Only what starts like a message is coloured as one.
    let http = text.lines().next().is_some_and(|l| l.contains(" HTTP/") || l.starts_with("HTTP/"));
    let marked = marks(text);
    let mut kinds = if http { kinds(text.split_inclusive('\n'), false) } else { Vec::new() }.into_iter();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let here: Vec<Range<usize>> = marked[marked.partition_point(|m| m.end <= at)..]
            .iter()
            .take_while(|m| m.start < at + line.len())
            .map(|m| m.start.saturating_sub(at)..(m.end - at).min(line.len()))
            .collect();
        let kind = kinds.next().unwrap_or(Kind::Plain);
        let body = line.trim_end_matches('\n');
        append(&mut job, body, kind, c, &here, &[]);
        if body.len() < line.len() {
            job.append("\n", 0.0, TextFormat::simple(FontId::monospace(FONT), c.text));
        }
        at += line.len();
    }
    ui.painter().layout_job(job)
}

#[derive(Clone, Copy, PartialEq, Default, Debug)]
pub enum Show {
    #[default]
    Pretty,
    Raw,
    Hex,
    Decoded,
}

/// At most `most` bytes, and no half letter at the end.
fn start(bytes: &[u8], most: usize) -> &[u8] {
    let mut end = most.min(bytes.len());
    while end < bytes.len() && end > most.saturating_sub(3) && bytes[end] & 0xc0 == 0x80 {
        end -= 1;
    }
    &bytes[..end]
}

/// A message as text: unpacked with JSON indented, or as sent. No more than `most` bytes of it.
pub fn set_out(message: &[u8], pretty: bool, most: usize) -> String {
    if !pretty {
        let more = if message.len() > most { MORE } else { "" };
        return String::from_utf8_lossy(start(message, most)).into_owned() + more;
    }
    let (head, body) = decode::unpacked(message);
    String::from_utf8_lossy(start(head, most)).into_owned() + &body_text(&body, false, most)
}

/// A body with JSON indented. Control characters make it binary, unless its sender says that it is text.
fn body_text(body: &[u8], is_text: bool, most: usize) -> String {
    let part = start(body, most);
    let mut text = match decode::text(part).or_else(|| std::str::from_utf8(part).ok().filter(|_| is_text)) {
        Some(part) if part.trim_start().starts_with(['{', '[']) => decode::pretty_json(part),
        Some(part) => part.to_string(),
        None => return format!("({} bytes of binary data: see Hex)", body.len()),
    };
    if part.len() < body.len() {
        text.push_str(MORE);
    }
    text
}

/// The text shown for a message. It is all of it unless it is very long; Copy takes all of it anyway.
fn shown(mut text: String) -> String {
    text = text.replace("\r\n", "\n");
    let end = text.match_indices('\n').nth(LINES - 1).map_or(text.len(), |m| m.0).min(SHOWN);
    if end < text.len() {
        let end = start(text.as_bytes(), end).len();
        text.truncate(end);
        text.push_str("\n(more is not shown: Copy takes all of it)");
    }
    text.chars().map(|c| if c.is_control() && c != '\t' && c != '\n' { '.' } else { c }).collect()
}

/// The bytes as `hex` draws them, for copying.
pub fn hex_text(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 5);
    for (i, line) in data.chunks(16).enumerate() {
        let bytes: String = line.iter().map(|b| format!("{b:02x} ")).collect();
        let letters: String =
            line.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();
        let _ = writeln!(out, "{:08x}  {bytes:<48} {letters}", i * 16);
    }
    out
}

/// What was made of a message, kept until the message, the view, the search or the room changes.
struct Made {
    key: u64,
    text: String,
    galley: Option<Arc<Galley>>,
    /// What the galley was made for: the search, the width, dark or light.
    drawn: (String, u32, bool),
    /// Where in the galley each line that matches the search begins.
    matching: Vec<usize>,
}

#[derive(Default)]
pub struct Viewer {
    pub show: Show,
    /// Set for a message of a WebSocket, which has no head: its number, and whether it was sent as text.
    pub bare: Option<(u64, bool)>,
    search: String,
    /// The match Enter goes to.
    next: usize,
    made: Option<Made>,
    /// A galley of egui's own. A new one means egui threw its letters away, and ours with them.
    letters: Option<Arc<Galley>>,
}

impl Viewer {
    fn set_out(&self, message: &[u8], most: usize) -> String {
        match (self.show == Show::Pretty, self.bare) {
            (true, Some((_, is_text))) => body_text(message, is_text, most),
            (pretty, _) => set_out(message, pretty, most),
        }
    }

    /// Draws the message with its name and the choice of views. `decoded` draws the fourth view, where there is one.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        name: &str,
        color: Color32,
        message: &[u8],
        decoded: Option<&mut dyn FnMut(&mut Ui)>,
    ) {
        let c = colors(ui);
        let mut jump = None;
        ui.horizontal(|ui| {
            heading(ui, color, name);
            let mut views = vec![(Show::Pretty, "Pretty"), (Show::Raw, "Raw"), (Show::Hex, "Hex")];
            if decoded.is_some() {
                views.push((Show::Decoded, "Decoded"));
            } else if self.show == Show::Decoded {
                self.show = Show::Pretty;
            }
            segmented(ui, &mut self.show, color, &views);
            if self.show != Show::Decoded && !message.is_empty() {
                let tip = match self.show {
                    Show::Hex => "Copy all of the bytes as hex",
                    Show::Raw => "Copy all of it, as sent",
                    _ => "Copy all of it, as shown here",
                };
                if button(ui, Look::Quiet, icon::COPY, "").on_hover_text(tip).clicked() {
                    ui.ctx().copy_text(match self.show {
                        Show::Hex => hex_text(message),
                        _ => self.set_out(message, usize::MAX),
                    });
                }
            }
            let room = ui.available_width() - 8.0;
            if room > 90.0 && matches!(self.show, Show::Pretty | Show::Raw) {
                let edit =
                    field(&mut self.search, icon::SEARCH, "Search").desired_width((room - 70.0).clamp(60.0, 220.0));
                let response = ui.add(edit);
                if response.changed() {
                    self.next = 0;
                }
                // Enter goes to the next match.
                if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    jump = Some(self.next);
                    self.next += 1;
                    response.request_focus();
                }
            }
        });
        if self.show == Show::Decoded {
            if let Some(decoded) = decoded {
                decoded(ui);
            }
            return;
        }
        let frame = egui::Frame::new().fill(c.sunken).stroke(Stroke::new(1.0, c.line)).corner_radius(8);
        frame.inner_margin(Margin { left: 8, right: 4, top: 6, bottom: 4 }).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            if message.is_empty() {
                soft(ui, "Nothing yet.");
                return;
            }
            if self.show == Show::Hex {
                hex(ui, message, None, false);
                return;
            }
            let mut hasher = DefaultHasher::new();
            match self.bare {
                // It can be very large, and does not change.
                Some(number) => (number, message.len()).hash(&mut hasher),
                // All of it: two answers may differ only in the middle.
                None => message.hash(&mut hasher),
            }
            (self.show == Show::Pretty).hash(&mut hasher);
            let key = hasher.finish();
            if self.made.as_ref().is_none_or(|m| m.key != key) {
                let text = shown(self.set_out(message, MOST));
                self.made = Some(Made { key, text, galley: None, drawn: Default::default(), matching: Vec::new() });
            }
            self.text(ui, jump);
        });
    }

    /// The text, as a box that cannot be typed in: what is in it can be selected and copied like anywhere else.
    fn text(&mut self, ui: &mut Ui, jump: Option<usize>) {
        let c = colors(ui);
        let Some(made) = &mut self.made else { return };
        let letters = ui.painter().layout_no_wrap(".".into(), FontId::monospace(FONT), c.text);
        if !self.letters.as_ref().is_some_and(|l| Arc::ptr_eq(l, &letters)) {
            made.galley = None;
            self.letters = Some(letters);
        }
        let lines = made.text.split('\n').count();
        let gutter = 14.0 + 8.0 * lines.to_string().len() as f32;
        let (search, bare) = (&self.search, self.bare.is_some());
        let mut area = ScrollArea::vertical().id_salt("text").auto_shrink(false);
        if let (Some(n), Some(galley)) = (jump, &made.galley)
            && !made.matching.is_empty()
        {
            let row = galley.pos_from_cursor(CCursor::new(made.matching[n % made.matching.len()]));
            area = area.vertical_scroll_offset((row.top() - 3.0 * row.height()).max(0.0));
        }
        area.show(ui, |ui| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let (numbers, _) = ui.allocate_exact_size(vec2(gutter, 0.0), Sense::hover());
                let mut layouter = |ui: &Ui, _: &dyn egui::TextBuffer, wrap: f32| {
                    let drawn = (search.clone(), wrap.round() as u32, ui.visuals().dark_mode);
                    if let Some(galley) = made.galley.as_ref().filter(|_| made.drawn == drawn) {
                        return galley.clone();
                    }
                    let (job, matching) = coloured(&made.text, bare, search, wrap, c);
                    let galley = ui.painter().layout_job(job);
                    (made.galley, made.drawn, made.matching) = (Some(galley.clone()), drawn, matching);
                    galley
                };
                let mut text = made.text.as_str();
                let edit = TextEdit::multiline(&mut text)
                    .frame(egui::Frame::NONE)
                    .margin(Margin::ZERO)
                    .desired_width(ui.available_width())
                    .desired_rows(1)
                    .layouter(&mut layouter);
                let out = edit.show(ui);
                // Numbers on the first row of each line, only for the rows on the screen.
                let (mut number, mut first) = (1, true);
                let seen = ui.clip_rect();
                for row in &out.galley.rows {
                    let at = out.galley_pos.y + row.rect().center().y;
                    if at > seen.bottom() {
                        break;
                    }
                    if first && at > seen.top() - 10.0 {
                        let at = pos2(numbers.right() - 10.0, at);
                        let font = FontId::monospace(11.0);
                        ui.painter().text(at, egui::Align2::RIGHT_CENTER, number, font, tint(c.soft, 0.7));
                    }
                    first = row.ends_with_newline;
                    number += usize::from(first);
                }
            });
        });
        if !self.search.is_empty() {
            let text = match made.matching.len() {
                0 => "No match".into(),
                1 => "1 line matches".into(),
                n => format!("{n} lines match"),
            };
            let corner = ui.max_rect().right_bottom() - vec2(10.0, 8.0);
            let galley = ui.painter().layout_no_wrap(text, FontId::proportional(12.0), c.warn);
            let back = Rect::from_min_size(corner - galley.size() - vec2(12.0, 6.0), galley.size() + vec2(12.0, 6.0));
            ui.painter().rect_filled(back, 5, c.raised);
            ui.painter().galley(back.min + vec2(6.0, 3.0), galley, c.warn);
        }
    }
}

/// The text with its colours, and the places, counted in characters, where lines that match the search begin.
fn coloured(text: &str, bare: bool, search: &str, wrap: f32, c: &Colors) -> (LayoutJob, Vec<usize>) {
    let mut job = LayoutJob::default();
    job.wrap.max_width = wrap;
    let (mut matching, mut at) = (Vec::new(), 0);
    for (i, (line, kind)) in text.split('\n').zip(kinds(text.split('\n'), bare)).enumerate() {
        if i > 0 {
            job.append("\n", 0.0, TextFormat::simple(FontId::monospace(FONT), c.text));
            at += 1;
        }
        let lit = found(line, search);
        if !lit.is_empty() {
            matching.push(at);
        }
        append(&mut job, line, kind, c, &[], &lit);
        at += line.chars().count();
    }
    (job, matching)
}

/// A status, a time and a size in one line, the status in its colour.
pub fn outcome(ui: &mut Ui, status: u16, millis: u64, size: usize) {
    let c = colors(ui);
    let color = status_ink(c, &status.to_string());
    super::widgets::tag(ui, color, &if status == 0 { "No status".into() } else { status.to_string() });
    let size = if size < 1024 { format!("{size} bytes") } else { format!("{:.1} KB", size as f32 / 1024.0) };
    ui.label(RichText::new(format!("{millis} ms   {size}")).color(c.soft));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_known_for_what_they_are() {
        let text = "POST /a?b=1 HTTP/1.1\nContent-Type: application/json\n\n{\"a\":1}";
        assert_eq!(kinds(text.split('\n'), false), [Kind::Start, Kind::Header, Kind::Plain, Kind::Json]);
        assert_eq!(kinds(["{", "  \"a\": 1"].into_iter(), true), [Kind::Json; 2]);
        let c = super::super::theme::of(true);
        // Every span lies on whole characters, whatever the line holds.
        for line in ["\"é\\", "GET /?é=ü&= HTTP/1.1", "HTTP/1.1 200 OK", "<a href=\"é>", "é: ü", "=&="] {
            for kind in [Kind::Start, Kind::Header, Kind::Json, Kind::Form, Kind::Markup] {
                let mut job = LayoutJob::default();
                append(&mut job, line, kind, c, &marks(line), &found(line, "é"));
                assert_eq!(job.text, line, "{kind:?}");
            }
        }
        assert_eq!(marks("a§b§c§"), [1..6, 7..9]);
    }

    #[test]
    fn a_body_is_unpacked_and_set_out() {
        let message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n";
        let shown = |message: &[u8], pretty| shown(set_out(message, pretty, MOST));
        assert_eq!(shown(message, true), "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n{\n  \"a\": 1\n}");
        assert!(shown(message, false).contains("\n7\n"));
        assert_eq!(shown(b"a\0b\rc\td", false), "a.b.c\td");
        assert!(shown(&vec![b'a'; SHOWN + 1], false).ends_with("Copy takes all of it)"));
        assert_eq!(shown(&vec![b'\n'; LINES * 2], false).lines().count(), LINES + 1);
        let long = format!("HTTP/1.1 200 OK\r\n\r\na{}", "é".repeat(MOST / 2));
        assert!(!set_out(long.as_bytes(), true, MOST).contains("binary"), "cut inside a character");
        // A text with a control character is still text when its sender says so, and is not cut inside a letter.
        assert_eq!(body_text(b"a\0", true, MOST), "a\0");
        assert!(body_text(b"a\0", false, MOST).contains("binary"));
        assert_eq!(body_text("aé".as_bytes(), true, 2), format!("a{MORE}"));
        assert_eq!(hex_text(b"Hi\0"), format!("00000000  {:<48} Hi.\n", "48 69 00 "));
        let (job, matching) =
            coloured("é: 1\nb: needle\nneedle", false, "NEEDLE", 100.0, super::super::theme::of(true));
        assert_eq!((job.text.as_str(), matching), ("é: 1\nb: needle\nneedle", vec![5, 15]));
    }
}
