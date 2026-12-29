//! Decoder turns text from one form into another, step by step. Comparer shows where two messages differ.

use std::hash::{DefaultHasher, Hash, Hasher};

use eframe::egui::{self, Color32, FontId, Id, Rect, RichText, ScrollArea, Sense, TextEdit, Ui, pos2, vec2};

use super::{
    App,
    detail::{Share, hex, panes},
    message,
    theme::{colors, icon, tint},
    widgets::{Look, button, cell, enabled, heading, item, menu, segmented, soft},
};
use crate::codec::{self, OPS, Op};

/// The output, or why a step failed.
type Made = Result<Vec<u8>, String>;

#[derive(Default)]
pub struct Decoder {
    text: String,
    /// What was handed over and is not text.
    binary: Option<Vec<u8>>,
    steps: Vec<Op>,
    in_hex: bool,
    /// The output, for the input and steps it was made from.
    made: Option<(u64, Made)>,
}

const ENCODE: [Op; 6] = [Op::UrlEncode, Op::Base64Encode, Op::HexEncode, Op::HtmlEncode, Op::Upper, Op::Lower];
const DECODE: [Op; 6] = [Op::UrlDecode, Op::Base64Decode, Op::HexDecode, Op::HtmlDecode, Op::Jwt, Op::Gunzip];
const HASH: [Op; 3] = [Op::Sha1, Op::Sha256, Op::Sha512];

fn name(op: Op) -> &'static str {
    OPS.iter().find(|o| o.0 == op).map_or("", |o| o.2)
}

impl Decoder {
    pub fn add(&mut self, bytes: Vec<u8>) {
        match String::from_utf8(bytes) {
            Ok(text) => (self.text, self.binary) = (text, None),
            Err(e) => (self.text, self.binary) = (String::new(), Some(e.into_bytes())),
        }
        self.steps.clear();
        self.made = None;
    }

    fn output(&mut self) -> &Made {
        let input = self.binary.as_deref().unwrap_or(self.text.as_bytes());
        let mut hasher = DefaultHasher::new();
        (input, self.steps.iter().map(|&op| name(op)).collect::<Vec<_>>()).hash(&mut hasher);
        let key = hasher.finish();
        if self.made.as_ref().is_none_or(|m| m.0 != key) {
            let mut out = Ok(input.to_vec());
            for &op in &self.steps {
                out = out.and_then(|bytes| codec::apply(op, &bytes).map_err(|e| format!("{}: {e}", name(op))));
            }
            self.made = Some((key, out));
        }
        &self.made.as_ref().unwrap().1
    }

    pub fn show(&mut self, ui: &mut Ui, app: &App) {
        let c = colors(ui);
        let height = ui.available_height();
        ui.horizontal(|ui| {
            heading(ui, c.mark, "Input");
            if (!self.text.is_empty() || self.binary.is_some())
                && button(ui, Look::Quiet, icon::CLOSE, "Clear").clicked()
            {
                self.add(Vec::new());
            }
        });
        if let Some(bytes) = &self.binary {
            soft(ui, format!("{} bytes of binary data", bytes.len()));
        } else {
            let edit = TextEdit::multiline(&mut self.text).hint_text("Type or paste what you want to decode or encode");
            ScrollArea::vertical().id_salt("decoder input").max_height((height * 0.3).max(60.0)).show(ui, |ui| {
                ui.add(edit.desired_rows(4).desired_width(f32::INFINITY).font(FontId::monospace(13.0)));
            });
        }
        ui.horizontal_wrapped(|ui| {
            for (title, mark, ops) in [
                ("Decode", icon::DOWN, &DECODE[..]),
                ("Encode", icon::UP, &ENCODE[..]),
                ("Hash", icon::LOCK, &HASH[..]),
            ] {
                let add = button(ui, Look::Plain, mark, title);
                menu(&add, 210.0, |ui| {
                    for &op in ops {
                        if item(ui, false, "", name(op)).clicked() {
                            self.steps.push(op);
                        }
                    }
                });
            }
        });
        if !self.steps.is_empty() {
            let mut remove = None;
            ui.horizontal_wrapped(|ui| {
                soft(ui, "Steps");
                for (i, &op) in self.steps.iter().enumerate() {
                    let text = format!("{}. {}  {}", i + 1, name(op), icon::CLOSE);
                    let chip = egui::Button::new(RichText::new(text).color(c.mark).size(13.0)).fill(tint(c.mark, 0.14));
                    if ui.add(chip).on_hover_text("Remove this step").clicked() {
                        remove = Some(i);
                    }
                }
            });
            if let Some(i) = remove {
                self.steps.remove(i);
            }
        }
        let mut in_hex = self.in_hex;
        let out = self.output().clone();
        let mut next = None;
        ui.horizontal_wrapped(|ui| {
            heading(ui, c.good, "Output");
            segmented(ui, &mut in_hex, c.good, &[(false, "Text"), (true, "Hex")]);
            if let Ok(bytes) = &out {
                soft(ui, format!("{} bytes", bytes.len()));
                if button(ui, Look::Quiet, icon::COPY, "Copy").clicked() {
                    ui.ctx().copy_text(String::from_utf8_lossy(bytes).into_owned());
                    app.notices.say("copy", super::widgets::Tone::Good, "Copied the output.");
                }
                let has = !self.steps.is_empty() && !bytes.is_empty();
                if enabled(ui, has, Look::Quiet, icon::UP, "Use as input").clicked() {
                    next = Some(bytes.clone());
                }
            }
        });
        self.in_hex = in_hex;
        match &out {
            Err(e) => {
                ui.label(RichText::new(e).color(c.bad));
            }
            Ok(bytes) if bytes.is_empty() => {
                soft(ui, "Nothing yet.");
            }
            Ok(bytes) => {
                let text = std::str::from_utf8(bytes).ok().filter(|_| !in_hex);
                if let Some(text) = text {
                    let shown = text.chars().take(100_000).collect::<String>();
                    ScrollArea::vertical().id_salt("decoder output").auto_shrink(false).show(ui, |ui| {
                        // A `&str` cannot be typed into, but can be selected and copied.
                        let mut shown = shown.as_str();
                        let edit = TextEdit::multiline(&mut shown).desired_width(f32::INFINITY);
                        ui.add(edit.font(FontId::monospace(13.0)));
                    });
                } else {
                    hex(ui, bytes, None, false);
                }
            }
        }
        if let Some(bytes) = next {
            self.add(bytes);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Line {
    Same(usize, usize),
    Changed(usize, usize),
    Gone(usize),
    New(usize),
}

/// The longest common subsequence of the lines, as rows to show side by side.
pub fn differences(a: &[&str], b: &[&str]) -> Vec<Line> {
    let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let end = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (x, y) = (&a[start..a.len() - end], &b[start..b.len() - end]);
    let mut out: Vec<Line> = (0..start).map(|i| Line::Same(i, i)).collect();
    // ponytail: a table of one by the other; past 16 million cells the middle is shown as all old, then all new.
    let small = x.len().saturating_mul(y.len()) <= 16_000_000;
    let width = y.len() + 1;
    let mut table = vec![0_u32; if small { (x.len() + 1) * width } else { 0 }];
    if small {
        for i in (0..x.len()).rev() {
            for j in (0..y.len()).rev() {
                table[i * width + j] = if x[i] == y[j] {
                    table[(i + 1) * width + j + 1] + 1
                } else {
                    table[(i + 1) * width + j].max(table[i * width + j + 1])
                };
            }
        }
    }
    let (mut i, mut j) = (0, 0);
    let (mut gone, mut new): (Vec<usize>, Vec<usize>) = (Vec::new(), Vec::new());
    // Lines that went and came at the same place stand side by side.
    let pair = |out: &mut Vec<Line>, gone: &mut Vec<usize>, new: &mut Vec<usize>| {
        for k in 0..gone.len().max(new.len()) {
            out.push(match (gone.get(k), new.get(k)) {
                (Some(&a), Some(&b)) => Line::Changed(a, b),
                (Some(&a), None) => Line::Gone(a),
                (None, Some(&b)) => Line::New(b),
                (None, None) => continue,
            });
        }
        gone.clear();
        new.clear();
    };
    while i < x.len() || j < y.len() {
        if small && i < x.len() && j < y.len() && x[i] == y[j] {
            pair(&mut out, &mut gone, &mut new);
            out.push(Line::Same(start + i, start + j));
            (i, j) = (i + 1, j + 1);
        } else if i < x.len() && (j == y.len() || !small || table[(i + 1) * width + j] >= table[i * width + j + 1]) {
            gone.push(start + i);
            i += 1;
        } else {
            new.push(start + j);
            j += 1;
        }
    }
    pair(&mut out, &mut gone, &mut new);
    out.extend((0..end).map(|k| Line::Same(a.len() - end + k, b.len() - end + k)));
    out
}

#[derive(Default)]
pub struct Comparer {
    names: [String; 2],
    texts: [String; 2],
    /// The side the next message goes to.
    next: usize,
    made: Option<(u64, Vec<Line>)>,
    only_changes: bool,
    /// How much of the height the differences have, once dragged.
    split: Option<Share>,
}

impl Comparer {
    /// Returns true when both sides have something.
    pub fn add(&mut self, name: String, message: &[u8]) -> bool {
        self.texts[self.next] = message::set_out(message, true, message::MOST).replace("\r\n", "\n");
        self.names[self.next] = name;
        self.next = 1 - self.next;
        self.texts.iter().all(|t| !t.is_empty())
    }

    pub fn show(&mut self, ui: &mut Ui) {
        let full = self.texts.iter().all(|t| !t.is_empty());
        let dragged = self.split.is_some();
        let mut share = self.split.take().unwrap_or(Share(if full { 0.65 } else { 0.3 }));
        let was = share.0;
        panes(ui, &mut share, false, |ui, top| {
            if top {
                self.edit(ui);
            } else {
                self.result(ui);
            }
        });
        // Kept only once the line was dragged.
        self.split = (dragged || share.0 != was).then_some(share);
    }

    fn edit(&mut self, ui: &mut Ui) {
        let c = colors(ui);
        let across = ui.available_width() >= 560.0;
        panes(ui, &mut Share(0.5), across, |ui, first| {
            let side = usize::from(!first);
            let name =
                if self.names[side].is_empty() { ["First", "Second"][side].into() } else { self.names[side].clone() };
            ui.horizontal(|ui| {
                // Before the name, which may be long.
                if !self.texts[side].is_empty()
                    && button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Clear").clicked()
                {
                    (self.texts[side], self.names[side], self.next) = (String::new(), String::new(), side);
                }
                heading(ui, [c.info, c.good][side], &name);
            });
            ScrollArea::vertical().id_salt(("compare", side)).auto_shrink(false).show(ui, |ui| {
                let edit =
                    TextEdit::multiline(&mut self.texts[side]).hint_text("Paste here, or use \"Send to Comparer\"");
                ui.add(edit.desired_rows(3).desired_width(f32::INFINITY).font(FontId::monospace(12.5)));
            });
        });
    }

    fn result(&mut self, ui: &mut Ui) {
        const ROW: f32 = 18.0;
        let c = colors(ui);
        let [a, b] = &self.texts;
        if a.is_empty() || b.is_empty() {
            soft(ui, "The differences show here once both sides have text.");
            return;
        }
        let mut hasher = DefaultHasher::new();
        (a, b).hash(&mut hasher);
        let key = hasher.finish();
        let lines = |t: &str| t.split('\n').map(str::to_string).collect::<Vec<_>>();
        let (a, b) = (lines(a), lines(b));
        if self.made.as_ref().is_none_or(|m| m.0 != key) {
            let first: Vec<&str> = a.iter().map(String::as_str).collect();
            let second: Vec<&str> = b.iter().map(String::as_str).collect();
            self.made = Some((key, differences(&first, &second)));
        }
        let Some((_, made)) = &self.made else { return };
        let differing = made.iter().filter(|l| !matches!(l, Line::Same(..))).count();
        ui.horizontal(|ui| {
            heading(ui, c.warn, "Differences");
            soft(
                ui,
                match differing {
                    0 => "The two are the same.".into(),
                    1 => "1 line differs.".into(),
                    n => format!("{n} lines differ."),
                },
            );
            if differing > 0 {
                super::widgets::switch(ui, &mut self.only_changes, c.accent, "Only these");
            }
        });
        let shown: Vec<Line> =
            made.iter().copied().filter(|l| !self.only_changes || !matches!(l, Line::Same(..))).collect();
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical().id_salt(Id::new("differences")).auto_shrink(false).show_rows(
            ui,
            ROW,
            shown.len(),
            |ui, range| {
                for line in &shown[range] {
                    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width() - 8.0, ROW), Sense::hover());
                    let half = rect.width() / 2.0;
                    let (left, right, fill): (Option<usize>, Option<usize>, [Color32; 2]) = match *line {
                        Line::Same(i, j) => (Some(i), Some(j), [Color32::TRANSPARENT; 2]),
                        Line::Changed(i, j) => (Some(i), Some(j), [tint(c.bad, 0.16), tint(c.good, 0.16)]),
                        Line::Gone(i) => (Some(i), None, [tint(c.bad, 0.16), Color32::TRANSPARENT]),
                        Line::New(j) => (None, Some(j), [Color32::TRANSPARENT, tint(c.good, 0.16)]),
                    };
                    for (side, at, text) in [(0, left, &a), (1, right, &b)] {
                        let place = Rect::from_min_size(
                            pos2(rect.left() + half * side as f32, rect.top()),
                            vec2(half - 4.0, ROW),
                        );
                        ui.painter().rect_filled(place, 2, fill[side]);
                        let Some(at) = at else { continue };
                        let number = Rect::from_min_size(place.min, vec2(40.0, ROW)).shrink2(vec2(4.0, 0.0));
                        cell(ui, number, &(at + 1).to_string(), FontId::monospace(11.0), c.soft);
                        let text = text.get(at).map_or("", String::as_str).replace('\t', "  ");
                        cell(ui, place.with_min_x(place.left() + 44.0), &text, FontId::monospace(12.5), c.text);
                    }
                }
            },
        );
    }
}

#[cfg(test)]
impl Comparer {
    pub fn example(&mut self) {
        self.add("Flow 1".into(), b"HTTP/1.1 200 OK\r\nA: 1\r\n\r\n{\"a\":1,\"b\":2}");
        self.add("A very long name for the second side of it".into(), b"HTTP/1.1 500 No\r\n\r\n{\"a\":1,\"b\":3}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_changed_stands_side_by_side() {
        let a = ["one", "two", "three", "four"];
        let b = ["one", "2", "three", "four", "five"];
        assert_eq!(
            differences(&a, &b),
            [Line::Same(0, 0), Line::Changed(1, 1), Line::Same(2, 2), Line::Same(3, 3), Line::New(4)]
        );
        assert_eq!(differences(&a, &[]), [Line::Gone(0), Line::Gone(1), Line::Gone(2), Line::Gone(3)]);
        assert!(differences(&a, &a).iter().all(|l| matches!(l, Line::Same(..))));
    }

    #[test]
    fn steps_follow_one_another() {
        let mut decoder = Decoder::default();
        decoder.add(b"aGklMjE=".to_vec());
        decoder.steps = vec![Op::Base64Decode, Op::UrlDecode];
        assert_eq!(decoder.output().as_deref(), Ok(&b"hi!"[..]));
        decoder.steps.push(Op::Gunzip);
        assert!(decoder.output().is_err());
    }
}
