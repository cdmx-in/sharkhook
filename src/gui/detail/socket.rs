//! The messages of a WebSocket, from both sides in one list, with the chosen one beside it.

use eframe::egui::{self, FontId, Rect, ScrollArea, Sense, Stroke, Ui, pos2, vec2};

use super::{Share, Tree, panes};
use crate::{
    decode::{self, Part},
    gui::{
        message::Viewer,
        table::{clock, thousands},
        theme::{colors, icon, tint},
        widgets::{callout, cell, one_line, segmented, soft},
    },
    store::{Flow, Store},
    websocket::{Connection, Message},
};

const ROW: f32 = 26.0;
/// Read in one frame, so that a long recording does not stop the window.
const SLICE: u64 = 1024 * 1024;
const COLUMNS: [(&str, f32); 4] = [("From", 82.0), ("Time", 124.0), ("Type", 76.0), ("Size", 84.0)];

#[derive(Default)]
pub struct Socket {
    flow: u64,
    /// How far the recording has been read.
    at: u64,
    connection: Connection,
    /// Nothing more comes, and what had only begun has been listed.
    done: bool,
    chosen: Option<usize>,
    /// The list has just become smaller: scroll to the chosen message.
    reveal: bool,
    /// The fields of the chosen message, once they are asked for.
    fields: Option<(usize, Part)>,
    pub viewer: Viewer,
    tree: Tree,
    share: Share,
    /// The request and the answer that opened it are shown instead.
    pub opening: bool,
}

fn size(n: usize) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..0x10_0000 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

fn capital(word: &str) -> String {
    word[..1].to_uppercase() + &word[1..]
}

/// The start of a message, in one line.
fn preview(m: &Message) -> String {
    let start = &m.data[..m.data.len().min(300)];
    match (m.kind(), start) {
        ("close", [a, b, why @ ..]) => {
            format!("Code {} {}", u16::from_be_bytes([*a, *b]), decode::shown(why)).trim_end().into()
        }
        // A letter may be cut in half at the end.
        ("text", _) if !m.is_compressed() || m.is_expanded() => decode::shown(start),
        _ if decode::text(start).is_some() => decode::shown(start),
        _ => start.iter().take(100).map(|b| format!("{b:02x} ")).collect(),
    }
}

/// In local time, to the millisecond.
fn moment(ms: u64) -> String {
    let time = clock(ms);
    time.rsplit_once(' ').map_or(time.clone(), |(t, half)| format!("{t}.{:03} {half}", ms % 1000))
}

impl Socket {
    /// Reads on from where it was. Returns whether there is more to read.
    pub fn read(&mut self, store: &Store, flow: &Flow) -> bool {
        if self.flow != flow.id {
            let (viewer, share) = (std::mem::take(&mut self.viewer), std::mem::take(&mut self.share));
            *self = Socket { flow: flow.id, viewer, share, ..Socket::default() };
        }
        let ended = flow.note.ends_with("closed") || store.is_cut(flow.id);
        let size = store.size(flow.id);
        if self.done || !ended && size <= self.at {
            return false;
        }
        let chunks = store.chunks_from(flow.id, &mut self.at, SLICE).unwrap_or_default();
        chunks.iter().for_each(|c| self.connection.read(c));
        // Without a whole record there is only one that was cut off.
        let more = self.at < size && !chunks.is_empty();
        if ended && !more {
            self.connection.finish();
            self.done = true;
        }
        more
    }

    /// Draws the choice between the messages and the opening, and the messages if they are chosen.
    pub fn show(&mut self, ui: &mut Ui) {
        let all = &self.connection.messages;
        let c = colors(ui);
        ui.horizontal(|ui| {
            segmented(ui, &mut self.opening, c.accent, &[(false, "Messages"), (true, "Handshake")]);
            if !self.opening {
                let s = if all.len() == 1 { "" } else { "s" };
                let first = if self.connection.is_full { "The first " } else { "" };
                soft(ui, format!("{first}{} message{s}", thousands(all.len())));
            }
        });
        if self.opening {
            return;
        }
        if all.is_empty() {
            soft(ui, "No messages yet. They appear here as they are sent.");
            return;
        }
        let Some(chosen) = self.chosen.filter(|&i| i < all.len()) else {
            self.chosen = list(ui, all, None, false);
            self.reveal = self.chosen.is_some();
            return;
        };
        let mut picked = Some(chosen);
        let reveal = std::mem::take(&mut self.reveal);
        let (viewer, tree, fields, flow) = (&mut self.viewer, &mut self.tree, &mut self.fields, self.flow);
        let across = ui.available_width() >= 900.0;
        panes(ui, &mut self.share, across, |ui, first| {
            if first {
                picked = list(ui, all, Some(chosen), reveal);
            } else {
                // Each has its own place to be scrolled to.
                ui.push_id(chosen, |ui| message(ui, (flow, chosen), &all[chosen], viewer, tree, fields));
            }
        });
        if picked != Some(chosen) {
            (self.chosen, self.tree) = (picked, Tree::default());
        }
    }
}

/// The rows. Returns the chosen one; a second click closes it.
fn list(ui: &mut Ui, all: &[Message], chosen: Option<usize>, reveal: bool) -> Option<usize> {
    let c = colors(ui);
    let mut picked = chosen;
    let (words, mono) = (FontId::proportional(13.0), FontId::monospace(13.0));
    // The places of the four columns and of the start of the message.
    let places = |rect: Rect| {
        let mut x = rect.left();
        let mut next = |width: f32| {
            let place = Rect::from_min_size(pos2(x, rect.top()), vec2(width, rect.height()));
            x += width;
            place.shrink2(vec2(6.0, 0.0))
        };
        let fixed = COLUMNS.map(|(_, width)| next(width));
        (fixed, Rect::from_min_max(pos2(x + 6.0, rect.top()), rect.max - vec2(6.0, 0.0)))
    };
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, c.line));
    let (fixed, rest) = places(rect.with_max_x(rect.right() - 8.0));
    for (place, title) in fixed.into_iter().zip(COLUMNS.map(|c| c.0)).chain([(rest, "Message")]) {
        cell(ui, place, title, FontId::proportional(12.5), c.soft);
    }
    ui.spacing_mut().item_spacing.y = 0.0;
    let area = ScrollArea::vertical().id_salt("messages").auto_shrink(false).stick_to_bottom(true);
    area.show_rows(ui, ROW, all.len(), |ui, range| {
        if let Some(row) = chosen.filter(|_| reveal) {
            let y = ui.max_rect().top() + (row as f32 - range.start as f32) * ROW;
            let place = Rect::from_x_y_ranges(ui.max_rect().x_range(), y..=y + ROW);
            ui.scroll_to_rect_animation(place, Some(egui::Align::Center), egui::style::ScrollAnimation::none());
        }
        for i in range {
            let m = &all[i];
            let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::CLICK);
            let (from, arrow, color) =
                if m.from_client { ("App", icon::TO_SERVER, c.info) } else { ("Server", icon::TO_CLIENT, c.good) };
            let text = preview(m);
            let label = || format!("{from} {} {text}", m.kind());
            response
                .widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Row, true, chosen == Some(i), label()));
            let fill = match (chosen == Some(i), response.hovered()) {
                (true, _) => tint(c.accent, 0.18),
                (_, hovered) => tint(c.text, if hovered { 0.05 } else { 0.0 }),
            };
            ui.painter().rect_filled(rect, 4, fill);
            let ([side, time, kind, bytes], rest) = places(rect);
            cell(ui, side, &format!("{arrow}  {from}"), words.clone(), color);
            cell(ui, time, &moment(m.ms), words.clone(), c.soft);
            cell(ui, kind, &capital(m.kind()), words.clone(), c.soft);
            cell(ui, bytes, &size(m.data.len()), words.clone(), c.soft);
            cell(ui, rest, &text, mono.clone(), if m.problem.is_empty() { c.text } else { c.warn });
            if response.clicked() {
                picked = (chosen != Some(i)).then_some(i);
            }
        }
    });
    picked
}

fn message(
    ui: &mut Ui,
    (flow, n): (u64, usize),
    m: &Message,
    viewer: &mut Viewer,
    tree: &mut Tree,
    fields: &mut Option<(usize, Part)>,
) {
    let c = colors(ui);
    let mut about = format!("{}, {} bytes", capital(m.kind()), thousands(m.data.len()));
    if m.is_expanded() {
        about += &format!(", {} compressed", thousands(m.wire));
    }
    if m.frames > 1 {
        about += &format!(", in {} frames", m.frames);
    }
    if m.kind() == "close" && m.data.len() > 1 {
        about += &format!(". {}", preview(m));
    }
    one_line(ui, egui::RichText::new(about).color(c.soft));
    if !m.problem.is_empty() {
        callout(ui, c.warn, icon::WARNING, m.problem);
    }
    let mut decoded = |ui: &mut Ui| {
        if fields.as_ref().is_none_or(|f| f.0 != n) {
            let nodes = decode::content(&m.data, "");
            *fields = Some((n, Part { title: String::new(), data: m.data.clone(), nodes }));
        }
        if let Some((_, part)) = fields {
            tree.show(ui, (flow, n), &[part]);
        }
    };
    viewer.bare = Some((flow << 32 | n as u64, m.kind() == "text"));
    let (name, color) = if m.from_client { ("From the app", c.info) } else { ("From the server", c.good) };
    viewer.show(ui, name, color, &m.data, Some(&mut decoded));
}

#[cfg(test)]
impl Socket {
    /// Chooses a message, shown in one way.
    pub fn choose(&mut self, n: usize, show: crate::gui::message::Show) {
        (self.chosen, self.viewer.show) = (Some(n), show);
    }

    pub fn close(&mut self) {
        self.chosen = None;
    }

    pub fn messages(&self) -> &[Message] {
        &self.connection.messages
    }
}
