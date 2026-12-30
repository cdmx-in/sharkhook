//! The list of flows: search, filters, sorting, and rows that are laid out only while they are on the screen.

use std::fmt::Write;

use eframe::egui::{
    self, Align2, Color32, FontId, Id, Key, Modifiers, Rect, RichText, ScrollArea, Sense, Stroke, Ui, pos2, vec2,
};
use time::{OffsetDateTime, UtcOffset};

use super::{
    Tool,
    theme::{bold, colors, icon, tint},
    widgets::{Look, button, cell, depths, field, item, key_item, select, since_shown, soft},
};
use crate::{
    replace::LEFT_SCOPE,
    scope::Scope,
    store::{Flow, Store},
};

const ROW: f32 = 28.0;
const KINDS: [&str; 6] = ["http", "https", "ws", "tcp", "tls", "udp"];
const RESULTS: [(u16, &str); 5] =
    [(2, "Success (2xx)"), (3, "Redirect (3xx)"), (4, "Refused (4xx)"), (5, "Server error (5xx)"), (0, "No answer")];

#[derive(Clone, Copy, PartialEq)]
enum Column {
    Id,
    Time,
    Status,
    Method,
    Kind,
    Host,
    Path,
    Note,
}

impl Column {
    fn title(self) -> &'static str {
        match self {
            Column::Id => "No.",
            Column::Time => "Time",
            Column::Status => "Status",
            Column::Method => "Method",
            Column::Kind => "Type",
            Column::Host => "Host",
            Column::Path => "Path",
            Column::Note => "Note",
        }
    }
}

/// What the rows were made from. When it is the same, so are they.
#[derive(Clone, PartialEq)]
struct Query {
    version: u64,
    search: String,
    kind: Option<&'static str>,
    result: Option<u16>,
    sort: (Column, bool),
    /// Set when what is outside it is hidden.
    scope: Option<Scope>,
}

pub struct Table {
    query: Query,
    built: Option<Query>,
    /// Places in the store's list, which only grows until it is cleared.
    rows: Vec<usize>,
    /// Scroll position and height as last drawn.
    view: (f32, f32),
    scroll_to: Option<f32>,
    /// Flows from this number on came in at this time, and fade in.
    fresh: Vec<(u64, f64)>,
    newest: u64,
}

impl Default for Table {
    fn default() -> Table {
        let sort = (Column::Id, true);
        let query = Query { version: 0, search: String::new(), kind: None, result: None, sort, scope: None };
        Table { query, built: None, rows: Vec::new(), view: (0.0, 0.0), scroll_to: None, fresh: Vec::new(), newest: 0 }
    }
}

pub enum Picked {
    Open(u64),
    To(Tool, u64),
    Curl(u64),
    Copy(String),
    /// Add this line to the scope.
    Scope(String),
    /// Show also what is not in scope.
    Everything,
}

/// In local time, for people: 3:07:42 PM.
pub fn clock(ms: u64) -> String {
    let Some(t) = local(ms) else { return "–".into() };
    let (hour, half) = (t.hour() % 12, if t.hour() < 12 { "AM" } else { "PM" });
    format!("{}:{:02}:{:02} {half}", if hour == 0 { 12 } else { hour }, t.minute(), t.second())
}

/// The same with its day: 28 Dec 2026, 3:07:42 PM.
pub fn day_and_clock(ms: u64) -> String {
    let Some(t) = local(ms) else { return "Time not recorded".into() };
    format!("{} {} {}, {}", t.day(), &t.month().to_string()[..3], t.year(), clock(ms))
}

fn local(ms: u64) -> Option<OffsetDateTime> {
    let t = OffsetDateTime::from_unix_timestamp((ms / 1000).try_into().ok()?).ok().filter(|_| ms > 0)?;
    // In UTC when the local time would be past the year 9999.
    Some(t.checked_to_offset(UtcOffset::local_offset_at(t).unwrap_or(UtcOffset::UTC)).unwrap_or(t))
}

pub fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

pub fn kind_icon(kind: &str) -> &'static str {
    match kind {
        "https" | "tls" => icon::LOCK,
        "http" => icon::HTTP,
        "udp" => icon::UDP,
        _ => icon::TCP,
    }
}

pub fn status_color(ui: &Ui, flow: &Flow) -> Color32 {
    let c = colors(ui);
    match flow.status / 100 {
        1 => c.accent,
        2 => c.good,
        3 => c.info,
        4 => c.warn,
        5 => c.bad,
        _ if failed(flow) => c.bad,
        _ => c.soft,
    }
}

pub fn method_color(ui: &Ui, method: &str) -> Color32 {
    let c = colors(ui);
    match method {
        "GET" | "HEAD" | "OPTIONS" => c.info,
        "POST" | "PUT" | "PATCH" => c.mark,
        "DELETE" => c.bad,
        _ => c.soft,
    }
}

/// Whether the note says that the flow went wrong.
pub fn failed(flow: &Flow) -> bool {
    ["unreachable", "failed", "TLS with", "not connected"].iter().any(|w| flow.note.contains(w))
}

impl Table {
    /// Finds and sorts the rows again if anything about them changed.
    fn build(&mut self, flows: &[Flow]) {
        if self.built.as_ref() == Some(&self.query) {
            return;
        }
        let q = &self.query;
        let search = q.search.trim().to_ascii_lowercase();
        let mut text = String::new();
        self.rows.clear();
        self.rows.extend(flows.iter().enumerate().filter_map(|(i, f)| {
            // One that a rule took out of scope was asked for inside it.
            let fits =
                q.scope.as_ref().is_none_or(|s| s.allows(f) || f.note.contains(LEFT_SCOPE) && s.allows_server(f))
                    && q.kind.is_none_or(|k| f.kind == k || k == "ws" && f.is_websocket())
                    && q.result.is_none_or(|r| f.is_http() && f.status / 100 == r)
                    && (search.is_empty() || {
                        text.clear();
                        let _ = write!(text, "{} {} {} {} {}", f.id, f.status, f.method, f.url(), f.note);
                        text.make_ascii_lowercase();
                        text.contains(&search)
                    });
            fits.then_some(i)
        }));
        let rows = &mut self.rows;
        match q.sort.0 {
            // The store keeps them as their answers came, which is not always the order of their numbers.
            Column::Id => rows.sort_by_key(|&i| flows[i].id),
            Column::Time => rows.sort_by_key(|&i| flows[i].ms),
            Column::Status => rows.sort_by_key(|&i| flows[i].status),
            Column::Method => rows.sort_by(|&a, &b| flows[a].method.cmp(&flows[b].method)),
            Column::Kind => rows.sort_by(|&a, &b| flows[a].kind.cmp(&flows[b].kind)),
            Column::Host => rows.sort_by(|&a, &b| flows[a].host.cmp(&flows[b].host)),
            Column::Path => rows.sort_by(|&a, &b| flows[a].path.cmp(&flows[b].path)),
            Column::Note => rows.sort_by(|&a, &b| flows[a].note.cmp(&flows[b].note)),
        }
        if !q.sort.1 {
            rows.reverse();
        }
        self.built = Some(self.query.clone());
    }

    /// Whether flows may be left out of the list.
    pub fn is_partial(&self) -> bool {
        self.is_filtered() || self.query.scope.is_some()
    }

    fn is_filtered(&self) -> bool {
        !self.query.search.is_empty() || self.query.kind.is_some() || self.query.result.is_some()
    }

    fn clear_filters(&mut self) {
        (self.query.search, self.query.kind, self.query.result) = (String::new(), None, None);
    }

    /// Clears the search and the filters. Returns whether there was anything to clear.
    pub fn reset(&mut self) -> bool {
        let any = self.is_filtered();
        self.clear_filters();
        any
    }

    pub fn shown(&self) -> usize {
        self.rows.len()
    }

    /// The flow the arrow keys lead to, when nobody is typing.
    pub fn keys(&mut self, ctx: &egui::Context, store: &Store, selected: Option<u64>) -> Option<u64> {
        let page = (self.view.1 / ROW).max(2.0) as isize - 1;
        let by = ctx.input_mut(|i| {
            let mut hit = |key| i.count_and_consume_key(Modifiers::NONE, key) as isize;
            let (up, down) = (hit(Key::ArrowUp), hit(Key::ArrowDown));
            let (back, on) = (hit(Key::PageUp), hit(Key::PageDown));
            match (hit(Key::Home), hit(Key::End)) {
                (0, 0) => down - up + (on - back) * page,
                (0, _) => isize::MAX / 2,
                _ => isize::MIN / 2,
            }
        });
        if by == 0 || self.rows.is_empty() {
            return None;
        }
        let flows = store.flows();
        // Cleared since the rows were made.
        if self.rows.iter().any(|&i| i >= flows.len()) {
            return None;
        }
        let last = self.rows.len() as isize - 1;
        let now = selected.and_then(|id| self.rows.iter().position(|&i| flows[i].id == id));
        let to = match now {
            Some(at) => (at as isize + by).clamp(0, last),
            // From outside the list: the first step down is the first flow, the first step up the last.
            None if by > 0 => (by - 1).min(last),
            None => (last + 1 + by).max(0),
        } as usize;
        let (top, height) = self.view;
        let y = to as f32 * ROW;
        if y < top {
            self.scroll_to = Some(y);
        } else if y + ROW > top + height {
            self.scroll_to = Some(y + ROW - height);
        }
        Some(flows[self.rows[to]].id)
    }

    fn filters(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let small = ui.available_width() < 470.0;
            let (kind, result) = if small { (72.0, 82.0) } else { (104.0, 140.0) };
            let room = ui.available_width() - kind - result - 16.0;
            let search = field(&mut self.query.search, icon::SEARCH, "Search flows").id(Id::new("search"));
            ui.add(search.desired_width(room))
                .on_hover_text("Finds text in the address, method, status and note (Ctrl+F)");
            let name = self.query.kind.map_or(if small { "Type" } else { "Any type" }.into(), str::to_uppercase);
            let chosen = &mut self.query.kind;
            select(ui, "", &name, kind, |ui| {
                if item(ui, chosen.is_none(), "", "Any type").clicked() {
                    *chosen = None;
                }
                for k in KINDS {
                    let name = if k == "ws" { "WebSocket" } else { &k.to_uppercase() };
                    if item(ui, *chosen == Some(k), kind_icon(k), name).clicked() {
                        *chosen = Some(k);
                    }
                }
            });
            let chosen = &mut self.query.result;
            let name = RESULTS.iter().find(|r| Some(r.0) == *chosen).map(|r| r.1);
            let name = match (name, small) {
                (Some(name), _) => name,
                (None, true) => "Result",
                (None, false) => "Any result",
            };
            select(ui, "", name, result, |ui| {
                if item(ui, chosen.is_none(), "", "Any result").clicked() {
                    *chosen = None;
                }
                for (code, name) in RESULTS {
                    if item(ui, *chosen == Some(code), "", name).clicked() {
                        *chosen = Some(code);
                    }
                }
            });
        });
    }

    pub fn show(&mut self, ui: &mut Ui, store: &Store, scope: &Scope, selected: Option<u64>) -> Option<Picked> {
        self.filters(ui);
        self.query.scope = (scope.hide && scope.len() > 0).then(|| scope.clone());
        self.query.version = store.version();
        let flows = store.flows();
        self.build(&flows);
        self.note_new(ui, &flows);
        let columns = columns(ui.available_width() - 8.0, flows.last().map_or(0, |f| f.id).max(flows.len() as u64));
        self.header(ui, &columns);
        if self.rows.is_empty() {
            let any = !flows.is_empty();
            drop(flows);
            return self.nothing(ui, any);
        }

        let mut picked = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut area = ScrollArea::vertical().id_salt("flows").auto_shrink(false).stick_to_bottom(self.query.sort.1);
        if let Some(y) = self.scroll_to.take() {
            // Sticking to the end would win over the place asked for.
            area = area.vertical_scroll_offset(y).stick_to_bottom(false);
        }
        let out = area.show_rows(ui, ROW, self.rows.len(), |ui, range| {
            for &i in &self.rows[range] {
                if let Some(p) = self.row(ui, &flows[i], &columns, selected == Some(flows[i].id)) {
                    picked = Some(p);
                }
            }
        });
        self.view = (out.state.offset().y, out.inner_rect.height());
        picked
    }

    /// Remembers which flows are new, so that they can fade in.
    fn note_new(&mut self, ui: &Ui, flows: &[Flow]) {
        let now = ui.input(|i| i.time);
        self.fresh.retain(|f| now - f.1 < 0.24);
        let newest = flows.last().map_or(0, |f| f.id);
        if newest > self.newest {
            if self.newest > 0 {
                self.fresh.push((self.newest + 1, now));
            }
            self.newest = newest;
        }
        if !self.fresh.is_empty() {
            // Enough for a fade. Without a graphics card, busy traffic would keep a processor busy too.
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));
        }
    }

    fn header(&mut self, ui: &mut Ui, columns: &[(Column, f32)]) {
        let c = colors(ui);
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::hover());
        let line = Stroke::new(1.0, c.line);
        ui.painter().hline(rect.x_range(), rect.bottom(), line);
        let mut x = rect.left();
        for &(column, width) in columns {
            let place = Rect::from_min_size(pos2(x, rect.top()), vec2(width, rect.height()));
            x += width;
            let response = ui.interact(place, ui.id().with(column.title()), Sense::click());
            let (by, up) = self.query.sort;
            let color = if by == column || response.hovered() { c.text } else { c.soft };
            let font = FontId::new(12.5, if by == column { bold() } else { egui::FontFamily::Proportional });
            let text = place.shrink2(vec2(6.0, 0.0));
            let at = ui.painter().text(text.left_center(), Align2::LEFT_CENTER, column.title(), font, color);
            if by == column {
                let caret = if up { icon::UP } else { icon::DOWN };
                let at = pos2(at.right() + 4.0, text.center().y);
                ui.painter().text(at, Align2::LEFT_CENTER, caret, FontId::proportional(10.0), c.accent);
            }
            if response.on_hover_text(format!("Sort by {}", column.title().to_lowercase())).clicked() {
                self.query.sort = (column, by != column || !up);
                self.scroll_to = None;
            }
        }
        ui.add_space(-ui.spacing().item_spacing.y + 1.0);
    }

    fn row(&self, ui: &mut Ui, flow: &Flow, columns: &[(Column, f32)], chosen: bool) -> Option<Picked> {
        let c = colors(ui);
        let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::CLICK);
        response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Row, true, chosen, flow.summary()));
        let now = ui.input(|i| i.time);
        let born = self.fresh.iter().rfind(|f| flow.id >= f.0).map_or(1.0, |f| ((now - f.1) / 0.24) as f32).min(1.0);
        let hover = ui.ctx().animate_bool(Id::new(("row", flow.id)), response.hovered());
        let lit = ui.ctx().animate_bool(Id::new(("chosen", flow.id)), chosen);
        let painter = ui.painter();
        painter.rect_filled(rect, 4, tint(c.text, hover * 0.05));
        painter.rect_filled(rect, 4, tint(c.accent, (lit * 0.18).max((1.0 - born) * 0.22)));
        painter.rect_filled(Rect::from_min_size(rect.min, vec2(3.0 * lit, ROW)), 1, c.accent);

        let has = |column| columns.iter().any(|c| c.0 == column);
        let words = FontId::proportional(13.5);
        let mono = FontId::monospace(13.0);
        let fade = |color: Color32| tint(color, born);
        let (mut x, mut cut) = (rect.left(), false);
        for &(column, width) in columns {
            let place = Rect::from_min_size(pos2(x, rect.top()), vec2(width, ROW)).shrink2(vec2(6.0, 0.0));
            x += width;
            match column {
                Column::Id => cut |= cell(ui, place, &flow.id.to_string(), mono.clone(), fade(c.soft)),
                Column::Time => cut |= cell(ui, place, &clock(flow.ms), words.clone(), fade(c.soft)),
                Column::Status => {
                    let color = status_color(ui, flow);
                    painter.circle_filled(pos2(place.left() + 3.0, place.center().y), 3.0, fade(color));
                    let text = match flow.status {
                        0 if failed(flow) => "Failed".into(),
                        0 if flow.is_http() => "None".into(),
                        0 => "Open".into(),
                        n => n.to_string(),
                    };
                    let place = place.with_min_x(place.left() + 12.0);
                    cell(
                        ui,
                        place,
                        if flow.is_http() || failed(flow) { &text } else { "–" },
                        mono.clone(),
                        fade(color),
                    );
                }
                Column::Method => {
                    let method = if flow.method.is_empty() { flow.kind.to_uppercase() } else { flow.method.clone() };
                    cut |= cell(ui, place, &method, mono.clone(), fade(method_color(ui, &flow.method)));
                }
                Column::Kind => {
                    let kind = match (flow.is_websocket(), flow.kind.as_str()) {
                        (true, "https") => "WSS",
                        (true, _) => "WS",
                        (_, kind) => &kind.to_uppercase(),
                    };
                    let text = format!("{}  {kind}", kind_icon(&flow.kind));
                    cell(ui, place, &text, words.clone(), fade(c.soft));
                }
                Column::Host => {
                    let mut place = place;
                    if !has(Column::Kind) {
                        cell(ui, place, kind_icon(&flow.kind), FontId::proportional(12.0), fade(c.soft));
                        place.min.x += 20.0;
                    }
                    cut |= cell(ui, place, &flow.host, mono.clone(), fade(c.text));
                }
                Column::Path => {
                    let mut place = place;
                    if !has(Column::Note) && !flow.note.is_empty() {
                        // The note takes the end of the cell. A stream that failed has nothing better to show.
                        let color = if failed(flow) { c.bad } else { c.accent };
                        let short: String = flow.note.chars().take(60).collect();
                        let size = painter.layout_no_wrap(short, words.clone(), color).size().x;
                        let room = if flow.path.is_empty() && failed(flow) {
                            place.width()
                        } else {
                            size.min(place.width() * 0.5)
                        };
                        cut |= cell(ui, place.with_min_x(place.right() - room), &flow.note, words.clone(), fade(color));
                        place.max.x -= room + 8.0;
                    }
                    if place.width() > 8.0 {
                        // A stream has no path, but its port says a lot.
                        let port = format!("port {}", flow.port);
                        let stream = flow.path.is_empty();
                        let (text, color) = if stream { (&port, c.soft) } else { (&flow.path, c.text) };
                        cut |= cell(ui, place, text, mono.clone(), fade(color));
                    }
                }
                Column::Note => {
                    let color = if failed(flow) { c.bad } else { c.accent };
                    cut |= cell(ui, place, &flow.note, words.clone(), fade(color));
                }
            }
        }

        let mut picked = response.clicked().then_some(Picked::Open(flow.id));
        response.context_menu(|ui| {
            ui.set_width(216.0);
            ui.spacing_mut().item_spacing.y = 1.0;
            let mut chosen = None;
            if flow.is_http() {
                if key_item(ui, icon::RESEND, "Send to Repeater", "Ctrl+R").clicked() {
                    chosen = Some(Picked::To(Tool::Repeater, flow.id));
                }
                if key_item(ui, icon::START, "Send to Intruder", "Ctrl+I").clicked() {
                    chosen = Some(Picked::To(Tool::Intruder, flow.id));
                }
                if item(ui, false, icon::SEARCH, "Find parameters").clicked() {
                    chosen = Some(Picked::To(Tool::Params, flow.id));
                }
                if item(ui, false, icon::LOCK, "Send to Tokens").clicked() {
                    chosen = Some(Picked::To(Tool::Tokens, flow.id));
                }
            }
            if item(ui, false, icon::UDP, "Send to Comparer").clicked() {
                chosen = Some(Picked::To(Tool::Comparer, flow.id));
            }
            if item(ui, false, icon::HEX, "Send to Decoder").clicked() {
                chosen = Some(Picked::To(Tool::Decoder, flow.id));
            }
            ui.separator();
            let host = if flow.host.contains(':') { format!("[{}]", flow.host) } else { flow.host.clone() };
            if item(ui, false, icon::SCOPE, "Add host to scope").clicked() {
                chosen = Some(Picked::Scope(host.clone()));
            }
            if item(ui, false, icon::CLOSE, "Leave host out").clicked() {
                chosen = Some(Picked::Scope(format!("!{host}")));
            }
            ui.separator();
            if item(ui, false, icon::COPY, "Copy address").clicked() {
                chosen = Some(Picked::Copy(flow.url()));
            }
            if flow.is_http() && item(ui, false, icon::COPY, "Copy as curl (bash)").clicked() {
                chosen = Some(Picked::Curl(flow.id));
            }
            if chosen.is_some() {
                picked = chosen;
                ui.close();
            }
        });
        if cut {
            response.on_hover_ui(|ui| {
                let short = |s: &str| s.chars().take(300).collect::<String>();
                ui.label(RichText::new(short(&flow.url())).monospace());
                if !flow.note.is_empty() {
                    ui.label(short(&flow.note));
                }
                soft(ui, day_and_clock(flow.ms));
            });
        }
        picked
    }

    fn nothing(&mut self, ui: &mut Ui, filtered: bool) -> Option<Picked> {
        let mut picked = None;
        // Only the scope hides them.
        let scoped = filtered && !self.is_filtered() && self.query.scope.is_some();
        let rect = ui.available_rect_before_wrap();
        let t = since_shown(ui.ctx(), Id::new("no flows"), 0.24);
        depths(ui, rect);
        ui.scope(|ui| {
            ui.set_opacity(t);
            ui.vertical_centered(|ui| {
                ui.add_space((rect.height() * 0.3).min(150.0));
                let c = colors(ui);
                if scoped {
                    ui.label(RichText::new(icon::SCOPE).size(26.0).color(c.soft));
                    ui.label(RichText::new("Nothing in scope yet").family(bold()).size(16.0));
                    soft(ui, "Traffic to other addresses is hidden.");
                    if button(ui, Look::Plain, "", "Show everything").clicked() {
                        picked = Some(Picked::Everything);
                    }
                } else if filtered {
                    ui.label(RichText::new(icon::SEARCH).size(26.0).color(c.soft));
                    ui.label(RichText::new("No flow matches").family(bold()).size(16.0));
                    soft(ui, "Try fewer letters, or show everything again.");
                    if button(ui, Look::Plain, icon::CLOSE, "Clear search and filters").clicked() {
                        self.clear_filters();
                    }
                } else {
                    ui.label(RichText::new(icon::WAVES).size(26.0).color(c.accent));
                    ui.label(RichText::new("Quiet waters").family(bold()).size(16.0));
                    soft(ui, "Traffic appears here as soon as an app sends some.");
                }
            });
        });
        picked
    }
}

/// The columns there is room for and their widths.
fn columns(width: f32, last: u64) -> Vec<(Column, f32)> {
    let id = 24.0 + 8.0 * last.to_string().len().max(3) as f32;
    let mut out = Vec::new();
    let mut fixed = 0.0;
    for (column, size, from) in [
        (Column::Id, id, 460.0),
        (Column::Time, 98.0, 640.0),
        (Column::Status, 74.0, 0.0),
        (Column::Method, 72.0, 0.0),
        (Column::Kind, 82.0, 800.0),
    ] {
        if width >= from {
            out.push((column, size));
            fixed += size;
        }
    }
    let rest = (width - fixed).max(120.0);
    if width >= 900.0 {
        out.extend([(Column::Host, rest * 0.3), (Column::Path, rest * 0.48), (Column::Note, rest * 0.22)]);
    } else {
        out.extend([(Column::Host, rest * 0.44), (Column::Path, rest * 0.56)]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cookie may run out in the year 9999.
    #[test]
    fn a_date_at_the_end_of_time_is_shown() {
        assert!(day_and_clock(253_402_300_799_000).contains("9999"));
    }

    #[test]
    fn rows_are_found_and_sorted_quickly_and_correctly() {
        let flows: Vec<Flow> = (1..=50_000)
            .map(|id| Flow {
                id,
                kind: KINDS[id as usize % 2].into(),
                host: format!("host{}.example.com", id % 97),
                port: 443,
                method: "GET".into(),
                path: format!("/item/{id}"),
                status: 200 + (id % 4) as u16 * 100,
                ms: 60_000_000 - id,
                ..Flow::default()
            })
            .collect();
        let mut table = Table::default();
        let ids = |t: &Table, n: usize| t.rows.iter().take(n).map(|&i| flows[i].id).collect::<Vec<_>>();
        let started = std::time::Instant::now();
        table.query.search = "HTTPS://host3.example.com:443".into();
        table.build(&flows);
        assert_eq!(table.shown(), 0, "the usual port is left out of an address");
        table.query.search = "HTTPS://host3.EXAMPLE.com/".into();
        table.build(&flows);
        assert_eq!(ids(&table, 2), [3, 197]);
        table.query.result = Some(5);
        table.build(&flows);
        assert!(table.rows.iter().all(|&i| flows[i].status == 500 && flows[i].host == "host3.example.com"));
        assert!(table.reset() && !table.is_filtered());
        table.query.sort = (Column::Time, true);
        table.build(&flows);
        assert_eq!(ids(&table, 2), [50_000, 49_999]);
        table.query.sort = (Column::Host, false);
        table.build(&flows);
        assert_eq!(flows[table.rows[0]].host, "host96.example.com");
        println!("5 rounds over 50,000 flows: {:?}", started.elapsed());

        // A slow answer is stored after quicker ones.
        let late: Vec<Flow> = [2, 3, 1].map(|id| Flow { id, ..Flow::default() }).into();
        let mut table = Table::default();
        table.build(&late);
        assert_eq!(table.rows.iter().map(|&i| late[i].id).collect::<Vec<_>>(), [1, 2, 3]);
    }

    #[test]
    fn people_read_times_and_numbers() {
        assert_eq!((clock(0).as_str(), day_and_clock(0).as_str()), ("–", "Time not recorded"));
        let noon = clock(1_800_000_000_000);
        assert!(noon.ends_with(" AM") || noon.ends_with(" PM"), "{noon}");
        assert_eq!([1, 999, 1000, 1_234_567].map(thousands), ["1", "999", "1,000", "1,234,567"]);
    }
}
