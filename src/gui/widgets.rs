//! Our own controls, so that nothing looks like a default, and the movement they share.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use eframe::egui::{
    self, Align, Align2, Color32, Context, CornerRadius, CursorIcon, FontId, Id, Layout, Margin, Modal, Popup, Rect,
    Response, RichText, ScrollArea, Sense, Shape, Stroke, StrokeKind, TextEdit, TextFormat, TextWrapMode, Ui, Vec2,
    WidgetInfo, WidgetType, pos2, text::LayoutJob, vec2,
};

use super::theme::{Colors, bold, colors, icon, strong, tint};
use crate::store::changed;

/// Runs from 0 to 1 in `secs` from the first frame in a row that asks, and stops asking for frames then.
pub fn since_shown(ctx: &Context, id: Id, secs: f32) -> f32 {
    let (now, pass) = (ctx.input(|i| i.time), ctx.cumulative_pass_nr());
    let start = ctx.data_mut(|d| {
        let seen: &mut (f64, u64) = d.get_temp_mut_or_insert_with(id, || (now, pass));
        if pass > seen.1 + 2 {
            seen.0 = now;
        }
        seen.1 = pass;
        seen.0
    });
    let t = ((now - start) as f32 / secs).clamp(0.0, 1.0);
    if t < 1.0 {
        ctx.request_repaint();
    }
    1.0 - (1.0 - t).powi(3)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Look {
    /// The one thing to do next.
    Primary,
    Plain,
    /// No frame until the pointer is on it.
    Quiet,
    Danger,
    /// Something waits for the user.
    Hold,
}

fn job(c: Color32, icon: &str, text: &str, strong: bool) -> LayoutJob {
    let family = if strong { bold() } else { egui::FontFamily::Proportional };
    let mut job = LayoutJob::default();
    if !icon.is_empty() {
        job.append(icon, 0.0, TextFormat::simple(FontId::proportional(14.0), c));
    }
    if !text.is_empty() {
        let gap = if icon.is_empty() { 0.0 } else { 7.0 };
        job.append(text, gap, TextFormat::simple(FontId::new(14.0, family), c));
    }
    job
}

/// A button with an icon, words or both. With an icon alone, give it a tooltip.
pub fn button(ui: &mut Ui, look: Look, icon: &str, text: &str) -> Response {
    let c = colors(ui);
    let color = match look {
        Look::Primary | Look::Hold => c.sunken,
        Look::Plain => c.text,
        Look::Quiet => c.soft,
        Look::Danger => c.bad,
    };
    let galley = ui.painter().layout_job(job(color, icon, text, matches!(look, Look::Primary | Look::Hold)));
    let pad = if text.is_empty() { 0.0 } else { 24.0 };
    let size = vec2((galley.size().x + pad).max(32.0), 32.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), text));
    let hover = ui.ctx().animate_bool(response.id, response.hovered() || response.has_focus());
    let (fill, line) = match look {
        Look::Primary => (c.accent.lerp_to_gamma(c.text, hover * 0.18), Color32::TRANSPARENT),
        Look::Hold => (c.hold.lerp_to_gamma(c.text, hover * 0.18), Color32::TRANSPARENT),
        Look::Quiet => (tint(c.text, hover * 0.08), Color32::TRANSPARENT),
        Look::Plain => (c.raised.lerp_to_gamma(c.accent, hover * 0.1), c.line.lerp_to_gamma(c.accent, hover * 0.7)),
        Look::Danger => (c.raised.lerp_to_gamma(c.bad, hover * 0.12), c.line.lerp_to_gamma(c.bad, hover * 0.7)),
    };
    ui.painter().rect(rect, 6, fill, Stroke::new(1.0, line), StrokeKind::Inside);
    focus_ring(ui, c, &response);
    let down = if response.is_pointer_button_down_on() { 1.0 } else { 0.0 };
    ui.painter().galley(rect.center() - galley.size() / 2.0 + vec2(0.0, down), galley, color);
    response
}

fn focus_ring(ui: &Ui, c: &Colors, response: &Response) {
    if response.has_focus() {
        ui.painter().rect_stroke(response.rect.expand(2.0), 8, Stroke::new(1.5, c.accent), StrokeKind::Inside);
    }
}

pub fn enabled(ui: &mut Ui, on: bool, look: Look, icon: &str, text: &str) -> Response {
    ui.add_enabled_ui(on, |ui| button(ui, look, icon, text)).inner
}

/// On or off, at once. `color` is what it means to be on.
pub fn switch(ui: &mut Ui, on: &mut bool, color: Color32, text: &str) -> Response {
    let c = colors(ui);
    let galley = ui.painter().layout_job(job(c.text, "", text, false));
    let gap = if text.is_empty() { 0.0 } else { 8.0 };
    let (rect, mut response) = ui.allocate_exact_size(vec2(34.0 + gap + galley.size().x, 32.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| WidgetInfo::selected(WidgetType::Switch, ui.is_enabled(), *on, text));
    let t = ui.ctx().animate_bool(response.id, *on);
    let hover = ui.ctx().animate_bool(response.id.with("hover"), response.hovered());
    let track = Rect::from_center_size(pos2(rect.left() + 17.0, rect.center().y), vec2(34.0, 18.0));
    let off = c.line.lerp_to_gamma(c.soft, 0.25 + hover * 0.3);
    ui.painter().rect_filled(track, 9, off.lerp_to_gamma(color, t));
    let knob = pos2(egui::lerp(track.left() + 9.0..=track.right() - 9.0, t), track.center().y);
    ui.painter().circle_filled(knob, 6.5, c.raised.lerp_to_gamma(c.sunken, t));
    focus_ring(ui, c, &response);
    ui.painter().galley(pos2(track.right() + gap, rect.center().y - galley.size().y / 2.0), galley, c.text);
    response
}

/// A drop-down. `items` are made with `item`.
pub fn select(ui: &mut Ui, icon: &str, text: &str, width: f32, items: impl FnOnce(&mut Ui)) -> Response {
    let c = colors(ui);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 32.0), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(WidgetType::ComboBox, ui.is_enabled(), text));
    let open = Popup::is_id_open(ui.ctx(), Popup::default_response_id(&response));
    let hover = ui.ctx().animate_bool(response.id, response.hovered() || open);
    let line = c.line.lerp_to_gamma(c.accent, hover * 0.7);
    ui.painter().rect(
        rect,
        6,
        c.raised.lerp_to_gamma(c.accent, hover * 0.1),
        Stroke::new(1.0, line),
        StrokeKind::Inside,
    );
    focus_ring(ui, c, &response);
    let inner = rect.shrink2(vec2(10.0, 0.0));
    let mut words = job(c.text, icon, text, false);
    words.wrap = egui::text::TextWrapping::truncate_at_width(inner.width() - 18.0);
    let galley = ui.painter().layout_job(words);
    ui.painter().galley(pos2(inner.left(), rect.center().y - galley.size().y / 2.0), galley, c.text);
    let caret = pos2(inner.right(), rect.center().y);
    ui.painter().text(caret, Align2::RIGHT_CENTER, icon::DOWN, FontId::proportional(11.0), c.soft);
    menu(&response, width.max(160.0), items);
    response
}

/// What opens under a button.
pub fn menu(response: &Response, width: f32, items: impl FnOnce(&mut Ui)) {
    Popup::menu(response).gap(4.0).width(width).show(|ui| {
        ui.set_min_width(width - 12.0);
        ui.spacing_mut().item_spacing.y = 2.0;
        ScrollArea::vertical().max_height(360.0).show(ui, items);
    });
}

/// A menu item that says which key does the same.
pub fn key_item(ui: &mut Ui, icon: &str, text: &str, key: &str) -> Response {
    let response = item(ui, false, icon, text);
    let at = pos2(response.rect.right() - 8.0, response.rect.center().y);
    let c = colors(ui).soft;
    ui.painter().text(at, Align2::RIGHT_CENTER, key, FontId::proportional(12.0), c);
    response
}

/// A tool at the top of the window: its own colour, a tint while chosen and a line that grows under it.
pub fn tool(ui: &mut Ui, chosen: bool, color: Color32, icon: &str, text: &str, count: usize) -> Response {
    let c = colors(ui);
    let words = if chosen { c.text } else { c.soft };
    let mut name = job(color, icon, "", false);
    if !text.is_empty() {
        name.append(
            text,
            8.0,
            TextFormat::simple(FontId::new(14.5, if chosen { bold() } else { egui::FontFamily::Proportional }), words),
        );
    }
    let galley = ui.painter().layout_job(name);
    let badge =
        (count > 0).then(|| ui.painter().layout_no_wrap(count.min(999).to_string(), FontId::proportional(11.0), color));
    let extra = badge.as_ref().map_or(0.0, |b| b.size().x + 16.0);
    let size = vec2(galley.size().x + extra + 24.0, 36.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, ui.is_enabled(), chosen, text));
    let t = ui.ctx().animate_bool_with_time(response.id, chosen, 0.18);
    let hover = ui.ctx().animate_bool(response.id.with("hover"), response.hovered());
    let fill = tint(color, t * 0.16).blend(tint(c.text, hover * 0.06));
    ui.painter().rect_filled(rect.shrink2(vec2(0.0, 1.0)), 8, fill);
    let half = (rect.width() / 2.0 - 10.0) * t;
    let y = rect.bottom() - 1.0;
    ui.painter().line_segment(
        [pos2(rect.center().x - half, y), pos2(rect.center().x + half, y)],
        Stroke::new(3.0, tint(color, t)),
    );
    focus_ring(ui, c, &response);
    let at = pos2(rect.left() + 12.0, rect.center().y - galley.size().y / 2.0);
    let end = at.x + galley.size().x;
    ui.painter().galley(at, galley, words);
    if let Some(badge) = badge {
        let pill = Rect::from_min_size(pos2(end + 7.0, rect.center().y - 9.0), vec2(badge.size().x + 10.0, 18.0));
        ui.painter().rect_filled(pill, 9, tint(color, 0.22));
        ui.painter().galley(pill.center() - badge.size() / 2.0, badge, color);
    }
    response
}

/// Views of one thing, side by side in one box. Returns true when another was chosen.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, chosen: &mut T, color: Color32, views: &[(T, &str)]) -> bool {
    let c = colors(ui);
    let mut changed = false;
    let font = FontId::proportional(12.5);
    let galleys: Vec<_> = views.iter().map(|v| ui.painter().layout_no_wrap(v.1.into(), font.clone(), c.text)).collect();
    let width: f32 = galleys.iter().map(|g| g.size().x + 18.0).sum::<f32>() + 4.0;
    let (all, _) = ui.allocate_exact_size(vec2(width, 26.0), Sense::hover());
    ui.painter().rect(all, 7, c.sunken, Stroke::new(1.0, c.line), StrokeKind::Inside);
    let mut x = all.left() + 2.0;
    for ((value, name), galley) in views.iter().zip(galleys) {
        let rect = Rect::from_min_size(pos2(x, all.top() + 2.0), vec2(galley.size().x + 18.0, 22.0));
        x = rect.right();
        let response = ui.interact(rect, ui.id().with(("view", *name, all.left() as i32)), Sense::click());
        let on = chosen == value;
        response.widget_info(|| WidgetInfo::selected(WidgetType::RadioButton, ui.is_enabled(), on, *name));
        let t = ui.ctx().animate_bool(response.id, on);
        let hover = ui.ctx().animate_bool(response.id.with("hover"), response.hovered());
        ui.painter().rect_filled(rect, 5, tint(color, t * 0.24).blend(tint(c.text, hover * 0.06)));
        focus_ring(ui, c, &response);
        let ink = if on { color } else { c.soft };
        ui.painter().galley_with_override_text_color(rect.center() - galley.size() / 2.0, galley, ink);
        if response.clicked() && !on {
            *chosen = *value;
            changed = true;
        }
    }
    changed
}

/// The name of a pane, with its colour beside it.
pub fn heading(ui: &mut Ui, color: Color32, text: &str) {
    let (mark, _) = ui.allocate_exact_size(vec2(3.0, 16.0), Sense::hover());
    ui.painter().rect_filled(mark, 2, color);
    ui.add(egui::Label::new(strong(text).size(13.0)).truncate());
}

pub fn item(ui: &mut Ui, chosen: bool, icon: &str, text: &str) -> Response {
    let c = colors(ui);
    let mut words = job(if chosen { c.accent } else { c.text }, icon, text, chosen);
    words.wrap = egui::text::TextWrapping::truncate_at_width(420.0);
    let galley = ui.painter().layout_job(words);
    let size = vec2(ui.available_width().max(galley.size().x + 40.0), 30.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, ui.is_enabled(), chosen, text));
    let hover = ui.ctx().animate_bool(response.id, response.hovered() || response.has_focus());
    ui.painter().rect_filled(rect, 5, tint(c.accent, hover * 0.16));
    ui.painter().galley(pos2(rect.left() + 10.0, rect.center().y - galley.size().y / 2.0), galley, c.text);
    if chosen {
        let at = pos2(rect.right() - 8.0, rect.center().y);
        ui.painter().text(at, Align2::RIGHT_CENTER, icon::CHECK, FontId::proportional(13.0), c.accent);
    }
    response
}

pub fn field<'t>(text: &'t mut String, icon: &str, hint: &str) -> TextEdit<'t> {
    let edit = TextEdit::singleline(text).hint_text(RichText::new(hint).weak()).margin(Margin::symmetric(10, 7));
    if icon.is_empty() { edit } else { edit.prefix(RichText::new(icon).weak()) }
}

/// One of several views. The line under it grows when it is chosen.
pub fn tab(ui: &mut Ui, chosen: bool, icon: &str, text: &str) -> Response {
    let c = colors(ui);
    let color = if chosen { c.text } else { c.soft };
    let galley = ui.painter().layout_job(job(color, icon, text, chosen));
    let (rect, response) = ui.allocate_exact_size(vec2(galley.size().x + 20.0, 34.0), Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, ui.is_enabled(), chosen, text));
    let hover = ui.ctx().animate_bool(response.id.with("hover"), response.hovered());
    ui.painter().rect_filled(rect.shrink2(vec2(0.0, 3.0)), 6, tint(c.text, hover * 0.06));
    let t = ui.ctx().animate_bool(response.id, chosen);
    let half = (rect.width() / 2.0 - 8.0) * t;
    let y = rect.bottom() - 1.0;
    let line = [pos2(rect.center().x - half, y), pos2(rect.center().x + half, y)];
    ui.painter().line_segment(line, Stroke::new(2.0, tint(c.accent, t)));
    focus_ring(ui, c, &response);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
    response
}

/// One of a few short choices.
pub fn choice(ui: &mut Ui, chosen: bool, icon: &str, text: &str) -> Response {
    let c = colors(ui);
    let color = if chosen { c.accent } else { c.soft };
    let galley = ui.painter().layout_job(job(color, icon, text, false));
    let (rect, response) = ui.allocate_exact_size(vec2(galley.size().x + 20.0, 28.0), Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::RadioButton, ui.is_enabled(), chosen, text));
    let t = ui.ctx().animate_bool(response.id, chosen);
    let hover = ui.ctx().animate_bool(response.id.with("hover"), response.hovered());
    let line = c.line.lerp_to_gamma(c.accent, (t * 0.8).max(hover * 0.5));
    ui.painter().rect(rect, 14, tint(c.accent, t * 0.14), Stroke::new(1.0, line), StrokeKind::Inside);
    focus_ring(ui, c, &response);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
    response
}

/// A word on a tint of its colour.
pub fn tag(ui: &mut Ui, color: Color32, text: &str) -> Response {
    let galley = ui.painter().layout_no_wrap(text.into(), FontId::proportional(12.5), color);
    let (rect, response) = ui.allocate_exact_size(galley.size() + vec2(14.0, 5.0), Sense::hover());
    ui.painter().rect_filled(rect, 5, tint(color, 0.14));
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
    response
}

/// A line between two panes that can be dragged. Returns where to while it is.
pub fn grip(ui: &Ui, name: &str, line: Rect) -> Option<egui::Pos2> {
    let c = colors(ui);
    let upright = line.height() > line.width();
    let cursor = if upright { CursorIcon::ResizeHorizontal } else { CursorIcon::ResizeVertical };
    let grip = ui.interact(line.expand(4.0), Id::new(name), Sense::DRAG).on_hover_and_drag_cursor(cursor);
    let t = ui.ctx().animate_bool(grip.id, grip.hovered() || grip.dragged());
    ui.painter().rect_filled(line.expand(t), 1, tint(c.accent, t));
    grip.dragged().then(|| grip.interact_pointer_pos()).flatten()
}

/// Something to know, in a tinted box.
pub fn callout(ui: &mut Ui, color: Color32, icon: &str, text: &str) {
    let frame = egui::Frame::new().fill(tint(color, 0.1)).corner_radius(CornerRadius::same(8));
    frame.inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.horizontal_top(|ui| {
            ui.label(RichText::new(icon).color(color).size(16.0));
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                ui.label(text);
            });
        });
    });
}

pub fn soft(ui: &mut Ui, text: impl Into<String>) -> Response {
    let c = colors(ui).soft;
    ui.label(RichText::new(text).color(c))
}

/// A dialog that rises into place. Returns what `body` returned and whether to close it.
pub fn dialog<R>(
    ctx: &Context,
    name: &str,
    icon: &str,
    title: &str,
    width: f32,
    body: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let id = Id::new(name);
    let t = since_shown(ctx, id.with("rise"), 0.18);
    let screen = ctx.content_rect().size();
    let area = Modal::default_area(id).anchor(Align2::CENTER_CENTER, vec2(0.0, (1.0 - t) * 12.0)).fade_in(false);
    let frame = egui::Frame::window(&ctx.global_style()).inner_margin(Margin::same(20));
    let modal = Modal::new(id).area(area).frame(frame).backdrop_color(Color32::from_black_alpha((120.0 * t) as u8));
    let shown = modal.show(ctx, |ui| {
        ui.set_opacity(t);
        ui.set_width(width.min(screen.x - 72.0));
        let mut close = false;
        ui.horizontal(|ui| {
            let c = colors(ui);
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
            ui.painter().rect_filled(rect, 8, tint(c.accent, 0.14));
            ui.painter().text(rect.center(), Align2::CENTER_CENTER, icon, FontId::proportional(17.0), c.accent);
            ui.label(strong(title).size(17.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                close = button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Close (Esc)").clicked();
            });
        });
        ui.add_space(6.0);
        // The room on offer is last frame's height, so a dialog could never grow without a minimum.
        let most = (screen.y - 150.0).max(100.0);
        let scroll = ScrollArea::vertical().max_height(most).min_scrolled_height(most).auto_shrink([false, true]);
        ui.spacing_mut().scroll.floating_allocated_width = 12.0;
        (scroll.show(ui, body).inner, close)
    });
    let close = shown.inner.1 || shown.should_close();
    (shown.inner.0, close)
}

pub fn spinner(ui: &mut Ui, size: f32) {
    let c = colors(ui).accent;
    ui.add(egui::Spinner::new().size(size).color(c));
}

/// Text cut to one line in `rect`. Returns whether it was cut.
pub fn cell(ui: &Ui, rect: Rect, text: &str, font: FontId, color: Color32) -> bool {
    // Cut before the layout: an address can be megabytes long.
    let short: String = text.chars().take(400).collect();
    let mut job = LayoutJob::simple_singleline(short, font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width());
    let galley = ui.painter().layout_job(job);
    let cut = galley.elided;
    ui.painter().galley(pos2(rect.left(), rect.center().y - galley.size().y / 2.0), galley, color);
    cut
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    /// Stays, with a spinner, until something else is said under the same key.
    Busy,
    Info,
    Good,
    Bad,
}

struct Notice {
    key: &'static str,
    tone: Tone,
    text: String,
    file: Option<PathBuf>,
    born: Instant,
}

/// Short messages in the corner. Can be written from any thread.
#[derive(Clone, Default)]
pub struct Notices(Arc<Mutex<Vec<Notice>>>);

impl Notices {
    /// Replaces what was said under the same `key`.
    pub fn say(&self, key: &'static str, tone: Tone, text: impl Into<String>) {
        self.put(Notice { key, tone, text: text.into(), file: None, born: Instant::now() });
    }

    pub fn saved(&self, key: &'static str, text: impl Into<String>, file: PathBuf) {
        self.put(Notice { key, tone: Tone::Good, text: text.into(), file: Some(file), born: Instant::now() });
    }

    fn put(&self, notice: Notice) {
        let mut all = self.0.lock().unwrap();
        match all.iter_mut().find(|n| n.key == notice.key) {
            // Progress in the same place does not start the time again.
            Some(old) => {
                *old = Notice { born: if notice.tone == Tone::Busy { old.born } else { notice.born }, ..notice }
            }
            None => all.push(notice),
        }
        drop(all);
        changed();
    }

    pub fn clear(&self, key: &str) {
        self.0.lock().unwrap().retain(|n| n.key != key);
    }

    /// `up` is how much of the bottom of the window to leave free.
    pub fn show(&self, ctx: &Context, up: f32) {
        let life = |n: &Notice| match n.tone {
            Tone::Busy => None,
            Tone::Bad => Some(Duration::from_secs(15)),
            _ if n.file.is_some() => Some(Duration::from_secs(15)),
            _ => Some(Duration::from_secs(5)),
        };
        let mut all = self.0.lock().unwrap();
        all.retain(|n| life(n).is_none_or(|life| n.born.elapsed() < life));
        if let Some(next) = all.iter().filter_map(|n| Some(life(n)?.saturating_sub(n.born.elapsed()))).min() {
            ctx.request_repaint_after(next + Duration::from_millis(20));
        }
        if all.is_empty() {
            return;
        }
        let mut gone = None;
        let area = egui::Area::new(Id::new("notices")).order(egui::Order::Tooltip).fade_in(false);
        area.anchor(Align2::RIGHT_BOTTOM, vec2(-14.0, -up - 12.0)).show(ctx, |ui| {
            ui.set_width(360.0_f32.min(ctx.content_rect().width() - 28.0));
            for (i, n) in all.iter().enumerate() {
                let c = colors(ui);
                let t = since_shown(ctx, Id::new(("notice", n.key)), 0.18);
                let (color, sign) = match n.tone {
                    Tone::Busy => (c.accent, ""),
                    Tone::Info => (c.info, icon::INFO),
                    Tone::Good => (c.good, icon::GOOD),
                    Tone::Bad => (c.bad, icon::BAD),
                };
                ui.scope(|ui| {
                    ui.set_opacity(t);
                    ui.add_space((1.0 - t) * 12.0);
                    let frame = egui::Frame::popup(ui.style()).inner_margin(Margin::symmetric(14, 10));
                    let shown = frame.stroke(Stroke::new(1.0, tint(color, 0.7))).show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            if sign.is_empty() {
                                spinner(ui, 16.0);
                            } else {
                                ui.label(RichText::new(sign).color(color).size(16.0));
                            }
                            ui.vertical(|ui| {
                                ui.set_width(ui.available_width() - 30.0);
                                ui.label(&n.text);
                                if let Some(file) = &n.file
                                    && button(ui, Look::Plain, icon::COPY, "Copy the file's path").clicked()
                                {
                                    ctx.copy_text(file.display().to_string());
                                    gone = Some(i);
                                }
                            });
                            if n.tone != Tone::Busy {
                                let (rect, x) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
                                let color = if x.hovered() { c.text } else { c.soft };
                                let font = FontId::proportional(13.0);
                                ui.painter().text(rect.center(), Align2::CENTER_CENTER, icon::CLOSE, font, color);
                                if x.on_hover_text("Dismiss").clicked() {
                                    gone = Some(i);
                                }
                            }
                        });
                    });
                    let edge = Rect::from_min_size(shown.response.rect.min, vec2(3.0, shown.response.rect.height()));
                    ui.painter().rect_filled(edge.shrink2(vec2(0.0, 8.0)), 2, color);
                });
            }
        });
        if let Some(i) = gone {
            all.remove(i);
        }
    }
}

/// Depth lines of a sea chart, for places where there is nothing to show yet.
pub fn depths(ui: &Ui, rect: Rect) {
    let c = colors(ui);
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    let center = rect.right_bottom() + vec2(-rect.width() * 0.12, -rect.height() * 0.1);
    for ring in 1..=9 {
        let r = ring as f32 * rect.width().max(rect.height()) * 0.105;
        let points = (0..=96).map(|i| {
            let a = i as f32 / 96.0 * std::f32::consts::TAU;
            let bend = 1.0 + 0.10 * (3.0 * a + ring as f32 * 0.35).sin() + 0.05 * (5.0 * a - ring as f32 * 0.6).cos();
            center + Vec2::angled(a) * r * bend
        });
        let strength = 0.16 - ring as f32 * 0.011;
        painter.add(Shape::line(points.collect(), Stroke::new(1.0, tint(c.accent, strength))));
        // Soundings, as on a chart.
        let a = 3.5 + ring as f32 * 0.23;
        let bend = 1.0 + 0.10 * (3.0 * a + ring as f32 * 0.35).sin() + 0.05 * (5.0 * a - ring as f32 * 0.6).cos();
        let at = center + Vec2::angled(a) * r * bend;
        painter.text(
            at,
            Align2::CENTER_CENTER,
            (100 - ring * 9).to_string(),
            FontId::proportional(11.0),
            tint(c.soft, 0.45),
        );
    }
}

/// A label that keeps to one line and shows the rest when pointed at.
pub fn one_line(ui: &mut Ui, text: RichText) -> Response {
    ui.add(egui::Label::new(text).wrap_mode(TextWrapMode::Truncate))
}
