//! Colours, fonts, icons and the look of egui's own controls. The reasons are in docs/design.md.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, Context, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2,
    RichText, Shadow, Stroke, TextStyle, Theme, Ui, Vec2,
    epaint::text::{FontTweak, VariationCoords},
    pos2, vec2,
};

/// Phosphor icons. `scripts/fonts.sh` keeps those named here.
pub mod icon {
    pub const BROWSER: &str = "\u{e28e}";
    pub const COPY: &str = "\u{e1ca}";
    pub const HOLD: &str = "\u{e57e}";
    pub const SEARCH: &str = "\u{e30c}";
    pub const CLOSE: &str = "\u{e4f6}";
    pub const PLUS: &str = "\u{e3d4}";
    pub const EXPORT: &str = "\u{eaf0}";
    pub const DOWNLOAD: &str = "\u{e20c}";
    pub const CERTIFICATE: &str = "\u{e766}";
    pub const ANDROID: &str = "\u{e008}";
    pub const SUN: &str = "\u{e472}";
    pub const MOON: &str = "\u{e330}";
    pub const SYSTEM: &str = "\u{e18c}";
    pub const HELP: &str = "\u{e3e8}";
    pub const MENU: &str = "\u{e2f0}";
    pub const DOWN: &str = "\u{e136}";
    pub const RIGHT: &str = "\u{e13a}";
    pub const UP: &str = "\u{e13c}";
    pub const LEFT: &str = "\u{e138}";
    pub const BACK: &str = "\u{e058}";
    pub const TO_SERVER: &str = "\u{e092}";
    pub const TO_CLIENT: &str = "\u{e040}";
    pub const SEND: &str = "\u{e396}";
    pub const DROP: &str = "\u{e4a6}";
    pub const UNDO: &str = "\u{e038}";
    pub const CHECK: &str = "\u{e182}";
    pub const GOOD: &str = "\u{e184}";
    pub const WARNING: &str = "\u{e4e0}";
    pub const BAD: &str = "\u{e4f8}";
    pub const INFO: &str = "\u{e2ce}";
    pub const LOCK: &str = "\u{e308}";
    pub const HTTP: &str = "\u{e288}";
    pub const TCP: &str = "\u{eb5a}";
    pub const UDP: &str = "\u{e0f2}";
    pub const TRANSPARENT: &str = "\u{e39c}";
    pub const DNS: &str = "\u{e89c}";
    pub const STOP: &str = "\u{e46e}";
    pub const START: &str = "\u{e3d0}";
    pub const TREE: &str = "\u{e67c}";
    pub const RESEND: &str = "\u{e3f6}";
    pub const REPLACE: &str = RESEND;
    pub const WAVES: &str = "\u{e6de}";
    pub const HEX: &str = "\u{ee60}";
    pub const KEYBOARD: &str = "\u{e2d8}";
    pub const FILTER: &str = "\u{e268}";
    pub const COOKIE: &str = "\u{e6ca}";
    pub const SCOPE: &str = "\u{e1d6}";
}

pub struct Colors {
    /// Behind everything, and the bars.
    pub bg: Color32,
    pub panel: Color32,
    /// Controls and what floats.
    pub raised: Color32,
    /// Where text is typed, and bytes.
    pub sunken: Color32,
    pub line: Color32,
    pub text: Color32,
    pub soft: Color32,
    /// What can be used or is chosen.
    pub accent: Color32,
    /// Waits for the user, and nothing else.
    pub hold: Color32,
    pub good: Color32,
    pub info: Color32,
    pub warn: Color32,
    pub bad: Color32,
    /// Requests that change something.
    pub mark: Color32,
    /// The Parameters tool.
    pub find: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

const DARK: Colors = Colors {
    bg: rgb(0x0F1519),
    panel: rgb(0x151D22),
    raised: rgb(0x1E282E),
    sunken: rgb(0x0B1013),
    line: rgb(0x2A363D),
    text: rgb(0xE3E9E6),
    soft: rgb(0x9DADB0),
    accent: rgb(0x6FD3C1),
    hold: rgb(0xFFA24C),
    good: rgb(0x8FD694),
    info: rgb(0x82BDF0),
    warn: rgb(0xE6C15C),
    bad: rgb(0xFF8577),
    mark: rgb(0xE39BDD),
    find: rgb(0xB0A8F5),
};

const LIGHT: Colors = Colors {
    bg: rgb(0xECE7DA),
    panel: rgb(0xF7F4EA),
    raised: rgb(0xFFFDF6),
    sunken: rgb(0xFFFEFA),
    line: rgb(0xD3CBB7),
    text: rgb(0x1C2B33),
    soft: rgb(0x50616A),
    accent: rgb(0x0A666B),
    hold: rgb(0x9C4400),
    good: rgb(0x27672F),
    info: rgb(0x1C5A97),
    warn: rgb(0x765600),
    bad: rgb(0xAB2A27),
    mark: rgb(0x8D3285),
    find: rgb(0x5A45AD),
};

pub fn colors(ui: &Ui) -> &'static Colors {
    of(ui.visuals().dark_mode)
}

pub fn of(dark: bool) -> &'static Colors {
    if dark { &DARK } else { &LIGHT }
}

/// Lets `share` of a colour through, for tints.
pub fn tint(color: Color32, share: f32) -> Color32 {
    color.gamma_multiply(share)
}

pub fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn title(text: impl Into<String>) -> RichText {
    RichText::new(text).family(bold()).size(20.0)
}

pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).family(bold())
}

/// For what came over the network.
pub fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text).monospace()
}

fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::empty();
    let mut add = |name: &str, bytes: &'static [u8], tweak: FontTweak, families: &[FontFamily]| {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(bytes).tweak(tweak)));
        for family in families {
            fonts.families.entry(family.clone()).or_default().push(name.into());
        }
    };
    let ui = include_bytes!("../../assets/fonts/ui.ttf");
    let weight = |w| FontTweak { coords: VariationCoords::new([(b"wght", w)]), ..FontTweak::default() };
    add("ui", ui, weight(400.0), &[FontFamily::Proportional]);
    add("bold", ui, weight(650.0), &[bold()]);
    add("mono", include_bytes!("../../assets/fonts/mono.ttf"), FontTweak::default(), &[FontFamily::Monospace]);
    // Icons sit on the line and are a little larger than the letters beside them.
    let icons = FontTweak { scale: 1.2, y_offset_factor: 0.08, ..FontTweak::default() };
    let all = [FontFamily::Proportional, bold(), FontFamily::Monospace];
    add("icons", include_bytes!("../../assets/fonts/icons.ttf"), icons, &all);
    fonts
}

/// Gives both themes our look. egui picks one by the system's setting or the user's choice.
pub fn install(ctx: &Context) {
    ctx.set_fonts(fonts());
    for theme in [Theme::Dark, Theme::Light] {
        ctx.style_mut_of(theme, |style| {
            let c = of(theme == Theme::Dark);
            style.text_styles = [
                (TextStyle::Heading, FontId::new(20.0, bold())),
                (TextStyle::Body, FontId::proportional(14.0)),
                (TextStyle::Button, FontId::proportional(14.0)),
                (TextStyle::Small, FontId::proportional(12.0)),
                (TextStyle::Monospace, FontId::monospace(13.0)),
            ]
            .into();
            style.animation_time = 0.12;
            style.interaction.tooltip_delay = 0.35;
            style.interaction.selectable_labels = false;

            let s = &mut style.spacing;
            s.item_spacing = vec2(8.0, 8.0);
            s.button_padding = vec2(12.0, 6.0);
            s.interact_size = vec2(32.0, 32.0);
            s.menu_margin = Margin::same(6);
            s.tooltip_width = 340.0;
            s.scroll.floating = true;
            s.scroll.bar_width = 8.0;
            s.scroll.floating_width = 4.0;
            s.scroll.bar_outer_margin = 2.0;
            s.scroll.foreground_color = false;
            s.scroll.dormant_handle_opacity = 0.55;
            s.scroll.active_handle_opacity = 0.8;
            s.scroll.dormant_background_opacity = 0.0;
            s.scroll.active_background_opacity = 0.0;
            s.scroll.interact_background_opacity = 0.25;

            let v = &mut style.visuals;
            v.override_text_color = Some(c.text);
            v.weak_text_color = Some(c.soft);
            v.panel_fill = c.panel;
            v.window_fill = c.raised;
            v.window_stroke = Stroke::new(1.0, c.line);
            v.window_corner_radius = CornerRadius::same(12);
            v.menu_corner_radius = CornerRadius::same(8);
            v.extreme_bg_color = c.sunken;
            v.text_edit_bg_color = Some(c.sunken);
            v.faint_bg_color = tint(c.text, 0.03);
            v.hyperlink_color = c.accent;
            v.warn_fg_color = c.warn;
            v.error_fg_color = c.bad;
            v.selection.bg_fill = tint(c.accent, 0.28);
            v.selection.stroke = Stroke::new(1.5, c.accent);
            v.text_cursor.stroke = Stroke::new(2.0, c.accent);
            v.interact_cursor = Some(CursorIcon::PointingHand);
            let shadow = Color32::from_black_alpha(if theme == Theme::Dark { 110 } else { 45 });
            v.popup_shadow = Shadow { offset: [0, 6], blur: 20, spread: 0, color: shadow };
            v.window_shadow = Shadow { offset: [0, 12], blur: 40, spread: 0, color: shadow };
            let w = &mut v.widgets;
            for (look, fill, line, text) in [
                (&mut w.noninteractive, c.panel, c.line, c.text),
                (&mut w.inactive, c.raised, c.line, c.text),
                (&mut w.hovered, c.raised, tint(c.accent, 0.6), c.text),
                (&mut w.active, c.raised, c.accent, c.accent),
                (&mut w.open, c.raised, c.accent, c.text),
            ] {
                look.bg_fill = fill;
                look.weak_bg_fill = fill;
                look.bg_stroke = Stroke::new(1.0, line);
                look.fg_stroke = Stroke::new(1.0, text);
                look.corner_radius = CornerRadius::same(6);
                look.expansion = 0.0;
            }
            // The scroll bar's handle has the colour of a control.
            let handle = c.soft.lerp_to_gamma(c.panel, 0.45);
            (w.inactive.bg_fill, w.hovered.bg_fill, w.active.bg_fill) = (handle, c.soft, c.accent);
        });
    }
}

/// The mark: a fish hook whose barb is a shark's fin. Points in a square from -0.5 to 0.5: the line, then the fin.
fn hook() -> (Vec<Vec2>, [Vec2; 3]) {
    let mut line = vec![vec2(0.12, -0.46), vec2(0.12, 0.12)];
    line.extend((0..=16).map(|i| {
        let a = std::f32::consts::PI * i as f32 / 16.0;
        vec2(-0.12 + 0.24 * a.cos(), 0.14 + 0.26 * a.sin())
    }));
    line.push(vec2(-0.36, -0.02));
    (line, [vec2(-0.42, 0.1), vec2(-0.36, -0.24), vec2(-0.14, 0.06)])
}

pub fn paint_hook(painter: &egui::Painter, center: Pos2, size: f32, color: Color32) {
    let (line, fin) = hook();
    let at = |v: &Vec2| center + *v * size;
    painter.add(egui::Shape::line(line.iter().map(at).collect(), Stroke::new(size * 0.11, color)));
    painter.add(egui::Shape::convex_polygon(fin.iter().map(at).collect(), color, Stroke::NONE));
}

/// The same mark for the task bar.
pub fn window_icon() -> egui::IconData {
    const N: usize = 64;
    let (line, fin) = hook();
    let near = |p: Vec2, a: Vec2, b: Vec2| {
        let t = ((p - a).dot(b - a) / (b - a).length_sq()).clamp(0.0, 1.0);
        (p - a - (b - a) * t).length()
    };
    let side = |p: Vec2, a: Vec2, b: Vec2| (b - a).x * (p - a).y - (b - a).y * (p - a).x;
    let hit = |p: Vec2| {
        let s = [side(p, fin[0], fin[1]), side(p, fin[1], fin[2]), side(p, fin[2], fin[0])];
        line.windows(2).any(|w| near(p, w[0], w[1]) < 0.065)
            || s.iter().all(|&s| s >= 0.0)
            || s.iter().all(|&s| s <= 0.0)
    };
    let mut rgba = Vec::with_capacity(N * N * 4);
    for i in 0..N * N {
        let (mut mark, mut tile) = (0.0, 0.0);
        for sub in 0..16 {
            let p = pos2((i % N) as f32 + (sub % 4) as f32 / 4.0, (i / N) as f32 + (sub / 4) as f32 / 4.0);
            let v = p.to_vec2() / N as f32 - Vec2::splat(0.5);
            // A square with round corners.
            tile += f32::from((v.abs() - Vec2::splat(0.28)).max(Vec2::ZERO).length() < 0.21) / 16.0;
            mark += f32::from(hit(v / 0.8)) / 16.0;
        }
        let c = DARK.raised.lerp_to_gamma(DARK.accent, mark);
        rgba.extend([c.r(), c.g(), c.b(), (tile * 255.0) as u8]);
    }
    egui::IconData { rgba, width: N as u32, height: N as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_text_colour_is_readable_on_every_surface() {
        let light = |c: Color32| {
            let part = |v: u8| egui::ecolor::linear_f32_from_gamma_u8(v);
            0.2126 * part(c.r()) + 0.7152 * part(c.g()) + 0.0722 * part(c.b())
        };
        for c in [DARK, LIGHT] {
            for back in [c.bg, c.panel, c.raised, c.sunken] {
                for text in [c.text, c.soft, c.accent, c.hold, c.good, c.info, c.warn, c.bad, c.mark, c.find] {
                    let (a, b) = (light(back), light(text));
                    let contrast = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                    assert!(contrast >= 4.5, "{text:?} on {back:?}: {contrast}");
                }
            }
        }
    }
}
