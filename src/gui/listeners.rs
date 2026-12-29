//! Where apps can connect: a table of listeners with what each one holds.

use std::net::SocketAddr;

use eframe::egui::{self, FontId, Rect, Response, RichText, ScrollArea, Sense, Stroke, Ui, UiBuilder, vec2};

use super::{
    App,
    dialogs::Form,
    theme::{colors, icon, strong, tint},
    widgets::{Look, Tone, button, cell, item, menu, select, soft, switch, tag},
};
use crate::{android::Android, intercept::Framing, proxy::Listening, saved::Saved};

const ROW: f32 = 38.0;
const HOLD_UP: &str = "Hold \u{e092}";
const HOLD_DOWN: &str = "Hold \u{e040}";

pub fn kind_icon(kind: &str) -> &'static str {
    match kind {
        "HTTP" | "Proxy" => icon::HTTP,
        "TLS" => icon::LOCK,
        "UDP" => icon::UDP,
        "Transparent" => icon::TRANSPARENT,
        "DNS" => icon::DNS,
        _ => icon::TCP,
    }
}

fn leads_to(l: &Listening) -> String {
    match (l.kind, l.target.as_str()) {
        ("HTTP", _) => "Any server: HTTP, HTTPS and SOCKS5".into(),
        ("Transparent", "") => "The server each connection names".into(),
        ("Transparent", to) => format!("The server each connection names, or else {to}"),
        ("DNS", _) => format!("DNS answers over {}", if l.udp { "UDP" } else { "TCP" }),
        (kind, to) => format!("{to} over {kind}"),
    }
}

/// The kind, address and destination of an option line, for a listener that is not running.
fn described(line: &str) -> (&'static str, &str, String) {
    let (flag, rest) = line.split_once(' ').unwrap_or((line, ""));
    let (at, to) = rest.split_once('=').unwrap_or((rest, ""));
    let kind = match flag {
        "--listen" => "HTTP",
        "--tcp" => "TCP",
        "--tls" => "TLS",
        "--udp" => "UDP",
        "--dns" => "DNS",
        _ => "Transparent",
    };
    let to = match kind {
        "HTTP" => "The proxy".into(),
        "DNS" => "DNS answers".into(),
        "Transparent" => "Transparent".into(),
        kind => format!("{to} over {kind}"),
    };
    (kind, at, to)
}

/// What a click on a listener's address offers. Returns true when the address is to be changed.
pub fn address_menu(response: &Response, app: &App, addr: SocketAddr) -> bool {
    let mut change = false;
    menu(response, 230.0, |ui| {
        change = item(ui, false, icon::RESEND, "Change address or port").clicked();
        if item(ui, false, icon::COPY, "Copy the address").clicked() {
            ui.ctx().copy_text(addr.to_string());
            app.notices.say("copy", Tone::Good, format!("Copied {addr}."));
        }
    });
    change
}

/// Returns the form to add or change one when the user asks for it, and whether the Android dialog has something
/// to say.
pub fn show(ui: &mut Ui, app: &App) -> (Option<Form>, bool) {
    let idle = app.saved.as_ref().map(Saved::idle).unwrap_or_default();
    let row = |l: &Listening| (l.addr, l.udp, l.kind, leads_to(l), l.rules.clone());
    let all: Vec<_> = app.proxy.listening.lock().unwrap().iter().map(row).collect();
    let (mut form, mut android) = (None, false);
    ui.horizontal(|ui| {
        ui.label(strong("Listeners"));
        if ui.available_width() > 420.0 {
            soft(ui, "Apps connect to these addresses.");
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if button(ui, Look::Plain, icon::PLUS, "Add a listener").clicked() {
                form = Some(Form::default());
            }
        });
    });
    if all.is_empty() && idle.is_empty() {
        soft(
            ui,
            "SharkHook is not listening anywhere, so no traffic can reach it. Start the proxy above, or add a listener.",
        );
        return (form, android);
    }
    let c = colors(ui);
    let width = ui.available_width();
    let small = width < 800.0;
    let (address, framing, hold) = if width < 680.0 {
        (150.0, 112.0, 56.0)
    } else if small {
        (168.0, 176.0, 64.0)
    } else {
        (190.0, 216.0, 120.0)
    };
    let wide = [address, width - address - framing - 2.0 * hold - 40.0, hold, hold, framing, 40.0];
    let places = |rect: Rect| {
        let mut x = rect.left();
        wide.map(|w| {
            x += w;
            Rect::from_x_y_ranges(x - w + 6.0..=x - 6.0, rect.y_range())
        })
    };

    let (rect, _) = ui.allocate_exact_size(vec2(width, 22.0), Sense::hover());
    let names = if small {
        ["Address", "Leads to", HOLD_UP, HOLD_DOWN, "Messages", ""]
    } else {
        ["Address", "Leads to", "Hold from app", "Hold from server", "Where a message ends", ""]
    };
    for (place, name) in places(rect).into_iter().zip(names) {
        cell(ui, place, name, FontId::proportional(12.5), c.soft);
    }
    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, c.line));

    ui.spacing_mut().item_spacing.y = 0.0;
    ScrollArea::vertical().id_salt("listeners").min_scrolled_height(ROW).auto_shrink(false).show(ui, |ui| {
        for (addr, udp, kind, to, switches) in all {
            let (rect, response) = ui.allocate_exact_size(vec2(width, ROW), Sense::hover());
            let hover = ui.ctx().animate_bool(response.id, response.contains_pointer());
            ui.painter().rect_filled(rect, 6, tint(c.text, hover * 0.04));
            let [at_address, at_to, at_up, at_down, at_framing, at_stop] = places(rect);
            let mut within = |place: Rect, add: &mut dyn FnMut(&mut Ui)| {
                let layout = egui::Layout::left_to_right(egui::Align::Center);
                let id = (addr, udp, place.left() as i32);
                ui.scope_builder(UiBuilder::new().max_rect(place).layout(layout).id_salt(id), |ui| add(ui));
            };
            within(at_address, &mut |ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                ui.label(RichText::new(kind_icon(kind)).color(c.accent));
                let text = egui::Label::new(RichText::new(format!("{addr} {}", icon::DOWN)).monospace());
                let text = ui.add(text.truncate().sense(Sense::click()));
                if address_menu(&text.on_hover_text("Change or copy this address"), app, addr) {
                    form = Some(Form::change(addr, udp, kind));
                }
            });
            within(at_to, &mut |ui| {
                if !addr.ip().is_loopback() {
                    tag(ui, c.warn, "Open to your network").on_hover_text("Other machines can reach this address and use it. Stop it when you are done.");
                }
                ui.add(egui::Label::new(&to).truncate());
            });
            if kind != "DNS" {
                let old = *switches.borrow();
                let mut new = old;
                let hint = if kind == "HTTP" {
                    "Holds what is not HTTP, such as SOCKS5 streams. For web requests, use \"Hold requests\" at the top."
                } else {
                    "Messages wait until you forward, edit or drop them. Switching this off sends them on unchanged."
                };
                within(at_up, &mut |ui| {
                    switch(ui, &mut new.from_client, c.hold, "").on_hover_text(format!("From the app to the server. {hint}"));
                });
                within(at_down, &mut |ui| {
                    switch(ui, &mut new.from_server, c.hold, "").on_hover_text(format!("From the server to the app. {hint}"));
                });
                within(at_framing, &mut |ui| {
                    if udp {
                        soft(ui, "Each datagram");
                        return;
                    }
                    let name = Framing::ALL.iter().find(|f| f.0 == new.framing).map_or("", |f| f.1);
                    let picked = &mut new.framing;
                    select(ui, "", name, at_framing.width(), |ui| {
                        for (framing, name) in Framing::ALL {
                            if item(ui, *picked == framing, "", name).clicked() {
                                *picked = framing;
                            }
                        }
                    })
                    .on_hover_text("How this app separates its messages. On an open connection, the next bytes start a new message.");
                });
                if (new.from_client, new.from_server, new.framing) != (old.from_client, old.from_server, old.framing) {
                    switches.send_replace(new);
                }
            }
            within(at_stop, &mut |ui| {
                if button(ui, Look::Quiet, icon::STOP, "").on_hover_text("Stop listening and remove it").clicked() {
                    if Some(addr) == app.proxy.http_addr() && app.android.serials() != Some(Vec::new()) {
                        android = true;
                        app.adb(Android::stop);
                    }
                    app.proxy.stop(addr, udp);
                    // To the user a DNS listener is one, whichever of its two rows is pressed.
                    if kind == "DNS" {
                        app.proxy.stop(addr, !udp);
                    }
                    app.remember();
                    app.notices.say("listen", Tone::Info, format!("Stopped listening on {addr}."));
                }
            });
            ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, tint(c.line, 0.6)));
        }
        for (n, line) in idle.iter().enumerate() {
            let (rect, _) = ui.allocate_exact_size(vec2(width, ROW), Sense::hover());
            let [at_address, at_to, _, _, at_framing, at_stop] = places(rect);
            let (kind, at, to) = described(line);
            let mut within = |place: Rect, add: &mut dyn FnMut(&mut Ui)| {
                let layout = egui::Layout::left_to_right(egui::Align::Center);
                let id = ("idle", n, place.left() as i32);
                ui.scope_builder(UiBuilder::new().max_rect(place).layout(layout).id_salt(id), |ui| add(ui));
            };
            within(at_address, &mut |ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                ui.label(RichText::new(kind_icon(kind)).color(c.soft));
                ui.add(egui::Label::new(RichText::new(at).monospace().color(c.soft)).truncate());
            });
            within(at_to.union(at_framing), &mut |ui| {
                let hint = "It could not listen there. It is tried again at every start until you remove it.";
                tag(ui, c.warn, "Not started").on_hover_text(hint);
                ui.add(egui::Label::new(&to).truncate());
            });
            within(at_stop, &mut |ui| {
                if button(ui, Look::Quiet, icon::STOP, "").on_hover_text("Remove it").clicked()
                    && let Some(saved) = &app.saved
                {
                    saved.forget(line);
                    app.remember();
                    app.notices.say("listen", Tone::Info, format!("Removed {at}."));
                }
            });
            ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, tint(c.line, 0.6)));
        }
        ui.add_space(4.0);
    });
    (form, android)
}
