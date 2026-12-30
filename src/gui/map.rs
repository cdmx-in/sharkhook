//! The Map tool: the paths of a server that were recorded, and the common ones it turned out to have.

use std::sync::Arc;

use eframe::egui::{
    Align2, Color32, FontId, Id, Rect, ScrollArea, Sense, Stroke, Ui, WidgetInfo, WidgetType, pos2, vec2,
};

use super::{
    App,
    attack::progress,
    detail::{Share, panes},
    table::{status_color, thousands},
    theme::{colors, icon, tint},
    widgets::{Look, Tone, button, callout, cell, heading, item, select, soft},
};
use crate::{
    map::{self, PATHS, Probe, Servers},
    scope::Scope,
    send,
    store::Flow,
};

const ROW: f32 = 28.0;

#[derive(Default)]
pub struct Map {
    /// The address of the chosen server.
    server: String,
    /// The paths, for the version of the flows and the scope they were made from.
    built: Option<(u64, Option<Scope>, Servers)>,
    probe: Option<Arc<Probe>>,
    split: Share,
}

impl Map {
    /// Returns true when a server was added to the scope, for the user to see it there.
    pub fn show(&mut self, ui: &mut Ui, app: &App) -> bool {
        let c = colors(ui);
        let store = &app.proxy.store;
        let scope = app.proxy.scope.lock().unwrap().clone();
        // The same flows as in the list.
        let hiding = (scope.hide && scope.len() > 0).then_some(&scope);
        let version = store.version();
        if self.built.as_ref().is_none_or(|b| b.0 != version || b.1.as_ref() != hiding) {
            let servers = map::servers(&store.flows(), hiding);
            self.built = Some((version, hiding.cloned(), servers));
        }
        let Some((_, _, servers)) = &self.built else { return false };
        if !servers.contains_key(&self.server) {
            self.server = servers.keys().next().cloned().unwrap_or_default();
        }
        let running = self.probe.clone().filter(|p| !p.found.lock().unwrap().finished);
        let mut added = false;
        ui.horizontal_wrapped(|ui| {
            if !servers.is_empty() {
                let width = (ui.available_width() - 230.0).clamp(200.0, 420.0);
                select(ui, icon::HTTP, &self.server.clone(), width, |ui| {
                    for address in servers.keys() {
                        if item(ui, self.server == *address, "", address).clicked() {
                            self.server.clone_from(address);
                        }
                    }
                });
            }
            if let Some(probe) = running {
                if button(ui, Look::Danger, icon::STOP, "Stop checking").clicked() {
                    probe.stop();
                }
            } else if let Ok(target) = send::target(&self.server)
                && !servers.is_empty()
            {
                if map::in_scope(&scope, &target) {
                    let tip =
                        "Asks this server for each of them with GET, without your cookies. Redirects are not followed.";
                    if button(ui, Look::Primary, icon::START, "Check common paths").on_hover_text(tip).clicked() {
                        let probe = Arc::new(Probe::new(target));
                        app.runtime.spawn(probe.clone().run(app.proxy.clone()));
                        self.probe = Some(probe);
                    }
                } else {
                    let tip = "Common paths are only checked on servers that a line of your scope asks for";
                    if button(ui, Look::Plain, icon::SCOPE, "Add to scope to check").on_hover_text(tip).clicked() {
                        let host = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host };
                        app.change_scope(|s| s.add(&host));
                        added = true;
                    }
                }
            }
        });
        if servers.is_empty() {
            let hidden = hiding.is_some() && !store.flows().is_empty();
            soft(ui, if hidden { "No web request in your scope yet." } else { "The paths of web requests show here." });
        } else {
            let text = format!(
                "The list is made from recorded traffic. Checking sends about {} requests, one at a time. Only test \
                 systems you own or are allowed to test.",
                PATHS.len()
            );
            soft(ui, text);
        }
        let seen = servers.get(&self.server);
        let recorded = |ui: &mut Ui| {
            let Some(paths) = seen else { return };
            ui.horizontal(|ui| heading(ui, c.accent, &format!("Recorded paths ({})", thousands(paths.len()))));
            let heads = [("Path", 0.0), ("Method", 110.0), ("Status", 100.0), ("Times", 64.0)];
            rows(ui, app, &self.server, &heads, paths.len(), |_, i| {
                let (path, seen) = paths.iter().nth(i)?;
                let methods = seen.methods.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
                let statuses = seen.statuses.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
                let rest = [(methods, c.soft), (statuses, c.soft), (thousands(seen.count), c.soft)];
                Some((path.clone(), rest.to_vec()))
            });
        };
        let Some(probe) = self.probe.clone() else {
            recorded(ui);
            return added;
        };
        let mut close = false;
        if ui.available_width() < 900.0 {
            // No room for both: the results cover the list until they are closed.
            close = checked(ui, app, &probe);
        } else {
            panes(ui, &mut self.split, true, |ui, first| {
                if first {
                    recorded(ui);
                } else {
                    close = checked(ui, app, &probe);
                }
            });
        }
        if close {
            self.probe = None;
        }
        added
    }
}

/// What the check of the common paths found. Returns true when it can go.
fn checked(ui: &mut Ui, app: &App, probe: &Probe) -> bool {
    let c = colors(ui);
    let address = map::address(&probe.target);
    let found = probe.found.lock().unwrap();
    let mut close = false;
    ui.horizontal(|ui| {
        if found.finished {
            close = button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Close these results").clicked();
        }
        heading(ui, c.good, &format!("Common paths on {address}"));
    });
    progress(ui, found.done as u64, probe.paths.len() as u64, found.finished, false);
    if !found.problem.is_empty() {
        callout(ui, c.bad, icon::WARNING, &format!("{}.", found.problem));
    }
    if found.missing > 0 {
        let mut text = format!("{} found. A path that does not exist gets {} here.", found.hits.len(), found.missing);
        if found.unanswered > 0 {
            text += &format!(" {} got no answer.", found.unanswered);
        }
        soft(ui, text);
    }
    let heads = [("Path", 0.0), ("Status", 64.0), ("Length", 82.0)];
    rows(ui, app, &address, &heads, found.hits.len(), |ui, i| {
        let hit = found.hits.get(i)?;
        let color = status_color(ui, &Flow { status: hit.status, ..Flow::default() });
        Some((hit.path.into(), vec![(hit.status.to_string(), color), (thousands(hit.length), c.soft)]))
    });
    close
}

/// A path and what else is known about it, as text with its colour.
type Row = (String, Vec<(String, Color32)>);

/// A table whose first column takes the room the others leave. A click copies the address.
fn rows(
    ui: &mut Ui,
    app: &App,
    server: &str,
    heads: &[(&str, f32)],
    count: usize,
    row: impl Fn(&Ui, usize) -> Option<Row>,
) {
    let c = colors(ui);
    let first = (ui.available_width() - 8.0 - heads.iter().map(|h| h.1).sum::<f32>()).max(80.0);
    let places = |rect: Rect| {
        let mut x = rect.left();
        heads.iter().enumerate().map(move |(i, head)| {
            let width = if i == 0 { first } else { head.1 };
            x += width;
            Rect::from_min_size(pos2(x - width, rect.top()), vec2(width, rect.height())).shrink2(vec2(6.0, 0.0))
        })
    };
    let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::hover());
    ui.painter().hline(head.x_range(), head.bottom(), Stroke::new(1.0, c.line));
    for (place, (name, _)) in places(head).zip(heads) {
        ui.painter().text(place.left_center(), Align2::LEFT_CENTER, *name, FontId::proportional(12.5), c.soft);
    }
    ui.spacing_mut().item_spacing.y = 0.0;
    ScrollArea::vertical().id_salt(("map", heads.len())).auto_shrink(false).show_rows(ui, ROW, count, |ui, range| {
        for i in range {
            let Some((path, rest)) = row(ui, i) else { continue };
            let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
            response.widget_info(|| WidgetInfo::labeled(WidgetType::Row, true, &path));
            let hover = ui.ctx().animate_bool(Id::new(("map row", heads.len(), i)), response.hovered());
            ui.painter().rect_filled(rect, 4, tint(c.text, hover * 0.05));
            let known: Vec<String> = rest.iter().map(|r| r.0.clone()).collect();
            let cells = std::iter::once((path.clone(), c.text)).chain(rest);
            for (place, (text, color)) in places(rect).zip(cells) {
                cell(ui, place, &text, FontId::monospace(12.5), color);
            }
            // For what is cut in the row.
            let start: String = path.chars().take(400).collect();
            let tip = format!("{start}\n{}\nClick to copy the address", known.join("  "));
            if response.on_hover_text(tip).clicked() {
                ui.ctx().copy_text(format!("{server}{path}"));
                app.notices.say("copy", Tone::Good, "Copied the address.");
            }
        }
    });
}

#[cfg(test)]
impl Map {
    pub fn has_asked(&self) -> bool {
        self.probe.is_some()
    }

    /// Results without sending anything, for the layout test. With a problem they are finished.
    pub fn example(&mut self, problem: &str) {
        let probe = Probe::new(send::target("https://a-long-server-name.internal.example.com:8443").unwrap());
        {
            let mut found = probe.found.lock().unwrap();
            found.hits = PATHS.iter().map(|path| map::Hit { path, status: 200, length: 1_234_567 }).collect();
            (found.done, found.unanswered, found.missing) = (30, 3, 404);
            (found.finished, found.problem) = (!problem.is_empty(), problem.into());
        }
        self.probe = Some(Arc::new(probe));
    }
}
