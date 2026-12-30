//! The Parameters tool: finds the names an app reads that a captured request does not show.

use std::sync::Arc;

use eframe::egui::{self, FontId, Rect, RichText, ScrollArea, Sense, Stroke, Ui, UiBuilder, pos2, vec2};

use super::{
    App, Hand,
    attack::progress,
    table::thousands,
    theme::{colors, icon, mono},
    widgets::{Look, button, callout, cell, field, soft},
};
use crate::{
    discover::{self, Care, FASTEST, Job},
    proxy::Target,
    send,
    store::Flow,
};

const ROW: f32 = 34.0;

pub struct Params {
    /// Where it goes, what is sent, and how many names there are to try.
    request: Option<(Target, Vec<u8>, usize)>,
    value: String,
    per_second: String,
    job: Option<Arc<Job>>,
}

impl Default for Params {
    fn default() -> Params {
        Params { request: None, value: "1".into(), per_second: "10".into(), job: None }
    }
}

impl Params {
    /// Takes a request to look into. Nothing is sent before the user starts it.
    pub fn add(&mut self, target: &Target, request: Vec<u8>) -> Result<(), &'static str> {
        if self.job.as_ref().is_some_and(|j| !j.is_finished()) {
            return Err("Parameters is still busy with another request. Stop that first.");
        }
        if send::editable(&request).is_none() {
            return Err("Parameters takes requests that are text of up to 256 KiB. This one is not.");
        }
        let count = discover::tries(&request, "").len();
        (self.request, self.job) = (Some((target.clone(), request, count)), None);
        Ok(())
    }

    pub fn show(&mut self, ui: &mut Ui, app: &App) {
        const ALLOWED: &str = "Only test systems you own or are allowed to test.";
        let c = colors(ui);
        let Some((target, request, count)) = &self.request else {
            soft(ui, "Finds parameters that an app reads and its own requests do not show, such as a debug switch.");
            soft(ui, "Right-click a web request in Proxy and choose \"Find parameters\".");
            soft(ui, ALLOWED);
            return;
        };
        let flow = send::flow_of(target, request);
        let method = String::from_utf8_lossy(request.split(|&b| b == b' ').next().unwrap_or_default()).into_owned();
        let running = self.job.as_ref().is_some_and(|j| !j.is_finished());
        let in_scope = app.proxy.scope.lock().unwrap().names(&flow);
        let per_second = self.per_second.trim().parse().ok().filter(|n| (1..=FASTEST).contains(n));
        let address: String = flow.url().chars().take(400).collect();
        ui.add(egui::Label::new(mono(format!("{method} {address}"))).truncate());
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!running, |ui| {
                soft(ui, "Value");
                ui.add(field(&mut self.value, "", "").desired_width(80.0))
                    .on_hover_text("What each name is set to. Headers have values of their own.");
                soft(ui, "Requests a second");
                ui.add(field(&mut self.per_second, "", "").desired_width(44.0))
                    .on_hover_text(format!("One at a time, and at most {FASTEST} a second"));
            });
            if running {
                if button(ui, Look::Danger, icon::STOP, "Stop").clicked()
                    && let Some(job) = &self.job
                {
                    job.stop();
                }
            } else if super::widgets::enabled(ui, in_scope && per_second.is_some(), Look::Primary, icon::START, "Start")
                .clicked()
                && let Some(per_second) = per_second
            {
                let job = Arc::new(Job::new(target.clone(), request.clone(), &self.value, per_second));
                app.runtime.spawn(job.clone().run(app.proxy.clone()));
                self.job = Some(job);
            }
        });
        if per_second.is_none() {
            ui.label(RichText::new(format!("Requests a second: a number from 1 to {FASTEST}.")).color(c.bad));
        }
        if !in_scope {
            let text = format!(
                "{} is not in your scope. This sends many requests, so it only goes to addresses that a line of your \
                 scope names.",
                target.host
            );
            callout(ui, c.warn, icon::SCOPE, &text);
            if button(ui, Look::Plain, icon::SCOPE, "Add host to scope").clicked() {
                app.change_scope(|s| s.add(&scope_line(&flow)));
            }
        }
        let Some(job) = self.job.clone() else {
            soft(
                ui,
                format!(
                    "Sends this request about {} times. Each has one more common name in the query, the form or JSON \
                     body, a header or a cookie, and those that change the answer are listed. {ALLOWED}",
                    thousands(*count)
                ),
            );
            if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
                let text = format!(
                    "This is a {method} request. What it does, such as placing an order, it does each time, and the \
                     app may keep what was added. Use test data."
                );
                callout(ui, c.warn, icon::WARNING, &text);
            }
            return;
        };
        let (done, all) = job.progress();
        progress(ui, done as u64, all as u64, job.is_finished(), false);
        results(ui, app, &job);
    }
}

fn scope_line(flow: &Flow) -> String {
    if flow.host.contains(':') { format!("[{}]", flow.host) } else { flow.host.clone() }
}

fn results(ui: &mut Ui, app: &App, job: &Job) {
    let c = colors(ui);
    let found = job.found.lock().unwrap();
    if !found.problem.is_empty() {
        callout(ui, c.warn, icon::WARNING, &found.problem);
    }
    if let Some((status, length)) = found.usual {
        let compared = match found.care {
            Care::Most => "",
            Care::Words => " Words with digits in them change by themselves here, so they are not compared.",
            Care::Status => " The body is never the same twice, so only the status and redirects are compared.",
        };
        soft(ui, format!("Without anything added: status {status}, {} bytes.{compared}", thousands(length)));
    }
    if found.finds.is_empty() {
        if job.is_finished() && found.problem.is_empty() {
            soft(ui, "None of the names tried changed the answer.");
        }
        return;
    }
    let width = ui.available_width() - 8.0;
    let name = (width * 0.28).clamp(120.0, 260.0);
    let columns = [("Name", name), ("In", 70.0), ("Status", 62.0), ("Bytes", 82.0)];
    let last = width - columns.iter().map(|c| c.1).sum::<f32>() - 40.0;
    let columns = columns.into_iter().chain([("What changed", last)]);
    let places = |rect: Rect| {
        let mut x = rect.left();
        columns.clone().map(move |(name, size)| {
            let place = Rect::from_min_size(pos2(x, rect.top()), vec2(size, rect.height())).shrink2(vec2(6.0, 0.0));
            x += size;
            (place, name)
        })
    };
    let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::hover());
    ui.painter().hline(head.x_range(), head.bottom(), Stroke::new(1.0, c.line));
    for (place, name) in places(head) {
        cell(ui, place, name, FontId::proportional(12.5), c.soft);
    }
    ui.spacing_mut().item_spacing.y = 0.0;
    ScrollArea::vertical().auto_shrink(false).show_rows(ui, ROW, found.finds.len(), |ui, range| {
        for find in &found.finds[range] {
            let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
            let status = if find.status == 0 { "–".into() } else { find.status.to_string() };
            let texts = [
                (find.what.name.to_string(), c.text),
                (find.what.place.name().to_string(), c.soft),
                (status, c.soft),
                (thousands(find.length), c.soft),
                (find.change.clone(), c.accent),
            ];
            for ((place, _), (text, color)) in places(rect).zip(&texts) {
                cell(ui, place, text, FontId::monospace(12.5), *color);
            }
            response.on_hover_text(format!(
                "{}: {}",
                find.what.name,
                find.change.chars().take(400).collect::<String>()
            ));
            let place = Rect::from_min_size(pos2(rect.left() + width - 36.0, rect.top() + 1.0), vec2(32.0, 32.0));
            ui.scope_builder(
                UiBuilder::new().max_rect(place).id_salt((find.what.place.name(), find.what.name)),
                |ui| {
                    let tip = "Send to Repeater with this in it, to see the answer";
                    if button(ui, Look::Quiet, icon::RESEND, "").on_hover_text(tip).clicked() {
                        app.hand(Hand::Repeater(job.target.clone(), find.what.put_in(&job.request)));
                    }
                },
            );
        }
    });
}

#[cfg(test)]
impl Params {
    /// Results without sending anything, for the layout test.
    pub fn example(&mut self, problem: &str) {
        let (target, request, _) = self.request.clone().unwrap();
        let job = Job::new(target, request.clone(), "1", 10);
        {
            let mut found = job.found.lock().unwrap();
            (found.usual, found.care, found.problem) = (Some((200, 12_345)), Care::Words, problem.into());
            found.finds = discover::tries(&request, "1")
                .into_iter()
                .step_by(20)
                .map(|what| discover::Find {
                    what,
                    status: 200,
                    length: 1_234_567,
                    change: "Leads to https://example.com/a/rather/long/address/that/does/not/fit?in=the&cell=at-all"
                        .into(),
                })
                .collect();
        }
        self.job = Some(Arc::new(job));
    }
}
