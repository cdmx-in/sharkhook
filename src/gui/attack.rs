//! The Intruder tool: a request with marked positions, the payloads for them, and what came back for each.

use std::{
    io::{ErrorKind, Write},
    sync::Arc,
    time::Duration,
};

use eframe::egui::{
    self, Align2, FontId, Id, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui, pos2, text::CharIndex, vec2,
};

use super::{
    App, Hand,
    detail::{Share, editor, panes},
    message::Viewer,
    table::thousands,
    theme::{bold, colors, icon, tint},
    widgets::{Look, Tone, button, callout, cell, choice, enabled, field, heading, item, menu, select, soft, switch},
};
use crate::{
    codec,
    intruder::{self, ATTACKS, Attack, BUILTIN, Config, Job, MARK, Row, Rule, Set, Source},
    proxy::Target,
    send,
    store::private_file,
};

const KINDS: [&str; 9] = [
    "A list",
    "A file",
    "Numbers",
    "Dates",
    "Brute force",
    "Nothing, just repeat",
    "Swapped characters",
    "Letter case",
    "A built-in list",
];
const ROW: f32 = 26.0;
const BLANK: &str = "GET /?id=§1§ HTTP/1.1\nHost: example.com\nUser-Agent: SharkHook\nAccept: */*\n\n";

type Preview = (Source, Vec<Rule>, Result<(usize, String), String>);

/// What the window holds for one payload list.
struct Maker {
    kind: usize,
    list: String,
    path: String,
    /// From, to, step and width.
    numbers: [String; 4],
    /// From, to, step and format.
    dates: [String; 4],
    /// Letters, shortest and longest.
    brute: [String; 3],
    times: String,
    swaps: String,
    builtin: usize,
    rules: Vec<Rule>,
    /// How many there are and the first of them, for the list and rules they were made from.
    preview: Option<Preview>,
}

impl Default for Maker {
    fn default() -> Maker {
        let texts = |all: [&str; 4]| all.map(String::from);
        Maker {
            kind: 0,
            list: String::new(),
            path: String::new(),
            numbers: texts(["1", "100", "1", "0"]),
            dates: texts(["2026-01-01", "2026-01-31", "1", "YYYY-MM-DD"]),
            brute: ["abc123", "1", "3"].map(String::from),
            times: "100".into(),
            swaps: "a=4 e=3 i=1 o=0 s=5".into(),
            builtin: 0,
            rules: Vec::new(),
            preview: None,
        }
    }
}

impl Maker {
    fn source(&self) -> Result<Source, String> {
        let number = |text: &str, what: &str| {
            text.trim().parse::<i64>().map_err(|_| format!("\"{what}\" has to be a whole number"))
        };
        let count = |text: &str, what: &str| number(text, what).map(|n| n.max(0) as usize);
        Ok(match self.kind {
            0 => Source::List(self.list.clone()),
            1 => Source::File(self.path.clone()),
            2 => {
                let [from, to, step, width] = &self.numbers;
                let (from, to) = (number(from, "From")?, number(to, "To")?);
                Source::Numbers { from, to, step: number(step, "Step")?, width: count(width, "Digits")? }
            }
            3 => {
                let [from, to, step, format] = self.dates.clone();
                Source::Dates { from, to, step: number(&step, "Step")?, format }
            }
            4 => {
                let [letters, min, max] = &self.brute;
                Source::Brute { letters: letters.clone(), min: count(min, "Shortest")?, max: count(max, "Longest")? }
            }
            5 => Source::Repeat(count(&self.times, "Times")?),
            6 => Source::Substitute { words: self.list.clone(), swaps: self.swaps.clone() },
            7 => Source::Case(self.list.clone()),
            _ => Source::Builtin(self.builtin),
        })
    }

    fn set(&self) -> Result<Set, String> {
        Ok(Set { source: self.source()?, rules: self.rules.clone() })
    }

    /// How many payloads and the first few, made again only when something changed.
    fn preview(&mut self) -> Result<(usize, String), String> {
        let source = self.source()?;
        if let Some((from, rules, made)) = &self.preview
            && *from == source
            && *rules == self.rules
        {
            return made.clone();
        }
        let made = source.payloads().map(|all| {
            let first = all.iter().take(4).map(|p| {
                let sent = self.rules.iter().fold(p.clone(), |value, rule| rule.apply(value));
                sent.chars().take(24).collect::<String>()
            });
            (all.len(), first.collect::<Vec<_>>().join("   "))
        });
        self.preview = Some((source, self.rules.clone(), made.clone()));
        made
    }

    fn options(&mut self, ui: &mut Ui) {
        let width = ui.available_width() - 8.0;
        let line = |ui: &mut Ui, name: &str, text: &mut String, wide: f32| {
            ui.horizontal(|ui| {
                let c = colors(ui).soft;
                ui.add_sized([64.0, 28.0], egui::Label::new(RichText::new(name).color(c)));
                ui.add(field(text, "", "").desired_width(wide.min(width - 90.0)));
            });
        };
        let many = |ui: &mut Ui, text: &mut String, hint: &str| {
            ScrollArea::vertical().id_salt("words").max_height(170.0).show(ui, |ui| {
                let edit = TextEdit::multiline(text).hint_text(hint).desired_rows(6).desired_width(width);
                ui.add(edit.font(FontId::monospace(13.0)));
            });
        };
        match self.kind {
            0 | 7 => many(ui, &mut self.list, "One payload per line"),
            1 => {
                ui.add(field(&mut self.path, "", "Path of a file with one payload per line").desired_width(width));
            }
            2 => {
                for (name, text) in ["From", "To", "Step", "Digits"].iter().zip(&mut self.numbers) {
                    line(ui, name, text, 140.0);
                }
            }
            3 => {
                for (name, text) in ["From", "To", "Every", "Format"].iter().zip(&mut self.dates) {
                    line(ui, name, text, 140.0);
                }
                soft(ui, "\"Every\" counts days. The format takes YYYY, MM and DD.");
            }
            4 => {
                for (name, text) in ["Letters", "Shortest", "Longest"].iter().zip(&mut self.brute) {
                    line(ui, name, text, 220.0);
                }
            }
            5 => line(ui, "Times", &mut self.times, 140.0),
            6 => {
                many(ui, &mut self.list, "One word per line");
                line(ui, "Swaps", &mut self.swaps, 260.0);
            }
            _ => {
                select(ui, "", BUILTIN[self.builtin].1, width.min(300.0), |ui| {
                    for (i, list) in BUILTIN.iter().enumerate() {
                        if item(ui, self.builtin == i, "", list.1).clicked() {
                            self.builtin = i;
                        }
                    }
                });
            }
        }
    }

    fn rules(&mut self, ui: &mut Ui) {
        let mut remove = None;
        for (i, rule) in self.rules.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                soft(ui, format!("{}.", i + 1));
                let wide = (ui.available_width() - 150.0).clamp(60.0, 160.0);
                match rule {
                    Rule::Prefix(text) => {
                        ui.label("Put before");
                        ui.add(field(text, "", "text").desired_width(wide));
                    }
                    Rule::Suffix(text) => {
                        ui.label("Put after");
                        ui.add(field(text, "", "text").desired_width(wide));
                    }
                    Rule::Replace(from, to) => {
                        ui.add(field(from, "", "replace").desired_width(wide / 2.0));
                        ui.add(field(to, "", "with").desired_width(wide / 2.0));
                    }
                    Rule::Code(op) => {
                        ui.label(codec::OPS.iter().find(|o| o.0 == *op).map_or("", |o| o.2));
                    }
                }
                if button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Remove this step").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            self.rules.remove(i);
        }
        let add = button(ui, Look::Plain, icon::PLUS, "Add a processing step");
        menu(&add, 220.0, |ui| {
            let empty = String::new;
            for (name, rule) in [
                ("Put text before", Rule::Prefix(empty())),
                ("Put text after", Rule::Suffix(empty())),
                ("Replace text", Rule::Replace(empty(), empty())),
            ] {
                if item(ui, false, "", name).clicked() {
                    self.rules.push(rule);
                }
            }
            ui.separator();
            for (op, _, name) in codec::OPS {
                if item(ui, false, "", name).clicked() {
                    self.rules.push(Rule::Code(op));
                }
            }
        });
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Column {
    Number,
    Payload,
    Status,
    Length,
    Time,
    Found,
}

/// The attack as typed, and the run of it.
pub struct Intruder {
    address: String,
    template: String,
    /// The captured request it came from: its line ends are kept.
    original: Vec<u8>,
    attack: Attack,
    sets: Vec<Maker>,
    set: usize,
    keep_encoding: bool,
    keep_length: bool,
    threads: String,
    delay: String,
    limit: String,
    matches: String,
    after: String,
    until: String,
    error: String,
    job: Option<Arc<Job>>,
    /// Whether the results are shown rather than the setup.
    results: bool,
    /// Places in the job's rows, in the order shown, and what they were made for.
    order: Vec<usize>,
    built: Option<(usize, bool, bool)>,
    sort: Column,
    up: bool,
    only_matched: bool,
    chosen: Option<u64>,
    request: Viewer,
    response: Viewer,
    across: Share,
    down: Share,
    beside: Share,
    exports: usize,
    /// A request from the results to hand to Repeater.
    to_repeater: Option<Vec<u8>>,
}

impl Default for Intruder {
    fn default() -> Intruder {
        Intruder {
            address: "https://example.com".into(),
            template: BLANK.into(),
            original: Vec::new(),
            attack: Attack::Sniper,
            sets: vec![Maker::default()],
            set: 0,
            keep_encoding: false,
            keep_length: false,
            threads: "5".into(),
            delay: "0".into(),
            limit: thousands(intruder::MAX_REQUESTS as usize).replace(',', ""),
            matches: String::new(),
            after: String::new(),
            until: String::new(),
            error: String::new(),
            job: None,
            results: false,
            order: Vec::new(),
            built: None,
            sort: Column::Number,
            up: true,
            only_matched: false,
            chosen: None,
            request: Viewer::default(),
            response: Viewer::default(),
            across: Share(0.42),
            down: Share(0.45),
            beside: Share::default(),
            exports: 0,
            to_repeater: None,
        }
    }
}

/// Puts a `§` on each side of the characters from `from` to `to`.
fn mark(text: &mut String, from: usize, to: usize) {
    let byte = |n| text.char_indices().nth(n).map_or(text.len(), |c| c.0);
    let (from, to) = (byte(from), byte(to));
    text.insert(to, MARK);
    text.insert(from, MARK);
}

impl Intruder {
    /// Takes this request, with its values marked. Not one that is no text: marking would change its bytes.
    pub fn add(&mut self, target: &Target, request: Vec<u8>) -> bool {
        let Some(text) = send::editable(&request) else { return false };
        self.address = send::address(target);
        self.template = intruder::auto_mark(&text);
        self.original = request;
        self.error.clear();
        self.results = false;
        true
    }

    fn config(&self) -> Result<Config, String> {
        let target = send::target(&self.address).map_err(|e| format!("Where should it go? {e}"))?;
        let number = |text: &str, what: &str| {
            text.trim().parse::<u64>().map_err(|_| format!("\"{what}\" has to be a whole number"))
        };
        let mut config = Config::new(target, self.template.clone());
        config.original = self.original.clone();
        config.attack = self.attack;
        let lists = self.attack.lists(intruder::positions(&self.template)?);
        config.sets = Vec::new();
        for (i, maker) in self.sets.iter().take(lists).enumerate() {
            let set = maker.set().map_err(|e| if lists > 1 { format!("List {}: {e}", i + 1) } else { e })?;
            config.sets.push(set);
        }
        (config.encode, config.fix_length) = (!self.keep_encoding, !self.keep_length);
        config.threads = number(&self.threads, "At once")?.clamp(1, 50) as usize;
        config.delay = Duration::from_millis(number(&self.delay, "Pause")?.min(600_000));
        config.limit = number(&self.limit, "At most")?;
        config.matches = self.matches.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect();
        (config.extract_after, config.extract_until) = (self.after.clone(), self.until.clone());
        Ok(config)
    }

    fn running(&self) -> bool {
        self.job.as_ref().is_some_and(|j| !j.is_finished())
    }

    /// Whether a line of the scope names where this would go. An address that does not parse yet is let through,
    /// so the real error shows once "Start attack" is clicked.
    fn in_scope(&self, app: &App) -> bool {
        send::target(&self.address)
            .ok()
            .is_none_or(|t| app.proxy.scope.lock().unwrap().names(&send::flow_of(&t, self.template.as_bytes())))
    }

    fn start(&mut self, app: &App) {
        if !self.in_scope(app) {
            self.error = "That address is not in your scope.".into();
            return;
        }
        match self.config().and_then(Job::new) {
            Ok(job) => {
                app.runtime.spawn(job.clone().run(app.proxy.clone()));
                (self.job, self.results, self.chosen, self.built) = (Some(job), true, None, None);
                self.error.clear();
            }
            Err(e) => self.error = format!("{e}."),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, app: &App) {
        if self.results && self.job.is_some() {
            self.show_results(ui, app);
        } else {
            self.setup(ui, app);
        }
    }

    fn setup(&mut self, ui: &mut Ui, app: &App) {
        let c = colors(ui);
        let room = ui.available_width();
        let in_scope = self.in_scope(app);
        ui.horizontal_wrapped(|ui| {
            let address = field(&mut self.address, icon::HTTP, "https://host:port");
            ui.add(address.desired_width((room * 0.34).clamp(230.0, 380.0)));
            let name = ATTACKS.iter().find(|a| a.0 == self.attack).map_or("", |a| a.2);
            select(ui, "", name, 150.0, |ui| {
                for (attack, _, name, _) in ATTACKS {
                    if item(ui, self.attack == attack, "", name).clicked() {
                        self.attack = attack;
                    }
                }
            });
            if self.running() {
                if button(ui, Look::Danger, icon::STOP, "Stop the attack").clicked()
                    && let Some(job) = &self.job
                {
                    job.stop();
                }
            } else if enabled(ui, in_scope, Look::Primary, icon::START, "Start attack").clicked() {
                self.start(app);
            }
            if self.job.is_some() && button(ui, Look::Plain, icon::TREE, "Results").clicked() {
                self.results = true;
            }
        });
        if let Some(about) = ATTACKS.iter().find(|a| a.0 == self.attack) {
            soft(ui, about.3);
        }
        if !in_scope && let Ok(target) = send::target(&self.address) {
            let text = format!(
                "{} is not in your scope. This can send many requests, so it only goes to addresses that a line of \
                 your scope names.",
                target.host
            );
            callout(ui, c.warn, icon::SCOPE, &text);
            let line = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() };
            if button(ui, Look::Plain, icon::SCOPE, "Add host to scope").clicked() {
                app.change_scope(|s| s.add(&line));
            }
        }
        if !self.error.is_empty() {
            callout(ui, c.bad, icon::WARNING, &self.error);
        }
        let across = ui.available_width() >= 640.0;
        let mut share = Share(self.across.0);
        panes(ui, &mut share, across, |ui, first| {
            if first {
                self.positions(ui);
            } else {
                ScrollArea::vertical().id_salt("payloads").auto_shrink(false).show(ui, |ui| self.payloads(ui));
            }
        });
        self.across = share;
    }

    fn positions(&mut self, ui: &mut Ui) {
        let c = colors(ui);
        let id = Id::new(("editor", "intruder"));
        ui.horizontal_wrapped(|ui| {
            heading(ui, c.mark, "Positions");
            if button(ui, Look::Plain, icon::PLUS, "Add §")
                .on_hover_text("Puts § around the selected text: payloads go there")
                .clicked()
            {
                let selected = TextEdit::load_state(ui.ctx(), id).and_then(|s| s.cursor.char_range());
                let (from, to) = selected.map_or_else(
                    || (self.template.chars().count(), self.template.chars().count()),
                    |r| {
                        let range = r.as_sorted_char_range();
                        let CharIndex(from) = range.start;
                        let CharIndex(to) = range.end;
                        (from, to)
                    },
                );
                mark(&mut self.template, from, to);
            }
            if button(ui, Look::Quiet, "", "Clear §").on_hover_text("Removes every mark").clicked() {
                self.template = self.template.replace(MARK, "");
            }
            if button(ui, Look::Quiet, "", "Auto §")
                .on_hover_text("Marks every value in the address, cookies and form or JSON body")
                .clicked()
            {
                self.template = intruder::auto_mark(&self.template);
            }
            match intruder::positions(&self.template) {
                Ok(1) => soft(ui, "1 position"),
                Ok(n) => soft(ui, format!("{n} positions")),
                Err(_) => ui.label(RichText::new("A § has no partner").color(c.bad)),
            };
        });
        editor(ui, "intruder", &mut self.template);
    }

    fn payloads(&mut self, ui: &mut Ui) {
        let c = colors(ui);
        let count = intruder::positions(&self.template).unwrap_or(1);
        let lists = self.attack.lists(count);
        self.sets.resize_with(self.sets.len().max(lists), Maker::default);
        self.set = self.set.min(lists - 1);
        ui.horizontal_wrapped(|ui| {
            heading(ui, c.warn, "Payloads");
            if lists > 1 {
                for i in 0..lists {
                    if choice(ui, self.set == i, "", &format!("Position {}", i + 1)).clicked() {
                        self.set = i;
                    }
                }
            }
        });
        let width = (ui.available_width() - 8.0).min(300.0);
        let maker = &mut self.sets[self.set];
        ui.push_id(self.set, |ui| {
            select(ui, "", KINDS[maker.kind], width, |ui| {
                for (i, name) in KINDS.iter().enumerate() {
                    if item(ui, maker.kind == i, "", name).clicked() {
                        maker.kind = i;
                    }
                }
            });
            maker.options(ui);
            ui.add_space(4.0);
            maker.rules(ui);
            match maker.preview() {
                Ok((n, first)) => {
                    let text = format!("{} payload{}", thousands(n), if n == 1 { "" } else { "s" });
                    ui.label(RichText::new(text).color(c.good));
                    ui.add(egui::Label::new(RichText::new(first).monospace().color(c.soft)).truncate());
                }
                Err(e) => {
                    ui.label(RichText::new(e).color(c.warn));
                }
            }
        });
        ui.separator();
        heading_line(ui, "Sending");
        if self.attack == Attack::Timing {
            soft(ui, "Every request opens its own connection ahead of time; all of them are released together.");
        }
        for (name, text, tip) in [
            ("At once", &mut self.threads, "Requests at the same time, up to 50"),
            ("Pause ms", &mut self.delay, "How long each waits between two requests"),
            ("At most", &mut self.limit, "Requests in all"),
        ] {
            if self.attack == Attack::Timing && name != "At most" {
                continue;
            }
            ui.horizontal(|ui| {
                let label = egui::Label::new(RichText::new(name).color(c.soft));
                ui.add_sized([72.0, 28.0], label).on_hover_text(tip);
                ui.add(field(text, "", "").desired_width(90.0));
            });
        }
        ui.horizontal_wrapped(|ui| {
            let mut encode = !self.keep_encoding;
            switch(ui, &mut encode, c.accent, "URL-encode payloads")
                .on_hover_text("Only in the address and in form bodies, and only what would break them");
            self.keep_encoding = !encode;
            let mut fix = !self.keep_length;
            switch(ui, &mut fix, c.accent, "Content-Length");
            self.keep_length = !fix;
        });
        heading_line(ui, "Mark answers containing");
        let wide = ui.available_width() - 8.0;
        ui.add(
            TextEdit::multiline(&mut self.matches).hint_text("One text per line").desired_rows(2).desired_width(wide),
        );
        heading_line(ui, "Extract from answers");
        ui.horizontal_wrapped(|ui| {
            let each = ((ui.available_width() - 16.0) / 2.0).clamp(90.0, 180.0);
            ui.add(field(&mut self.after, "", "after this text").desired_width(each));
            ui.add(field(&mut self.until, "", "up to this").desired_width(each));
        });
        ui.add_space(4.0);
        soft(ui, "Only test systems you own or are allowed to test.");
    }

    fn show_results(&mut self, ui: &mut Ui, app: &App) {
        let Some(job) = self.job.clone() else { return };
        let c = colors(ui);
        let done = job.rows.lock().unwrap().len() as u64;
        let mut export = false;
        ui.horizontal_wrapped(|ui| {
            if button(ui, Look::Plain, icon::BACK, "Setup").clicked() {
                self.results = false;
            }
            if !job.is_finished() {
                let paused = job.is_paused();
                let (mark, text) = if paused { (icon::START, "Resume") } else { (icon::HOLD, "Pause") };
                if button(ui, Look::Plain, mark, text).clicked() {
                    job.pause(!paused);
                }
                if button(ui, Look::Danger, icon::STOP, "Stop").clicked() {
                    job.stop();
                    job.pause(false);
                }
            } else if button(ui, Look::Primary, icon::START, "Run again").clicked() {
                self.start(app);
            }
            export = enabled(ui, done > 0, Look::Plain, icon::EXPORT, "Save CSV").clicked();
            if !job.config.matches.is_empty() {
                switch(ui, &mut self.only_matched, c.good, "Matched only");
            }
        });
        progress(ui, done, job.total, job.is_finished(), job.is_paused());
        if export {
            self.export(app, &job);
        }
        let rows = job.rows.lock().unwrap();
        let key = (rows.len(), self.only_matched, self.up);
        if self.built != Some(key) {
            self.built = Some(key);
            self.order = (0..rows.len()).filter(|&i| !self.only_matched || rows[i].matched || rows[i].n == 0).collect();
            let sort = self.sort;
            self.order.sort_by(|&a, &b| {
                let (a, b) = (&rows[a], &rows[b]);
                let by = match sort {
                    Column::Number => a.n.cmp(&b.n),
                    Column::Payload => a.payloads.cmp(&b.payloads),
                    Column::Status => a.status.cmp(&b.status),
                    Column::Length => a.length.cmp(&b.length),
                    Column::Time => a.millis.cmp(&b.millis),
                    Column::Found => (a.matched, &a.extracted, &a.error).cmp(&(b.matched, &b.extracted, &b.error)),
                };
                by.then(a.n.cmp(&b.n))
            });
            if !self.up {
                self.order.reverse();
            }
        }
        let chosen = self.chosen.and_then(|n| rows.iter().find(|r| r.n == n)).cloned();
        drop(rows);
        let mut down = Share(self.down.0);
        let detail = chosen.is_some();
        if detail {
            panes(ui, &mut down, false, |ui, top| {
                if top {
                    self.rows(ui, &job);
                } else if let Some(row) = &chosen {
                    self.exchange(ui, row);
                }
            });
        } else {
            self.rows(ui, &job);
        }
        self.down = down;
        if let Some(request) = self.to_repeater.take() {
            app.hand(Hand::Repeater(job.config.target.clone(), request));
        }
    }

    fn exchange(&mut self, ui: &mut Ui, row: &Row) {
        let c = colors(ui);
        let across = ui.available_width() >= 640.0;
        let (request, response) = (&mut self.request, &mut self.response);
        if row.request.is_empty() {
            soft(ui, "The request and answer were not kept: the attack had already filled 256 MiB.");
            return;
        }
        panes(ui, &mut self.beside, across, |ui, first| {
            if first {
                request.show(ui, "Request", c.info, &row.request, None);
            } else {
                response.show(ui, "Response", c.good, &row.response, None);
            }
        });
    }

    fn rows(&mut self, ui: &mut Ui, job: &Job) {
        let c = colors(ui);
        let width = ui.available_width() - 8.0;
        let narrow = width < 640.0;
        let fixed = [(Column::Number, 84.0), (Column::Status, 66.0), (Column::Length, 82.0), (Column::Time, 74.0)];
        let shown: Vec<_> = fixed.into_iter().filter(|f| !narrow || f.0 != Column::Time).collect();
        let rest = (width - shown.iter().map(|f| f.1).sum::<f32>()).max(160.0);
        let columns: Vec<(Column, f32, &str)> = [
            (Column::Number, "Request"),
            (Column::Payload, "Payload"),
            (Column::Status, "Status"),
            (Column::Length, "Length"),
            (Column::Time, "Time"),
            (Column::Found, "Found"),
        ]
        .into_iter()
        .filter_map(|(column, name)| {
            let size = match column {
                Column::Payload => rest * 0.55,
                Column::Found => rest * 0.45,
                _ => shown.iter().find(|f| f.0 == column)?.1,
            };
            Some((column, size, name))
        })
        .collect();

        let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
        ui.painter().hline(head.x_range(), head.bottom(), Stroke::new(1.0, c.line));
        let mut x = head.left();
        for &(column, size, name) in &columns {
            let place = Rect::from_min_size(pos2(x, head.top()), vec2(size, ROW));
            x += size;
            let response = ui.interact(place, ui.id().with(("column", name)), Sense::click());
            let on = self.sort == column;
            let font = FontId::new(12.5, if on { bold() } else { egui::FontFamily::Proportional });
            let color = if on || response.hovered() { c.text } else { c.soft };
            let at = place.left_center() + vec2(6.0, 0.0);
            let end = ui.painter().text(at, Align2::LEFT_CENTER, name, font, color);
            if on {
                let caret = if self.up { icon::UP } else { icon::DOWN };
                let at = pos2(end.right() + 4.0, at.y);
                ui.painter().text(at, Align2::LEFT_CENTER, caret, FontId::proportional(10.0), c.accent);
            }
            if response.clicked() {
                (self.sort, self.up, self.built) = (column, !on || !self.up, None);
            }
        }

        let rows = job.rows.lock().unwrap();
        let usual = rows.iter().find(|r| r.n == 0).map(|r| (r.status, r.length));
        ui.spacing_mut().item_spacing.y = 0.0;
        let area = ScrollArea::vertical().id_salt("results").auto_shrink(false);
        area.show_rows(ui, ROW, self.order.len(), |ui, range| {
            for row in self.order[range].iter().filter_map(|&i| rows.get(i)) {
                let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
                let on = self.chosen == Some(row.n);
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::Row, true, on, row.payloads.join(" "))
                });
                let hover = ui.ctx().animate_bool(Id::new(("result", row.n)), response.hovered());
                let fill = if on { tint(c.warn, 0.18) } else { tint(c.text, hover * 0.05) };
                ui.painter().rect_filled(rect, 4, fill);
                if row.matched {
                    let mark = Rect::from_min_size(rect.min, vec2(3.0, ROW));
                    ui.painter().rect_filled(mark, 1, c.good);
                }
                let mut x = rect.left();
                for &(column, size, _) in &columns {
                    let place = Rect::from_min_size(pos2(x, rect.top()), vec2(size, ROW)).shrink2(vec2(6.0, 0.0));
                    x += size;
                    // What differs from the request without payloads stands out.
                    let (text, color) = match column {
                        Column::Number if row.n == 0 => ("as is".to_string(), c.soft),
                        Column::Number => (row.n.to_string(), c.soft),
                        Column::Payload => (row.payloads.join(" | "), c.text),
                        Column::Status => {
                            let differs = usual.is_some_and(|u| u.0 != row.status);
                            let text = if row.status == 0 { "–".into() } else { row.status.to_string() };
                            (text, if differs { c.warn } else { c.good })
                        }
                        Column::Length => {
                            let differs = usual.is_some_and(|u| u.1 != row.length);
                            (thousands(row.length), if differs { c.accent } else { c.soft })
                        }
                        Column::Time => (format!("{} ms", row.millis), c.soft),
                        Column::Found if !row.error.is_empty() => (row.error.clone(), c.bad),
                        Column::Found if row.matched && row.extracted.is_empty() => ("matched".into(), c.good),
                        Column::Found => (row.extracted.clone(), c.mark),
                    };
                    cell(ui, place, &text, FontId::monospace(12.5), color);
                }
                if response.clicked() {
                    self.chosen = Some(row.n);
                }
                response.context_menu(|ui| {
                    ui.set_width(200.0);
                    ui.spacing_mut().item_spacing.y = 1.0;
                    if !row.request.is_empty() && item(ui, false, icon::RESEND, "Send to Repeater").clicked() {
                        self.to_repeater = Some(job.typed(row.n));
                        ui.close();
                    }
                    if item(ui, false, icon::COPY, "Copy payload").clicked() {
                        ui.ctx().copy_text(row.payloads.join(" | "));
                        ui.close();
                    }
                });
            }
        });
    }

    fn export(&mut self, app: &App, job: &Job) {
        let mut rows = job.rows.lock().unwrap().clone();
        rows.sort_by_key(|r| r.n);
        // Never over a file from an earlier run.
        let (path, file) = loop {
            self.exports += 1;
            let path = app.proxy.store.dir.join(format!("intruder-{}.csv", self.exports));
            match private_file().write(true).create_new(true).open(&path) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                file => break (path, file),
            }
        };
        match file.and_then(|mut f| f.write_all(intruder::csv(&rows).as_bytes())) {
            Ok(()) => {
                app.notices.saved("intruder", format!("Saved {} results as CSV.", thousands(rows.len())), path);
            }
            Err(e) => app.notices.say("intruder", Tone::Bad, format!("The results could not be saved: {e}")),
        }
    }
}

fn heading_line(ui: &mut Ui, text: &str) {
    ui.add_space(4.0);
    ui.label(super::theme::strong(text).size(13.0));
}

/// How far an attack, a search or a check is.
pub fn progress(ui: &mut Ui, done: u64, total: u64, finished: bool, paused: bool) {
    let c = colors(ui);
    let share = ui.ctx().animate_value_with_time(Id::new("progress"), done as f32 / total.max(1) as f32, 0.2);
    let state = match (finished, paused) {
        (true, _) if done < total => "Stopped",
        (true, _) => "Done",
        (_, true) => "Paused",
        _ => "Running",
    };
    ui.horizontal(|ui| {
        let words = format!("{state}: {} of {}", thousands(done as usize), thousands(total as usize));
        ui.label(RichText::new(words).color(c.soft));
        let (bar, _) = ui.allocate_exact_size(vec2((ui.available_width() - 4.0).max(20.0), 6.0), Sense::hover());
        ui.painter().rect_filled(bar, 3, c.sunken);
        let color = if finished { c.good } else { c.warn };
        ui.painter().rect_filled(bar.with_max_x(bar.left() + bar.width() * share), 3, color);
    });
}

#[cfg(test)]
impl Intruder {
    /// Results without sending anything, for the layout test.
    pub fn example(&mut self) {
        self.sets[0].list = "1\n2".into();
        let job = self.config().and_then(Job::new).unwrap();
        let payload = "a payload that is rather long ".repeat(4);
        for n in 0..40_u64 {
            job.rows.lock().unwrap().push(Row {
                n,
                payloads: vec![payload.clone()],
                status: if n % 7 == 0 { 500 } else { 200 },
                length: 1234 + n as usize,
                millis: 12,
                matched: n % 5 == 0,
                request: Arc::new(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
                response: Arc::new(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec()),
                ..Row::default()
            });
        }
        (self.job, self.results, self.chosen) = (Some(job), true, Some(3));
    }

    /// The Timing mode's setup screen, for the layout test.
    pub fn example_timing(&mut self) {
        self.attack = Attack::Timing;
        self.sets[0].kind = 5;
        self.sets[0].times = "10".into();
        self.results = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_go_around_the_selected_characters() {
        let mut text = "é=1&b".to_string();
        mark(&mut text, 2, 3);
        assert_eq!(text, "é=§1§&b");
        mark(&mut text, 99, 99);
        assert_eq!(text, "é=§1§&b§§");
    }

    #[test]
    fn what_is_typed_becomes_the_attack() {
        let mut intruder = Intruder::default();
        assert!(intruder.config().and_then(Job::new).is_err(), "an empty list");
        intruder.sets[0].kind = 2;
        let job = intruder.config().and_then(Job::new).unwrap();
        assert_eq!(job.total, 101);
        intruder.sets[0].numbers[0] = "x".into();
        assert!(intruder.config().is_err_and(|e| e.contains("From")));
    }
}
