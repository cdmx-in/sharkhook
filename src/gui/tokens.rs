//! Tokens: reads a JSON Web Token's header and claims, and checks it offline for two common misconfigurations.
//! Trying a modified token against the server it came from is a separate, explicit step: nothing is sent until
//! the user reads the exact request and clicks Send.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Instant,
};

use eframe::egui::{FontId, ScrollArea, TextEdit, Ui};
use tokio::task::AbortHandle;

use super::{
    App,
    message::outcome,
    theme::{colors, icon},
    widgets::{Look, button, callout, enabled, heading, soft, spinner},
};
use crate::{
    proxy::Target,
    send::{self, Answer},
    tokens as jwt,
};

/// A modified token, built and shown, that only goes out once the user says so.
struct Pending {
    label: String,
    target: Target,
    request: Vec<u8>,
}

struct Sending {
    label: String,
    target: Target,
    since: Instant,
    task: AbortHandle,
    slot: Arc<Mutex<Option<io::Result<Answer>>>>,
}

#[derive(Default)]
pub struct Tokens {
    /// The server and exact request a token was taken from, to test a modified one against.
    origin: Option<(Target, Vec<u8>)>,
    /// The token as it was found in `origin`: only while the text below still reads the same can a modified token
    /// replace exactly this and nothing else.
    found: Option<String>,
    text: String,
    pending: Option<Pending>,
    sending: Option<Sending>,
    result: Option<(String, io::Result<Answer>)>,
}

impl Tokens {
    /// A request handed over from a flow: its token, if there is one to find, is loaded for reading.
    pub fn add(&mut self, target: Target, request: Vec<u8>) {
        let text = send::editable(&request).unwrap_or_default();
        self.found = jwt::find(&text);
        if let Some(found) = &self.found {
            self.text = found.clone();
        }
        self.origin = Some((target, request));
        self.pending = None;
        self.result = None;
    }

    fn receive(&mut self) {
        let Some(sending) = &self.sending else { return };
        let Some(done) = sending.slot.lock().unwrap().take() else { return };
        let sending = self.sending.take().unwrap();
        self.result = Some((sending.label, done));
    }

    /// Builds the modified token into the exact request it would go out as, and holds it for the user to look at.
    fn propose(&mut self, new_token: &str, label: &str) {
        let Some((target, request)) = &self.origin else { return };
        let Some(old) = &self.found else { return };
        let Some(text) = send::editable(request) else { return };
        // Only when nothing has changed since the token was read from here.
        if self.text != *old || jwt::find(&text).as_deref() != Some(old.as_str()) {
            return;
        }
        let edited = text.replacen(old.as_str(), new_token, 1);
        let request = send::wire_bytes(&edited, request, true);
        self.pending = Some(Pending { label: label.to_string(), target: target.clone(), request });
        self.result = None;
    }

    fn send(&mut self, app: &App) {
        let Some(pending) = self.pending.take() else { return };
        let slot: Arc<Mutex<Option<io::Result<Answer>>>> = Arc::default();
        let (proxy, out, target, request) = (app.proxy.clone(), slot.clone(), pending.target.clone(), pending.request);
        let task = app.runtime.spawn(async move {
            let answer = proxy.send(&target, &request, &mut None, send::WAIT).await;
            *out.lock().unwrap() = Some(answer);
            crate::store::changed();
        });
        self.sending = Some(Sending {
            label: pending.label,
            target: pending.target,
            since: Instant::now(),
            task: task.abort_handle(),
            slot,
        });
    }

    pub fn show(&mut self, ui: &mut Ui, app: &App) {
        self.receive();
        let c = colors(ui);
        ScrollArea::vertical().id_salt("tokens").auto_shrink(false).show(ui, |ui| {
            ui.horizontal(|ui| {
                heading(ui, c.bad, "Token");
                if !self.text.is_empty() && button(ui, Look::Quiet, icon::CLOSE, "Clear").clicked() {
                    self.text.clear();
                    self.pending = None;
                    self.result = None;
                }
            });
            let edit = TextEdit::multiline(&mut self.text)
                .hint_text("Paste a token, or right-click a request and choose \"Send to Tokens\"")
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .font(FontId::monospace(13.0));
            ui.add(edit);

            let Some(token) = jwt::parse(&self.text) else {
                if !self.text.trim().is_empty() {
                    let why = "This is not a token: it needs three dot-separated parts, with a header and claims \
                               that are both JSON.";
                    ui.colored_label(c.bad, why);
                }
                return;
            };

            for (title, color, value) in [("Header", c.info, &token.header), ("Claims", c.good, &token.claims)] {
                heading(ui, color, title);
                let text = serde_json::to_string_pretty(value).unwrap_or_default();
                ScrollArea::vertical().id_salt(("tokens", title)).max_height(140.0).show(ui, |ui| {
                    let mut shown = text.as_str();
                    ui.add(TextEdit::multiline(&mut shown).font(FontId::monospace(12.5)).desired_width(f32::INFINITY));
                });
            }

            heading(ui, c.warn, "Offline, with nothing sent");
            if token.alg_is_none() {
                callout(
                    ui,
                    c.bad,
                    icon::WARNING,
                    "Its header claims algorithm \"none\": a server that still accepts this is not checking the \
                     signature at all.",
                );
            } else {
                soft(ui, format!("Algorithm: {}", token.alg().unwrap_or("(not given)")));
            }
            let guess = token.guess_secret();
            match guess {
                Some(secret) => callout(
                    ui,
                    c.bad,
                    icon::WARNING,
                    &format!(
                        "Its signature can be reproduced with the common placeholder secret \"{secret}\". That is \
                         not proof the server uses it: see below to ask the server."
                    ),
                ),
                None if token.alg().is_some_and(|a| a.to_ascii_uppercase().starts_with("HS")) => {
                    soft(ui, "None of a few dozen common placeholder secrets reproduce its signature.");
                }
                None => {
                    soft(ui, "Not an HMAC algorithm: there is no secret to try offline.");
                }
            }

            let usable = self.found.as_deref() == Some(self.text.as_str());
            if usable && (token.alg_is_none() || guess.is_some()) {
                ui.separator();
                heading(ui, c.bad, "Check whether the server accepts this");
                soft(ui, "Nothing is sent until you look at the request below and click Send.");
                ui.horizontal_wrapped(|ui| {
                    if token.alg_is_none() && button(ui, Look::Danger, icon::SEND, "Try alg: none").clicked() {
                        self.propose(&token.as_alg_none(), "A token whose header says alg: none, with no signature.");
                    }
                    if let Some(secret) = guess {
                        let title = format!("Try the secret \"{secret}\"");
                        if button(ui, Look::Danger, icon::SEND, &title).clicked() {
                            self.propose(&token.as_resigned(secret), &format!("A token re-signed with \"{secret}\"."));
                        }
                    }
                });
            }

            let (mut do_send, mut do_cancel) = (false, false);
            if let Some(pending) = &self.pending {
                ui.separator();
                heading(ui, c.warn, "About to send");
                soft(ui, pending.label.as_str());
                soft(ui, format!("To {}", send::address(&pending.target)));
                let flow = send::flow_of(&pending.target, &pending.request);
                let in_scope = app.proxy.scope.lock().unwrap().allows(&flow);
                if let Some(text) = send::editable(&pending.request) {
                    ScrollArea::vertical().id_salt("tokens pending").max_height(220.0).show(ui, |ui| {
                        let mut shown = text.as_str();
                        ui.add(
                            TextEdit::multiline(&mut shown).font(FontId::monospace(12.5)).desired_width(f32::INFINITY),
                        );
                    });
                } else {
                    soft(ui, format!("{} bytes, too large or not text to show here.", pending.request.len()));
                }
                if !in_scope {
                    callout(
                        ui,
                        c.bad,
                        icon::WARNING,
                        &format!("{} is not in your scope. Add it there before sending.", pending.target.host),
                    );
                }
                ui.horizontal(|ui| {
                    do_send = enabled(ui, in_scope, Look::Danger, icon::SEND, "Send").clicked();
                    do_cancel = button(ui, Look::Quiet, icon::CLOSE, "Cancel").clicked();
                });
            }
            if do_send {
                self.send(app);
            } else if do_cancel {
                self.pending = None;
            }

            let mut stop = false;
            if let Some(sending) = &self.sending {
                ui.horizontal(|ui| {
                    spinner(ui, 16.0);
                    soft(
                        ui,
                        format!(
                            "Waiting for {}, {} s",
                            send::address(&sending.target),
                            sending.since.elapsed().as_secs()
                        ),
                    );
                    stop = button(ui, Look::Quiet, icon::STOP, "Cancel").clicked();
                });
            }
            if stop && let Some(sending) = self.sending.take() {
                sending.task.abort();
            }
            if self.sending.is_none()
                && let Some((label, answer)) = &self.result
            {
                ui.separator();
                heading(ui, c.warn, "The server's answer");
                soft(ui, label.as_str());
                match answer {
                    Ok(answer) => outcome(ui, answer.status, answer.millis, answer.bytes.len()),
                    Err(e) => {
                        ui.colored_label(c.bad, format!("It could not be sent: {e}."));
                    }
                };
            }
        });
    }
}

#[cfg(test)]
impl Tokens {
    /// A handed-over flow with a weak token, and a pending send, for the layout test.
    pub fn example(&mut self) {
        let target = send::target("https://api.example.com").unwrap();
        let good = made_token("HS256", r#"{"sub":"7","role":"user"}"#, "changeme");
        let request = format!(
            "GET /me HTTP/1.1\r\nHost: a-long-server-name.internal.example.com\r\nAuthorization: Bearer {good}\r\n\r\n"
        );
        self.add(target, request.into_bytes());
        let token = jwt::parse(&good).unwrap();
        self.propose(&token.as_alg_none(), "A token whose header says alg: none, with no signature.");
    }
}

#[cfg(test)]
fn made_token(alg: &str, claims: &str, secret: &str) -> String {
    use ring::hmac;
    let header = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
    let base64url = |data: &[u8]| crate::codec::base64(data).trim_end_matches('=').replace('+', "-").replace('/', "_");
    let input = format!("{}.{}", base64url(header.as_bytes()), base64url(claims.as_bytes()));
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let signature = hmac::sign(&key, input.as_bytes());
    format!("{input}.{}", base64url(signature.as_ref()))
}
