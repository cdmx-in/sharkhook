//! Which paths a server has: those in the recorded traffic, put together by their shape, and a short list of common
//! ones that are asked for when the user says so.

use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{BuildHasher, Hasher, RandomState},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::Notify;

use crate::{
    decode,
    proxy::{Proxy, Target},
    scope::Scope,
    send::{self, Answer},
    store::{Flow, changed},
    wire::Head,
};

/// Asked for with GET. Only what is there to be read: nothing that logs out, changes or starts something.
pub const PATHS: [&str; 40] = [
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/manifest.json",
    "/site.webmanifest",
    "/humans.txt",
    "/security.txt",
    "/.well-known/security.txt",
    "/.well-known/change-password",
    "/.well-known/openid-configuration",
    "/health",
    "/healthz",
    "/health/live",
    "/health/ready",
    "/livez",
    "/readyz",
    "/ready",
    "/ping",
    "/status",
    "/version",
    "/version.txt",
    "/info",
    "/metrics",
    "/api",
    "/api/v1",
    "/api/health",
    "/api/status",
    "/api/version",
    "/api/docs",
    "/api-docs",
    "/v3/api-docs",
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger-ui.html",
    "/docs",
    "/graphql",
    "/actuator/health",
    "/login",
    "/admin",
];
/// Before each request. They go one at a time.
const PAUSE: Duration = Duration::from_millis(200);
/// How long one request may take.
const WAIT: Duration = Duration::from_secs(10);

/// What was recorded for one path.
#[derive(Default, Debug, PartialEq)]
pub struct Seen {
    pub methods: BTreeSet<String>,
    pub statuses: BTreeSet<u16>,
    pub count: usize,
}

/// By the server's address, then by path.
pub type Servers = BTreeMap<String, BTreeMap<String, Seen>>;

pub fn address(target: &Target) -> String {
    format!("{}://{}", if target.tls { "https" } else { "http" }, send::host_header(target))
}

/// The path without its query, and with `{id}` for each part that is a number or a UUID.
fn shape(path: &str) -> String {
    let is_id = |part: &str| {
        let number = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        let dash = |i| matches!(i, 8 | 13 | 18 | 23);
        let fits = |(i, b): (usize, u8)| if dash(i) { b == b'-' } else { b.is_ascii_hexdigit() };
        number || part.len() == 36 && part.bytes().enumerate().all(fits)
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.split('/').map(|part| if is_id(part) { "{id}" } else { part }).collect::<Vec<_>>().join("/")
}

/// The paths in these flows, or in those of them that are in `scope`.
pub fn servers(flows: &[Flow], scope: Option<&Scope>) -> Servers {
    let mut servers = Servers::new();
    for flow in flows {
        // Not `*`, which OPTIONS asks for, nor what CONNECT names.
        if !flow.is_http() || !flow.path.starts_with('/') || scope.is_some_and(|s| !s.allows(flow)) {
            continue;
        }
        let mut target = send::target_of(flow);
        target.host.make_ascii_lowercase();
        let seen = servers.entry(address(&target)).or_default().entry(shape(&flow.path)).or_default();
        seen.methods.insert(flow.method.clone());
        if flow.status > 0 {
            seen.statuses.insert(flow.status);
        }
        seen.count += 1;
    }
    servers
}

/// Whether the user's scope has a line that asks for this server. An empty scope is not enough to send anything.
pub fn in_scope(scope: &Scope, target: &Target) -> bool {
    scope.names(&send::flow_of(target, b"GET / HTTP/1.1"))
}

pub struct Hit {
    pub path: &'static str,
    pub status: u16,
    pub length: usize,
}

#[derive(Default)]
pub struct Found {
    /// How many of the paths are done with.
    pub done: usize,
    pub hits: Vec<Hit>,
    pub unanswered: usize,
    /// The status of a path that cannot exist.
    pub missing: u16,
    pub finished: bool,
    /// Why it ended early, unless the user stopped it.
    pub problem: String,
}

/// Asks one server for each of the paths, and keeps those it does not answer with its own "not found".
pub struct Probe {
    pub target: Target,
    pub paths: Vec<&'static str>,
    pause: Duration,
    stop: Notify,
    pub found: Mutex<Found>,
}

impl Probe {
    pub fn new(target: Target) -> Probe {
        Probe { target, paths: PATHS.to_vec(), pause: PAUSE, stop: Notify::new(), found: Mutex::default() }
    }

    /// Ends it at once, also in the middle of a request.
    pub fn stop(&self) {
        self.stop.notify_one();
    }

    pub async fn run(self: Arc<Probe>, proxy: Arc<Proxy>) {
        let ended = tokio::select! {
            biased;
            () = self.stop.notified() => Ok(()),
            ended = self.look(&proxy) => ended,
        };
        let mut found = self.found.lock().unwrap();
        (found.finished, found.problem) = (true, ended.err().unwrap_or_default());
        drop(found);
        changed();
    }

    async fn look(&self, proxy: &Proxy) -> Result<(), String> {
        let mut kept = None;
        let nowhere = format!("/no-such-page-{:016x}", RandomState::new().build_hasher().finish());
        let missing = match self.ask(proxy, &nowhere, &mut kept).await {
            Some(Ok(answer)) => answer,
            Some(Err(e)) => return Err(format!("The server did not answer: {e}")),
            None => return Err("This server is not in your scope, so nothing was sent".into()),
        };
        self.found.lock().unwrap().missing = missing.status;
        for &path in &self.paths {
            let answer = self.ask(proxy, path, &mut kept).await;
            let mut found = self.found.lock().unwrap();
            match answer {
                Some(Ok(answer)) if answer.status == 429 => {
                    return Err("The server asked for fewer requests (429), so this stopped".into());
                }
                Some(Ok(answer)) if !is_missing(&missing, &nowhere, &answer, path) => {
                    found.hits.push(Hit { path, status: answer.status, length: answer.bytes.len() });
                }
                Some(Err(_)) => found.unanswered += 1,
                _ => {}
            }
            found.done += 1;
            drop(found);
            changed();
        }
        Ok(())
    }

    /// `None`, and nothing is sent, when the scope as it is now does not ask for this address.
    async fn ask(&self, proxy: &Proxy, path: &str, kept: &mut send::Kept) -> Option<io::Result<Answer>> {
        let host = send::host_header(&self.target);
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SharkHook\r\nAccept: */*\r\n\r\n");
        let flow = send::flow_of(&self.target, request.as_bytes());
        let allowed = || proxy.scope.lock().unwrap().names(&flow);
        if !allowed() {
            return None;
        }
        tokio::time::sleep(self.pause).await;
        if !allowed() {
            return None;
        }
        Some(proxy.send(&self.target, request.as_bytes(), kept, WAIT).await)
    }
}

/// Whether the `answer` for `path` is what this server says when there is nothing, as it did for `nowhere`. Many apps
/// say it with another status than 404.
fn is_missing(missing: &Answer, nowhere: &str, answer: &Answer, path: &str) -> bool {
    matches!(answer.status, 404 | 410)
        || answer.status == missing.status
            // Without `path` on both sides: a word like "api" may be on the page anyway.
            && gist(&missing.bytes, &[nowhere, path]) == gist(&answer.bytes, &[path])
}

/// What an answer says and where it leads, without the paths and without what is new each time: times, numbers and ids.
// ponytail: an id of under 20 letters with no digit in it is taken for a word, and the page for another one.
fn gist(answer: &[u8], paths: &[&str]) -> String {
    let (head, body) = decode::unpacked(answer);
    let mut text = Head(head.to_vec()).values("location").join(" ") + " " + &String::from_utf8_lossy(&body);
    for slash in ["%2F", "%2f", "\\/", "&#x2F;", "&#47;"] {
        text = text.replace(slash, "/");
    }
    for path in paths {
        text = text.replace(path.trim_start_matches('/'), "");
    }
    let words = text.split(|c: char| !c.is_alphanumeric() && !"+/=-_".contains(c));
    let changes = |word: &str| word.len() >= 20 || word.contains(|c: char| c.is_ascii_digit());
    words.map(|word| if changes(word) { "#" } else { word }).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    use super::*;
    use crate::{ca::Ca, store::Store};

    #[test]
    fn recorded_paths_are_grouped_by_their_shape() {
        let flow = |method: &str, host: &str, path: &str, status| {
            let (method, host, path) = (method.into(), host.into(), path.into());
            Flow { kind: "https".into(), port: 443, method, host, path, status, ..Flow::default() }
        };
        let mut flows = vec![
            flow("GET", "a.test", "/users/1", 200),
            flow("GET", "A.test", "/users/2?full=1", 404),
            flow("DELETE", "a.test", "/users/33", 0),
            flow("GET", "a.test", "/users/me", 200),
            flow("GET", "a.test", "/users/1/posts/7", 200),
            flow("GET", "a.test", "/files/6f9619ff-8b86-d011-b42d-00c04fc964ff/raw", 200),
            flow("GET", "a.test", "/files/6f9619ff-8b86-d011-b42d-00c04fc964fg/raw", 200),
            flow("GET", "a.test", "/v2/", 200),
            flow("OPTIONS", "a.test", "*", 200),
            flow("GET", "b.test", "/users/1", 200),
        ];
        flows.push(Flow { kind: "tcp".into(), ..flow("", "a.test", "/", 0) });
        flows.push(Flow { port: 8443, ..flow("GET", "a.test", "/", 200) });
        let all = servers(&flows, None);
        assert_eq!(all.keys().collect::<Vec<_>>(), ["https://a.test", "https://a.test:8443", "https://b.test"]);
        let paths = &all["https://a.test"];
        assert_eq!(
            paths.keys().collect::<Vec<_>>(),
            [
                "/files/6f9619ff-8b86-d011-b42d-00c04fc964fg/raw",
                "/files/{id}/raw",
                "/users/me",
                "/users/{id}",
                "/users/{id}/posts/{id}",
                "/v2/",
            ]
        );
        let user = &paths["/users/{id}"];
        assert!(user.count == 3 && user.methods.iter().eq(["DELETE", "GET"]) && user.statuses.iter().eq(&[200, 404]));
        let mut scope = Scope::default();
        scope.set("b.test");
        assert_eq!(servers(&flows, Some(&scope)).keys().collect::<Vec<_>>(), ["https://b.test"]);
    }

    type Asked = Arc<Mutex<Vec<(Instant, String)>>>;

    /// A server whose answers are `reply(path, number of the request)`, and the heads of the requests it got.
    async fn server(reply: fn(&str, usize) -> String) -> (Target, Asked) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = send::target(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let asked = Asked::default();
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((peer, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut peer = BufReader::new(peer);
                    loop {
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            if peer.read_line(&mut head).await.unwrap_or(0) == 0 {
                                return;
                            }
                        }
                        let path = head.split(' ').nth(1).unwrap().to_string();
                        let n = {
                            let mut log = log.lock().unwrap();
                            log.push((Instant::now(), head));
                            log.len()
                        };
                        let reply = reply(&path, n);
                        if reply.is_empty() {
                            std::future::pending::<()>().await;
                        }
                        peer.write_all(reply.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        (target, asked)
    }

    fn answer(status: &str, more: &str, body: &str) -> String {
        format!("HTTP/1.1 {status}\r\n{more}Content-Length: {}\r\n\r\n{body}", body.len())
    }

    /// The app's own "not found": it names the path, and a time and an id that are new each time.
    fn lost(status: &str, path: &str, n: usize) -> String {
        let id = RandomState::new().build_hasher().finish();
        let body = format!("<p>See the api docs. No {path} here.</p><i>12:00:{n:02} request {id:x}-{n}</i>");
        answer(status, "", &body)
    }

    /// Runs with this scope, and gives the paths found with their status, how many were done, and the problem.
    async fn probe(name: &str, scope: &str, probe: Probe) -> (Vec<(&'static str, u16)>, usize, String) {
        let dir = std::env::temp_dir().join(format!("sharkhook-map-{name}-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        proxy.scope.lock().unwrap().set(scope);
        let probe = Arc::new(probe);
        probe.clone().run(proxy.clone()).await;
        std::fs::remove_dir_all(&dir).unwrap();
        let found = probe.found.lock().unwrap();
        assert!(found.finished);
        (found.hits.iter().map(|h| (h.path, h.status)).collect(), found.done, found.problem.clone())
    }

    fn quick(target: &Target, paths: &[&'static str]) -> Probe {
        Probe { paths: paths.to_vec(), pause: Duration::from_millis(5), ..Probe::new(target.clone()) }
    }

    #[tokio::test]
    async fn real_answers_are_told_from_the_apps_own_not_found() {
        let paths = ["/api", "/health", "/docs", "/login", "/version", "/admin"];
        // An app that says "not found" with 404, and one that says it with 200.
        let plain = server(|path, n| match path {
            "/health" => answer("200 OK", "", "ok"),
            "/admin" => answer("403 Forbidden", "", "no"),
            _ => lost("404 Not Found", path, n),
        });
        let (target, asked) = plain.await;
        let (hits, done, problem) = probe("plain", "127.0.0.1", quick(&target, &paths)).await;
        assert_eq!((hits, done, problem), (vec![("/health", 200), ("/admin", 403)], 6, String::new()));
        let asked: Vec<String> = asked.lock().unwrap().iter().map(|a| a.1.clone()).collect();
        assert!(asked.len() == 7 && asked[0].starts_with("GET /no-such-page-"), "{asked:?}");

        let soft = server(|path, n| match path {
            "/health" => answer("200 OK", "", "ok"),
            "/version" => answer("200 OK", "", "{\"version\":\"1.2.3\"}"),
            "/docs" => answer("301 Moved", "Location: /docs/\r\n", ""),
            _ => lost("200 OK", path, n),
        });
        let (hits, ..) = probe("soft", "127.0.0.1", quick(&soft.await.0, &paths)).await;
        assert_eq!(hits, [("/health", 200), ("/docs", 301), ("/version", 200)]);

        // One that sends everybody to its login page.
        let login = server(|path, n| match path {
            "/login" => answer("200 OK", "", "password"),
            _ => {
                let to = path.replace('/', "%2F");
                answer("302 Found", &format!("Location: /login?next={to}&at={n}\r\n"), "")
            }
        });
        let (hits, ..) = probe("login", "127.0.0.1", quick(&login.await.0, &paths)).await;
        assert_eq!(hits, [("/login", 200)]);
    }

    #[tokio::test]
    async fn only_the_chosen_server_is_asked_and_only_what_is_in_scope() {
        static OTHER: Mutex<String> = Mutex::new(String::new());
        let (other, others) = server(|_, _| answer("200 OK", "", "")).await;
        *OTHER.lock().unwrap() = address(&other);
        let (target, asked) = server(|path, n| match path {
            "/docs" => answer("302 Found", &format!("Location: {}/docs\r\n", OTHER.lock().unwrap()), ""),
            _ => lost("404 Not Found", path, n),
        })
        .await;
        let paths = ["/docs", "/admin", "/health"];
        // Without a scope, with one for another server, and with one for a part of this one.
        for scope in ["", "a.test", "!a.test", "127.0.0.1/shop/"] {
            let (hits, done, problem) = probe("scope", scope, quick(&target, &paths)).await;
            assert!(hits.is_empty() && done == 0 && problem.contains("not in your scope"), "{scope}: {problem}");
        }
        assert!(asked.lock().unwrap().is_empty());
        let (hits, done, _) = probe("scope", "127.0.0.1\n!127.0.0.1/admin", quick(&target, &paths)).await;
        assert_eq!((hits, done), (vec![("/docs", 302)], 3));
        let host = format!("\r\nHost: {}\r\n", send::host_header(&target));
        let asked = asked.lock().unwrap();
        assert!(asked.len() == 3 && asked.iter().all(|a| a.1.contains(&host) && !a.1.contains("/admin")), "{asked:?}");
        assert!(others.lock().unwrap().is_empty(), "a redirect is not followed");
    }

    #[tokio::test]
    async fn it_keeps_its_pace_and_stops_when_told() {
        let pause = Duration::from_millis(60);
        let (target, asked) = server(|path, n| lost("404 Not Found", path, n)).await;
        probe("pace", "127.0.0.1", Probe { pause, ..quick(&target, &PATHS[..5]) }).await;
        let times: Vec<Instant> = asked.lock().unwrap().iter().map(|a| a.0).collect();
        // A little less than the pause: a request may be late to arrive and the next one not.
        let kept = times.windows(2).all(|t| t[1] - t[0] >= pause - Duration::from_millis(15));
        assert!(times.len() == 6 && kept, "{times:?}");

        // Told to be slower, it stops by itself.
        let (target, asked) = server(|path, n| match n {
            4.. => answer("429 Too Many Requests", "", ""),
            _ => lost("404 Not Found", path, n),
        })
        .await;
        let (hits, done, problem) = probe("busy", "127.0.0.1", quick(&target, &PATHS)).await;
        assert!(hits.is_empty() && done == 2 && problem.contains("429"), "{done} {problem}");
        assert_eq!(asked.lock().unwrap().len(), 4);

        // Stopped by the user while the server keeps the third path waiting.
        let (target, asked) =
            server(|path, n| if n > 3 { String::new() } else { lost("404 Not Found", path, n) }).await;
        let dir = std::env::temp_dir().join(format!("sharkhook-map-stop-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        proxy.scope.lock().unwrap().set("127.0.0.1");
        let probe = Arc::new(quick(&target, &PATHS));
        let run = tokio::spawn(probe.clone().run(proxy));
        while asked.lock().unwrap().len() < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        probe.stop();
        tokio::time::timeout(Duration::from_secs(2), run).await.expect("at once").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let found = probe.found.lock().unwrap();
        assert!(found.finished && found.done == 2 && found.problem.is_empty());
        assert_eq!(asked.lock().unwrap().len(), 4);
    }
}
