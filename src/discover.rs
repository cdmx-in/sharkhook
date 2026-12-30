//! Finds parameters that an app reads and its own pages and requests do not show, such as a debug switch or what is
//! left of a removed feature. One captured request is sent again and again, each time with one more common name in it,
//! and the names that change the answer are kept. Only for servers a line of the user's scope asks for.

use std::{
    collections::HashSet,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use regex_lite::Regex;
use serde_json::Value;
use tokio::{
    sync::Notify,
    time::{Interval, MissedTickBehavior, interval},
};

use crate::{
    codec::{url_decode, url_encode},
    decode,
    proxy::{Proxy, Target},
    send,
    store::changed,
    wire::Head,
};

/// Most requests one search sends, whatever it finds.
const MOST: usize = 2000;
/// Most requests a second.
pub const FASTEST: u32 = 50;

/// Tried in the query, in a form and in a JSON body. Names that ask to delete, reset or log out are left out on
/// purpose, and so are an account's email and password: a search should not be what changes them.
const NAMES: &str = "
    debug debug_mode debugMode is_debug isDebug _debug dbg test testing test_mode testMode is_test isTest dev dev_mode
    devMode development staging sandbox demo mock dry_run dryRun simulate trace tracing profile profiler _profiler
    verbose verbosity log log_level logLevel level diagnostics diag stats metrics timing explain benchmark

    feature features feature_flag featureFlag flag flags ff enable enabled disable disabled on off toggle switch
    experiment experiments exp variant variation ab ab_test beta alpha preview preview_mode previewMode draft drafts
    canary early_access opt_in override overrides force forced bypass skip skip_validation skipValidation no_check
    unsafe strict safe_mode safeMode maintenance legacy compat old new next_version

    admin is_admin isAdmin administrator superuser is_superuser is_staff isStaff staff root internal is_internal
    isInternal private hidden show_hidden showHidden include_hidden show_all showAll all full detailed details detail
    extended expand expanded extra include includes include_deleted includeDeleted with_deleted archived
    include_archived inactive role roles user_role userRole permission permissions perms scope scopes group groups
    access access_level privilege owner owner_id ownerId verified is_verified isVerified approved active is_active
    isActive locked premium is_premium isPremium plan tier

    id ids uid uuid guid user user_id userId userid username account account_id accountId customer customer_id
    customerId org org_id orgId organization organization_id tenant tenant_id tenantId workspace team team_id project
    project_id client client_id clientId member profile_id parent parent_id parentId item item_id product product_id
    order order_id orderId category category_id tag tags ref reference ref_id code key api_key apiKey apikey token
    access_token auth authenticated session session_id sid nonce state signature sig hash checksum

    q query search s term keyword keywords filter filters where fields field select columns only exclude omit without
    sort sort_by sortBy sort_order sortOrder order_by orderBy orderby dir direction asc desc page page_size pageSize
    per_page perPage pagesize limit max max_results maxResults count size top offset start end skip_count cursor after
    before since until from to date date_from date_to start_date startDate end_date endDate year month day time
    timestamp timezone tz min min_price max_price price amount quantity qty discount coupon promo promo_code currency
    total status type kind mode action op operation method step view tab section

    format fmt output output_format response_format responseType as raw pretty prettyprint pretty_print indent json xml
    html csv pdf plain text print printable download export embed embedded iframe amp mobile ajax xhr partial fragment
    layout template tpl theme skin style css js render lang language locale hl i18n country region city charset
    encoding width height w h quality version ver v api_version apiVersion rev revision build release schema

    cache no_cache noCache nocache refresh reload fresh purge_cache cachebust ttl live realtime async sync wait
    timeout delay retry callback jsonp cb hook webhook notify silent quiet channel source src origin referrer
    utm_source utm_medium utm_campaign campaign affiliate partner

    url uri link href path file filename folder directory document doc name title description comment message note
    content data body payload value values param params args options opts config configuration conf settings setting
    prefs env environment host hostname domain port server service target dest destination redirect redirect_uri
    redirect_url redirectUrl return return_to returnTo return_url returnUrl next continue back goto success_url
    cancel_url image img avatar icon media asset resource module component controller handler function func class
    provider driver backend engine model entity table collection index position rank score weight priority
";

/// Each with a value that means something to an app that reads it.
const HEADERS: [(&str, &str); 32] = [
    ("X-Debug", "1"),
    ("X-Debug-Mode", "1"),
    ("X-Debug-Token", "1"),
    ("X-Test", "1"),
    ("X-Trace", "1"),
    ("X-Verbose", "1"),
    ("X-Profile", "1"),
    ("X-Preview", "1"),
    ("X-Beta", "1"),
    ("X-Feature", "1"),
    ("X-Feature-Flag", "1"),
    ("X-Internal", "1"),
    ("X-Internal-Request", "1"),
    ("X-Admin", "1"),
    ("X-Role", "admin"),
    ("X-User-Id", "1"),
    ("X-Tenant-Id", "1"),
    ("X-Environment", "development"),
    ("X-Api-Version", "1"),
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Forwarded-Proto", "http"),
    ("X-Forwarded-Port", "8080"),
    ("X-Forwarded-Prefix", "/x"),
    ("X-Original-URL", "/"),
    ("X-Rewrite-URL", "/"),
    // Never one that deletes or changes something.
    ("X-HTTP-Method-Override", "OPTIONS"),
    ("X-Requested-With", "XMLHttpRequest"),
    ("Accept-Language", "de"),
    ("Accept-Version", "1"),
];

const COOKIES: &str = "debug debug_mode test test_mode dev trace profile verbose preview preview_mode beta alpha \
    feature features flags experiment variant ab_test canary admin is_admin isAdmin internal staff role bypass lang \
    language locale theme currency country tz version env mobile";

/// No app knows these. What an app says to them is what it says to any name it does not know.
const MADE_UP: &str = "sharkhook_none";
const MADE_UP_HEADER: (&str, &str) = ("X-Sharkhook-None", "sharkhook-none-value");

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Place {
    Query,
    Form,
    Json,
    Header,
    Cookie,
}

impl Place {
    pub fn name(self) -> &'static str {
        match self {
            Place::Query => "query",
            Place::Form => "form",
            Place::Json => "JSON",
            Place::Header => "header",
            Place::Cookie => "cookie",
        }
    }
}

/// One name to add to the request.
#[derive(Clone, PartialEq, Debug)]
pub struct Try {
    pub place: Place,
    pub name: &'static str,
    value: String,
}

impl Try {
    /// `request`, which has to be text, with this in it.
    pub fn put_in(&self, request: &[u8]) -> Vec<u8> {
        let Some(text) = send::editable(request) else { return request.to_vec() };
        let (head, body) = text.split_once("\n\n").unwrap_or((text.trim_end(), ""));
        let mut lines: Vec<String> = head.lines().map(str::to_string).collect();
        let mut body = body.to_string();
        let pair = format!("{}={}", url_encode(self.name.as_bytes()), url_encode(self.value.as_bytes()));
        match self.place {
            Place::Query => {
                let line = lines.first().map(String::as_str).unwrap_or_default();
                let mut words: Vec<String> = line.split(' ').map(str::to_string).collect();
                if let Some(address) = words.get_mut(1) {
                    let join = if address.contains('?') { '&' } else { '?' };
                    address.push(join);
                    address.push_str(&pair);
                }
                lines[0] = words.join(" ");
            }
            Place::Header => lines.push(format!("{}: {}", self.name, self.value)),
            Place::Cookie => {
                let is_cookie = |l: &&mut String| l.split_once(':').is_some_and(|h| h.0.eq_ignore_ascii_case("cookie"));
                match lines.iter_mut().find(is_cookie) {
                    Some(line) => line.push_str(&format!("; {pair}")),
                    None => lines.push(format!("Cookie: {pair}")),
                }
            }
            Place::Form if body.is_empty() => body = pair,
            Place::Form => body = format!("{body}&{pair}"),
            Place::Json => {
                // As a number, true or null when it reads as one.
                let value = serde_json::from_str(&self.value).unwrap_or_else(|_| Value::from(self.value.as_str()));
                let start = body.find('{').map_or(0, |i| i + 1);
                let comma = if body[start..].trim_start().starts_with('}') { "" } else { "," };
                body.insert_str(start, &format!("\"{}\":{value}{comma}", self.name));
            }
        }
        send::wire_bytes(&format!("{}\n\n{body}", lines.join("\n")), request, true)
    }
}

/// Every name worth adding to this request: not the ones it has.
pub fn tries(request: &[u8], value: &str) -> Vec<Try> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").map_or(request.len(), |i| i + 4);
    let (head, body) = (Head(request[..end].to_vec()), &request[end..]);
    let body = std::str::from_utf8(body).unwrap_or_default();
    let names = |text: &str, between: char| -> HashSet<String> {
        let name = |p: &str| url_decode(p.split('=').next().unwrap_or_default().trim().as_bytes());
        text.split(between).map(|p| String::from_utf8_lossy(&name(p)).into_owned()).collect()
    };
    let address = head.target();
    let mut all = Vec::new();
    let mut add = |place, list: &'static str, has: HashSet<String>| {
        let new = list.split_whitespace().filter(|n| !has.contains(*n));
        all.extend(new.map(|name| Try { place, name, value: value.to_string() }));
    };
    add(Place::Query, NAMES, names(address.split_once('?').map_or("", |a| a.1), '&'));
    // A body sent in chunks would have to be cut into chunks again.
    if head.values("transfer-encoding").is_empty() {
        let kind = head.values("content-type").join(",").to_ascii_lowercase();
        if kind.contains("x-www-form-urlencoded") {
            add(Place::Form, NAMES, names(body, '&'));
        } else if let Ok(Value::Object(object)) = serde_json::from_str(body) {
            add(Place::Json, NAMES, object.keys().cloned().collect());
        }
    }
    add(Place::Cookie, COOKIES, names(&head.values("cookie").join(";"), ';'));
    let new = HEADERS.iter().filter(|h| head.values(h.0).is_empty());
    all.extend(new.map(|&(name, value)| Try { place: Place::Header, name, value: value.into() }));
    all
}

/// What an answer says.
#[derive(Clone, Default, Debug)]
pub struct Seen {
    /// 0 when there was no answer.
    pub status: u16,
    /// Of the body, unpacked.
    pub length: usize,
    /// Where it leads, and the body.
    to: String,
    body: String,
    error: String,
}

/// How much of a body is compared.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum Care {
    /// All but times, dates and long random values.
    #[default]
    Most,
    /// Nor any word with a digit in it: such words change by themselves here.
    Words,
    /// Nothing. The body is never the same twice.
    Status,
}

/// A body without what changes by itself.
// ponytail: runs over the whole body for each answer that is not the same byte for byte, about a second for the
// largest that is kept. Search a part of it if that is ever too slow.
fn steady(body: &str, care: Care) -> String {
    static MOVING: LazyLock<Regex> = LazyLock::new(|| {
        let parts = [
            r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",
            r"\b[0-9a-f]{16,}\b",
            r"\d{4}-\d\d-\d\d[t ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:z|[+-]\d\d:?\d\d)?",
            r"\b\d{1,2}:\d\d:\d\d(?:\.\d+)?",
            // Seconds, or thousandths and less, since 1970.
            r"\b1\d{9}(?:\d{3}|\d{6}|\d{9}|\.\d+)?\b",
            r"\b\d+(?:\.\d+)?(?:e-\d+)? ?(?:ms|µs|us|ns|seconds)\b",
        ];
        Regex::new(&format!("(?i){}", parts.join("|"))).unwrap()
    });
    static LONG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").unwrap());
    static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w*\d\w*").unwrap());
    if care == Care::Status {
        return String::new();
    }
    let body = MOVING.replace_all(body, "#");
    let random = |s: &str| {
        let has = |of: fn(&u8) -> bool| s.as_bytes().iter().any(of);
        has(u8::is_ascii_digit) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase)
    };
    let body = LONG.replace_all(
        &body,
        |found: &regex_lite::Captures| {
            if random(&found[0]) { "#".to_string() } else { found[0].to_string() }
        },
    );
    if care == Care::Words { DIGITS.replace_all(&body, "#").into_owned() } else { body.into_owned() }
}

impl Seen {
    fn of(answer: std::io::Result<send::Answer>) -> Seen {
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => return Seen { error: e.to_string(), ..Seen::default() },
        };
        let (head, body) = decode::unpacked(&answer.bytes);
        let to = Head(head.to_vec()).values("location").join(" ");
        let (length, body) = (body.len(), String::from_utf8_lossy(&body).into_owned());
        Seen { status: answer.status, length, to, body, error: String::new() }
    }

    fn is_like(&self, other: &Seen, care: Care) -> bool {
        let same = |a: &str, b: &str| a == b || steady(a, care) == steady(b, care);
        self.status == other.status && same(&self.to, &other.to) && same(&self.body, &other.body)
    }

    /// As if `t` had been sent and not `made_up`: a page that repeats its address, or an error that names the unknown
    /// field, is no find.
    fn renamed(&self, made_up: &Try, t: &Try) -> Seen {
        let put = |text: &str| {
            let text = text.replace(made_up.name, t.name);
            let text = text.replace(&made_up.name.to_lowercase(), &t.name.to_lowercase());
            if made_up.place == Place::Header { text.replace(&made_up.value, &t.value) } else { text }
        };
        let body = put(&self.body);
        let length = (self.length + body.len()).saturating_sub(self.body.len());
        Seen { to: put(&self.to), body, length, ..self.clone() }
    }

    /// What is different from the answer to an `unknown` name, in words.
    fn change(&self, unknown: &Seen) -> String {
        if self.status == 0 {
            format!("No answer: {}", self.error)
        } else if self.status != unknown.status {
            format!("Status {}, an unknown name gets {}", self.status, unknown.status)
        } else if self.to != unknown.to {
            format!("Leads to {}", if self.to.is_empty() { "nowhere" } else { &self.to })
        } else if self.length != unknown.length {
            format!("{} bytes, an unknown name gets {}", self.length, unknown.length)
        } else {
            "Same length, other content".into()
        }
    }
}

/// A name that changes the answer.
#[derive(Clone)]
pub struct Find {
    pub what: Try,
    pub status: u16,
    pub length: usize,
    pub change: String,
}

#[derive(Default)]
pub struct Found {
    /// The answer to the request as it is, once it is there: status and length.
    pub usual: Option<(u16, usize)>,
    pub care: Care,
    pub finds: Vec<Find>,
    /// Why it ended early, if it was not the user.
    pub problem: String,
}

pub struct Job {
    pub target: Target,
    pub request: Vec<u8>,
    tries: Vec<Try>,
    value: String,
    /// At least this long from one request to the next.
    every: Duration,
    done: AtomicUsize,
    stop: Notify,
    finished: AtomicBool,
    pub found: Mutex<Found>,
}

/// Sends one request after the other, no faster than asked.
struct Line {
    kept: send::Kept,
    clock: Interval,
    sent: usize,
}

impl Job {
    /// `request` has to be one that `send::editable` takes.
    pub fn new(target: Target, request: Vec<u8>, value: &str, per_second: u32) -> Job {
        Job {
            target,
            tries: tries(&request, value),
            request,
            value: value.into(),
            every: Duration::from_secs(1) / per_second.clamp(1, FASTEST),
            done: AtomicUsize::new(0),
            stop: Notify::new(),
            finished: AtomicBool::new(false),
            found: Mutex::default(),
        }
    }

    /// How many names were tried, and of how many.
    pub fn progress(&self) -> (usize, usize) {
        (self.done.load(Ordering::Relaxed), self.tries.len())
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    /// Ends it at once, also while it waits for an answer.
    pub fn stop(&self) {
        self.stop.notify_one();
    }

    pub async fn run(self: Arc<Job>, proxy: Arc<Proxy>) {
        let ended = tokio::select! {
            biased;
            () = self.stop.notified() => Ok(()),
            ended = self.search(&proxy) => ended,
        };
        if let Err(why) = ended {
            self.found.lock().unwrap().problem = why;
        }
        self.finished.store(true, Ordering::Relaxed);
        changed();
    }

    /// Sends the request with `t` in it. An error is a reason to end the search.
    async fn ask(&self, proxy: &Proxy, line: &mut Line, t: Option<&Try>) -> Result<Seen, String> {
        line.clock.tick().await;
        if line.sent == MOST {
            return Err(format!("The search ended after {MOST} requests, the most it sends."));
        }
        // With the jar's cookies, as the app would send it now.
        let request = proxy.with_cookies(&self.target, &self.request);
        let request = request.as_ref().unwrap_or(&self.request);
        let request = t.map_or_else(|| request.clone(), |t| t.put_in(request));
        // Looked at each time: the scope may change on the way.
        if !proxy.scope.lock().unwrap().names(&send::flow_of(&self.target, &request)) {
            return Err(format!("{} is not in your scope, so nothing more was sent.", self.target.host));
        }
        line.sent += 1;
        Ok(Seen::of(proxy.send(&self.target, &request, &mut line.kept, send::WAIT).await))
    }

    async fn search(&self, proxy: &Proxy) -> Result<(), String> {
        let mut clock = interval(self.every);
        clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut line = Line { kept: None, clock, sent: 0 };
        // Twice as it is, to learn what changes by itself.
        let usual = self.ask(proxy, &mut line, None).await?;
        let again = self.ask(proxy, &mut line, None).await?;
        for seen in [&usual, &again] {
            if seen.status == 0 {
                return Err(format!("The request as it is got no answer: {}.", seen.error));
            }
        }
        let care = [Care::Most, Care::Words, Care::Status].into_iter().find(|&c| usual.is_like(&again, c));
        let care = care
            .ok_or("The request as it is got two different answers in a row, so there is nothing to compare with.")?;
        {
            let mut found = self.found.lock().unwrap();
            (found.usual, found.care) = (Some((usual.status, usual.length)), care);
        }
        changed();
        // What each is compared with: the answer to a name that nobody knows, in the same place. Mostly that is the
        // usual answer. An app that refuses unknown names gives itself away by the ones it takes.
        let mut unknown: Option<(Try, Seen)> = None;
        for t in &self.tries {
            let (made_up, plain) = match &unknown {
                Some(known) if known.0.place == t.place => known,
                _ => {
                    let (name, value) =
                        if t.place == Place::Header { MADE_UP_HEADER } else { (MADE_UP, self.value.as_str()) };
                    let made_up = Try { place: t.place, name, value: value.into() };
                    let seen = self.ask(proxy, &mut line, Some(&made_up)).await?;
                    unknown.insert((made_up, seen))
                }
            };
            let expected = plain.renamed(made_up, t);
            let mut seen = self.ask(proxy, &mut line, Some(t)).await?;
            // Once may be chance.
            if !seen.is_like(&expected, care) {
                seen = self.ask(proxy, &mut line, Some(t)).await?;
            }
            if !seen.is_like(&expected, care) {
                // Or the app itself has changed: it may be down, or refuse so many requests.
                if !self.ask(proxy, &mut line, Some(made_up)).await?.is_like(plain, care) {
                    return Err(format!(
                        "At \"{}\" the app began to answer every request in another way, so the search ended. It may be \
                         limiting requests: try fewer a second.",
                        t.name
                    ));
                }
                let (status, length, change) = (seen.status, seen.length, seen.change(&expected));
                self.found.lock().unwrap().finds.push(Find { what: t.clone(), status, length, change });
            }
            self.done.fetch_add(1, Ordering::Relaxed);
            changed();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Asked = Arc<Mutex<Vec<(Instant, String)>>>;

    /// An app that answers with what `says` makes of a request, and when it was asked what.
    async fn app(says: fn(&str, usize) -> (u16, String)) -> (Target, Asked) {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let asked = Asked::default();
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = server.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut got = vec![0; 8192];
                    // Each request is small enough to come in one read.
                    while let Ok(n @ 1..) = tcp.read(&mut got).await {
                        let request = String::from_utf8_lossy(&got[..n]).into_owned();
                        let count = {
                            let mut log = log.lock().unwrap();
                            log.push((Instant::now(), request.clone()));
                            log.len()
                        };
                        let (status, body) = says(&request, count);
                        let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                        if tcp.write_all(answer.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (send::target(&format!("http://127.0.0.1:{port}")).unwrap(), asked)
    }

    struct Rig(Arc<Proxy>, std::path::PathBuf);

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    fn rig(name: &str, scope: &str) -> Rig {
        let dir = std::env::temp_dir().join(format!("sharkhook-discover-{name}-{}", std::process::id()));
        let store = crate::store::Store::open(&dir).unwrap();
        let proxy = Proxy::new(store, crate::ca::Ca::load_or_create(&dir).unwrap(), false);
        proxy.scope.lock().unwrap().set(scope);
        Rig(Arc::new(proxy), dir)
    }

    fn job(target: Target, request: &str, every: Duration) -> Arc<Job> {
        Arc::new(Job { every, ..Job::new(target, request.into(), "1", 1) })
    }

    fn names(job: &Job) -> Vec<(Place, &'static str)> {
        job.found.lock().unwrap().finds.iter().map(|f| (f.what.place, f.what.name)).collect()
    }

    const FAST: Duration = Duration::from_micros(100);
    const GET: &str = "GET /shop?item=7 HTTP/1.1\r\nHost: a.test\r\nCookie: s=abc\r\n\r\n";

    #[tokio::test]
    async fn the_one_name_that_the_app_reads_is_found() {
        // The page repeats its address and has a time, a request number and a random value in it.
        let (target, asked) = app(|request, n| {
            let line = request.lines().next().unwrap();
            let extra = if line.contains("preview_mode=1") { "<p>Draft</p>" } else { "" };
            let page =
                format!("<a href='{line}'>7</a> {} req-{n:04} 0a1B2c3D4e5F6a7B8c9D{n:04}{extra}", 1_767_000_000 + n);
            (200, page)
        })
        .await;
        let rig = rig("one", "127.0.0.1");
        let job = job(target, GET, FAST);
        job.clone().run(rig.0.clone()).await;
        let found = job.found.lock().unwrap();
        assert!(job.is_finished() && found.problem.is_empty(), "{}", found.problem);
        assert_eq!((found.care, found.finds.len()), (Care::Words, 1));
        let find = &found.finds[0];
        assert_eq!((find.what.place, find.what.name, find.status), (Place::Query, "preview_mode", 200));
        assert!(find.change.contains("bytes, an unknown name gets"), "{}", find.change);
        assert!(job.progress().0 == job.progress().1 && asked.lock().unwrap().len() > 400);
        // The request to look at it with is the captured one and the name.
        assert!(find.what.put_in(&job.request).starts_with(b"GET /shop?item=7&preview_mode=1 HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn an_app_that_refuses_unknown_names_gives_away_the_ones_it_knows() {
        let (target, _) = app(|request, _| {
            let body = request.split_once("\r\n\r\n").unwrap().1;
            let Value::Object(body) = serde_json::from_str(body).unwrap() else { panic!("{request}") };
            let debug = request.contains("\r\nX-Debug: 1\r\n") || request.contains("Cookie: beta=1\r\n");
            match body.keys().find(|k| !["n", "is_admin"].contains(&k.as_str())) {
                Some(name) => (400, format!("{{\"error\":\"unknown field '{name}'\"}}")),
                None => (200, format!("{{\"ok\":true,\"debug\":{debug}}}")),
            }
        })
        .await;
        let rig = rig("strict", "127.0.0.1");
        let request = "POST /a HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"n\":2}";
        let job = job(target, request, FAST);
        job.clone().run(rig.0.clone()).await;
        assert_eq!(
            names(&job),
            [(Place::Json, "is_admin"), (Place::Cookie, "beta"), (Place::Header, "X-Debug")],
            "{}",
            job.found.lock().unwrap().problem
        );
        assert_eq!(job.found.lock().unwrap().finds[0].change, "Status 200, an unknown name gets 400");
    }

    #[tokio::test]
    async fn it_keeps_to_its_pace_and_stops_when_asked() {
        let (target, asked) = app(|_, _| (200, "hi".into())).await;
        let rig = rig("pace", "127.0.0.1");
        assert_eq!(Job::new(target.clone(), GET.into(), "1", 1_000_000).every, Duration::from_millis(20), "the most");
        let job = Arc::new(Job::new(target, GET.into(), "1", 20));
        let running = tokio::spawn(job.clone().run(rig.0.clone()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        job.stop();
        tokio::time::timeout(Duration::from_secs(1), running).await.expect("stopped").unwrap();
        let count = asked.lock().unwrap().len();
        assert!((5..=21).contains(&count), "{count} requests in a second, at 20 a second");
        assert!(job.is_finished() && job.progress().0 < job.progress().1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(asked.lock().unwrap().len(), count, "nothing after it was stopped");
    }

    #[tokio::test]
    async fn stop_is_heard_while_an_answer_is_waited_for() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = send::target(&format!("http://{}", server.local_addr().unwrap())).unwrap();
        let rig = rig("silent", "127.0.0.1");
        let job = job(target, GET, FAST);
        let running = tokio::spawn(job.clone().run(rig.0.clone()));
        let _silent = server.accept().await.unwrap();
        job.stop();
        tokio::time::timeout(Duration::from_secs(1), running).await.expect("stopped").unwrap();
    }

    #[tokio::test]
    async fn only_what_the_scope_asks_for_is_sent_to() {
        let (target, asked) = app(|_, _| (200, "hi".into())).await;
        // An empty scope, which lists everything, is not a yes.
        for scope in ["", "!other.test", "other.test", "127.0.0.1\n!127.0.0.1/shop"] {
            let rig = rig("scope", scope);
            let job = job(target.clone(), GET, FAST);
            job.clone().run(rig.0.clone()).await;
            assert!(job.found.lock().unwrap().problem.contains("not in your scope"), "{scope:?}");
        }
        assert!(asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_app_that_starts_to_refuse_everything_ends_the_search() {
        let (target, asked) = app(|_, n| if n > 50 { (429, "slow down".into()) } else { (200, "hi".into()) }).await;
        let rig = rig("refuse", "127.0.0.1");
        let job = job(target, GET, FAST);
        job.clone().run(rig.0.clone()).await;
        assert!(names(&job).is_empty() && job.found.lock().unwrap().problem.contains("another way"));
        assert!(asked.lock().unwrap().len() < 60);
    }

    #[test]
    fn names_go_where_they_belong_and_not_twice() {
        let put = |request: &str, place, name, value: &str| {
            String::from_utf8(Try { place, name, value: value.into() }.put_in(request.as_bytes())).unwrap()
        };
        assert!(put("GET / HTTP/1.1\r\n\r\n", Place::Query, "a", "x y").starts_with("GET /?a=x%20y HTTP/1.1\r\n"));
        assert!(put(GET, Place::Cookie, "a", "1").contains("\r\nCookie: s=abc; a=1\r\n\r\n"));
        assert!(put(GET, Place::Header, "X-A", "1").ends_with("\r\nX-A: 1\r\n\r\n"));
        let form =
            "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\ndebug=0";
        assert!(put(form, Place::Form, "a", "1").ends_with("Content-Length: 11\r\n\r\ndebug=0&a=1"));
        let json = |body: &str| format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        assert!(put(&json("{}"), Place::Json, "a", "true").ends_with("Content-Length: 10\r\n\r\n{\"a\":true}"));
        assert!(put(&json("{ \"b\": 2 }"), Place::Json, "a", "x").ends_with("\r\n\r\n{\"a\":\"x\", \"b\": 2 }"));

        let has = |request: &str, place, name| {
            tries(request.as_bytes(), "1").iter().any(|t| t.place == place && t.name == name)
        };
        assert!(has(form, Place::Form, "test") && !has(form, Place::Form, "debug") && has(form, Place::Query, "debug"));
        assert!(!has(&json("{\"debug\":1}"), Place::Json, "debug") && has(&json("{\"a\":1}"), Place::Json, "debug"));
        assert!(!has(GET, Place::Json, "debug") && !has(&json("[1]"), Place::Json, "debug"));
        assert!(!has("GET /?a=1&debug HTTP/1.1\r\nx-debug: 1\r\n\r\n", Place::Query, "debug"));
        assert!(!has("GET / HTTP/1.1\r\nx-debug: 1\r\n\r\n", Place::Header, "X-Debug"));
        // Each once, and never so many that the limit is in the way.
        let mut seen = HashSet::new();
        assert!(NAMES.split_whitespace().all(|n| seen.insert(n)), "a name is listed twice");
        assert!(tries(json("{}").as_bytes(), "1").len() + 100 < MOST);
    }

    #[test]
    fn what_changes_by_itself_is_not_compared() {
        let same = |a: &str, b: &str, care| steady(a, care) == steady(b, care);
        for (a, b) in [
            ("at 2026-01-31T10:11:12.5Z", "at 2026-02-01T00:00:00Z"),
            ("Sat, 10:11:12 GMT", "Sat, 10:11:13 GMT"),
            ("id 123e4567-e89b-12d3-a456-426614174000.", "id 00000000-e89b-12d3-a456-426614174000."),
            ("nonce=q9Zx81LmN0pQ7rStUv2W==", "nonce=AAbbCC112233ddEEff44"),
            ("\"now\":1767000000123,", "\"now\":1767000999456,"),
            ("took 12.5 ms", "took 9 ms"),
        ] {
            assert!(same(a, b, Care::Most), "{a}");
        }
        for (a, b) in
            [("price 12", "price 13"), ("/static/a-rather-long-name", "/static/another-long-name"), ("a", "b")]
        {
            assert!(!same(a, b, Care::Most), "{a}");
        }
        assert!(same("req-8f3a", "req-9b1", Care::Words) && !same("on 1", "off 1", Care::Words));
    }
}
