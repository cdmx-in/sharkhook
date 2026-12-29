//! The cookies an app holds, as seen going past, so that requests sent from here can be logged in as it is. They are
//! kept in memory only, and follow the browser's rules for which server and path gets which.

use std::net::IpAddr;

use time::{Date, Month, OffsetDateTime};

use crate::{store::Flow, wire::Head};

/// Past this the oldest goes: servers choose how many there are.
const MOST: usize = 500;
/// A browser takes no longer cookie than this.
const LONGEST: usize = 4096;

#[derive(Clone, PartialEq, Debug)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    /// Only for that very host, not for those below it.
    host_only: bool,
    pub path: String,
    secure: bool,
    /// Seconds since 1970. `None`: it lasts as long as the browser.
    pub expires: Option<i64>,
}

#[derive(Default)]
pub struct Jar {
    /// Nothing is added to requests.
    pub off: bool,
    cookies: Vec<Cookie>,
}

pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

impl Cookie {
    fn goes_to(&self, flow: &Flow) -> bool {
        let host = flow.host.to_ascii_lowercase();
        let ip = host.parse::<IpAddr>();
        let named = host == self.domain
            || (!self.host_only && ip.is_err() && host.strip_suffix(&self.domain).is_some_and(|b| b.ends_with('.')));
        let path = flow.path.split(['?', '#']).next().unwrap_or_default();
        let below = path
            .strip_prefix(&self.path)
            .is_some_and(|rest| rest.is_empty() || self.path.ends_with('/') || rest.starts_with('/'));
        // Browsers count this machine as safe without TLS.
        let safe = flow.kind == "https" || host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback());
        named && below && (safe || !self.secure)
    }

    fn same(&self, other: &Cookie) -> bool {
        (&self.name, &self.domain, &self.path) == (&other.name, &other.domain, &other.path)
    }
}

/// A date as cookies write them, in any of the old ways (RFC 6265, 5.1.1).
fn date(text: &str) -> Option<i64> {
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for word in text.split(|c: char| !c.is_ascii_alphanumeric() && c != ':').filter(|w| !w.is_empty()) {
        let number = word.parse::<u32>().ok();
        if time.is_none() && word.contains(':') {
            let mut parts = word.split(':').map(|p| p.parse::<u8>().ok());
            time = Some((parts.next()??, parts.next()??, parts.next()??));
        } else if day.is_none() && word.len() <= 2 && number.is_some() {
            day = number.map(|n| n as u8);
        } else if month.is_none() && number.is_none() {
            let names = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
            let start = word.get(..3).map(str::to_ascii_lowercase);
            month = start.and_then(|s| names.iter().position(|n| *n == s)).map(|i| i as u8 + 1);
        } else if year.is_none() {
            year = number.map(|n| {
                n as i32
                    + if n < 70 {
                        2000
                    } else if n < 100 {
                        1900
                    } else {
                        0
                    }
            });
        }
    }
    let (hour, minute, second) = time?;
    let date = Date::from_calendar_date(year?, Month::try_from(month?).ok()?, day?).ok()?;
    Some(date.with_hms(hour, minute, second).ok()?.assume_utc().unix_timestamp())
}

/// One `Set-Cookie` header, sent in answer to the request `flow` stands for. One that has run out says to forget.
// ponytail: no list of public suffixes, so a server may set a cookie for `co.uk`. It only reaches hosts in scope.
pub fn parse(line: &str, flow: &Flow, now: i64) -> Option<Cookie> {
    let mut parts = line.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let (name, value) = (name.trim(), value.trim());
    if name.is_empty() || name.len() + value.len() > LONGEST {
        return None;
    }
    let host = flow.host.to_ascii_lowercase();
    let request = flow.path.split(['?', '#']).next().unwrap_or_default();
    let folder = match request.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &request[..i],
    };
    let mut cookie = Cookie {
        name: name.to_string(),
        value: value.to_string(),
        domain: host.clone(),
        host_only: true,
        path: folder.to_string(),
        secure: false,
        expires: None,
    };
    let mut age = None;
    for part in parts {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "domain" if !value.is_empty() => {
                let domain = value.trim_start_matches('.').to_ascii_lowercase();
                let above = host.strip_suffix(&domain).is_some_and(|b| b.ends_with('.'));
                if host != domain && !(above && domain.contains('.') && host.parse::<IpAddr>().is_err()) {
                    return None;
                }
                (cookie.domain, cookie.host_only) = (domain, false);
            }
            "path" if value.starts_with('/') => cookie.path = value.to_string(),
            "secure" => cookie.secure = true,
            "max-age" => age = value.parse::<i64>().ok().or(age),
            "expires" => cookie.expires = date(value).or(cookie.expires),
            _ => {}
        }
    }
    if let Some(age) = age {
        cookie.expires = Some(if age > 0 { now.saturating_add(age) } else { 0 });
    }
    Some(cookie)
}

/// The request with its `Cookie` header made of what `change` leaves of it. `None` when that changes nothing, or the
/// header holds a mark of Intruder's: what goes there is being tried.
fn rewrite(request: &[u8], change: impl FnOnce(&mut Vec<(String, String)>)) -> Option<Vec<u8>> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&request[..end]).ok()?;
    let cookie = |line: &str| line.split_once(':').is_some_and(|h| h.0.eq_ignore_ascii_case("cookie"));
    let typed = head.split("\r\n").filter(|l| cookie(l)).flat_map(|l| l.split_once(':').map_or("", |h| h.1).split(';'));
    let mut pairs: Vec<(String, String)> = typed
        .map(str::trim)
        .filter(|p| !p.is_empty())
        // The name, and the rest with its `=`, which an empty value has and a bare name has not.
        .map(|p| p.split_at(p.find('=').unwrap_or(p.len())))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    let before = pairs.clone();
    change(&mut pairs);
    if pairs == before || head.split("\r\n").any(|l| cookie(l) && l.contains(crate::intruder::MARK)) {
        return None;
    }
    let joined: Vec<String> = pairs.iter().map(|(n, v)| format!("{n}{v}")).collect();
    let header = (!joined.is_empty()).then(|| format!("Cookie: {}", joined.join("; ")));
    let mut header = header.as_deref();
    let mut lines: Vec<&str> = Vec::new();
    for line in head.split("\r\n") {
        if cookie(line) {
            lines.extend(header.take());
        } else {
            lines.push(line);
        }
    }
    lines.extend(header);
    Some([lines.join("\r\n").as_bytes(), &request[end..]].concat())
}

fn put(pairs: &mut Vec<(String, String)>, cookie: &Cookie) {
    let value = format!("={}", cookie.value);
    match pairs.iter_mut().find(|p| p.0 == cookie.name) {
        Some(pair) => pair.1 = value,
        None => pairs.push((cookie.name.clone(), value)),
    }
}

/// The request that follows an answer, with its cookies changed as that answer asks, the way a browser would.
pub fn follow(set: &[Cookie], to: &Flow, request: Vec<u8>, now: i64) -> Vec<u8> {
    let changed = rewrite(&request, |pairs| {
        for cookie in set.iter().filter(|c| c.goes_to(to)) {
            if cookie.expires.is_some_and(|t| t <= now) {
                pairs.retain(|p| p.0 != cookie.name);
            } else {
                put(pairs, cookie);
            }
        }
    });
    changed.unwrap_or(request)
}

impl Jar {
    fn keep(&mut self, cookie: Cookie) {
        self.cookies.retain(|c| !c.same(&cookie));
        self.cookies.push(cookie);
        if self.cookies.len() > MOST {
            self.cookies.remove(0);
        }
    }

    /// What the app sent: its `Cookie` header says what it holds now.
    pub fn sent(&mut self, flow: &Flow, head: &Head) {
        for line in head.values("cookie") {
            let mut seen: Vec<&str> = Vec::new();
            for (name, value) in line.split(';').filter_map(|p| p.trim().split_once('=')) {
                // The one for the narrowest path comes first.
                if name.is_empty() || name.len() + value.len() > LONGEST || seen.contains(&name) {
                    continue;
                }
                seen.push(name);
                // With one name twice, this value may be the host's own: it is not to reach the hosts beside it.
                let named = |p: &&str| p.trim().split_once('=').is_some_and(|p| p.0 == name);
                let twice = line.split(';').filter(named).nth(1).is_some();
                let held = self.cookies.iter_mut().filter(|c| c.name == name && c.goes_to(flow));
                let held = held.filter(|c| c.host_only || !twice);
                match held.max_by_key(|c| c.path.len()) {
                    Some(cookie) => cookie.value = value.to_string(),
                    None => self.keep(Cookie {
                        name: name.to_string(),
                        value: value.to_string(),
                        domain: flow.host.to_ascii_lowercase(),
                        host_only: true,
                        path: "/".into(),
                        // What was held back from plain HTTP still is.
                        secure: flow.kind == "https",
                        expires: None,
                    }),
                }
            }
        }
    }

    /// What the server set or took away.
    pub fn received(&mut self, flow: &Flow, head: &Head, now: i64) {
        for cookie in head.values("set-cookie").iter().filter_map(|l| parse(l, flow, now)) {
            if cookie.expires.is_some_and(|t| t <= now) {
                self.cookies.retain(|c| !c.same(&cookie));
            } else {
                self.keep(cookie);
            }
        }
    }

    /// The request with the cookies for where it goes. Those it has and the jar does not know stay. `None` when there
    /// is nothing to change.
    pub fn apply(&self, flow: &Flow, request: &[u8], now: i64) -> Option<Vec<u8>> {
        let mut mine: Vec<&Cookie> = self.list(now).filter(|c| c.goes_to(flow)).collect();
        // Two of one name: the one for the narrower path wins.
        mine.sort_by_key(|c| c.path.len());
        rewrite(request, |pairs| mine.into_iter().for_each(|c| put(pairs, c)))
    }

    /// Those that have not run out.
    pub fn list(&self, now: i64) -> impl Iterator<Item = &Cookie> {
        self.cookies.iter().filter(move |c| c.expires.is_none_or(|t| t > now))
    }

    pub fn remove(&mut self, cookie: &Cookie) {
        self.cookies.retain(|c| !c.same(cookie));
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// The browser was closed: what lasted only as long as it did is gone.
    pub fn end_session(&mut self) {
        self.cookies.retain(|c| c.expires.is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(kind: &str, host: &str, path: &str) -> Flow {
        Flow { kind: kind.into(), host: host.into(), path: path.into(), ..Flow::default() }
    }

    fn head(lines: &str) -> Head {
        Head(format!("HTTP/1.1 200 OK\r\n{lines}\r\n\r\n").into_bytes())
    }

    fn sent(jar: &Jar, to: &Flow, request: &str) -> String {
        let done = jar.apply(to, request.as_bytes(), 1000);
        done.map_or_else(|| request.to_string(), |r| String::from_utf8(r).unwrap())
    }

    #[test]
    fn each_server_and_path_gets_its_own_cookies() {
        let mut jar = Jar::default();
        let login = flow("https", "app.a.test", "/account/login");
        let set = "Set-Cookie: sid=1; Path=/; HttpOnly; Secure\r\nSet-Cookie: wide=2; Domain=.a.test; Path=/\r\n\
                   Set-Cookie: here=3\r\nSet-Cookie: other=4; Domain=b.test\r\nSet-Cookie: all=5; Domain=test";
        jar.received(&login, &head(set), 1000);
        let get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(
            sent(&jar, &flow("https", "app.a.test", "/"), get),
            "GET / HTTP/1.1\r\nHost: x\r\nCookie: sid=1; wide=2\r\n\r\n"
        );
        assert!(sent(&jar, &flow("https", "app.a.test", "/account/me"), get).contains("here=3"));
        assert!(!sent(&jar, &flow("https", "app.a.test", "/accounting"), get).contains("here=3"));
        assert!(sent(&jar, &flow("https", "api.a.test", "/"), get).ends_with("Cookie: wide=2\r\n\r\n"));
        // Not over plain HTTP, and not to anyone else.
        assert!(!sent(&jar, &flow("http", "app.a.test", "/"), get).contains("sid"));
        assert_eq!(sent(&jar, &flow("https", "evil-a.test", "/"), get), get);
        // What the request has is brought up to date; what the jar does not know stays.
        let old = "GET / HTTP/1.1\r\ncookie: theme=dark; sid=0\r\nX: y\r\n\r\nbody";
        assert_eq!(
            sent(&jar, &flow("https", "app.a.test", "/"), old),
            "GET / HTTP/1.1\r\nCookie: theme=dark; sid=1; wide=2\r\nX: y\r\n\r\nbody"
        );
        // Where Intruder is trying values, nothing is put in.
        let tried = "GET / HTTP/1.1\r\nCookie: sid=§0§\r\n\r\n";
        assert_eq!(sent(&jar, &flow("https", "app.a.test", "/"), tried), tried);
    }

    #[test]
    fn what_the_app_holds_is_not_sent_further_than_it_came_from() {
        let mut jar = Jar::default();
        let get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let held = |line: &str| Head(format!("GET / HTTP/1.1\r\nCookie: {line}\r\n\r\n").into_bytes());
        // Seen over HTTPS: never added over plain HTTP.
        jar.sent(&flow("https", "a.test", "/"), &held("sid=1"));
        assert_eq!(sent(&jar, &flow("http", "a.test", "/"), get), get);
        // One name twice: one of them is this host's own, which its siblings are not to see.
        let app = flow("https", "app.b.test", "/");
        jar.received(&app, &head("Set-Cookie: id=wide; Domain=b.test; Path=/; Secure"), 1000);
        jar.sent(&app, &held("id=mine; id=wide"));
        let sibling = sent(&jar, &flow("https", "api.b.test", "/"), get);
        assert_eq!(sibling, "GET / HTTP/1.1\r\nHost: x\r\nCookie: id=wide\r\n\r\n");
        assert!(sent(&jar, &app, get).contains("id=mine"));
        // An empty value keeps its sign.
        let empty = "GET / HTTP/1.1\r\nCookie: a=; flag; sid=0\r\n\r\n";
        assert_eq!(
            sent(&jar, &flow("https", "a.test", "/"), empty),
            "GET / HTTP/1.1\r\nCookie: a=; flag; sid=1\r\n\r\n"
        );
    }

    #[test]
    fn it_follows_what_the_browser_holds_and_what_the_server_takes_away() {
        let mut jar = Jar::default();
        let at = flow("https", "a.test", "/");
        jar.sent(&at, &Head(b"GET / HTTP/1.1\r\nCookie: sid=one; lang=en\r\n\r\n".to_vec()));
        // Of two with one name, the first is the one for the narrower path.
        jar.sent(&at, &Head(b"GET / HTTP/1.1\r\nCookie: sid=two; sid=wider\r\n\r\n".to_vec()));
        let held: Vec<String> = jar.list(1000).map(|c| format!("{}={}", c.name, c.value)).collect();
        assert_eq!(held, ["sid=two", "lang=en"]);
        jar.received(&at, &head("Set-Cookie: sid=; Path=/; Max-Age=0"), 1000);
        jar.received(&at, &head("Set-Cookie: lang=en; Path=/; Expires=Thu, 01-Jan-1970 00:00:00 GMT"), 1000);
        assert_eq!(jar.list(1000).count(), 0);
        jar.received(&at, &head("Set-Cookie: a=1; Max-Age=60\r\nSet-Cookie: b=2"), 1000);
        assert_eq!((jar.list(1000).count(), jar.list(2000).count()), (2, 1));
        jar.end_session();
        assert_eq!(jar.list(1000).map(|c| c.name.as_str()).collect::<Vec<_>>(), ["a"]);
        assert_eq!(date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(date("soon"), None);
    }
}
