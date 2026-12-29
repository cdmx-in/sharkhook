//! Which addresses are looked at. Traffic to others still passes, but it is not listed or held, and if the user
//! says so it is not recorded.

use std::{fs, io, io::Write, path::Path};

use crate::store::{Flow, private_file};

const FILE: &str = "scope.txt";

#[derive(Clone, PartialEq)]
struct Pattern {
    /// Written with `!`: leave these out.
    out: bool,
    scheme: String,
    /// A name, `*.name` for everything below it, or empty for any.
    host: String,
    port: Option<u16>,
    path: String,
}

/// `None` for a line that says nothing that can be understood.
fn pattern(line: &str) -> Option<Pattern> {
    let (out, line) = match line.strip_prefix('!') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, line),
    };
    let (scheme, rest) = line.split_once("://").unwrap_or(("", line));
    let (at, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = match at.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']')?;
            (host, after.strip_prefix(':'))
        }
        None => match at.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            _ => (at, None),
        },
    };
    let port = match port {
        Some(port) => Some(port.parse().ok()?),
        None => None,
    };
    let host = if host == "*" { "" } else { host.trim_end_matches('.') };
    let says_something = !host.is_empty() || !path.is_empty() || port.is_some() || !scheme.is_empty() || at == "*";
    (says_something && !line.contains(char::is_whitespace)).then(|| Pattern {
        out,
        // A WebSocket starts as a web request.
        scheme: scheme.to_ascii_lowercase().replace("ws", "http"),
        host: host.to_ascii_lowercase(),
        port,
        path: path.to_string(),
    })
}

impl Pattern {
    fn matches(&self, flow: &Flow) -> bool {
        let host = flow.host.trim_end_matches('.').to_ascii_lowercase();
        let named = match self.host.strip_prefix("*.") {
            Some(domain) => host.strip_suffix(domain).is_some_and(|below| below.ends_with('.')),
            None => self.host.is_empty() || host == self.host,
        };
        if !named || self.port.is_some_and(|p| p != flow.port) {
            return false;
        }
        if flow.is_http() {
            (self.scheme.is_empty() || self.scheme == flow.kind) && flow.path.starts_with(&self.path)
        } else {
            // A connection has no paths. Its server can be wanted; leaving out one path does not leave it out. Leaving
            // out `https://host` leaves out its TLS connections.
            let kind = self.scheme.is_empty() || self.scheme == flow.kind;
            !self.out
                || (matches!(self.path.as_str(), "" | "/") && (kind || (self.scheme == "https" && flow.kind == "tls")))
        }
    }
}

/// The user's list, one pattern a line, and what it is used for.
#[derive(Clone, PartialEq)]
pub struct Scope {
    text: String,
    patterns: Vec<Pattern>,
    /// The list of flows shows only what is in scope.
    pub hide: bool,
    /// Nothing else is written to disk.
    pub record_only: bool,
}

impl Default for Scope {
    fn default() -> Scope {
        Scope { text: String::new(), patterns: Vec::new(), hide: true, record_only: false }
    }
}

fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let all = text.lines().enumerate().map(|(i, l)| (i + 1, l.trim()));
    all.filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

impl Scope {
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn set(&mut self, text: &str) {
        self.text = text.trim_end().to_string();
        self.patterns = lines(&self.text).filter_map(|(_, l)| pattern(l)).collect();
    }

    /// The numbers of the lines that are not understood.
    pub fn mistakes(text: &str) -> Vec<usize> {
        lines(text).filter(|(_, l)| pattern(l).is_none()).map(|(n, _)| n).collect()
    }

    /// Adds a line, once.
    pub fn add(&mut self, line: &str) {
        if !self.text.lines().any(|l| l.trim() == line) {
            let gap = if self.text.is_empty() { "" } else { "\n" };
            self.set(&format!("{}{gap}{line}", self.text));
        }
    }

    /// How many patterns there are.
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// With nothing to include, everything is in, apart from what is left out.
    pub fn allows(&self, flow: &Flow) -> bool {
        let (mut wanted, mut found) = (false, false);
        for p in &self.patterns {
            if p.out {
                if p.matches(flow) {
                    return false;
                }
            } else {
                wanted = true;
                found = found || p.matches(flow);
            }
        }
        found || !wanted
    }

    /// Whether its server is in scope, for a flow whose path is no longer the one that was asked for.
    pub fn allows_server(&self, flow: &Flow) -> bool {
        // Lines that ask count without their paths. Lines that leave out count where they leave out all of it.
        let names = |p: &Pattern| {
            (!p.out || matches!(p.path.as_str(), "" | "/"))
                && Pattern { path: String::new(), ..p.clone() }.matches(flow)
        };
        let mut wanted = self.patterns.iter().filter(|p| !p.out).peekable();
        !self.patterns.iter().any(|p| p.out && names(p)) && (wanted.peek().is_none() || wanted.any(names))
    }

    /// Whether a line asks for it, and none leaves it out.
    pub fn names(&self, flow: &Flow) -> bool {
        self.patterns.iter().any(|p| !p.out) && self.allows(flow)
    }

    pub fn records(&self, flow: &Flow) -> bool {
        !self.record_only || self.allows(flow)
    }

    pub fn load(project: &Path) -> Scope {
        let saved = fs::read_to_string(project.join(FILE)).unwrap_or_default();
        let mut scope = Scope::default();
        let has = |word: &str| saved.lines().any(|l| l.trim() == word);
        (scope.hide, scope.record_only) = (!has("@show-all"), has("@record-only"));
        let typed: Vec<&str> = saved.lines().filter(|l| !l.starts_with('@')).collect();
        scope.set(&typed.join("\n"));
        scope
    }

    pub fn save(&self, project: &Path) -> io::Result<()> {
        let mut text = String::new();
        for (on, word) in [(!self.hide, "@show-all"), (self.record_only, "@record-only")] {
            if on {
                text += word;
                text.push('\n');
            }
        }
        text += &self.text;
        private_file().write(true).create(true).truncate(true).open(project.join(FILE))?.write_all(text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(url: &str) -> Flow {
        let (kind, rest) = url.split_once("://").unwrap();
        let (at, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
        let (host, port) = at.split_once(':').unwrap_or((at, "443"));
        let (host, path) = (host.into(), path.into());
        Flow { kind: kind.into(), host, port: port.parse().unwrap(), path, ..Flow::default() }
    }

    #[test]
    fn only_what_is_listed_is_in_and_what_is_left_out_is_not() {
        let mut scope = Scope::default();
        assert!(scope.allows(&flow("https://anything.test/")));
        scope.set("!ads.test");
        assert!(scope.allows(&flow("https://api.test/")) && !scope.allows(&flow("https://ADS.test./x")));

        scope.set("# mine\nhttps://API.test/v2/\n*.shop.test\nlocalhost:8080\nwss://live.test/\n!*/v2/health");
        for url in [
            "https://live.test/feed",
            "https://api.test/v2/items?x=1",
            "http://a.shop.test/",
            "http://localhost:8080/",
            "tls://api.test",
        ] {
            assert!(scope.allows(&flow(url)), "{url}");
        }
        for url in [
            "http://api.test/v2/items",
            "https://api.test/v1",
            "https://shop.test/",
            "https://evilshop.test/",
            "http://localhost:9090/",
            "https://api.test/v2/health",
            "https://other.test/v2/",
        ] {
            assert!(!scope.allows(&flow(url)), "{url}");
        }
        // Whatever the path: for a flow that was moved.
        for url in ["https://api.test/v1", "https://live.test/x", "http://localhost:8080/y"] {
            assert!(scope.allows_server(&flow(url)), "{url}");
        }
        for url in ["http://api.test/v2/", "https://shop.test/", "http://localhost/"] {
            assert!(!scope.allows_server(&flow(url)), "{url}");
        }
        scope.set("!https://a.test/");
        assert!(!scope.allows_server(&flow("https://a.test/x")) && scope.allows_server(&flow("https://b.test/x")));

        // Leaving out a site leaves out the connections to it that were never read as HTTP.
        for line in ["!https://a.test", "!https://a.test/"] {
            scope.set(line);
            assert!(!scope.allows(&flow("tls://a.test")), "{line}");
            assert!(scope.allows(&flow("tcp://a.test")), "{line}");
        }
        assert_eq!(Scope::mistakes("a.test\n\nb.test:port\n!\ntwo words\n*"), [3, 4, 5]);
    }

    #[test]
    fn it_is_kept_with_the_project() {
        let dir = std::env::temp_dir().join(format!("sharkhook-scope-{}", std::process::id()));
        crate::store::private_dir(&dir).unwrap();
        let mut scope = Scope { record_only: true, hide: false, ..Scope::default() };
        scope.add("api.test");
        scope.add("api.test");
        scope.add("!api.test/health");
        scope.save(&dir).unwrap();
        let again = Scope::load(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(again == scope && again.len() == 2);
        assert!(again.records(&flow("https://api.test/")) && !again.records(&flow("https://b.test/")));
    }
}
