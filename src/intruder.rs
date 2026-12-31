//! Sends one request many times, with payloads where the text is marked with `§`. Used by the window, the command
//! line and MCP alike.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::Value;
use time::{Date, Month};
use tokio::io::{AsyncWriteExt, BufReader};

use crate::{
    codec::{self, Op},
    proxy::{Proxy, Target},
    send::{self, Scope},
    store::{changed, clean},
    wire::Head,
};

pub const MARK: char = '§';
/// Most payloads one list may hold.
const MAX_PAYLOADS: usize = 1_000_000;
/// Most requests one attack sends.
pub const MAX_REQUESTS: u64 = 100_000;
/// Positions that can each have a list of their own.
const MAX_SETS: usize = 20;
/// Requests and answers kept for looking at, all together. Past this only the figures are kept.
const MAX_KEPT: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Default, Debug)]
pub enum Attack {
    #[default]
    Sniper,
    Ram,
    Pitchfork,
    Cluster,
    Timing,
}

/// Each with its name in commands, its name on screen and what it does.
pub const ATTACKS: [(Attack, &str, &str, &str); 5] = [
    (
        Attack::Sniper,
        "sniper",
        "Sniper",
        "One list. Each position in turn gets every payload, the others keep their value.",
    ),
    (Attack::Ram, "ram", "Battering ram", "One list. Every position gets the same payload."),
    (
        Attack::Pitchfork,
        "pitchfork",
        "Pitchfork",
        "A list per position, moving together: first with first, second with second.",
    ),
    (Attack::Cluster, "cluster", "Cluster bomb", "A list per position. Every combination is tried."),
    (
        Attack::Timing,
        "timing",
        "Timing",
        "One list, 2 to 50 payloads. Every request opens its own connection ahead of time, so the server meets \
         the whole batch almost together: useful for seeing whether it handles overlapping requests safely.",
    ),
];

/// Timing holds open from this few connections to this many.
pub const TIMING_RANGE: std::ops::RangeInclusive<u64> = 2..=50;

impl Attack {
    /// How many lists it takes.
    pub fn lists(self, positions: usize) -> usize {
        match self {
            Attack::Sniper | Attack::Ram | Attack::Timing => 1,
            _ => positions.clamp(1, MAX_SETS),
        }
    }
}

/// Lists that come with SharkHook. They look for weaknesses and change nothing by themselves.
pub const BUILTIN: [(&str, &str, &[&str]); 8] = [
    (
        "sqli",
        "SQL injection probes",
        &[
            "'",
            "\"",
            "`",
            "')",
            "' OR '1'='1",
            "\" OR \"1\"=\"1",
            "1 AND 1=1",
            "1 AND 1=2",
            "' AND '1'='1",
            "' AND '1'='2",
            "') OR ('1'='1",
            "1 ORDER BY 1",
            "1 ORDER BY 100",
            "' UNION SELECT NULL--",
            "';--",
        ],
    ),
    (
        "xss",
        "Script injection probes",
        &[
            "<sharkhook>",
            "\"'><sharkhook>",
            "<script>alert(1)</script>",
            "\"><svg onload=alert(1)>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert(1)",
            "'-alert(1)-'",
            "</textarea><script>alert(1)</script>",
        ],
    ),
    (
        "traversal",
        "Path traversal",
        &[
            "../",
            "../../../../etc/passwd",
            "..%2f..%2f..%2f..%2fetc%2fpasswd",
            "....//....//....//etc/passwd",
            "%2e%2e/%2e%2e/%2e%2e/etc/passwd",
            "..\\..\\..\\..\\windows\\win.ini",
            "C:\\Windows\\win.ini",
            "/etc/passwd",
        ],
    ),
    (
        "template",
        "Template and expression injection",
        &["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "*{7*7}", "{{7*'7'}}", "${{7*7}}"],
    ),
    (
        "edges",
        "Odd values and limits",
        &[
            "",
            " ",
            "0",
            "-1",
            "1",
            "2147483647",
            "2147483648",
            "-2147483649",
            "99999999999999999999",
            "1.5",
            "1e309",
            "null",
            "undefined",
            "true",
            "false",
            "NaN",
            "[]",
            "{}",
            "%00",
            "%0d%0a",
            "\u{1f600}",
        ],
    ),
    (
        "users",
        "Common user names",
        &[
            "admin",
            "administrator",
            "root",
            "user",
            "test",
            "guest",
            "operator",
            "support",
            "demo",
            "info",
            "api",
            "service",
        ],
    ),
    (
        "passwords",
        "Common weak passwords",
        &[
            "123456",
            "password",
            "12345678",
            "qwerty",
            "123456789",
            "12345",
            "1234",
            "111111",
            "letmein",
            "admin",
            "welcome",
            "monkey",
            "dragon",
            "passw0rd",
            "changeme",
            "Password1!",
        ],
    ),
    (
        "files",
        "Common files and folders",
        &[
            "robots.txt",
            "sitemap.xml",
            ".env",
            ".git/config",
            "admin",
            "login",
            "api",
            "api/v1",
            "swagger.json",
            "openapi.json",
            "graphql",
            "health",
            "metrics",
            "debug",
            "backup.zip",
            ".well-known/security.txt",
        ],
    ),
];

/// Where payloads come from.
#[derive(Clone, PartialEq, Debug)]
pub enum Source {
    /// One per line.
    List(String),
    /// A file with one per line.
    File(String),
    Numbers {
        from: i64,
        to: i64,
        step: i64,
        width: usize,
    },
    /// Days written as YYYY-MM-DD; `format` says how each is sent.
    Dates {
        from: String,
        to: String,
        step: i64,
        format: String,
    },
    /// Every word of these letters, from the shortest to the longest.
    Brute {
        letters: String,
        min: usize,
        max: usize,
    },
    /// The request as it is, this many times.
    Repeat(usize),
    /// Words with letters swapped, such as a for 4.
    Substitute {
        words: String,
        swaps: String,
    },
    /// Words as written, in small letters, in capitals and with a first capital.
    Case(String),
    Builtin(usize),
}

impl Default for Source {
    fn default() -> Source {
        Source::List(String::new())
    }
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty())
}

fn too_many() -> String {
    format!("That makes more than {MAX_PAYLOADS} payloads, the most one list can hold")
}

fn day(text: &str) -> Result<Date, String> {
    let wrong = || format!("{text} is not a day. Write it as 2026-01-31");
    let mut parts = text.trim().splitn(3, '-').map(|p| p.parse::<u32>().map_err(|_| wrong()));
    let mut next = || parts.next().unwrap_or_else(|| Err(wrong()));
    let (year, month, of) = (next()?, next()?, next()?);
    let month = u8::try_from(month).ok().and_then(|m| Month::try_from(m).ok()).ok_or_else(wrong)?;
    Date::from_calendar_date(year as i32, month, u8::try_from(of).map_err(|_| wrong())?).map_err(|_| wrong())
}

impl Source {
    pub fn payloads(&self) -> Result<Vec<String>, String> {
        let out = match self {
            Source::List(text) => words(text).map(str::to_string).take(MAX_PAYLOADS + 1).collect(),
            Source::File(path) => {
                let path = path.trim().trim_matches('"');
                let size = std::fs::metadata(path).map_err(|e| format!("Could not read {path}: {e}"))?.len();
                if size > 64 * 1024 * 1024 {
                    return Err(format!("{path} is larger than 64 MiB"));
                }
                let bytes = std::fs::read(path).map_err(|e| format!("Could not read {path}: {e}"))?;
                words(&String::from_utf8_lossy(&bytes)).map(str::to_string).take(MAX_PAYLOADS + 1).collect()
            }
            &Source::Numbers { from, to, step, width } => {
                if step == 0 {
                    return Err("The step cannot be 0".into());
                }
                let step = i128::from(step.unsigned_abs()) * if to < from { -1 } else { 1 };
                let count = (i128::from(to) - i128::from(from)) / step + 1;
                if count > MAX_PAYLOADS as i128 {
                    return Err(too_many());
                }
                let width = width.min(64);
                (0..count).map(|i| format!("{:0width$}", i128::from(from) + i * step)).collect()
            }
            Source::Dates { from, to, step, format } => {
                let (first, last) = (day(from)?, day(to)?);
                if *step == 0 {
                    return Err("The step cannot be 0".into());
                }
                let step =
                    i64::try_from(step.unsigned_abs().min(36_500)).unwrap_or(1) * if last < first { -1 } else { 1 };
                let mut out = Vec::new();
                let mut at = first;
                while (step > 0 && at <= last) || (step < 0 && at >= last) {
                    let text = format
                        .replace("YYYY", &format!("{:04}", at.year()))
                        .replace("MM", &format!("{:02}", u8::from(at.month())))
                        .replace("DD", &format!("{:02}", at.day()));
                    out.push(text);
                    if out.len() > MAX_PAYLOADS {
                        return Err(too_many());
                    }
                    match at.checked_add(time::Duration::days(step)) {
                        Some(next) => at = next,
                        None => break,
                    }
                }
                out
            }
            Source::Brute { letters, min, max } => {
                let mut abc: Vec<char> = Vec::new();
                letters.chars().for_each(|c| {
                    if !abc.contains(&c) {
                        abc.push(c);
                    }
                });
                if abc.is_empty() || *min == 0 || max < min || *max > 32 {
                    return Err("Give some letters, and lengths from 1 to 32 with the shortest first".into());
                }
                let mut out = Vec::new();
                for length in *min..=*max {
                    let count = abc.len().checked_pow(length as u32).filter(|&n| n <= MAX_PAYLOADS - out.len());
                    for mut n in 0..count.ok_or_else(too_many)? {
                        let mut word = vec![' '; length];
                        for slot in word.iter_mut().rev() {
                            *slot = abc[n % abc.len()];
                            n /= abc.len();
                        }
                        out.push(word.into_iter().collect());
                    }
                }
                out
            }
            &Source::Repeat(times) => {
                if times > MAX_PAYLOADS {
                    return Err(too_many());
                }
                vec![String::new(); times]
            }
            Source::Substitute { words: text, swaps } => {
                let swaps: Vec<(char, char)> = swaps
                    .split([' ', ',', '\n'])
                    .filter_map(|s| s.split_once('=').and_then(|(a, b)| Some((a.chars().next()?, b.chars().next()?))))
                    .collect();
                let mut out = Vec::new();
                for word in words(text) {
                    let mut all = vec![String::new()];
                    for c in word.chars() {
                        let other = swaps.iter().find(|s| s.0 == c).map(|s| s.1);
                        // Past a thousand forms of one word the rest of its letters stay.
                        let split = other.filter(|_| all.len() <= 512);
                        let swapped: Vec<String> = match split {
                            Some(other) => all.iter().map(|w| format!("{w}{other}")).collect(),
                            None => Vec::new(),
                        };
                        all.iter_mut().for_each(|w| w.push(c));
                        all.extend(swapped);
                    }
                    out.append(&mut all);
                    if out.len() > MAX_PAYLOADS {
                        return Err(too_many());
                    }
                }
                out
            }
            Source::Case(text) => {
                let mut out: Vec<String> = Vec::new();
                for word in words(text).take(MAX_PAYLOADS / 4) {
                    let mut letters = word.chars();
                    let first = letters.next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
                    let title = first + &letters.as_str().to_lowercase();
                    let mut forms = vec![word.to_string(), word.to_lowercase(), word.to_uppercase(), title];
                    forms.sort();
                    forms.dedup();
                    out.append(&mut forms);
                }
                out
            }
            &Source::Builtin(which) => {
                BUILTIN.get(which).ok_or("There is no such list")?.2.iter().map(|s| (*s).to_string()).collect()
            }
        };
        match out.len() {
            0 => Err("The payload list is empty".into()),
            n if n > MAX_PAYLOADS => Err(too_many()),
            _ => Ok(out),
        }
    }

    /// As written on a command line or given by MCP.
    pub fn parse(spec: &str) -> Result<Source, String> {
        let wrong = || {
            let names: Vec<&str> = BUILTIN.iter().map(|b| b.0).collect();
            format!(
                "{spec} is not a payload list. Write list:a,b,c or file:PATH or numbers:1..100[:STEP[:WIDTH]] or \
                 dates:2026-01-01..2026-01-31[:STEP[:FORMAT]] or brute:abc:1-3 or repeat:50 or case:a,b or \
                 builtin:NAME, where NAME is one of {}",
                names.join(", ")
            )
        };
        let (kind, rest) = spec.split_once(':').ok_or_else(wrong)?;
        let lines = |s: &str| s.replace(',', "\n");
        let number = |s: &str| s.trim().parse::<i64>().map_err(|_| wrong());
        Ok(match kind {
            "list" => Source::List(lines(rest)),
            "file" => Source::File(rest.to_string()),
            "case" => Source::Case(lines(rest)),
            "repeat" => Source::Repeat(rest.trim().parse().map_err(|_| wrong())?),
            "builtin" => Source::Builtin(BUILTIN.iter().position(|b| b.0 == rest.trim()).ok_or_else(wrong)?),
            "numbers" => {
                let mut parts = rest.split(':');
                let (from, to) = parts.next().and_then(|r| r.split_once("..")).ok_or_else(wrong)?;
                let step = parts.next().map_or(Ok(1), number)?;
                let width = parts.next().map_or(Ok(0), number)?.clamp(0, 64) as usize;
                Source::Numbers { from: number(from)?, to: number(to)?, step, width }
            }
            "dates" => {
                let mut parts = rest.splitn(3, ':');
                let (from, to) = parts.next().and_then(|r| r.split_once("..")).ok_or_else(wrong)?;
                let step = parts.next().map_or(Ok(1), number)?;
                let format = parts.next().unwrap_or("YYYY-MM-DD").to_string();
                Source::Dates { from: from.into(), to: to.into(), step, format }
            }
            "brute" => {
                let (letters, lengths) = rest.rsplit_once(':').ok_or_else(wrong)?;
                let (min, max) = lengths.split_once('-').ok_or_else(wrong)?;
                let length = |s: &str| number(s).map(|n| n.clamp(0, 64) as usize);
                Source::Brute { letters: letters.into(), min: length(min)?, max: length(max)? }
            }
            _ => return Err(wrong()),
        })
    }
}

/// Changes each payload before it is sent.
#[derive(Clone, PartialEq, Debug)]
pub enum Rule {
    Prefix(String),
    Suffix(String),
    Replace(String, String),
    Code(Op),
}

impl Rule {
    pub fn apply(&self, payload: String) -> String {
        match self {
            Rule::Prefix(before) => format!("{before}{payload}"),
            Rule::Suffix(after) => payload + after,
            Rule::Replace(from, to) if !from.is_empty() => payload.replace(from, to),
            Rule::Replace(..) => payload,
            Rule::Code(op) => match codec::apply(*op, payload.as_bytes()) {
                Ok(out) => String::from_utf8_lossy(&out).into_owned(),
                // Not something this can decode: it is sent as it is.
                Err(_) => payload,
            },
        }
    }

    pub fn parse(spec: &str) -> Result<Rule, String> {
        let (kind, rest) = spec.split_once(':').unwrap_or((spec, ""));
        Ok(match kind {
            "prefix" => Rule::Prefix(rest.into()),
            "suffix" => Rule::Suffix(rest.into()),
            "replace" => {
                let (from, to) = rest.split_once('=').ok_or("Write replace:old=new")?;
                Rule::Replace(from.into(), to.into())
            }
            name => Rule::Code(codec::named(name).ok_or_else(|| {
                let names: Vec<&str> = codec::OPS.iter().map(|o| o.1).collect();
                format!("{spec} is not a rule. Write prefix:x, suffix:x, replace:a=b or one of {}", names.join(", "))
            })?),
        })
    }
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Set {
    pub source: Source,
    pub rules: Vec<Rule>,
}

#[derive(Clone)]
pub struct Config {
    pub target: Target,
    /// The request, with plain line ends and positions marked with `§`.
    pub template: String,
    /// The captured request it came from, or nothing. Its line ends are kept.
    pub original: Vec<u8>,
    pub attack: Attack,
    pub sets: Vec<Set>,
    /// URL-encode what would break the address or a form body.
    pub encode: bool,
    pub fix_length: bool,
    pub threads: usize,
    pub delay: Duration,
    pub limit: u64,
    /// Answers containing one of these are marked, whatever the case of the letters.
    pub matches: Vec<String>,
    /// Shows what stands after `extract_after` in each answer, up to `extract_until` or the end of the line.
    pub extract_after: String,
    pub extract_until: String,
    /// Set when a program asked for the attack: each request is then held to it.
    pub scope: Option<Arc<Scope>>,
}

/// The names in `ask[key]`: a list of strings, or one.
fn strings(ask: &Value, key: &str) -> Vec<String> {
    match &ask[key] {
        Value::String(one) => vec![one.clone()],
        Value::Array(all) => all.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    }
}

/// Marks every place one of `values` stands.
fn mark(text: &str, values: &[String]) -> Result<String, String> {
    if let Some(missing) = values.iter().find(|v| v.is_empty() || !text.contains(v.as_str())) {
        return Err(format!("\"{missing}\" is not in the request, so it cannot be marked"));
    }
    let mut out = String::new();
    let mut rest = text;
    // The first one in the text wins, and of two at one place the longer.
    while let Some((at, length)) = values
        .iter()
        .filter_map(|v| rest.find(v.as_str()).map(|at| (at, v.len())))
        .min_by_key(|&(at, length)| (at, usize::MAX - length))
    {
        out.push_str(&rest[..at]);
        out.push(MARK);
        out.push_str(&rest[at..at + length]);
        out.push(MARK);
        rest = &rest[at + length..];
    }
    Ok(out + rest)
}

impl Config {
    /// An attack as the command line and MCP ask for it. `template` has plain line ends; `original` is the captured
    /// request it came from, or nothing. Without `mark` or `§` in the request, its values are marked.
    pub fn asked(target: Target, template: String, original: Vec<u8>, ask: &Value) -> Result<Config, String> {
        let payloads = strings(ask, "payloads");
        if payloads.is_empty() {
            return Err("Give at least one payload list, such as numbers:1..100".into());
        }
        let marks = strings(ask, "mark");
        let template = if !marks.is_empty() {
            mark(&template.replace(MARK, ""), &marks)?
        } else if !template.contains(MARK) && !payloads[0].starts_with("repeat:") {
            auto_mark(&template)
        } else {
            template
        };
        let mut config = Config::new(target, template);
        config.original = original;
        if let Some(name) = ask["attack"].as_str() {
            config.attack =
                ATTACKS.iter().find(|a| a.1 == name).map(|a| a.0).ok_or_else(|| {
                    format!("{name} is not an attack type. Write {}", ATTACKS.map(|a| a.1).join(", "))
                })?;
        }
        if matches!(config.attack, Attack::Sniper | Attack::Ram) && payloads.len() > 1 {
            return Err("sniper and ram take one payload list; pitchfork and cluster take one per position".into());
        }
        let rules = strings(ask, "rules").iter().map(|r| Rule::parse(r)).collect::<Result<Vec<_>, _>>()?;
        let set = |spec: &String| Ok::<_, String>(Set { source: Source::parse(spec)?, rules: rules.clone() });
        config.sets = payloads.iter().map(set).collect::<Result<_, _>>()?;
        let number = |key: &str| ask[key].as_u64();
        config.threads = number("threads").map_or(config.threads, |n| n.clamp(1, 50) as usize);
        config.delay = Duration::from_millis(number("delay_ms").unwrap_or(0));
        config.limit = number("limit").unwrap_or(config.limit);
        config.matches = strings(ask, "match");
        config.extract_after = ask["extract"].as_str().unwrap_or_default().into();
        config.extract_until = ask["extract_until"].as_str().unwrap_or_default().into();
        config.encode = ask["encode"].as_bool().unwrap_or(true);
        config.fix_length = ask["fix_length"].as_bool().unwrap_or(true);
        Ok(config)
    }

    pub fn new(target: Target, template: String) -> Config {
        Config {
            target,
            template,
            original: Vec::new(),
            attack: Attack::Sniper,
            sets: vec![Set::default()],
            encode: true,
            fix_length: true,
            threads: 5,
            delay: Duration::ZERO,
            limit: MAX_REQUESTS,
            matches: Vec::new(),
            extract_after: String::new(),
            extract_until: String::new(),
            scope: None,
        }
    }
}

/// How one request went.
#[derive(Clone, Default)]
pub struct Row {
    /// 0 is the request without payloads, to compare the others with.
    pub n: u64,
    pub payloads: Vec<String>,
    pub status: u16,
    pub length: usize,
    pub millis: u64,
    pub error: String,
    pub matched: bool,
    pub extracted: String,
    pub request: Arc<Vec<u8>>,
    pub response: Arc<Vec<u8>>,
}

impl Row {
    /// One line of a table, headed by `Row::HEAD`.
    pub fn line(&self) -> String {
        let status = if self.status == 0 { "-".into() } else { self.status.to_string() };
        let payloads = if self.n == 0 { "(as it is)".into() } else { self.payloads.join(" | ") };
        let mut out = format!("{:>6}  {status:<6}  {:>8}  {:>6}  {payloads}", self.n, self.length, self.millis);
        if self.matched {
            out.push_str("  [matched]");
        }
        for (name, text) in [("found", &self.extracted), ("error", &self.error)] {
            if !text.is_empty() {
                out.push_str(&format!("  [{name}: {text}]"));
            }
        }
        // Payloads and answers are not to be trusted on a terminal.
        clean(&out)
    }

    pub const HEAD: &str = "number  status    length      ms  payload";
}

pub struct Job {
    pub config: Config,
    pieces: Vec<String>,
    bases: Vec<String>,
    lists: Vec<Vec<String>>,
    /// Lists that leave the marked value as it is.
    repeats: Vec<bool>,
    /// Whether the request is a form body, worked out once instead of on every request.
    form: bool,
    /// Whether the jar's cookies apply: off when a cookie is itself a marked position.
    uses_jar: bool,
    /// Requests, the one without payloads included.
    pub total: u64,
    next: AtomicU64,
    stop: AtomicBool,
    paused: AtomicBool,
    finished: AtomicBool,
    pub rows: Mutex<Vec<Row>>,
    kept: AtomicUsize,
}

/// How many positions are marked, or why the marks are wrong.
pub fn positions(template: &str) -> Result<usize, String> {
    match template.matches(MARK).count() {
        n if n % 2 == 0 => Ok(n / 2),
        _ => Err("A § has no partner: each position needs one before it and one after it".into()),
    }
}

impl Job {
    pub fn new(config: Config) -> Result<Arc<Job>, String> {
        let count = positions(&config.template)?;
        let mut pieces = Vec::new();
        let mut bases = Vec::new();
        for (i, text) in config.template.split(MARK).enumerate() {
            if i % 2 == 0 { pieces.push(text.to_string()) } else { bases.push(text.to_string()) }
        }
        let repeating = matches!(config.sets.first().map(|s| &s.source), Some(Source::Repeat(_)));
        if count == 0 && !repeating {
            return Err("Mark at least one position with §, or choose \"Repeat\" to send it as it is".into());
        }
        if matches!(config.attack, Attack::Pitchfork | Attack::Cluster) && count > MAX_SETS {
            return Err(format!("This attack type takes at most {MAX_SETS} positions"));
        }
        let wanted = config.attack.lists(count);
        if config.sets.len() < wanted {
            return Err(format!("This needs {wanted} payload lists, one per position"));
        }
        let mut lists = Vec::new();
        let mut repeats = Vec::new();
        for (i, set) in config.sets.iter().take(wanted).enumerate() {
            let fail = |e| if wanted > 1 { format!("List {}: {e}", i + 1) } else { e };
            let mut values = set.source.payloads().map_err(fail)?;
            for rule in &set.rules {
                let mut size = 0;
                let changed = values.into_iter().map(|v| {
                    let v = rule.apply(v);
                    size += v.len();
                    (size <= MAX_KEPT).then_some(v)
                });
                values = changed.collect::<Option<_>>().ok_or_else(|| fail("The rules make too much".to_string()))?;
            }
            repeats.push(matches!(set.source, Source::Repeat(_)));
            lists.push(values);
        }
        let tries = match config.attack {
            Attack::Sniper => (lists[0].len() as u64).saturating_mul(count.max(1) as u64),
            Attack::Ram | Attack::Timing => lists[0].len() as u64,
            Attack::Pitchfork => lists.iter().map(|l| l.len() as u64).min().unwrap_or(0),
            Attack::Cluster => lists.iter().fold(1_u64, |n, l| n.saturating_mul(l.len() as u64)),
        };
        if config.attack == Attack::Timing && !TIMING_RANGE.contains(&tries) {
            return Err(format!(
                "Timing takes from {} to {} payloads, one connection for each",
                TIMING_RANGE.start(),
                TIMING_RANGE.end()
            ));
        }
        let total = tries.min(config.limit.min(MAX_REQUESTS)) + 1;
        let form = config.template.to_ascii_lowercase().contains("x-www-form-urlencoded");
        let cookie =
            |l: &str| l.contains(MARK) && l.split_once(':').is_some_and(|h| h.0.eq_ignore_ascii_case("cookie"));
        let uses_jar = !config.template.lines().any(cookie);
        Ok(Arc::new(Job {
            config,
            pieces,
            bases,
            lists,
            repeats,
            form,
            uses_jar,
            total,
            next: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            rows: Mutex::default(),
            kept: AtomicUsize::new(0),
        }))
    }

    /// The payload for each position of request `n`; `None` keeps the marked value.
    fn slots(&self, n: u64) -> Vec<Option<&str>> {
        let mut slots = vec![None; self.bases.len()];
        let Some(k) = n.checked_sub(1) else { return slots };
        let value = |list: usize, k: u64| {
            let values = &self.lists[list];
            (!self.repeats[list]).then(|| values[(k % values.len() as u64) as usize].as_str())
        };
        match self.config.attack {
            Attack::Sniper => {
                let size = self.lists[0].len() as u64;
                if let Some(slot) = slots.get_mut((k / size) as usize) {
                    *slot = value(0, k % size);
                }
            }
            Attack::Ram | Attack::Timing => slots.iter_mut().for_each(|slot| *slot = value(0, k)),
            Attack::Pitchfork => slots.iter_mut().enumerate().for_each(|(i, slot)| *slot = value(i, k)),
            Attack::Cluster => {
                // The first list turns fastest.
                let mut rest = k;
                for (i, slot) in slots.iter_mut().enumerate() {
                    *slot = value(i, rest);
                    rest /= self.lists[i].len() as u64;
                }
            }
        }
        slots
    }

    /// The bytes of a request with these payloads.
    fn request(&self, slots: &[Option<&str>]) -> Vec<u8> {
        let mut text = self.pieces[0].clone();
        for (i, slot) in slots.iter().enumerate() {
            let in_address = !text.contains('\n');
            let in_form = self.form && text.contains("\n\n");
            match slot {
                Some(payload) if self.config.encode && (in_address || in_form) => text.push_str(&safe(payload)),
                Some(payload) => text.push_str(payload),
                None => text.push_str(&self.bases[i]),
            }
            text.push_str(&self.pieces[i + 1]);
        }
        send::wire_bytes(&text, &self.config.original, self.config.fix_length)
    }

    /// Request `n` without what the cookie jar added to it, to be edited and perhaps sent elsewhere.
    pub fn typed(&self, n: u64) -> Vec<u8> {
        self.request(&self.slots(n))
    }

    /// `request`, with the jar's cookies unless a cookie is what is being tried.
    fn with_cookies(&self, proxy: &Proxy, request: Vec<u8>) -> Vec<u8> {
        if !self.uses_jar {
            return request;
        }
        proxy.with_cookies(&self.config.target, &request).unwrap_or(request)
    }

    /// The payloads request `n` was sent with, as shown next to its row.
    fn payloads_of(&self, slots: &[Option<&str>]) -> Vec<String> {
        match self.config.attack {
            // One payload says it all.
            Attack::Sniper | Attack::Ram | Attack::Timing => {
                slots.iter().flatten().take(1).map(|s| (*s).to_string()).collect()
            }
            _ => slots.iter().flatten().map(|s| (*s).to_string()).collect(),
        }
    }

    /// Turns what came back, or the error instead, into the row for request `n`.
    fn row(&self, n: u64, payloads: Vec<String>, request: Vec<u8>, answer: Result<send::Answer, String>) -> Row {
        let mut row = Row { n, payloads, ..Row::default() };
        match answer {
            Ok(answer) => {
                (row.status, row.length, row.millis) = (answer.status, answer.bytes.len(), answer.millis);
                if !self.config.matches.is_empty() || !self.config.extract_after.is_empty() {
                    let text = send::readable(&answer.bytes);
                    let lower = text.to_lowercase();
                    row.matched =
                        self.config.matches.iter().any(|m| !m.is_empty() && lower.contains(&m.to_lowercase()));
                    row.extracted = between(&text, &self.config.extract_after, &self.config.extract_until);
                }
                row.response = Arc::new(answer.bytes);
            }
            Err(e) => row.error = e,
        }
        row.request = Arc::new(request);
        let size = row.request.len() + row.response.len();
        if self.kept.fetch_add(size, Ordering::Relaxed) + size > MAX_KEPT {
            (row.request, row.response) = Default::default();
        }
        row
    }

    async fn one(&self, proxy: &Proxy, n: u64, kept: &mut send::Kept) {
        let slots = self.slots(n);
        let request = self.with_cookies(proxy, self.request(&slots));
        let payloads = self.payloads_of(&slots);
        let allowed = self.config.scope.as_ref().map_or(Ok(()), |s| s.check(&self.config.target, &request));
        let answer = match allowed {
            Ok(()) => proxy.send(&self.config.target, &request, kept, send::WAIT).await.map_err(|e| e.to_string()),
            Err(why) => Err(why),
        };
        let row = self.row(n, payloads, request, answer);
        self.rows.lock().unwrap().push(row);
        changed();
    }

    /// Opens one connection per request ahead of time, writes everything but each request's last byte, then lets
    /// every last byte go right after the other with nothing else in between: the usual way to have a server meet
    /// a whole batch of requests almost together, to see whether it handles them safely.
    async fn burst(&self, proxy: &Proxy) {
        let mut opened = Vec::new();
        for n in 1..self.total {
            while self.is_paused() && !self.stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let slots = self.slots(n);
            let request = self.with_cookies(proxy, self.request(&slots));
            let payloads = self.payloads_of(&slots);
            if let Err(why) = self.config.scope.as_ref().map_or(Ok(()), |s| s.check(&self.config.target, &request)) {
                self.rows.lock().unwrap().push(self.row(n, payloads, request, Err(why)));
                changed();
                continue;
            }
            let alpn = vec![b"http/1.1".to_vec()];
            match tokio::time::timeout(send::WAIT, proxy.connect(&self.config.target, alpn)).await {
                Ok(Ok((io, _))) => opened.push((n, payloads, request, BufReader::with_capacity(32 * 1024, io))),
                Ok(Err(e)) => {
                    self.rows.lock().unwrap().push(self.row(n, payloads, request, Err(e.to_string())));
                    changed();
                }
                Err(_) => {
                    let row = self.row(n, payloads, request, Err("connection timed out".into()));
                    self.rows.lock().unwrap().push(row);
                    changed();
                }
            }
        }
        if self.stop.load(Ordering::Relaxed) {
            return;
        }
        // Held back until every connection is ready for it: only this last, small write is left for the release.
        let mut armed = Vec::new();
        for (n, payloads, request, mut io) in opened {
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let last = request.len().saturating_sub(1);
            let ready = io.write_all(&request[..last]).await.and(io.flush().await);
            match ready {
                Ok(()) => armed.push((n, payloads, request, io)),
                Err(e) => {
                    self.rows.lock().unwrap().push(self.row(n, payloads, request, Err(e.to_string())));
                    changed();
                }
            }
        }
        let released = Instant::now();
        for (_, _, request, io) in &mut armed {
            let last = request.len().saturating_sub(1);
            let _ = io.write_all(&request[last..]).await;
        }
        let mut workers = tokio::task::JoinSet::new();
        for (n, payloads, request, mut io) in armed {
            let method = Head(request.iter().take(128).copied().collect()).method();
            workers.spawn(async move {
                let answer = send::read_answer(&mut io, &method, send::WAIT, released).await;
                (n, payloads, request, answer)
            });
        }
        while let Some(done) = workers.join_next().await {
            if let Ok((n, payloads, request, answer)) = done {
                let row = self.row(n, payloads, request, answer.map_err(|e| e.to_string()));
                self.rows.lock().unwrap().push(row);
                changed();
            }
        }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    pub fn pause(&self, pause: bool) {
        self.paused.store(pause, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    /// Sends everything. The request without payloads goes first and alone.
    pub async fn run(self: Arc<Job>, proxy: Arc<Proxy>) {
        self.one(&proxy, 0, &mut None).await;
        if self.config.attack == Attack::Timing {
            self.burst(&proxy).await;
            self.finished.store(true, Ordering::Relaxed);
            changed();
            return;
        }
        self.next.store(1, Ordering::Relaxed);
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..self.config.threads.clamp(1, 50) {
            let (job, proxy) = (self.clone(), proxy.clone());
            workers.spawn(async move {
                let mut kept = None;
                while !job.stop.load(Ordering::Relaxed) {
                    if job.is_paused() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    let n = job.next.fetch_add(1, Ordering::Relaxed);
                    if n >= job.total {
                        break;
                    }
                    job.one(&proxy, n, &mut kept).await;
                    // No pause after the last one, and Stop is heard during it.
                    let until = tokio::time::Instant::now() + job.config.delay;
                    while job.next.load(Ordering::Relaxed) < job.total && !job.stop.load(Ordering::Relaxed) {
                        let left = until.saturating_duration_since(tokio::time::Instant::now());
                        if left.is_zero() {
                            break;
                        }
                        tokio::time::sleep(left.min(Duration::from_millis(100))).await;
                    }
                }
            });
        }
        while workers.join_next().await.is_some() {}
        self.finished.store(true, Ordering::Relaxed);
        changed();
    }
}

/// What would end or split an address or a form value, as `%XX`. `%` itself stays: payloads may use it.
fn safe(payload: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(payload.len());
    for b in payload.bytes() {
        if b <= b' ' || b >= 0x7f || b"\"#&+<>;={}|\\^`".contains(&b) {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xf) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn between(text: &str, after: &str, until: &str) -> String {
    if after.is_empty() {
        return String::new();
    }
    let Some((_, rest)) = text.split_once(after) else { return String::new() };
    let end = if until.is_empty() { rest.find(['\r', '\n']) } else { rest.find(until) };
    rest[..end.unwrap_or(rest.len())].chars().take(200).collect()
}

/// Rows as CSV. A cell a spreadsheet would run as a formula gets a quote in front.
pub fn csv(rows: &[Row]) -> String {
    let cell = |s: &str| {
        let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
        format!("\"{guard}{}\"", s.replace('"', "\"\""))
    };
    let mut out = String::from("request,payloads,status,length,milliseconds,error,matched,extracted\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            r.n,
            cell(&r.payloads.join(" | ")),
            r.status,
            r.length,
            r.millis,
            cell(&r.error),
            r.matched,
            cell(&r.extracted)
        ));
    }
    out
}

/// Marks the values a request carries: in its address, its cookies and its form or JSON body.
pub fn auto_mark(request: &str) -> String {
    let text = request.replace(MARK, "");
    let (head, body) = match text.split_once("\n\n") {
        Some((head, body)) => (head, Some(body)),
        None => (text.as_str(), None),
    };
    // `name=value&name=value`, with the values marked.
    let pairs = |all: &str, between: char| {
        all.split(between)
            .map(|pair| match pair.split_once('=') {
                Some((name, value)) => format!("{name}={MARK}{value}{MARK}"),
                None => pair.to_string(),
            })
            .collect::<Vec<_>>()
            .join(&between.to_string())
    };
    let mut lines: Vec<String> = head.lines().map(str::to_string).collect();
    if let Some(first) = lines.first_mut()
        && let Some((before, rest)) = first.split_once('?')
    {
        let (query, after) = rest.split_once(' ').map_or((rest, String::new()), |(q, a)| (q, format!(" {a}")));
        *first = format!("{before}?{}{after}", pairs(query, '&'));
    }
    for line in lines.iter_mut().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("cookie")
        {
            *line = format!("{name}: {}", pairs(value.trim_start(), ';'));
        }
    }
    let mut out = lines.join("\n");
    if let Some(body) = body {
        out.push_str("\n\n");
        let start = body.trim_start();
        if start.starts_with(['{', '[']) {
            out.push_str(&mark_json(body));
        } else if head.to_ascii_lowercase().contains("x-www-form-urlencoded") {
            out.push_str(&pairs(body, '&'));
        } else {
            out.push_str(body);
        }
    }
    out
}

/// Marks every value in JSON, and leaves the names and the layout as they are.
fn mark_json(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some(c) = rest.chars().next() {
        if c == '"' {
            let mut escaped = false;
            let end = rest.char_indices().skip(1).find(|&(_, c)| {
                let closes = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                closes
            });
            let Some((end, _)) = end else { break };
            let is_name = rest[end + 1..].trim_start().starts_with(':');
            if is_name {
                out.push_str(&rest[..=end]);
            } else {
                out.push_str(&format!("\"{MARK}{}{MARK}\"", &rest[1..end]));
            }
            rest = &rest[end + 1..];
        } else if c.is_ascii_alphanumeric() || c == '-' {
            let end = rest.find([',', '}', ']', ' ', '\n', '\t']).unwrap_or(rest.len());
            out.push_str(&format!("{MARK}{}{MARK}", &rest[..end]));
            rest = &rest[end..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(template: &str, attack: Attack, lists: &[&str]) -> Arc<Job> {
        let mut config = Config::new(send::target("http://a.test").unwrap(), template.into());
        config.attack = attack;
        config.sets = lists.iter().map(|l| Set { source: Source::parse(l).unwrap(), rules: Vec::new() }).collect();
        Job::new(config).unwrap()
    }

    fn all(job: &Job) -> Vec<String> {
        (1..job.total).map(|n| String::from_utf8(job.request(&job.slots(n))).unwrap()).collect()
    }

    #[test]
    fn each_attack_type_fills_the_positions_its_way() {
        let line = |attack, lists: &[&str]| {
            let job = job("GET /§a§/§b§ HTTP/1.1", attack, lists);
            all(&job).iter().map(|r| r.split(' ').nth(1).unwrap().to_string()).collect::<Vec<_>>()
        };
        assert_eq!(line(Attack::Sniper, &["list:1,2"]), ["/1/b", "/2/b", "/a/1", "/a/2"]);
        assert_eq!(line(Attack::Ram, &["list:1,2"]), ["/1/1", "/2/2"]);
        assert_eq!(line(Attack::Pitchfork, &["list:1,2,3", "list:x,y"]), ["/1/x", "/2/y"]);
        assert_eq!(line(Attack::Cluster, &["list:1,2", "list:x,y"]), ["/1/x", "/2/x", "/1/y", "/2/y"]);
        assert_eq!(job("GET /§a§ HTTP/1.1", Attack::Sniper, &["list:1"]).slots(0), [None]);
    }

    #[test]
    fn payloads_are_encoded_only_where_they_would_break_the_request() {
        let template = "POST /?q=§1§ HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\nX: §2§\n\nb=§3§";
        let job = job(template, Attack::Ram, &["list:a b&c"]);
        let sent = &all(&job)[0];
        assert!(sent.starts_with("POST /?q=a%20b%26c HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("X: a b&c\r\n"), "{sent}");
        assert!(sent.contains("Content-Length: 11\r\n") && sent.ends_with("\r\n\r\nb=a%20b%26c"), "{sent}");
    }

    #[test]
    fn generators_and_rules_make_what_they_say() {
        let make = |spec: &str| Source::parse(spec).unwrap().payloads().unwrap();
        assert_eq!(make("numbers:8..10:1:3"), ["008", "009", "010"]);
        assert_eq!(make("numbers:2..-2:2"), ["2", "0", "-2"]);
        assert_eq!(make("dates:2028-02-28..2028-03-01:1:DD/MM"), ["28/02", "29/02", "01/03"]);
        assert_eq!(make("brute:ab:1-2"), ["a", "b", "aa", "ab", "ba", "bb"]);
        assert_eq!(make("case:aB"), ["AB", "Ab", "aB", "ab"]);
        let swapped = Source::Substitute { words: "pass".into(), swaps: "a=4 s=5".into() };
        assert_eq!(swapped.payloads().unwrap().len(), 8);
        assert!(make("builtin:sqli").len() > 10 && make("repeat:3") == ["", "", ""]);
        for wrong in ["numbers:1", "brute:ab:3-1", "nope", "builtin:nope", "numbers:1..99999999"] {
            assert!(Source::parse(wrong).and_then(|s| s.payloads()).is_err(), "{wrong}");
        }
        let rules = ["prefix:<", "suffix:>", "replace:<=[", "base64-encode"];
        let out = rules.iter().fold("x".to_string(), |v, r| Rule::parse(r).unwrap().apply(v));
        assert_eq!(out, codec::base64(b"[x>"));
    }

    #[test]
    fn values_are_found_and_marked() {
        let request =
            "POST /a?id=7&x=&flag HTTP/1.1\nCookie: s=abc; t=1\n\n{\"n\": 5, \"s\": \"a\\\"b\", \"l\": [true]}";
        let marked = auto_mark(request);
        assert_eq!(
            marked,
            "POST /a?id=§7§&x=§§&flag HTTP/1.1\nCookie: s=§abc§; t=§1§\n\n{\"n\": §5§, \"s\": \"§a\\\"b§\", \"l\": [§true§]}"
        );
        assert_eq!(marked.replace(MARK, ""), request);
        assert!(positions("a§b").is_err() && positions("§a§ §§") == Ok(2));
    }

    #[test]
    fn results_read_well_in_a_spreadsheet() {
        let row = Row { n: 1, payloads: vec!["=1+1".into()], extracted: "say \"hi\"".into(), ..Row::default() };
        assert!(csv(&[row]).ends_with("1,\"'=1+1\",0,0,0,\"\",false,\"say \"\"hi\"\"\"\n"));
        assert_eq!(between("id: 42\nx", "id: ", ""), "42");
    }

    #[tokio::test]
    async fn an_attack_reaches_the_server_and_reads_its_answers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut got = vec![0; 4096];
                    // Several requests on one connection, each small enough to come in one read.
                    while let Ok(n @ 1..) = tcp.read(&mut got).await {
                        let line = String::from_utf8_lossy(&got[..n]).lines().next().unwrap_or_default().to_string();
                        let status = if line.contains("/9 ") { "500 Oops" } else { "200 OK" };
                        let body = format!("you asked: {line}");
                        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                        if tcp.write_all(answer.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("sharkhook-intruder-{}", std::process::id()));
        let store = crate::store::Store::open(&dir).unwrap();
        let proxy = Arc::new(Proxy::new(store, crate::ca::Ca::load_or_create(&dir).unwrap(), false));
        let target = send::target(&format!("http://127.0.0.1:{port}")).unwrap();
        let mut config = Config::new(target, "GET /§x§ HTTP/1.1\nHost: a.test".into());
        config.sets[0].source = Source::parse("numbers:1..20").unwrap();
        (config.threads, config.matches, config.extract_after) = (4, vec!["/7 ".into()], "asked: ".into());
        let job = Job::new(config).unwrap();
        job.clone().run(proxy.clone()).await;
        let mut rows = job.rows.lock().unwrap().clone();
        rows.sort_by_key(|r| r.n);
        assert!(job.is_finished() && rows.len() == 21 && rows.iter().all(|r| r.error.is_empty()));
        assert_eq!(rows.iter().filter(|r| r.matched).map(|r| r.n).collect::<Vec<_>>(), [7]);
        assert_eq!(rows.iter().filter(|r| r.status == 500).map(|r| r.n).collect::<Vec<_>>(), [9]);
        assert_eq!(rows[3].extracted, "GET /3 HTTP/1.1");
        // Stop is heard during a long pause between requests.
        let mut config = job.config.clone();
        (config.threads, config.delay) = (1, Duration::from_secs(3600));
        let slow = Job::new(config).unwrap();
        let running = tokio::spawn(slow.clone().run(proxy.clone()));
        while slow.rows.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        slow.stop();
        tokio::time::timeout(Duration::from_secs(5), running).await.expect("stopped").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// How many requests a Sniper attack gets through a local server each second. Run with `--nocapture` to see the
    /// number; the point is to catch a regression in how fast requests are built and sent, not to pin a number.
    #[tokio::test]
    async fn requests_are_sent_as_fast_as_the_server_can_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut got = vec![0; 4096];
                    while let Ok(1..) = tcp.read(&mut got).await {
                        let body = b"ok";
                        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        if tcp.write_all(&[head.as_bytes(), body].concat()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("sharkhook-intruder-bench-{}", std::process::id()));
        let store = crate::store::Store::open(&dir).unwrap();
        let proxy = Arc::new(Proxy::new(store, crate::ca::Ca::load_or_create(&dir).unwrap(), false));
        let target = send::target(&format!("http://127.0.0.1:{port}")).unwrap();
        let count = 5_000;
        let mut config = Config::new(
            target,
            "POST / HTTP/1.1\nHost: a.test\nUser-Agent: SharkHook\nAccept: */*\nContent-Type: \
             application/x-www-form-urlencoded\n\nq=§x§"
                .into(),
        );
        config.sets[0].source = Source::parse(&format!("numbers:1..{count}")).unwrap();
        config.threads = 20;
        let job = Job::new(config).unwrap();
        let started = std::time::Instant::now();
        job.clone().run(proxy.clone()).await;
        let elapsed = started.elapsed();
        let rows = job.rows.lock().unwrap().clone();
        assert!(job.is_finished());
        assert_eq!(rows.len() as u64, count + 1);
        let length = rows[0].length;
        assert!(length > 0 && rows.iter().all(|r| r.error.is_empty() && r.status == 200 && r.length == length));
        eprintln!(
            "intruder throughput: {} requests in {elapsed:?} ({:.0} req/s)",
            rows.len(),
            rows.len() as f64 / elapsed.as_secs_f64()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A server that counts how many requests it has fully received but not yet answered, so a test can tell
    /// whether a batch really reached it together: `peak` is the most that were ever inside at once.
    async fn critical_section_server(peak: Arc<AtomicUsize>) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let inside = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = server.accept().await {
                let (inside, peak) = (inside.clone(), peak.clone());
                tokio::spawn(async move {
                    // A real server reads until it has the whole request, however many packets that took.
                    let mut got = Vec::new();
                    let mut chunk = [0; 4096];
                    loop {
                        match tcp.read(&mut chunk).await {
                            Ok(0) => return,
                            Ok(n) => got.extend_from_slice(&chunk[..n]),
                            Err(_) => return,
                        }
                        if got.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    inside.fetch_sub(1, Ordering::SeqCst);
                    let answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
                    let _ = tcp.write_all(answer).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn timing_reaches_the_server_together_where_one_by_one_sending_does_not() {
        let dir = std::env::temp_dir().join(format!("sharkhook-timing-{}", std::process::id()));
        let store = crate::store::Store::open(&dir).unwrap();
        let proxy = Arc::new(Proxy::new(store, crate::ca::Ca::load_or_create(&dir).unwrap(), false));
        let template = "GET / HTTP/1.1\nHost: a.test".to_string();

        // Sent one by one, waiting for each answer before the next request: never more than one inside at once.
        let peak = Arc::new(AtomicUsize::new(0));
        let port = critical_section_server(peak.clone()).await;
        let target = send::target(&format!("http://127.0.0.1:{port}")).unwrap();
        let mut config = Config::new(target, template.clone());
        config.sets[0].source = Source::Repeat(10);
        config.threads = 1;
        let job = Job::new(config).unwrap();
        job.clone().run(proxy.clone()).await;
        assert!(job.is_finished() && job.rows.lock().unwrap().iter().all(|r| r.error.is_empty()));
        assert_eq!(peak.load(Ordering::SeqCst), 1, "sent one by one, the server must never see two at once");

        // Timing: every connection is opened and readied first, so the batch meets the server together.
        let peak = Arc::new(AtomicUsize::new(0));
        let port = critical_section_server(peak.clone()).await;
        let target = send::target(&format!("http://127.0.0.1:{port}")).unwrap();
        let mut config = Config::new(target, template);
        config.attack = Attack::Timing;
        config.sets[0].source = Source::Repeat(10);
        let job = Job::new(config).unwrap();
        job.clone().run(proxy.clone()).await;
        let rows = job.rows.lock().unwrap().clone();
        assert!(job.is_finished() && rows.len() == 11, "{}", rows.len());
        assert!(rows.iter().all(|r| r.error.is_empty()), "{:?}", rows.iter().map(|r| &r.error).collect::<Vec<_>>());
        assert!(peak.load(Ordering::SeqCst) > 1, "the batch must reach the server overlapping, not one by one");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn stopping_before_a_timing_batch_opens_nothing() {
        let dir = std::env::temp_dir().join(format!("sharkhook-timing-stop-{}", std::process::id()));
        let store = crate::store::Store::open(&dir).unwrap();
        let proxy = Arc::new(Proxy::new(store, crate::ca::Ca::load_or_create(&dir).unwrap(), false));
        let mut config = Config::new(send::target("http://127.0.0.1:1").unwrap(), "GET / HTTP/1.1".into());
        config.attack = Attack::Timing;
        config.sets[0].source = Source::Repeat(50);
        let job = Job::new(config).unwrap();
        job.stop();
        job.burst(&proxy).await;
        assert!(job.rows.lock().unwrap().is_empty(), "a Stop already asked for must be heard before the first open");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn timing_takes_from_two_to_fifty_payloads() {
        let make = |times| {
            let mut config = Config::new(send::target("http://a.test").unwrap(), "GET / HTTP/1.1".into());
            config.attack = Attack::Timing;
            config.sets[0].source = Source::Repeat(times);
            Job::new(config)
        };
        assert!(make(1).is_err() && make(51).is_err());
        assert_eq!(make(2).unwrap().total, 3);
        assert_eq!(make(50).unwrap().total, 51);
    }
}
