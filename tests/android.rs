//! `sharkhook android` against a stand-in for adb that keeps a device's settings in files,
//! writes down its arguments and can fail at any step. No real device is involved.
#![cfg(unix)]

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ADB: &str = r#"#!/bin/sh
D="$FAKE"
echo "$*" >> "$D/log"
if [ "$1" = devices ]; then echo "List of devices attached"; cat "$D/devices"; exit 0; fi
serial=$2; shift 2
grep -q "^$serial	device" "$D/devices" || { echo "error: device '$serial' not found" >&2; exit 1; }
if [ -e "$D/fail" ]; then case "$*" in *"$(cat "$D/fail")"*) echo "error: made to fail" >&2; exit 1;; esac; fi
case "$*" in
"shell settings get global "*) cat "$D/$5" 2>/dev/null || echo null;;
"shell settings put global http_proxy "*)
    [ -e "$D/slow" ] && sleep 0.5
    [ -e "$D/deaf" ] && exit 0
    # Android copies the value to the settings it really uses.
    echo "$6" > "$D/http_proxy"; echo "${6%:*}" > "$D/global_http_proxy_host"; echo "${6##*:}" > "$D/global_http_proxy_port";;
"reverse --no-rebind "*)
    [ -e "$D/reverse" ] && { echo "error: cannot rebind existing socket" >&2; exit 1; }
    echo "$3 $4" > "$D/reverse";;
"reverse --remove "*) rm "$D/reverse";;
"push "*) cp "$2" "$D/pushed"; echo "$3" > "$D/pushed-to";;
*) echo "unexpected: $*" >&2; exit 1;;
esac
"#;

struct Phone(PathBuf);

impl Phone {
    fn new(name: &str) -> Phone {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("android-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        let phone = Phone(dir);
        phone.set("bin/adb", ADB);
        fs::set_permissions(phone.0.join("bin/adb"), fs::Permissions::from_mode(0o755)).unwrap();
        phone.set("devices", "X1\tdevice\n");
        phone
    }

    fn set(&self, file: &str, value: &str) {
        fs::write(self.0.join(file), value).unwrap();
    }

    fn get(&self, file: &str) -> String {
        fs::read_to_string(self.0.join(file)).unwrap_or_default().trim().to_string()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sharkhook"));
        c.env("SHARKHOOK_HOME", self.0.join("home")).env("FAKE", &self.0);
        c.env("PATH", format!("{}:/usr/bin:/bin", self.0.join("bin").display()));
        c.arg("android").args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
        c
    }

    /// Runs to the end.
    fn cli(&self, args: &[&str]) -> (bool, String) {
        let out = self.command(args).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    }

    /// Starts capturing and waits until the device points at us. Returns the port too.
    fn capture(&self) -> (Child, String) {
        let mut child = self.command(&["--listen", "127.0.0.1:0"]).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.as_mut().unwrap()).lines();
        let first = lines.next().unwrap().unwrap();
        let port = first.split(' ').nth(2).unwrap().rsplit(':').next().unwrap().to_string();
        assert!(lines.any(|l| l.unwrap().contains("Not captured")), "it did not start");
        assert_eq!(self.get("http_proxy"), format!("127.0.0.1:{port}"));
        (child, port)
    }

    fn records(&self) -> usize {
        fs::read_dir(self.0.join("home/android")).map_or(0, |d| d.count())
    }

    /// The device has this proxy, no port forwarding of ours, and nothing is left to undo.
    fn is_back(&self, proxy: &str) {
        assert_eq!(self.get("http_proxy"), proxy, "{}", self.get("log"));
        assert!(!self.0.join("reverse").exists(), "{}", self.get("log"));
        assert_eq!(self.records(), 0);
    }
}

/// To the whole group, as a terminal does.
fn signal(child: &Child, name: &str) {
    assert!(Command::new("kill").args([name, "--", &format!("-{}", child.id())]).status().unwrap().success());
}

fn end(mut child: Child) -> (bool, String) {
    let limit = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > limit {
            child.kill().unwrap();
            panic!("it did not stop");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut text = String::new();
    child.stdout.take().unwrap().read_to_string(&mut text).unwrap();
    child.stderr.take().unwrap().read_to_string(&mut text).unwrap();
    (child.wait().unwrap().success(), text)
}

#[test]
fn stopping_puts_the_device_back() {
    for name in ["-INT", "-TERM", "-HUP"] {
        let phone = Phone::new(&format!("stop{name}"));
        let (child, port) = phone.capture();
        assert_eq!(phone.get("reverse"), format!("tcp:{port} tcp:{port}"));
        assert_eq!(phone.get("pushed"), phone.get("home/ca.pem"));
        assert_eq!(phone.get("pushed-to"), "/sdcard/Download/sharkhook-ca.crt");
        signal(&child, name);
        let (ok, text) = end(child);
        assert!(ok && text.contains("X1: proxy turned off again"), "{text}");
        phone.is_back(":0");
    }
}

#[test]
fn the_devices_own_proxy_comes_back() {
    let phone = Phone::new("own");
    phone.set("http_proxy", "old.example:1");
    // What an administrator's app sets does not show in http_proxy.
    phone.set("global_http_proxy_host", "proxy.corp");
    phone.set("global_http_proxy_port", "3128");
    let (child, _) = phone.capture();
    signal(&child, "-INT");
    let (ok, text) = end(child);
    assert!(ok && text.contains("put back to proxy.corp:3128"), "{text}");
    phone.is_back("proxy.corp:3128");

    // The user chose another proxy meanwhile: not ours to touch.
    let (child, _) = phone.capture();
    phone.set("http_proxy", "10.0.0.9:80");
    signal(&child, "-INT");
    assert!(end(child).0);
    phone.is_back("10.0.0.9:80");
}

#[test]
fn a_killed_program_is_undone_later() {
    let phone = Phone::new("killed");
    phone.set("http_proxy", "10.0.0.5:3128");
    let (child, _) = phone.capture();
    signal(&child, "-KILL");
    end(child);
    assert_eq!(phone.records(), 1);
    let (ok, text) = phone.cli(&["--off"]);
    assert!(ok && text.contains("put back to 10.0.0.5:3128"), "{text}");
    phone.is_back("10.0.0.5:3128");
    let (ok, text) = phone.cli(&["--off"]);
    assert!(ok && text.contains("nothing to undo"), "{text}");
    phone.is_back("10.0.0.5:3128");

    // Killed, then started again: the first proxy is still the one that comes back.
    let (child, _) = phone.capture();
    signal(&child, "-KILL");
    end(child);
    let (child, _) = phone.capture();
    signal(&child, "-INT");
    assert!(end(child).0);
    phone.is_back("10.0.0.5:3128");

    // The record is lost too.
    phone.set("http_proxy", "127.0.0.1:8080");
    assert!(phone.cli(&["--off"]).0);
    phone.is_back(":0");
}

#[test]
fn a_failure_half_way_is_undone() {
    for (i, step) in ["push", "reverse --no-rebind", "put global http_proxy 127.0.0.1", "deaf"].iter().enumerate() {
        let phone = Phone::new(&format!("half{i}"));
        phone.set("http_proxy", "10.0.0.5:3128");
        phone.set(if *step == "deaf" { "deaf" } else { "fail" }, step);
        let (ok, text) = phone.cli(&["--listen", "127.0.0.1:0"]);
        assert!(!ok, "{step}: {text}");
        assert!(!text.contains("now sends"), "{step}: {text}");
        phone.is_back("10.0.0.5:3128");
    }
}

#[test]
fn ctrl_c_during_the_change_and_twice_still_undoes_it() {
    let phone = Phone::new("early");
    phone.set("slow", "");
    let child = phone.command(&["--listen", "127.0.0.1:0"]).spawn().unwrap();
    while !phone.get("log").contains("http_proxy 127.0.0.1") {
        std::thread::sleep(Duration::from_millis(5));
    }
    signal(&child, "-INT");
    while !phone.get("log").contains("http_proxy :0") {
        std::thread::sleep(Duration::from_millis(5));
    }
    signal(&child, "-INT");
    assert!(end(child).0);
    phone.is_back(":0");
}

#[test]
fn an_unplugged_device_is_reported_and_undone_when_it_is_back() {
    let phone = Phone::new("unplugged");
    let (child, port) = phone.capture();
    phone.set("devices", "");
    signal(&child, "-INT");
    let (ok, text) = end(child);
    assert!(!ok && text.contains("NOT put back") && text.contains("--off"), "{text}");
    assert_eq!(text.matches("NOT put back").count(), 1, "{text}");
    assert!(!phone.cli(&["--off"]).0);
    assert_eq!((phone.records(), phone.get("http_proxy")), (1, format!("127.0.0.1:{port}")));
    phone.set("devices", "X1\tdevice\n");
    let (ok, text) = phone.cli(&["--off"]);
    assert!(ok, "{text}");
    phone.is_back(":0");
}

#[test]
fn what_cannot_be_put_back_is_not_changed() {
    let cases = [
        ("devices", "", "No Android device was found"),
        ("devices", "X1\tunauthorized\n", "accept the USB debugging question"),
        ("devices", "X1\tdevice\nX2\tdevice\n", "--serial): X1, X2"),
        ("global_proxy_pac_url", "http://corp/p.pac", "proxy script"),
        ("global_http_proxy_exclusion_list", "*.corp", "exceptions"),
        ("http_proxy", "$(reboot):1", "could not put back: $(reboot):1"),
        ("reverse", "tcp:1 tcp:1", "cannot rebind"),
    ];
    for (i, (file, value, message)) in cases.iter().enumerate() {
        let phone = Phone::new(&format!("refused{i}"));
        phone.set(file, value);
        let (ok, text) = phone.cli(&["--listen", "127.0.0.1:0"]);
        assert!(!ok && text.contains(message), "{text}");
        assert!(!phone.get("log").contains(" put "), "{}", phone.get("log"));
        assert!(!phone.get("log").contains("--remove"), "another tool's port was taken away");
        assert_eq!(phone.records(), 0);
        assert_eq!(phone.get(file), value.trim());
    }
    let phone = Phone::new("choose");
    phone.set("devices", "X1\tdevice\n192.168.1.5:5555\tdevice\n");
    let (ok, text) = phone.cli(&["--listen", "127.0.0.1:0", "--serial", "X9"]);
    assert!(!ok && text.contains("X9 is not connected"), "{text}");
    phone.set("deaf", "");
    phone.cli(&["--listen", "127.0.0.1:0", "--serial", "192.168.1.5:5555"]);
    assert!(phone.get("log").contains("-s 192.168.1.5:5555 shell settings put"), "{}", phone.get("log"));
    assert!(!phone.get("log").contains("-s X1"), "{}", phone.get("log"));
}
