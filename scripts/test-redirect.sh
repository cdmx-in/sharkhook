#!/bin/sh
# Checks the iptables REDIRECT path: scripts/test-redirect.sh PATH/TO/sharkhook
# Needs root. Works in its own network namespace, so the machine's own rules are never touched.
set -eu
if [ "${1:-}" != --inside ]; then
    exec unshare -n "$0" --inside "$(realpath "$1")"
fi
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ] || { echo "not in a namespace"; exit 1; }
sharkhook=$2
dir=$(mktemp -d)
export SHARKHOOK_HOME="$dir/home"
pids=
trap 'kill $pids 2>/dev/null; rm -rf "$dir"' EXIT

ip link set lo up
ip addr add 10.9.9.9/32 dev lo
ip -6 addr add fd00::9/128 dev lo nodad
mkdir "$dir/www" && echo hello > "$dir/www/index.html"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=site.test -keyout "$dir/key" -out "$dir/cert" 2>/dev/null
python3 -I -m http.server -b 10.9.9.9 -d "$dir/www" 80 >/dev/null 2>&1 & pids="$pids $!"
python3 -I -m http.server -b fd00::9 -d "$dir/www" 80 >/dev/null 2>&1 & pids="$pids $!"
(cd "$dir/www" && exec openssl s_server -quiet -accept 10.9.9.9:443 -cert ../cert -key ../key -WWW) >/dev/null 2>&1 &
pids="$pids $!"
python3 -I -c 'import socket
s = socket.create_server(("10.9.9.9", 25))
while 1: s.accept()[0].sendall(b"220 mail\r\n")' & pids="$pids $!"
"$sharkhook" run --insecure --listen none --transparent 8443 --transparent '[::1]:8443' >"$dir/out" 2>&1 &
pids="$pids $!"
sleep 1
app() { setpriv --reuid=65534 --clear-groups timeout 5 "$@"; }
fail() { echo "FAILED: $1"; cat "$dir/out"; "$sharkhook" list; exit 1; }
listed() { "$sharkhook" list | grep -qF "$1" || fail "no flow $1"; }

iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner 65534 -j REDIRECT --to-ports 8443
ip6tables -t nat -A OUTPUT -p tcp -m owner --uid-owner 65534 -j REDIRECT --to-ports 8443
[ "$(app curl -s --resolve site.test:80:10.9.9.9 http://site.test/)" = hello ] || fail http
listed http://site.test/
[ "$(app curl -s 'http://[fd00::9]/')" = hello ] || fail ipv6
listed fd00::9
# The certificate is written for its owner only; the app is another user.
install -m 644 "$SHARKHOOK_HOME/ca.pem" "$dir/ca.pem"
chmod 755 "$dir"
[ "$(app curl -s --cacert "$dir/ca.pem" --resolve site.test:443:10.9.9.9 https://site.test/index.html)" = hello ] ||
    fail https
listed https://site.test/
app python3 -I -c 'import socket
assert socket.create_connection(("10.9.9.9", 25)).recv(9) == b"220 mail\r"' || fail "server that speaks first"
listed tcp://10.9.9.9:25

# A rule that also catches SharkHook's own connections must end at once, with a reason.
iptables -t nat -F OUTPUT
iptables -t nat -A OUTPUT -p tcp -j REDIRECT --to-ports 8443
before=$("$sharkhook" list | wc -l)
app curl -s -m 5 http://10.9.9.9/ >/dev/null || true
"$sharkhook" list | grep -q "own connections back" || fail "loop not noticed"
[ $(($("$sharkhook" list | wc -l) - before)) -le 3 ] || fail "looped"
echo "all redirect checks passed"
"$sharkhook" list
