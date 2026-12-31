<p align="center">
  <img src="docs/art/hero.svg" width="100%" alt="SharkHook: see what an app sends and receives, and change it on the way">
</p>

<p align="center">
  <img alt="Made with Rust" src="https://img.shields.io/badge/made_with-Rust-0F1519?style=flat-square&logo=rust">
  <img alt="Windows and Linux" src="https://img.shields.io/badge/runs_on-Windows_%7C_Linux-0A666B?style=flat-square">
  <img alt="HTTP, HTTPS, SOCKS5, TCP and UDP" src="https://img.shields.io/badge/HTTP_%C2%B7_HTTPS_%C2%B7_SOCKS5_%C2%B7_TCP_%C2%B7_UDP-16998A?style=flat-square">
  <img alt="One file, under 10 MB" src="https://img.shields.io/badge/one_file-under_10_MB-6FD3C1?style=flat-square">
  <img alt="Test version" src="https://img.shields.io/badge/status-test_version-D9730D?style=flat-square">
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/licence-Apache_2.0-0A666B?style=flat-square"></a>
</p>

<p align="center">
  <a href="#-get-it">Get it</a> ·
  <a href="#-start">Start</a> ·
  <a href="#-what-it-does">What it does</a> ·
  <a href="docs/intruder.md">Intruder and AI assistants</a> ·
  <a href="#-recipes">Recipes</a> ·
  <a href="#-command-line">Command line</a> ·
  <a href="#-limits">Limits</a>
</p>

SharkHook shows you what an app sends and receives, and lets you change it on the way. One small program for Linux
and Windows, with a window and a command line.

> [!CAUTION]
> **Only test systems you own or are allowed to test.**

<p align="center">
  <img src="docs/demo.gif" width="100%" alt="Holding a request, changing quantity from 2 to 5, sending it on and reading the server's answer">
  <br>
  <sub>Hold a request, change it, send it on, and read what the server answered.</sub>
</p>

## <img src="docs/art/what.svg" width="24" height="24" alt="" align="top"> What it does

| | Feature | What you get |
|:-:|---|---|
| <img src="docs/art/web.svg" width="20" height="20" alt="" align="top"> | **HTTP and HTTPS proxy** | On `127.0.0.1:8080`. Requests and responses are kept byte for byte. |
| <img src="docs/art/web.svg" width="20" height="20" alt="" align="top"> | **WebSocket** | The messages of both sides in one list while the connection is open, with time, type and size. Compressed ones are readable, and each can be copied whole, as text or hex. |
| <img src="docs/art/socks.svg" width="20" height="20" alt="" align="top"> | **SOCKS5** | On the same port, for TCP and UDP to any number of servers. |
| <img src="docs/art/android.svg" width="20" height="20" alt="" align="top"> | **Android devices** | Connected over ADB: one command or button points them here and puts them back afterwards. |
| <img src="docs/art/forward.svg" width="20" height="20" alt="" align="top"> | **TCP, TLS and UDP forwarders** | For apps without proxy settings. TLS is decrypted in the middle. |
| <img src="docs/art/transparent.svg" width="20" height="20" alt="" align="top"> | **Transparent listener** | For apps that ignore proxy settings, with a small DNS server to bring them in. |
| <img src="docs/art/what.svg" width="20" height="20" alt="" align="top"> | **Decoders** | A field tree and a hex view: HTTP, WebSocket (including compressed messages), HTTP/2 frames and headers, gRPC, Protocol Buffers without a schema, DNS, TLS handshakes, ADB (Android Debug Bridge) with its shell and file streams, JSON, form data, gzip, deflate, Brotli and Zstandard. |
| <img src="docs/art/hold.svg" width="20" height="20" alt="" align="top"> | **Hold** | Stop a request, edit it, then forward or drop it. On TCP, TLS and UDP flows, hold and edit binary messages in either direction, as hex or as Protocol Buffers fields. |
| <img src="docs/art/resend.svg" width="20" height="20" alt="" align="top"> | **Resend** | Send a recorded request again, with changes. |
| <img src="docs/art/resend.svg" width="20" height="20" alt="" align="top"> | **Repeater** | Change a request, send it, read the answer, as often as you like. Redirects are followed, the app's session cookies are added so that requests are logged in, and each tab keeps its history. |
| <img src="docs/art/forward.svg" width="20" height="20" alt="" align="top"> | **Intruder** | Send one request many times with payloads in marked places, and sort the answers to find the odd one. A Timing mode opens 2 to 50 connections ahead of time and releases them together, to see whether the server handles overlapping requests safely. [How](docs/intruder.md) |
| <img src="docs/art/what.svg" width="20" height="20" alt="" align="top"> | **Decoder and Comparer** | Encode, decode and hash in steps; see two messages line by line. |
| <img src="docs/art/what.svg" width="20" height="20" alt="" align="top"> | **Parameters** | Find the parameters, headers and cookies your app reads but its own requests do not show, such as a forgotten debug switch. [How](#parameters) |
| <img src="docs/art/what.svg" width="20" height="20" alt="" align="top"> | **Map** | The paths each server has, from what was recorded, with `/users/1` and `/users/2` as one. Press a button to also check it for 40 common ones. [How](#map) |
| <img src="docs/art/hold.svg" width="20" height="20" alt="" align="top"> | **Tokens** | Read a JSON Web Token's header and claims. Offline, check it for `alg: none` and for a handful of placeholder signing secrets. Only on request, try a modified token against the server it came from. |
| <img src="docs/art/cli.svg" width="20" height="20" alt="" align="top"> | **For AI assistants** | `sharkhook mcp` lets an assistant read the flows and send requests, to the hosts you allow. [How](docs/intruder.md#ai-assistants-mcp) |
| <img src="docs/art/export.svg" width="20" height="20" alt="" align="top"> | **Export to `.pcap`** | Open the decrypted traffic in other packet tools. |

## <img src="docs/art/get.svg" width="24" height="24" alt="" align="top"> Get it

Download from [Releases](https://github.com/cdmx-in/sharkhook/releases) and check the file against `SHA256SUMS`.
There is nothing to install.

| System | File | First run |
|---|---|---|
| Windows | `sharkhook-windows-x86_64.exe` | Not code-signed yet, so SmartScreen will warn. |
| Linux | `sharkhook-linux-x86_64` | `chmod +x sharkhook-linux-x86_64` |

The commands below call the program `sharkhook`: rename the file, or type its full name.

With Rust and a C compiler you can also build it yourself, from [crates.io](https://crates.io/crates/sharkhook):

```sh
cargo install sharkhook --locked
```

## <img src="docs/art/start.svg" width="24" height="24" alt="" align="top"> Start

1. Run `sharkhook` to open the window.
2. Press **Open test browser**. It starts Chrome, Chromium, Edge or Brave with a profile of its own, already set to use
   SharkHook and to accept its certificate. Nothing is installed on your system. From the command line,
   `sharkhook browser` does both at once.
3. Every request appears in the list. Search it, filter it by type or result, sort it by any column, and pick a line to
   look inside.

For another app, set its HTTP and HTTPS proxy to `127.0.0.1:8080` and make it trust the certificate printed by
`sharkhook ca` (also at `http://127.0.0.1:8080/ca.pem`). With the `curl.exe` that comes with Windows, also pass
`--ssl-no-revoke`: it looks for a revocation list, which SharkHook's certificates do not have.

The certificate button in the window saves a copy to your Downloads folder, as `sharkhook-ca-ID.crt`, to install on a
phone or another computer. **New certificate** there makes a new authority, as often as you like, and `ID` tells them
apart. Whatever trusted the old one must then be given the new one (remove the old one there): close every window of the
test browser before you open it again, stop and start an Android capture to send it, and restart any other SharkHook
that is running.

<a name="test-browser"></a>
<details>
<summary><img src="docs/art/browser.svg" width="20" height="20" alt="" align="top">&nbsp; <b>The test browser</b>: what happens when you have none, and the warning bar it shows</summary>
<br>

If none of them is installed, the window offers to download Google's Chrome for Testing (about 210 MB, 420 MB on
disk) into `~/.sharkhook/browser`; `sharkhook browser --download` does the same. It does not update itself: run that
command again for a newer one, or delete the folder to remove it. Once downloaded, it is used first.

The browser shows a bar about the unsupported flag `--ignore-certificate-errors-spki-list`. That is expected: the
flag makes this browser, and nothing else on your system, accept certificates from your SharkHook's own authority.

</details>

## <img src="docs/art/window.svg" width="24" height="24" alt="" align="top"> The window

- The tabs at the top are the tools: **Proxy**, **Repeater**, **Intruder**, **Decoder**, **Comparer**, **Parameters**,
  [**Map**](#map) and **Tokens**. Right-click a flow to send it to one, or to copy it as a `curl` command.
- The **Proxy** switch turns recording off and on. Off, traffic passes straight through: nothing is decrypted,
  recorded or held, and the test browser keeps working. A connection that was being decrypted, or is a WebSocket, is
  closed, and the app's next one passes untouched.
- **Scope** takes the addresses you care about, one a line: `api.example.com`, `*.example.com`,
  `https://example.com/shop/`, and `!` in front to leave one out. Only those are listed and held, and, if you say so,
  recorded. Right-click a flow to add or leave out its host.
- The bin beside it deletes what was recorded, or sets SharkHook to keep nothing after closing.
- **Replace** rewrites requests on their way to the server: the method, the path and query, any header (leave the
  match empty to add one, replace a line with nothing to remove it) or the body, as plain text or a regular
  expression, each rule with its own switch. Only while the proxy is on and only for what is in scope. A held request
  shows the result and the flow is marked `rewritten`. `Content-Length` is counted again; bodies over 8 MB, or
  compressed with anything but gzip and deflate, are left as they are. The request that opens a WebSocket is
  rewritten like any other; the messages after it are not. A new rule is off, and typing in one switches it off.
  While a Body rule is on, an upload waits until it has all arrived (up to 8 MB), so one sent slowly in chunks
  reaches the server later. Rules that take more than a few seconds are given up and the request goes as it was.
- Requests and responses are text you can select across lines; the button above each copies all of it.
- A WebSocket is marked **WS** or **WSS** and opens as a list of messages. Click one to read it, and again to close it.
  **Handshake** shows the request and the answer that opened the connection.
- **Cookies**, at the top right, lists the session cookies seen through the proxy. Repeater and Intruder add them to the
  requests they belong to. They are kept in memory only, and those that last as long as the browser go when the test
  browser closes.
- **Hold requests** makes each request wait for you, all of them or only addresses with a certain text. What waits is
  orange, and nothing else is.
- **Tokens** reads a JSON Web Token (pasted, or sent from a flow) and shows its header and claims as JSON. Offline,
  with nothing sent, it flags a header that claims algorithm `none` and tries a short built-in list of common
  placeholder secrets (`secret`, `changeme`, and the like) against the token's signature. A match only means a token
  *could* have been made with that secret, not that the server accepts it: trying that is a separate, labelled step
  that shows the exact request and needs its own click to send, and only goes to a host in your scope.
- **Listeners**, at the bottom, are the addresses apps connect to. **Add a listener** covers another proxy and
  everything in the sections below: TCP, TLS, UDP, transparent and DNS.
- To move a listener, click its address, there or in the chip beside the **Proxy** switch, and choose **Change address
  or port**: this machine only, all interfaces or one address. If the new place cannot be used, it stays where it was.
  The square button removes it. Beyond this machine, others on your network can use it.
- The window starts with the listeners you left it with (kept in `~/.sharkhook/listeners`). If the proxy's port is in
  use by then, it says so and takes a free one for now. One that cannot start is listed as not started, and tried again
  each time, until you remove it. With `--listen`, `--tcp` and the like on the command line, it starts those instead and
  leaves the kept ones alone.
- The sun or moon at the top right switches between dark, light and the colours of your system.
- In a small window the list and the details take turns, and the buttons move into a menu.

| Key | What it does |
| --- | --- |
| Up, Down, Page Up, Page Down, Home, End | Move through the flows |
| Ctrl+R, Ctrl+I | Send the chosen flow to Repeater or Intruder |
| Ctrl+F | Search the flows |
| Ctrl+Enter | Forward what is held, or send from Repeater |
| Esc | Close a dialog, go back, or clear the search |
| Ctrl+Plus, Ctrl+Minus | Make everything larger or smaller |
| F1 | Show the keys |

Ctrl+R, Ctrl+I, Ctrl+F, Ctrl+Enter and F1 can be changed to other keys: open Shortcuts from the same menu as the
keys page, click a row and press the new combination. It is kept for next time in `~/.sharkhook/shortcuts`.

![A held request in light colours, being edited before it goes on](docs/held-light.png)

## <img src="docs/art/recipes.svg" width="24" height="24" alt="" align="top"> Recipes

Open the one you need.

<a name="socks5"></a>
<details>
<summary><img src="docs/art/socks.svg" width="20" height="20" alt="" align="top">&nbsp; <b>SOCKS5</b>: for apps that speak something other than HTTP</summary>
<br>

The same address is also a SOCKS5 proxy without a password, for apps that speak something other than HTTP:

```sh
curl --socks5-hostname 127.0.0.1:8080 --cacert "$(sharkhook ca)" https://example.com/
```

TLS is decrypted and HTTP is read as usual; everything else is recorded as a stream. UDP (`UDP ASSOCIATE`) works
too: each server a client talks to becomes one flow. Let the app send host names (`socks5h`) if it can. If it
connects by address, flows show the name from the TLS handshake, or the address when there is none.

</details>

<a name="parameters"></a>
<details>
<summary><img src="docs/art/what.svg" width="20" height="20" alt="" align="top">&nbsp; <b>Parameters</b>: find what your app reads and does not show</summary>
<br>

Feature flags, debug switches and what is left of removed features often work long after the last page that used them
is gone. To look for them, right-click a web request and choose **Find parameters**, then press **Start**.

SharkHook sends that request again and again, one at a time, each time with one more common name in it: in the query,
in a form or JSON body, as a cookie or as a header. It lists the names that change the status, the redirect or the
body, compared with what a made-up name gets in the same place. The round button beside a name sends that request to Repeater, so you can see why.

- **Only test systems you own or are allowed to test.** It only sends to addresses that a line of your **Scope** names,
  and only after you press **Start**. **Stop** ends it at once.
- A search is about 600 requests, or 1,100 with a form or JSON body, and never more than 2,000. It sends 10 a second unless
  you choose otherwise, 50 at most.
- What the request does, it does each time. A `POST` that places an order places hundreds, and an app may keep what was
  added, so use test data.
- Times, dates and long random values in an answer are not compared. If the same request gets different answers anyway,
  words with digits in them are left out too, and then the whole body; the window says so.
- Each name is set to `1`. Try `true` as well: some apps only take that. The list is short and has common names only, so
  finding nothing does not prove that there is nothing.
- Search the app itself, not through a shared cache: that may hide what a header does, or keep a changed answer for
  others.

</details>

<a name="forwarders"></a>
<details>
<summary><img src="docs/art/forward.svg" width="20" height="20" alt="" align="top">&nbsp; <b>Forwarders</b>: for an app without proxy settings</summary>
<br>

For an app without proxy settings, press **Add a listener** and point the app at its port. On the command line:

```sh
sharkhook run --tcp 9000=db.internal:5432 --udp 5300=10.0.0.1:53 --tls 8443=broker.example:8883
```

</details>

<a name="android"></a>
<details>
<summary><img src="docs/art/android.svg" width="20" height="20" alt="" align="top">&nbsp; <b>Android</b>: capture a phone or tablet over USB</summary>
<br>

Turn on USB debugging on the device and connect it. In the window, press **Android** and then **Capture** beside the
device. Or run:

```sh
sharkhook android                 # --serial SERIAL when several devices are connected
```

This needs `adb` from Android's platform-tools (on `PATH`, in `ANDROID_HOME`, or in the usual SDK folder). It forwards
a port with `adb reverse`, sets the device's HTTP proxy, copies the certificate to its Download folder as
`sharkhook-ca.crt`, and prints how to install it.

**Stop SharkHook before you unplug the device.** Ctrl-C, closing the window, stopping the proxy or **Stop** put back
the proxy the device had. Until then a device without SharkHook has no internet. After a crash or an unplugged cable,
connect it again and run `sharkhook android --off`. A device whose proxy could not be put back exactly (a proxy
script, or exceptions set by an administrator) is refused and left unchanged.

What it cannot show you:

- Apps built for Android 7 or newer ignore certificates that a user installed. Exceptions: apps whose own settings
  allow them (usually debug builds), and rooted devices or emulators with the certificate in the system store.
- Apps that pin their certificate refuse the connection.
- Apps that ignore the system proxy, and QUIC (HTTP/3), do not pass through SharkHook. For the first kind, see
  [Apps that ignore proxy settings](#transparent).

</details>

<a name="map"></a>
<details>
<summary><img src="docs/art/what.svg" width="20" height="20" alt="" align="top">&nbsp; <b>Map</b>: which paths your app has, beyond those you clicked</summary>
<br>

**Recorded paths.** The **Map** tab lists every path of a server in the recorded traffic once, with its methods, its
statuses and how often it was asked for. The query is left out, and a part that is a number or a UUID becomes `{id}`:
`/users/1` and `/users/2` are both `/users/{id}`. This sends nothing. With a scope that hides other traffic, only what
is in it is listed. Click a path to copy its address.

**Common paths.** **Check common paths** asks the chosen server for 40 paths that many apps have, such as
`/robots.txt`, `/health`, `/version` and `/openapi.json`, and lists those that are there.

- Nothing is sent before you press the button, and only to a server that a line of your **Scope** asks for. Paths you
  left out with `!` are skipped. **Only check systems you own or are allowed to test.**
- It sends one `GET` at a time with a pause of 0.2 seconds before each, without your cookies, and follows no redirect.
  **Stop checking** ends it at once, and it stops by itself when the server answers 429 (too many requests).
- It first asks for a path that cannot exist, to learn how your app says "not found". Answers that say the same are not
  listed, whatever their status and even if they carry a new time or request number each time. 404 and 410 never are.
- A path that is listed answered in its own way. That can also be a redirect, a refusal (401, 403) or an error.
- These requests are not added to the flows.

</details>

<a name="adb"></a>
<details>
<summary><img src="docs/art/adb.svg" width="20" height="20" alt="" align="top">&nbsp; <b>ADB itself</b>: see what the tools and a device say to each other</summary>
<br>

To see what tools and a device say to each other, put a forwarder in between. They are recognised and decoded:
messages in order, then the bytes of each `shell:`, `sync:` or other stream put together.

```sh
# adb and its server
adb start-server
sharkhook run --tcp 5038=127.0.0.1:5037
adb -P 5038 shell id

# the server and the device
adb tcpip 5555                    # opens ADB to the device's network; end with: adb usb
sharkhook run --tcp 15555=192.168.1.20:5555
adb connect 127.0.0.1:15555
```

Wireless debugging with a pairing code (Android 11 and newer) is encrypted with keys only `adb` and the device have.
It cannot be decoded. USB is not captured either; the first example shows those commands on their way to the server.

</details>

<a name="transparent"></a>
<details>
<summary><img src="docs/art/transparent.svg" width="20" height="20" alt="" align="top">&nbsp; <b>Apps that ignore proxy settings</b>: transparent listener, DNS and iptables</summary>
<br>

Many desktop, mobile and game clients connect straight to their server. A transparent listener accepts them as if it
were that server, and finds the real one from the name in the TLS handshake or the `Host` header:

```sh
sharkhook run --transparent 443 --transparent 80 --resolver 1.1.1.1
```

- `--transparent 8443=*:443` listens on 8443 but connects to port 443 of the named server.
- `--transparent 7000=game.example:7000` sends what names no server (other protocols) to `game.example`.
- `--resolver IP` is the DNS server SharkHook asks for real addresses, and `--resolve NAME=IP` gives one by hand. You
  need one of them when the hosts file or DNS of this machine points the name at SharkHook, or it would find itself.

The app must trust SharkHook's certificate, as above. **Ports below 1024 need administrator rights** on Linux: run
`sudo setcap cap_net_bind_service=+ep ./sharkhook` once instead of running all of SharkHook as root. Windows allows
them to everyone, but another program (often IIS) may hold port 80 or 443.

Then bring the app's connections in, in one of three ways. Undo it when you are done, or the app stays offline.

**Hosts file**, for an app on this machine. Add a line per name:

```
127.0.0.1 api.example.com
```

On Linux the file is `/etc/hosts` (edit it as root). On Windows it is `C:\Windows\System32\drivers\etc\hosts`: open
Notepad with "Run as administrator", save, then run `ipconfig /flushdns`.

**DNS**, for phones, consoles and other devices. SharkHook answers the names you list with its own address, and passes
every other question to the resolver:

```sh
sharkhook run --listen none --transparent 0.0.0.0:443 --transparent 0.0.0.0:80 \
  --dns 0.0.0.0:53 --dns-name '*.example.com' --dns-name example.com --resolver 1.1.1.1
```

Set this machine's address as the DNS server in the device's network settings. Everyone on the network can use these
listeners while they run. Devices with "private DNS" or DNS over HTTPS turned on do not ask SharkHook.

**iptables**, on Linux, for apps that connect by address too. Run SharkHook as yourself and the app as another user,
here `APPUSER`. SharkHook prints these commands for your port but never changes firewall rules:

```sh
sharkhook run --transparent 8443
sudo iptables -t nat -A OUTPUT -p tcp -m multiport --dports 80,443 -m owner --uid-owner APPUSER -j REDIRECT --to-ports 8443
```

`APPUSER` has to trust the certificate, and `~/.sharkhook` is open to you alone: put a copy where that user can
read it, for example `install -m 644 ~/.sharkhook/ca.pem /tmp/sharkhook-ca.pem`.

SharkHook then sees where each connection was going, so names, `--resolver` and low ports are not needed, and any
protocol works: leave out `-m multiport --dports 80,443` to capture all TCP. Repeat the command with `-D` instead of
`-A` to undo it. A rule must never catch SharkHook's own connections. For devices that use this machine as their
gateway, listen on `0.0.0.0:8443` and use `-A PREROUTING -i INTERFACE` without the `owner` part.

Browsers and many apps try HTTP/3 (UDP) first, which goes past all of this. Block UDP port 443 for the app and it
falls back to TCP.

</details>

<a name="binary"></a>
<details>
<summary><img src="docs/art/hold.svg" width="20" height="20" alt="" align="top">&nbsp; <b>Hold and edit binary messages</b>: TCP, TLS and UDP, as hex or Protocol Buffers</summary>
<br>

Every listener at the bottom of the window has two switches, **Hold from app** and **Hold from server**. While one is
on, messages in that direction wait in the window. The other direction goes on.

- A UDP datagram is one message. For TCP and TLS, choose **where a message ends**: after a 2- or 4-byte length, a varint
  length or gRPC's 5-byte header, or simply after each read. Lengths must count only what follows them.
- Edit the message as hex. If it is Protocol Buffers, you can also edit it as fields. There is no schema, so each
  line has a field number and what is on the wire:

  ```
  1: varint 150
  2: string "hi"
  3: message {
    1: float 1.5
    2: bytes 00ff
  }
  ```

  You can add, remove and change lines. The types are `varint`, `fixed32`, `fixed64`, `float`, `double`, `string`,
  `bytes` and `message`.
- Lengths, inside and around the message, are written again after an edit. A message you did not change is sent byte
  for byte.
- The flow keeps what was sent, not what arrived, and its line says `edited` or `messages dropped`. A flow marked
  `not all held` had data that was passed on without waiting (see Limits).

Switching off, stopping the listener, or moving a UDP one, forwards what waits, unchanged. When a connection breaks,
its held messages go away.

</details>

## <img src="docs/art/cli.svg" width="24" height="24" alt="" align="top"> Command line

```
sharkhook                     Open the window
sharkhook browser [URL...]    Open a test browser that is ready to use, and record until you close it
sharkhook android             Record an Android device (--off puts a device back)
sharkhook run                 Record without a window
sharkhook list [TEXT]         List the flows
sharkhook show ID             Decode one flow
sharkhook resend ID           Send a request again (--file sends your own bytes)
sharkhook pcap FILE [ID...]   Save flows as a packet capture
sharkhook intrude ID ...      Send a request many times with payloads (docs/intruder.md)
sharkhook mcp                 Let an AI assistant use SharkHook
sharkhook --help              Everything else
```

## <img src="docs/art/data.svg" width="24" height="24" alt="" align="top"> Your data

> [!IMPORTANT]
> Flows are stored in `~/.sharkhook/project` (change with `--project`) until you delete them, or only while the window
> is open if you choose so under the bin button. They hold passwords, cookies and tokens, as do `.pcap` exports. An AI assistant connected with `sharkhook mcp` can read them, and what it reads goes to the
> company that runs its model. The certificate authority is made on your machine; keep `~/.sharkhook/ca.key` private, and
> remove the certificate from your trust store when you are done with it.
>
> On Linux only you can read these files. On Windows they have the rights of their folder, so keep `--project` inside your
> user folder.

## <img src="docs/art/limits.svg" width="24" height="24" alt="" align="top"> Limits

<details>
<summary><b>Read these before you rely on it</b></summary>
<br>

- The HTTP proxy speaks HTTP/1.1. HTTP/2 clients that cannot fall back (gRPC) are passed through as a stream:
  their headers and messages are decoded, but requests cannot be held or resent one by one.
- HTTP uploads sent in chunks are forwarded without being held. Messages inside a WebSocket cannot be held.
- On TCP, TLS and UDP flows, one message per direction and flow waits at a time; later ones queue behind it. Passed on
  without waiting: messages over 4 MiB, anything while 100 messages or 64 MiB wait, and the start of a message whose
  rest does not come within 5 seconds (often a sign of the wrong framing).
- Fields are offered only when they turn back into the same bytes, so not for groups or numbers written longer than
  needed. Hex always works.
- The transparent listener reads names from TLS and HTTP/1 only. It takes TCP; for UDP, add a forwarder per target.
  Apps that check for one particular certificate refuse SharkHook's.
- SOCKS5 has no passwords, no `BIND` and no fragmented datagrams, and it answers "connected" before it has reached
  the server. If neither side sends anything for 0.3 seconds, SharkHook connects to see whether the server speaks
  first; when the client then does, that connection is dropped and a new one is made.
- Server certificates are checked against Mozilla's list and the ones this computer trusts, so a company gateway or
  antivirus program that signs HTTPS again does not stop SharkHook. `--insecure` turns the check off for test servers.
- On Windows, when a server refuses an upload and drops the connection without reading it, Windows throws the server's
  answer away, and SharkHook shows 502.
- Each flow keeps the first 16 MiB, and a project 10 GiB; traffic past that is forwarded but not recorded. Start a new
  one with `--project`. That goes for a long WebSocket too. Its list has at most 200,000 messages, and compressed ones
  are expanded up to 64 MiB in all.
- At most 100 requests are held at a time, and requests over 256 KiB can be held but not edited.
- When the proxy listens beyond this machine, clients elsewhere can use it, but not to reach services on this machine.
- The test browser does not start as root. On Ubuntu 23.10 and newer the downloaded browser may be refused its
  sandbox; install Chrome or Chromium from your system's packages instead.
- The browser's own background requests (updates, time, spelling lists) appear among the flows.
- Linux needs glibc 2.34 or newer. Under X11 the window also needs `libxkbcommon-x11`. The Windows program is not
  code-signed, so SmartScreen will warn.

</details>

## <img src="docs/art/build.svg" width="24" height="24" alt="" align="top"> Build

```sh
scripts/release.sh   # tests, then both binaries in dist/
```

Needs Rust (see `rust-toolchain.toml`) and, for the Windows program, mingw-w64.

The header and icons are drawn by `scripts/readme-art.py`.

## <img src="docs/art/fonts.svg" width="24" height="24" alt="" align="top"> Fonts and icons

The window uses [Atkinson Hyperlegible Next and Mono](https://www.brailleinstitute.org/freefont/) (SIL Open Font
License 1.1) and [Phosphor](https://phosphoricons.com/) icons (MIT). Only the characters it needs are inside the
program; other scripts use the fonts of your system. The licences are in `assets/fonts`, the design in
[docs/design.md](docs/design.md).

## <img src="docs/art/licence.svg" width="24" height="24" alt="" align="top"> Licence

SharkHook is open source under the [Apache License 2.0](LICENSE). The libraries, fonts and icons inside it keep
their own licences: `sharkhook licenses` prints them all, and the same text is in
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
