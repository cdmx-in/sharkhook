# SharkHook

See, decode, hold and resend the network traffic of apps you are testing. One program for Linux and Windows,
with a window and a command line.

**Only test systems you own or are authorised to test.**

## What it does

- **HTTP and HTTPS proxy** on `127.0.0.1:8080`. Requests and responses are kept byte for byte.
- **SOCKS5** on the same port, for TCP and UDP to any number of servers.
- **TCP, TLS and UDP forwarders** for apps without proxy settings. TLS is decrypted in the middle.
- **Decoders** with a field tree and a hex view: HTTP, WebSocket (including compressed messages), HTTP/2 frames
  and headers, gRPC, Protocol Buffers without a schema, DNS, TLS handshakes, JSON, form data, gzip, deflate, Brotli
  and Zstandard.
- **Hold** a request, edit it, then forward or drop it. **Resend** a captured request with changes.
- **Hold and edit binary messages** on TCP, TLS and UDP flows, in either direction, as hex or as Protocol Buffers
  fields.
- **Export to `.pcap`** to use Wireshark's decoders on the decrypted traffic.

## Start

Run `sharkhook` with no arguments to open the window. Press **Open test browser**: it starts Chrome, Chromium, Edge
or Brave with its own profile, already set to use SharkHook and to accept its certificate. Nothing is installed on
your system. From the command line, `sharkhook browser` starts a proxy and the browser together.

If none of them is installed, the window offers to download Google's Chrome for Testing (about 210 MB, 420 MB on
disk) into `~/.sharkhook/browser`; `sharkhook browser --download` does the same. It does not update itself: run that
command again for a newer one, or delete the folder to remove it. Once downloaded, it is used first.

The browser shows a bar about the unsupported flag `--ignore-certificate-errors-spki-list`. That is expected: the
flag makes this browser, and nothing else on your system, accept certificates from your SharkHook's own authority.

For another app, set its HTTP and HTTPS proxy to `127.0.0.1:8080` and make it trust the certificate printed by
`sharkhook ca` (also at `http://127.0.0.1:8080/ca.pem`).

### SOCKS5

The same address is also a SOCKS5 proxy without a password, for apps that speak something other than HTTP:

```sh
curl --socks5-hostname 127.0.0.1:8080 --cacert "$(sharkhook ca)" https://example.com/
```

TLS is decrypted and HTTP is read as usual; everything else is recorded as a stream. UDP (`UDP ASSOCIATE`) works
too: each server a client talks to becomes one flow. Let the app send host names (`socks5h`) if it can. If it
connects by address, flows show the name from the TLS handshake, or the address when there is none.

### Forwarders

For an app without proxy settings, add a forwarder and point the app at its local port:

```sh
sharkhook run --tcp 9000=db.internal:5432 --udp 5300=10.0.0.1:53 --tls 8443=broker.example:8883
```

### Hold and edit binary messages

Every listener at the bottom of the window has two switches, **hold client -> server** and **hold server -> client**.
While one is on, messages in that direction wait in the window. The other direction goes on.

- A UDP datagram is one message. For TCP and TLS, choose how the app separates messages: a 2- or 4-byte length, a varint
  length, gRPC's 5-byte header, or no framing (each read is a message). Lengths must count only what follows them.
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

Switching off, or stopping the listener, forwards what waits, unchanged. When a connection breaks, its held messages
go away.

## Command line

```
sharkhook run                 proxy without a window
sharkhook browser [URL...]    proxy and test browser, until you close the browser
sharkhook list [TEXT]         captured flows
sharkhook show ID             decoded view of one flow
sharkhook resend ID           send an HTTP request again (--file to send your own bytes)
sharkhook pcap FILE [ID...]   export for Wireshark
sharkhook --help              all options
```

## Your data

Flows are stored in `~/.sharkhook/project` (change with `--project`). They hold passwords, cookies and tokens, as
do `.pcap` exports. The certificate authority is made on your machine; keep `~/.sharkhook/ca.key` private, and
remove the certificate from your trust store when you are done with it.

On Linux only you can read these files. On Windows they have the rights of their folder, so keep `--project` inside your
user folder.

## Limits

- The HTTP proxy speaks HTTP/1.1. HTTP/2 clients that cannot fall back (gRPC) are passed through as a stream:
  their headers and messages are decoded, but requests cannot be held or resent one by one.
- HTTP uploads sent in chunks are forwarded without being held. Messages inside a WebSocket cannot be held.
- On TCP, TLS and UDP flows, one message per direction and flow waits at a time; later ones queue behind it. Passed on
  without waiting: messages over 4 MiB, anything while 100 messages or 64 MiB wait, and the start of a message whose
  rest does not come within 5 seconds (often a sign of the wrong framing).
- Fields are offered only when they turn back into the same bytes, so not for groups or numbers written longer than
  needed. Hex always works.
- No transparent mode: an app without proxy settings needs a forwarder per target.
- SOCKS5 has no passwords, no `BIND` and no fragmented datagrams, and it answers "connected" before it has reached
  the server. If neither side sends anything for 0.3 seconds, SharkHook connects to see whether the server speaks
  first; when the client then does, that connection is dropped and a new one is made.
- Server certificates are checked; `--insecure` turns that off for test servers.
- Each flow keeps the first 16 MiB, and a project 10 GiB; traffic past that is forwarded but not recorded. Start a new
  one with `--project`.
- At most 100 requests are held at a time, and requests over 256 KiB can be held but not edited.
- When the proxy listens beyond this machine, clients elsewhere can use it, but not to reach services on this machine.
- The test browser does not start as root. On Ubuntu 23.10 and newer the downloaded browser may be refused its
  sandbox; install Chrome or Chromium from your system's packages instead.
- The browser's own background requests (updates, time, spelling lists) appear among the flows.
- Linux needs glibc 2.34 or newer. Under X11 the window also needs `libxkbcommon-x11`. The Windows program is not
  code-signed, so SmartScreen will warn.

## Build

```sh
scripts/release.sh   # tests, then both binaries in dist/
```

Needs Rust (see `rust-toolchain.toml`) and, for the Windows program, mingw-w64.
