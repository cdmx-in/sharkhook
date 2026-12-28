# SharkHook

See, decode, hold and resend the network traffic of apps you are testing. One program for Linux and Windows,
with a window and a command line.

**Only test systems you own or are authorised to test.**

## What it does

- **HTTP and HTTPS proxy** on `127.0.0.1:8080`. Requests and responses are kept byte for byte.
- **TCP, TLS and UDP forwarders** for any other protocol. TLS is decrypted in the middle.
- **Decoders** with a field tree and a hex view: HTTP, WebSocket (including compressed messages), HTTP/2 frames,
  gRPC, Protocol Buffers without a schema, DNS, TLS handshakes, JSON, form data, gzip, deflate, Brotli and Zstandard.
- **Hold** a request, edit it, then forward or drop it. **Resend** a captured request with changes.
- **Export to `.pcap`** to use Wireshark's decoders on the decrypted traffic.

## Start

Run `sharkhook` with no arguments to open the window. Press **Open test browser**: it starts Chrome, Chromium or
Edge with its own profile, already set to use SharkHook. Nothing is installed on your system.

For another app, set its HTTP and HTTPS proxy to `127.0.0.1:8080` and make it trust the certificate printed by
`sharkhook ca` (also at `http://127.0.0.1:8080/ca.pem`).

For other protocols, add a forwarder and point the app at its local port:

```sh
sharkhook run --tcp 9000=db.internal:5432 --udp 5300=10.0.0.1:53 --tls 8443=broker.example:8883
```

## Command line

```
sharkhook run                 proxy without a window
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

## Limits

- The HTTP proxy speaks HTTP/1.1. HTTP/2 clients that cannot fall back (gRPC) are passed through as a stream and
  decoded frame by frame; their headers stay compressed (open the `.pcap` in Wireshark to read them).
- Held requests are HTTP only. Uploads sent in chunks are forwarded without being held.
- No SOCKS or transparent mode yet: other protocols need a forwarder per target.
- Server certificates are checked; `--insecure` turns that off for test servers.
- Each flow keeps the first 16 MiB.
- Linux needs glibc 2.34 or newer. The Windows program is not code-signed, so SmartScreen will warn.

## Build

```sh
scripts/release.sh   # tests, then both binaries in dist/
```

Needs Rust (see `rust-toolchain.toml`) and, for the Windows program, mingw-w64.
