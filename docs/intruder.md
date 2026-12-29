# Intruder, and using SharkHook from a program

Intruder sends one request many times, puts payloads in the places you mark, and lists the answers so the odd one
stands out. Use it only against systems you own or are allowed to test.

## In the window

1. Right-click a flow and choose **Send to Intruder** (Ctrl+I). Every parameter, cookie and body value is marked with
   `§`. **Clear §**, **Add §** (around the selected text) and **Auto §** change the marks.
2. Choose the attack type and what goes into the marks.
3. **Start attack**. Sort by status, length or time; **Matched only** keeps the answers with your text in them. Choose a
   row to read its request and response, send it to Repeater, or save all rows as CSV.

The first row is the request as it was, to compare the others with.

## Attack types

| Type | What goes where |
|---|---|
| Sniper | One list. Each position in turn gets every payload, the others keep their value |
| Battering ram | One list. Every position gets the same payload |
| Pitchfork | A list per position, moving together: first with first, second with second |
| Cluster bomb | A list per position. Every combination |

## Payloads

| Kind | On the command line | What it makes |
|---|---|---|
| List | `list:a,b,c` | These words |
| File | `file:PATH` | One payload per line |
| Numbers | `numbers:1..100`, `numbers:0..999:1:3` | From, to, step, and digits to pad to |
| Dates | `dates:2026-01-01..2026-01-31:1:DD/MM/YYYY` | Each day, written as you say |
| Brute force | `brute:abc:1-3` | Every word of these letters, of these lengths |
| Repeat | `repeat:50` | The request as it is, this many times |
| Case | `case:admin,root` | Each word in small letters, capitals and with a first capital |
| Built in | `builtin:NAME` | `sqli`, `xss`, `traversal`, `template`, `edges`, `users`, `passwords`, `files` |

In the window there is also **Swapped characters**, such as `a` for `4`.

Each payload can be changed before it is sent: `prefix:x`, `suffix:x`, `replace:a=b`, `url-encode`, `base64-encode`,
`hex-encode`, `html-encode`, their `-decode` forms, `sha1`, `sha256`, `sha512`, `upper`, `lower`.

Payloads in the address or a form body are URL-encoded and `Content-Length` is corrected, unless you turn that off.
One attack sends at most 100,000 requests.

## On the command line

```sh
sharkhook list                                     # find the flow's number
sharkhook intrude 12 --mark 20 --payload numbers:1..100
sharkhook intrude 12 --payload builtin:sqli --match "syntax error" --out results.csv
sharkhook intrude --file login.txt --target https://localhost:8443 \
  --attack pitchfork --payload list:ann,bob --payload file:passwords.txt
```

`--mark VALUE` puts the payloads where `VALUE` stands. Without it, and with no `§` in the request, every value is
marked. `--rule`, `--extract`, `--threads`, `--delay`, `--limit` and `--no-encode` are in `sharkhook --help`.

## AI assistants (MCP)

`sharkhook mcp` speaks the [Model Context Protocol](https://modelcontextprotocol.io) on standard input and output, so
an assistant can look at what was recorded and test it. For Claude Code:

```sh
claude mcp add sharkhook -- sharkhook mcp --scope api.example.test
```

For other clients, run the program `sharkhook` with the arguments `mcp`, `--scope` and a host.

| Tool | What it does |
|---|---|
| `list_flows`, `get_flow` | Read what was recorded |
| `send_request` | Send one request, new or changed from a recorded one |
| `attack`, `attack_result` | Run an attack of at most 2,000 requests and read its rows |
| `decode` | Encode, decode and hash |

**Where it may send.** Only this machine (`localhost`, `127.0.0.1`, `::1`) and the hosts you name with `--scope`, given
once each; `*.example.test` stands for everything below `example.test`. Each request, with its payloads in, has to be
one plain request: an ordinary request line with no address in it, well-formed headers, a `Host` that is in scope, and a
body of exactly the announced length. So a wrong length, a bare line end or a second request cannot be sent over MCP;
use the window or the command line for those. A local server that forwards for some other reason, such as a path, is not
seen through.

**What it can read.** All of the project, including passwords, cookies and tokens, and that goes to the company that
runs the model. Point it at a project with test data: `--project DIR`.

Captured traffic can be written to mislead an assistant. SharkHook marks it as data, and the scope limits what a
misled assistant can reach, but look at what it does.

A skill that tells Claude how to test with these tools is in [skills/sharkhook](../skills/sharkhook/SKILL.md). Copy that
folder into `~/.claude/skills/`.
