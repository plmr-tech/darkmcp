# 🧅 DARKMCP

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-blue)
![Tor](https://img.shields.io/badge/Tor-0.4.9.17-7D4698?logo=torproject)
![MCP](https://img.shields.io/badge/MCP-HTTP-111111)
![License](https://img.shields.io/badge/license-proprietary-red)

Dark web search for Claude Code.

One `darkmcp.exe`, running as a Windows service.

Tor is built into the binary.

The service exposes an MCP server on `127.0.0.1`.

No Python, no browser, no separate Tor install.

## ✨ Features

- 🧅 Tor 0.4.9.17 embedded and supervised.
- ♻️ Tor restarts on its own if it exits.
- 🔍 Search across ten onion search engines.
- 🧹 Duplicate links merged.
- 📄 Fetch any page through Tor as plain text.
- 🔗 Onion links collected from every page.
- 🔄 New circuit on request.
- 🛡️ Content filter for abuse material.
- 🔒 Listens on localhost only.
- 🪶 One file, two Go dependencies.

## 🛠️ Tools

| Tool | What it does |
| --- | --- |
| `tor_check` | Bootstrap progress and exit IP |
| `tor_renew` | New Tor circuit (NEWNYM) |
| `onion_engines` | Which search engines are up |
| `onion_search` | Search by keywords |
| `onion_fetch` | Page text and onion links |

| Argument | Tool | Default |
| --- | --- | --- |
| `query` | `onion_search` | required |
| `limit` | `onion_search` | 30 |
| `url` | `onion_fetch` | required |
| `max_chars` | `onion_fetch` | 8000 |

## 🚀 Build

You need Windows and Go 1.26.

```bat
build.cmd
```

The script downloads Tor Expert Bundle 16.0.3.

It checks the archive against a pinned SHA-256.

Then it runs `go vet`, the tests and the build.

The result is `darkmcp.exe`, about 17 MB.

## ▶️ Install

Put `darkmcp.exe` where it will stay.

Run as administrator:

```bat
darkmcp.exe install
```

The service starts now and on every boot.

Add it to Claude Code once:

```bat
claude mcp add --transport http --scope user darkmcp http://127.0.0.1:8765/mcp
```

Restart Claude Code.

## ⌨️ Commands

| Command | What it does |
| --- | --- |
| `darkmcp install` | Register and start the service |
| `darkmcp uninstall` | Stop and remove the service |
| `darkmcp start` | Start the service |
| `darkmcp stop` | Stop the service |
| `darkmcp run` | Run in the console until Ctrl+C |
| `darkmcp version` | Print the version |

`run` needs no admin rights.

Use it to try the server without installing.

## ⚙️ Ports and files

| What | Where |
| --- | --- |
| MCP server | `127.0.0.1:8765/mcp` |
| Tor SOCKS | `127.0.0.1:9050` |
| Tor control | `127.0.0.1:9051` |
| Data folder | `%ProgramData%\darkmcp` |
| Service log | `darkmcp.log` |
| Tor log | `tor.log` |

Tor control uses cookie authentication.

Requests from foreign web origins are refused.

## 🛡️ Content filter

Queries, results and pages are checked against a blocklist.

Child abuse and snuff material is dropped.

A blocked page returns an error, not text.

## 🗂️ Structure

| File | What it is |
| --- | --- |
| `main.go` | Commands and the Windows service |
| `tor.go` | Embedded Tor, supervisor, control port |
| `mcp.go` | MCP over HTTP, tool handlers |
| `web.go` | Tor HTTP client, search, fetch |
| `filter.go` | Content filter |
| `build.cmd` | Tor download, checks, build |
| `third_party/` | Licenses of Tor and its libraries |

## 📜 License

Proprietary.

All rights reserved by PLMR.

See [LICENSE](LICENSE).

Tor, OpenSSL, libevent and zlib keep their own licenses.

They are in [`third_party/`](third_party).

## 📬 Contact

PLMR — High-Frequency Trading & Development.

Site: [plmr.tech](https://plmr.tech).

Email: [hello@plmr.tech](mailto:hello@plmr.tech).

Telegram: [@plmr_live](https://t.me/plmr_live).

X: [@plmr_tech](https://x.com/plmr_tech).
