# tmuxpage

[中文文档](README_zh.md)

A lightweight, single-file, zero-dependency Python 3 web UI for viewing and controlling existing `tmux` sessions from desktop or mobile browsers — designed to work smoothly with mobile keyboards, voice dictation, and terminal AI coding agents.

## Features

- **Two-Pane Layout**: Left sidebar lists and filters live `tmux` sessions (attached/online status, window count, active command); main pane renders the selected session.
- **Real-Time Streaming & Full ANSI Color Rendering**: Renders ANSI 16/256/24-bit TrueColor styles from `tmux capture-pane -e`, pushing updates over SSE (`/api/stream`) with streaming gzip compression, automatic polling fallback/retry on disconnect or stream cap, and line-by-line diff DOM rendering.
- **Mobile-First Composer, Quick Keys & Send History**: Multi-line input box (no accidental send on mobile Enter/IME/dictation), font size controls (`A-` / `A+`), quick keys (`Esc`, `Tab`, `Backspace`, `Enter`, `↑`, `↓`, `←`, `→`, `Ctrl+C`, `Ctrl+D`, `Ctrl+S`), and a global 20-item send history picker (click to populate the composer).
- **Smart Width Adaptation & Auto Release**: Resizes the active `tmux` window to fit your browser viewport (`tmux resize-window -x`). Switching sessions or toggling fit-width off restores desktop sizing immediately; when backgrounded or closed, ownership is released automatically after ~30–35 seconds (~30–40 seconds on silent network drops).
- **Smart History Scrolling**: `PageUp` / `PageDown` buttons plus desktop boundary wheel passthrough, supporting both TUI SGR/X10 mouse wheel events and `tmux copy-mode`.
- **Passwordless ECDSA P-256 WebCrypto Login**: Drop an `authorized_keys.pub` file (`ecdsa-sha2-nistp256`) to enable challenge-response authentication. Your private key never leaves the browser and can be remembered as a non-extractable `CryptoKey` in IndexedDB.
- **Built-in Frameless PWA**: Serves `/manifest.webmanifest`, pass-through `/sw.js`, and pure-stdlib generated PNG/SVG icons (`180` / `192` / `512`) with `standalone` + `window-controls-overlay` display.

## Requirements

- Python 3 (standard library only)
- `tmux`
- `openssl` (required only when `authorized_keys.pub` key authentication is enabled)

## Quick Start

### Run Locally with Python

```bash
python3 entry.py
```

By default, the server listens on `http://127.0.0.1:8765`.

### Run with Docker Compose

```bash
cp .env.example .env
# Optional: create authorized_keys.pub and uncomment its volume mount in docker-compose.yml
docker compose up -d --build
```

> [!IMPORTANT]
> Mount the parent `/tmp` directory (`-v /tmp:/host-tmux:rw` with `TMUX_TMPDIR=/host-tmux`) instead of mounting `/tmp/tmux-1000:/tmp/tmux-1000:rw` directly. After a reboot clears `/tmp`, Docker auto-starting a container would otherwise create a `root:root 0755` directory and cause host `tmux` to fail with `directory /tmp/tmux-1000 has unsafe permissions`.

## Security & Mobile Key Login

Before exposing `tmuxpage` beyond localhost, configure `authorized_keys.pub` (and/or `TMUX_CHAT_TOKEN`) and place it behind an HTTPS reverse proxy (WebCrypto requires a secure context: HTTPS or `localhost`).

See [authorized_keys.pub.example](authorized_keys.pub.example) for the expected format. Generate your own ECDSA P-256 key pair:

```bash
# 1. Generate a PKCS#8 PEM private key (keep it secret, never commit it)
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out tmuxpage_phone.pem

# 2. Export the OpenSSH public key line into authorized_keys.pub
ssh-keygen -y -f tmuxpage_phone.pem | awk '{print $0, "tmuxpage-phone"}' > authorized_keys.pub
```

On your phone browser:

1. Transfer `tmuxpage_phone.pem` securely to your phone.
2. Open your HTTPS `tmuxpage` URL in the browser.
3. Select the private key file (or paste its contents), keep "remember key in this browser" checked, and sign in.
4. Once verified, the server issues an HttpOnly session cookie for automatic login on subsequent visits.

> [!NOTE]
> When running behind a reverse proxy, set `TMUX_CHAT_TRUST_PROXY` to your proxy's IP/CIDR (prefer a narrow `/32` address, e.g. `127.0.0.1,::1,172.17.0.1/32`). Leaving it empty behind a proxy causes all clients to share a single rate-limit bucket.

## Environment Variables

All variables are documented in [.env.example](.env.example):

| Variable | Default | Description |
| --- | --- | --- |
| `TMUX_SESSION` | empty | Preferred default `tmux` session name |
| `TMUX_CHAT_TOKEN` | empty | Optional shared token (via `?token=` or `X-Token` header) |
| `TMUX_CHAT_PUBKEYS` | `/app/authorized_keys.pub` (`<script_dir>/authorized_keys.pub` locally) | Path to authorized P-256 public keys; set to `off` to disable key auth explicitly |
| `TMUX_CHAT_SESSION_TTL` | `2592000` | Key-login session cookie TTL in seconds (default: 30 days) |
| `TMUX_CHAT_TRUST_PROXY` | empty | Comma-separated trusted reverse proxy IPs/CIDRs for `X-Forwarded-For` |
| `TMUX_CHAT_HOST` | `127.0.0.1` | HTTP bind address (`0.0.0.0` in Docker) |
| `TMUX_CHAT_PORT` | `8765` | HTTP listen port |
| `TMUX_CHAT_LINES` | `400` | Number of lines requested from `tmux capture-pane` |
| `GIT_HASH` | `unknown` | Optional short git hash printed in startup logs |

## Optional: Instant Width Restore on Desktop Focus

If the web page stays open in the foreground while you return to your desktop terminal, add these hooks to `~/.tmux.conf` and run `tmux source-file ~/.tmux.conf` to reclaim terminal sizing immediately:

```tmux
set -g focus-events on
set-hook -g client-focus-in 'set-window-option -u window-size'
set-hook -g client-active 'set-window-option -u window-size'
set-hook -g client-resized 'set-window-option -u window-size'
set-hook -g client-attached 'set-window-option -u window-size'
```

## Testing

```bash
python3 -m unittest discover -v
```

## License

[MIT](LICENSE)
