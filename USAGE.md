# Usage Guide

## Quick Start

Start the server on a reachable host:

```sh
./server -b 0.0.0.0 -p 8001 -a mytoken
```

Connect the client (defaults to a reverse SOCKS5 listener on `:1080` on the server):

```sh
./client -H 127.0.0.1 -P 8001 -a mytoken
```

## Server Reference (`server`)

```text
server [options]
  -b addr    listen address              (KENARI_BIND,  default 0.0.0.0)
  -p port    listen port                 (KENARI_PORT,  default 8001)
  -f addr    default bind address for client remotes (KENARI_FWD)
             an "@addr" in a client -R spec overrides this
  -u path    WebSocket path              (KENARI_PATH,  default /)
  -a token   required auth token         (KENARI_TOKEN)
  -k ms      keepalive ping interval     (default 25000)
  -T ms      ping timeout                (default 60000)
  -C file    config file (key=value lines)
  -q         quiet (KENARI_QUIET=1)
  --no-pad --no-frag --no-sub   disable framing/subprotocol options
  -h, --help show help
```

Requests that do not match the configured `-u path` or lack `Upgrade: websocket` receive a static HTTP `200 OK` response.

### Server Config File (`-C`) Keys

`bind`, `port`, `fwd`, `path`, `token`, `keepalive`, `ping_timeout`, `quiet`.

## Client Reference (`client`)

```text
client [options]
  -H host    server host                 (KENARI_HOST,    default 127.0.0.1)
  -P port    server WebSocket port       (KENARI_PORT,    default 8001)
  -R [spec]  reverse remote on server    (repeatable, max 8)
             '' | socks | socks[:port] | host[:port] | lport=host[:port]
             append @addr to override the server bind address
             no -R at all => one socks remote on :1080 (or -t/-r if set)
  -B addr    default bind address for -R remotes (KENARI_RBIND)
  -L [spec]  bind a local SOCKS5 acceptor (KENARI_SOCKS)
             spec = addr[:port] or port; bare -L = 127.0.0.1:1080
  -D mode    local | server, who dials   (KENARI_DIAL,    default server)
  -b addr    local SOCKS5 bind address   (default 127.0.0.1)
  -p port    SOCKS5 port                 (default 1080; 0 disables local SOCKS)
  -t host    sugar: target host of a forward (KENARI_FWD)
  -r port    sugar: port of a forward        (KENARI_FWDPORT)
  -u path    WebSocket path              (KENARI_PATH,    default /)
  -a token   shared auth token           (KENARI_TOKEN)
  -k ms      keepalive ping interval     (default 25000)
  -T ms      ping timeout -> reconnect   (default 60000)
  -C file    config file (key=value lines)
  -q         quiet (KENARI_QUIET=1)
  --no-pad --no-frag --no-sub   disable framing/subprotocol options
  --no-udp   SOCKS remotes accept TCP CONNECT only
  -h, --help show help
```

### Client Config File (`-C`) Keys

`host`, `port`, `socks_bind` (alias `bind`), `socks_port`, `rev_bind` (alias `rbind`), `use_local`, `dialmode`, `fwd_host`, `fwd_port`, `udp`, `path`, `token`, `keepalive`, `ping_timeout`, `quiet`.

## Reverse Remotes (`-R`) Specification

Up to 8 `-R` specifications may be passed on the command line:

| Spec | Behavior on Server |
|---|---|
| `-R` (bare) or `-R socks` | Reverse SOCKS5 listener on `:1080` |
| `-R socks:<port>` or `-R <port>` | Reverse SOCKS5 listener on `:<port>` (`0` selects an ephemeral port reported in `M_ACK`) |
| `-R udp` | Equivalent to `-R socks` (SOCKS5 with UDP relay enabled) |
| `-R <host>:<port>` | Reverse forward on server `:<port>` -> `<host>:<port>` (reached from client) |
| `-R <lport>=<host>[:<tport>]` | Reverse forward on server `:<lport>` -> `<host>:<tport>` (`tport` defaults to `lport`) |
| `<any spec>@<addr>` | Overrides the server bind address for that listener |

Bind address precedence on the server: per-remote `@addr` > client `-B` > server `-f` > server `-b`.

If no `-R` flags are provided, `-t`/`-r` defines a single reverse forward if `fwd_port > 0`; otherwise the client registers one reverse SOCKS5 listener on `C.socks_port` (default `1080`).

## Local SOCKS5 Acceptor (`-L`) and Dial Modes (`-D`)

`-L` binds a local SOCKS5 listener on the client side independently of `-R`:

- `-D server` (default): The client accepts local SOCKS5 connections and asks the server (`M_DIAL`) to dial the destination host/port.
- `-D local`: The client dials the destination directly from the client machine.

## SOCKS5 UDP (`UDP ASSOCIATE`)

SOCKS5 `CMD 0x03` (`UDP ASSOCIATE`) is supported in all three SOCKS modes:

1. Reverse SOCKS5 (`-R socks[:port]`)
2. Local SOCKS5 with `-D server`
3. Local SOCKS5 with `-D local`

Notes:
- Pass `--no-udp` on the client to reject `UDP ASSOCIATE` and permit TCP `CONNECT` only.
- UDP associations idle for 60 seconds (`UDP_IDLE_MS`) are closed automatically.
- Fragmented SOCKS5 UDP datagrams (`FRAG != 0`) are dropped.

## Common Recipes

Reverse SOCKS5 proxy bound only to server loopback:

```sh
./server -p 9001 -a mysecret -f 127.0.0.1 -q
./client -H 10.10.14.5 -P 9001 -a mysecret -R socks:1080@127.0.0.1
```

Multiple reverse listeners (SOCKS5 + TCP forward) in one session:

```sh
./client -H 10.10.14.5 -P 9001 -a mysecret -R socks:1080@127.0.0.1 -R 8443=127.0.0.1:443
```

Local SOCKS5 proxy dialed by the server:

```sh
./client -H 10.10.14.5 -P 9001 -a mysecret -L 127.0.0.1:1081 -D server
```

Using a configuration file (`-C`):

```ini
# client.conf
host = 10.10.14.5
port = 9001
token = mysecret
path = /ws
use_local = 1
socks_bind = 127.0.0.1
socks_port = 1081
dialmode = server
quiet = 1
```

```sh
./client -C client.conf
```

## Shutdown / Kill Switches

- **Windows**: `Ctrl+Alt+K` hotkey.
- **Linux / macOS (interactive TTY)**: Type `q` and press `Enter`, or send `SIGINT` / `SIGTERM`.
- **Loopback TCP trigger**: Connect to `127.0.0.1:9998` (`server`) or `127.0.0.1:9999` (`client`).
