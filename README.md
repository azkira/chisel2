# chisel2

Lightweight C11 WebSocket tunnel (`client.c`, `server.c`, `opsec.h`) supporting SOCKS5 proxying and reverse TCP port forwarding over an ECDH P-256 + AES-256 CTR encrypted transport.

## Features

- **Transport & Crypto**: WebSocket upgrade (with HTTP `200 OK` decoy page for plain HTTP probes or mismatched paths), randomized frame masking, 64-byte grid padding, random frame fragmentation, ECDH P-256 key agreement (Windows CNG / OpenSSL), direction-separated AES-256 CTR keystreams, and optional constant-time token authentication.
- **SOCKS5 Proxy**:
  - Local SOCKS5 acceptor (`-L [addr[:port]|port]`) with either remote server-side dialing (`-D server`) or local client-side dialing (`-D local`).
  - Server-side reverse SOCKS5 listener (`-p port`, dialed back through the client).
- **Reverse Port Forwarding**: Bind a listener on the server (`-r port`) forwarding connections to a target reachable from the client (`-t host[:port]`).
- **Cross-Platform**: Windows (x64 & x86), Linux, and macOS. Prebuilt binaries are available on [GitHub Releases](https://github.com/azkira/chisel2/releases).

## Build

Compile `client` and `server` separately (each file defines `main()`):

| Platform | Commands |
|---|---|
| **Linux** | `cc -O2 -std=c11 client.c -o client -lcrypto -lpthread`<br>`cc -O2 -std=c11 server.c -o server -lcrypto -lpthread` |
| **Linux (32-bit)** | Install `gcc-multilib` and `libssl-dev:i386`, then add `-m32` to the Linux commands above. |
| **macOS** | `cc -O2 -std=c11 client.c -o client -lcrypto`<br>`cc -O2 -std=c11 server.c -o server -lcrypto` |
| **Windows (MSVC)** | From a x64 (`vcvars64.bat`) or x86 (`vcvars32.bat`) Developer Command Prompt:<br>`cl /O2 client.c ws2_32.lib bcrypt.lib user32.lib`<br>`cl /O2 server.c ws2_32.lib bcrypt.lib user32.lib` |

Optional compile-time flags:
- `-DOPSEC_QUIET` (or `/DOPSEC_QUIET`): compiles out all runtime `LOG` output (or pass `-q` at runtime).
- `-DOPSEC_DIAG` (or `/DOPSEC_DIAG`): prints `[ec]` ECDH diagnostic lines during key generation and agreement.

## Usage

### Server (`server`)

```text
server [options]
  -b addr    listen address              (KENARI_BIND,  default 0.0.0.0)
  -p port    listen port                 (KENARI_PORT,  default 8001)
  -f addr    bind address for forwards   (KENARI_FWD,   default = listen address)
  -u path    WebSocket path              (KENARI_PATH,  default /)
  -a token   required auth token         (KENARI_TOKEN)
  -k ms      keepalive ping interval     (default 25000)
  -T ms      ping timeout                (default 60000)
  -C file    config file (key=value lines)
  -q         quiet (KENARI_QUIET=1)
  --no-pad --no-frag --no-sub   disable framing/subprotocol dressing
```

### Client (`client`)

```text
client [options]
  -H host         server host                (KENARI_HOST,    default 127.0.0.1)
  -P port         server WebSocket port      (KENARI_PORT,    default 8001)
  -L [spec]       local SOCKS5 acceptor      (KENARI_SOCKS,   spec = addr[:port] or port; bare -L = 127.0.0.1:1080)
  -D mode         local | server, who dials  (KENARI_DIAL,    default server)
  -b addr         SOCKS5 bind address        (default 127.0.0.1)
  -p port         SOCKS5 port                (default 1080; 0 disables)
  -t host[:port]  reverse-forward target     (KENARI_FWD,     default 127.0.0.1)
  -r port         server-side forward port   (KENARI_FWDPORT, default 0)
  -u path         WebSocket path             (KENARI_PATH,    default /)
  -a token        shared auth token          (KENARI_TOKEN)
  -k ms           keepalive ping interval    (default 25000)
  -T ms           ping timeout -> reconnect  (default 60000)
  -C file         config file (key=value lines)
  -q              quiet (KENARI_QUIET=1)
  --no-pad --no-frag --no-sub   disable framing/subprotocol dressing
```

### Config File (`-C`)

Lines use `key = value` format (`#` starts comments):

```ini
host = 127.0.0.1
port = 8001
token = secret
socks_port = 1080
fwd_port = 8080
fwd_host = 127.0.0.1:80
```

### Shutdown / Kill Switch

- **Windows**: `Ctrl+Alt+K`
- **Linux/macOS (interactive TTY)**: `q` + `Enter`
- **Local TCP trigger**: connect to `127.0.0.1:9998` (`server`) or `127.0.0.1:9999` (`client`), or `SIGINT` / `SIGTERM` on POSIX.

## Examples

Start the server:
```sh
./server -b 0.0.0.0 -p 8001 -a mysecret
```

Local SOCKS5 proxy (server dials outbound targets):
```sh
./client -H 127.0.0.1 -P 8001 -a mysecret -L 127.0.0.1:1080 -D server
```

Reverse SOCKS5 proxy on the server (`:1080`) + reverse forward (`:8080 -> 127.0.0.1:80`):
```sh
./client -H 127.0.0.1 -P 8001 -a mysecret -p 1080 -r 8080 -t 127.0.0.1:80
```

Load configuration from a file:
```sh
./client -C /etc/kenari/client.conf
```
