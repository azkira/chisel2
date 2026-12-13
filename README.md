# chisel2

Lightweight C11 WebSocket tunnel (`client.c`, `server.c`, `opsec.h`) supporting SOCKS5 proxying (TCP & UDP), local SOCKS5 acceptors, and multiple reverse port forwards over an ECDH P-256 + AES-256 CTR encrypted transport.

## Features

- **Transport & Crypto**: WebSocket upgrade (with HTTP `200 OK` fallback page for plain HTTP probes or mismatched paths), randomized frame masking, 64-byte grid padding, random frame fragmentation, ECDH P-256 key agreement (Windows CNG / pure-C11 POSIX implementation with no external OpenSSL dependency), direction-separated AES-256 CTR keystreams, and constant-time token authentication.
- **SOCKS5 Proxy (TCP + UDP)**:
  - Server-side reverse SOCKS5 listeners (`-R socks[:port][@addr]`) dialed back through the client.
  - Local SOCKS5 acceptor (`-L [addr[:port]|port]`) with either remote server-side dialing (`-D server`) or local client-side dialing (`-D local`).
  - Supports SOCKS5 `CONNECT` (TCP) and `UDP ASSOCIATE` (disable UDP with `--no-udp`).
- **Reverse Port Forwarding**: Repeatable `-R` specs (`host[:port]` or `lport=host[:port]`, plus `-t`/`-r` shorthand) with per-remote `@addr` or default `-B addr` bind overrides.
- **Cross-Platform**: Windows (x64 & x86), Linux static builds (x64 via `musl-gcc`, x86 via `gcc -m32 -static` — zero `libcrypto.so.3` dependency), and macOS. Prebuilt binaries are available on [GitHub Releases](https://github.com/azkira/chisel2/releases).

## Documentation

- [Build & Development Guide](BUILD.md) — compiler prerequisites, static Linux builds, release build matrix, and protocol internals.
- [Usage Guide](USAGE.md) — full CLI flags, `-R` remote syntax, environment variables, config files, and recipes.

## Quick Build

Compile `client` and `server` separately (each file defines `main()`):

| Platform | Commands |
|---|---|
| **Linux x64 (static)** | `musl-gcc -static -O2 -std=c11 client.c -o build/client_linux_x64 -lpthread`<br>`musl-gcc -static -O2 -std=c11 server.c -o build/server_linux_x64 -lpthread` |
| **Linux x86 (static)** | `gcc -m32 -static -O2 -std=c11 client.c -o build/client_linux_x86 -lpthread`<br>`gcc -m32 -static -O2 -std=c11 server.c -o build/server_linux_x86 -lpthread` |
| **macOS** | `cc -O2 -std=c11 client.c -o client -lpthread`<br>`cc -O2 -std=c11 server.c -o server -lpthread` |
| **Windows (MSVC)** | From an x64 (`vcvars64.bat`) or x86 (`vcvars32.bat`) Developer Command Prompt:<br>`cl /O2 client.c ws2_32.lib bcrypt.lib user32.lib`<br>`cl /O2 server.c ws2_32.lib bcrypt.lib user32.lib` |

Optional compile-time flags:
- `-DOPSEC_QUIET` (or `/DOPSEC_QUIET`): compiles out all runtime `LOG` output (or pass `-q` at runtime).
- `-DOPSEC_DIAG` (or `/DOPSEC_DIAG`): prints `[ec]` ECDH diagnostic lines during key generation and agreement.

## Quick Start

Start the server:
```sh
./server -b 0.0.0.0 -p 8001 -a mysecret
```

Reverse SOCKS5 proxy on `:1080` + reverse forward `:8080 -> 127.0.0.1:80`:
```sh
./client -H 127.0.0.1 -P 8001 -a mysecret -R socks:1080 -R 8080=127.0.0.1:80
```

Local SOCKS5 proxy (server dials outbound targets):
```sh
./client -H 127.0.0.1 -P 8001 -a mysecret -L 127.0.0.1:1081 -D server
```
