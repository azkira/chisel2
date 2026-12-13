# Build & Development Guide

## Source Layout

The project consists of three C11 source files:

- `opsec.h`: Shared header providing PRNG seeding, SHA-1, SHA-256, AES-256 CTR encryption, ECDH P-256 key agreement, WebSocket framing, encrypted message serialization, SOCKS5 request parsing, UDP helpers, and reverse listener descriptors.
  - **Windows**: Uses Winsock2 (`ws2_32.lib`), Windows CNG (`bcrypt.lib` for RNG and ECDH P-256), and `user32.lib` (hotkey handling).
  - **POSIX (Linux / macOS)**: Uses `/dev/urandom` and a self-contained pure-C11 NIST P-256 (`secp256r1`) implementation with no external OpenSSL (`libcrypto`) dependency; links only against `-lpthread`.
- `client.c`: Tunnel client entry point (`main()`), local SOCKS5 listener, reverse-remote registration, and channel multiplexer.
- `server.c`: Tunnel server entry point (`main()`), WebSocket upgrade handler, per-session thread spawner, and remote listener/relay multiplexer.
- `build/`: Output directory for compiled binaries (gitignored).

Compile `client.c` and `server.c` separately, as each defines `main()`.

## Prerequisites

- **Windows (MSVC)**: Visual Studio Build Tools or Visual Studio with C/C++ workload (`vcvars64.bat` for x64, `vcvars32.bat` for x86). Links against `ws2_32.lib`, `bcrypt.lib`, and `user32.lib`.
- **Linux x64 (static, recommended)**: `musl-tools` (`sudo apt-get install -y musl-tools`). Building statically with `musl-gcc` removes `libcrypto.so.3` and `GLIBC_*` runtime dependencies so binaries run across distributions.
- **Linux x86 (static)**: `gcc-multilib` (`sudo apt-get install -y gcc-multilib`).
- **Linux dynamic (optional)**: Standard `gcc` or `cc` with `-lpthread`.
- **macOS**: Xcode Command Line Tools (`cc -O2 -std=c11 ... -lpthread`).

## Compile-Time Flags

- `-DOPSEC_QUIET` (or `/DOPSEC_QUIET` on MSVC): Compiles out all `LOG(...)` runtime output.
- `-DOPSEC_DIAG` (or `/DOPSEC_DIAG` on MSVC): Enables `[ec]` diagnostic messages during ECDH key generation and agreement.

## Release Build Matrix (16 Binaries)

All release artifacts are placed in `./build`:

### Windows x64 (MSVC `vcvars64.bat`)

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /O2 /W3 /Fo%TEMP%\ client.c /Fe:build\client_win_x64.exe ws2_32.lib bcrypt.lib user32.lib
cl /nologo /O2 /W3 /DOPSEC_QUIET /Fo%TEMP%\ client.c /Fe:build\client_win_x64_quiet.exe ws2_32.lib bcrypt.lib user32.lib
cl /nologo /O2 /W3 /Fo%TEMP%\ server.c /Fe:build\server_win_x64.exe ws2_32.lib bcrypt.lib user32.lib
cl /nologo /O2 /W3 /DOPSEC_QUIET /Fo%TEMP%\ server.c /Fe:build\server_win_x64_quiet.exe ws2_32.lib bcrypt.lib user32.lib
```

### Windows x86 (MSVC `vcvars32.bat`)

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars32.bat"
cl /nologo /O2 /W3 /Fo%TEMP%\ client.c /Fe:build\client_win_x86.exe ws2_32.lib bcrypt.lib user32.lib
cl /nologo /O2 /W3 /DOPSEC_QUIET /Fo%TEMP%\ client.c /Fe:build\client_win_x86_quiet.exe ws2_32.lib bcrypt.lib user32.lib
cl /nologo /O2 /W3 /Fo%TEMP%\ server.c /Fe:build\server_win_x86.exe ws2_32.lib bcrypt.lib user32.lib
cl /nologo /O2 /W3 /DOPSEC_QUIET /Fo%TEMP%\ server.c /Fe:build\server_win_x86_quiet.exe ws2_32.lib bcrypt.lib user32.lib
```

### Linux x64 (Static via `musl-gcc`)

```sh
musl-gcc -static -O2 -std=c11 -Wall -Wextra client.c -o build/client_linux_x64 -lpthread
musl-gcc -static -O2 -std=c11 -Wall -Wextra -DOPSEC_QUIET client.c -o build/client_linux_x64_quiet -lpthread
musl-gcc -static -O2 -std=c11 -Wall -Wextra server.c -o build/server_linux_x64 -lpthread
musl-gcc -static -O2 -std=c11 -Wall -Wextra -DOPSEC_QUIET server.c -o build/server_linux_x64_quiet -lpthread
```

### Linux x86 (Static via `gcc -m32`)

```sh
gcc -m32 -static -O2 -std=c11 -Wall -Wextra client.c -o build/client_linux_x86 -lpthread
gcc -m32 -static -O2 -std=c11 -Wall -Wextra -DOPSEC_QUIET client.c -o build/client_linux_x86_quiet -lpthread
gcc -m32 -static -O2 -std=c11 -Wall -Wextra server.c -o build/server_linux_x86 -lpthread
gcc -m32 -static -O2 -std=c11 -Wall -Wextra -DOPSEC_QUIET server.c -o build/server_linux_x86_quiet -lpthread
```

### macOS

```sh
cc -O2 -std=c11 -Wall -Wextra client.c -o build/client_darwin -lpthread
cc -O2 -std=c11 -Wall -Wextra -DOPSEC_QUIET client.c -o build/client_darwin_quiet -lpthread
cc -O2 -std=c11 -Wall -Wextra server.c -o build/server_darwin -lpthread
cc -O2 -std=c11 -Wall -Wextra -DOPSEC_QUIET server.c -o build/server_darwin_quiet -lpthread
```

## Verification Checklist

1. **Static & Architecture Checks**:
   - Linux: `file build/*_linux_*` should show `ELF 64-bit ... x86-64, statically linked` for `x64` and `ELF 32-bit ... Intel 80386, statically linked` for `x86`; `ldd build/*_linux_*` should report `not a dynamic executable`.
   - Windows: Inspect the PE COFF machine field (`0x8664` for x64, `0x014C` for x86).
2. **Startup Self-Tests & CLI**:
   - Both `client` and `server` execute `aes_selftest()` and `ec_selftest()` on startup (`crypto self-tests ok` in non-quiet builds).
   - Verify `--help` returns exit code `0`.
   - Verify `*_quiet` binaries emit zero bytes on stdout/stderr during normal startup.
3. **Functional Smoke Tests**:
   - Start `server` and `client` with `-a <token> -R socks:<port> -L 127.0.0.1:<port> -D server`.
   - Verify SOCKS5 TCP `CONNECT` and UDP `ASSOCIATE` round-trips through both the reverse listener and local acceptor.

## Protocol & Internals Notes

- **Message Tags (`opsec.h`)**:
  - `M_OPEN` (`1`): Client registers a `remote_t` reverse listener (`with_bind = 1`).
  - `M_ACK` (`2`): Server response (`[u8 ok][u16 port][u8 kind]` or `[u8 ok][u16 id]`).
  - `M_NEW` (`3`): Server notifies client of a new visitor on a reverse listener (`remote_t`, `with_bind = 0`).
  - `M_CHAN` (`4`): Client allocates a channel ID (`0x0001..0x3FFF`) for local-acceptor server-dialed connections.
  - `M_DATA` (`5`): Stream payload for a channel ID.
  - `M_DIAL` (`6`): Client requests outbound target dial (`[u8 cmd][u8 hlen][host][u16 port]`, `cmd` = `CMD_TCP` or `CMD_UDP`).
  - `M_DIALOK` (`7`): Server dial/UDP-relay reply (`[u8 ok][u16 port][u8 cmd][optional u8 ip[4]]`).
  - `M_EOF` (`8`), `M_CLOSE` (`9`): Half-close and full channel teardown.
  - `M_AUTH` (`10`): Pre-key authentication token exchange.
  - `M_ERR` (`11`): Fatal session error.
  - `M_UDATA` (`12`): UDP datagram relay payload.
- **Channel ID Namespaces**:
  - `0x0001..0x3FFF` (`ID_SELF`..`ID_SELF_HI - 1`): Client-allocated channels.
  - `0x4000..0x7FFF` (`ID_SRV`): Server-allocated channels for reverse listeners.
- **Limits**:
  - `MAX_CH = 160` channels per session (3 sockets max per channel; `FD_SETSIZE` is `512` on Windows and typically `1024` on POSIX).
  - `MAX_REV = 8` reverse remotes per client (`-R`).
  - `MAX_LST = 16` listeners per server session.
  - `UDP_IDLE_MS = 60000` (60-second idle reaper for UDP associations).
