# BLAZE ⚡

**A zero-dependency C++17 HTTP server, purpose-built for Blazor WebAssembly.**
One static lib + one tiny exe. Winsock/BSD sockets only — no OpenSSL, no boost,
no npm install of your soul.

```bash
git clone && build.bat        # or cmake -B build && cmake --build build
blaze -r wwwroot -p 8080      # your published Blazor app is now live
```

## Why Blaze

| Feature | What you get |
|---|---|
| **Blazor MIME table** | `application/wasm`, `.dll`/`.pdb`/`.dat`/`.blat` payloads, 40+ types |
| **Immutable caching** | `/_framework/*` & `/_content/*` → `max-age=31536000, immutable`; everything else revalidates via strong ETag / 304 |
| **Precompressed serving** | `.br` / `.gz` siblings auto-negotiated from `Accept-Encoding` (matches `dotnet publish` layout) |
| **SPA fallback** | Extension-less deep links (`/counter/42`) serve `index.html`; missing assets still 404 |
| **HTTP Range** | Single byte-ranges for media seeking & resumable downloads; proper `416` handling |
| **Hot-file LRU cache** | Configurable in-memory cache (default 64 MB) with mtime invalidation — repeat hits skip disk |
| **WebSocket** | RFC 6455 handshake (built-in SHA-1 + Base64), frame codec, ping/pong/close — register a route, get a socket |
| **Security headers** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy` |
| **Hardened paths** | Segment-level rejection of traversal, drive letters, dotfiles |
| **Keep-alive engine** | Fixed thread pool, connections pinned to workers, 65s idle, 10k req/conn |

## Numbers (this machine, 64 client threads)

```
small file, hot cache hit     ~2,900 req/s
small file, disk              ~2,700 req/s
brotli .wasm stream           ~2,700 req/s
range slice                   ~2,750 req/s
ws echo round-trip (200B)    ~15,600 msg/s
```

## Live Demo App

`demo/BlazeDemo` is a real Blazor WebAssembly PWA (`dotnet new blazorwasm --pwa`)
used as the reference app:

```bash
cd demo/BlazeDemo && dotnet publish -c Release -o publish
blaze -p 8080 -r demo/BlazeDemo/publish/wwwroot
```

Verified against it: 129 framework assets served, `application/wasm` MIME,
brotli negotiation on `.br` siblings, immutable caching on `_framework/*`,
SPA deep links (`/counter`), and honeypot escalation.

## The Hacker-Quirk Module 🍬

Blaze's default posture is psychological warfare against script kiddies.
Every response reports:

```
Server: MarshmallowStack/9.9.9 (a bunch of marshmallows running on hopes and dreams)
X-Powered-By: hopes-and-dreams/2.0
X-Backend-Stack: nginx/1.24.0 (Ubuntu) -> gunicorn/20.1.0 -> PHP/8.3.1 -> CGI/1.1
```

Fingerprint scanners have a nervous breakdown; your actual stack (which C++
file server?) stays invisible.

**Honeypots** — the ~30 paths every dumb bot probes (`/.env`, `/wp-admin`,
`/phpmyadmin/`, `/.git/config`, `/etc/passwd`, …) return a delicious fake
"credential leak":

```json
{"_comment": "congratulations, you found the marshmallow vault",
 "db_host": "10.0.31.7", "db_user": "sa",
 "db_pass": "Hunter2ButForMarshmallows",
 "aws_key": "AKIA-MARSHMALLOW-NOT-REAL"}
```

...plus an `X-Honeypot: you-lost-the-game` header, so *you* know they took
the bait. Register `server.on_honeypot(cb)` to log/alert on every probe —
the CLI host prints `[HONEYPOT] 1.2.3.4 probed /.env (curl/8.0)`.

**Tarpit mode** (`--tarpit`) — instead of answering honeypot probes, Blaze
drips a chunked teaser at 4 bytes/sec for up to 15s, wasting the scanner's
connection pool. Rude? Yes. Effective? Also yes.

**Per-IP offender memory** — honeypot hits are counted per source IP.
After `offender_threshold` (default 3) strikes, the IP flips to **punish
mode**: every subsequent request from it — even for real files — gets a
404 taunt with `X-Punished: true` (or the full tarpit if `--tarpit`). The
offender is forgiven after `offender_cooldown_s` (default 1h) of quiet, or
manually via `server.forgive(ip)`. Introspection API:
`offender_strikes(ip)` / `is_punished(ip)`.

Console output while it happens:

```
[HONEYPOT] 203.0.113.7 probed /.env — strike 1/3
[HONEYPOT] 203.0.113.7 probed /wp-admin — strike 2/3
[OFFENDER] 203.0.113.7 escalated to punish mode (3 strikes)
```

All of it: `--serious` to disable, `--signature "your own joke"` to customize,
`--tarpit-secret "flag{...}"` to plant your own bait flag.

Real files are completely unaffected — honeypots only trigger on paths that
don't exist in your web root.

## CLI

```
blaze [-p port] [-b bind] [-r web_root] [-t threads] [-v]
      [--no-spa] [--no-etag] [--no-precompressed]
      [--no-range] [--no-cache] [--log-access]
      [--serious] [--tarpit] [--signature <str>]
```

## Embedding as a module

```cpp
#include "http_server.hpp"

int main() {
    using namespace blaze;
    ServerConfig cfg;
    cfg.port = 8080;
    cfg.web_root = "./wwwroot";

    Server server(cfg);

    // REST alongside static files
    server.router().get("/api/hello/:name", [](Request& req, Response& res) {
        res.set_json("{\"hello\": \"" + req.params["name"] + "\"}");
    });

    // WebSocket endpoint — handler owns the socket
    server.on_websocket("/ws", [](socket_t sock, const Request&) {
        // use ws::encode_frame / ws::decode_frames ...
        close_socket(sock);
    });

    if (server.start() != 0) return 1;
    server.wait();
}
```

Link the `blaze` static library (CMake) or compile
`src/http_server_impl.cpp`, `src/server_impl.cpp`, `src/ws_impl.cpp`
directly into your app.

## Layout

```
include/http_server.hpp           public API: config, parser, router, ws types
include/http_server_internal.hpp  StaticFileHandler + HotCache (internal)
src/http_server_impl.cpp          static file engine
src/server_impl.cpp               server, connections, thread pool
src/ws_impl.cpp                   SHA-1, Base64, WebSocket frames
src/main.cpp                      CLI host (+ demo /ws echo endpoint)
smoke_test.py                     30-case functional suite
```

## Tests

```bash
python smoke_test.py
```

41 checks covering: index/MIME correctness, brotli negotiation, immutable
cache headers, ETag→304, SPA deep links, 404s, traversal rejection,
keep-alive reuse, HEAD/POST, directory indexes, Range (mid/suffix/416),
security headers, hot-cache MISS→HIT, a full RFC 6455 WebSocket
handshake + echo round-trip, and the honeypot escalation ladder
(strike 1-2 bait → strike 3 punish → remembered on legit paths).
