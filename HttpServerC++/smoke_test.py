#!/usr/bin/env python3
"""Smoke tests for Blaze (Blazor-optimized HTTP server)."""
import os, socket, subprocess, sys, time, urllib.request, urllib.error

ROOT = os.path.join(os.path.dirname(__file__), "test_wwwroot")
PORT = 8199
BASE = f"http://127.0.0.1:{PORT}"
exe = os.path.join(os.path.dirname(__file__), "build", "blaze.exe")

os.makedirs(ROOT, exist_ok=True)
def w(rel, content):
    p = os.path.join(ROOT, rel.replace("/", os.sep))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = "wb" if isinstance(content, bytes) else "w"
    with open(p, mode) as f: f.write(content)

w("index.html", "<html><body><h1>Blazor App</h1></body></html>\n")
w("css/app.css", "body { background: #0b0b0b; }\n" * 50)
w("_framework/blazor.webassembly.js", "// boot" + "x" * 1000)
w("_framework/_bin/MyApp.dll", b"MZ" + b"\x00" * 500)
w("_framework/_bin/MyApp.pdb", b"BSJB" + b"\x00" * 100)
w("_framework/wasm/dotnet.wasm", b"\0asm" + b"\x00" * 2000)
w("_framework/wasm/dotnet.wasm.br", b"BRII" + b"\x00" * 300)
w("plain/nojs.html", "<html>no compression sibling</html>" + "y" * 2000)
w("sub/index.html", "<html>sub index</html>")
w("cache-fresh.css", "div { color: red; }\n" * 40)

proc = subprocess.Popen([exe, "-p", str(PORT), "-r", ROOT],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.0)

passed = failed = 0
def check(name, cond, detail=""):
    global passed, failed
    if cond: passed += 1; print(f"PASS {name}")
    else: failed += 1; print(f"FAIL {name} {detail}")

def req(path, headers=None, method="GET"):
    r = urllib.request.Request(BASE + path, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()

try:
    # ---- Core static serving (run BEFORE honeypot tests punish 127.0.0.1) ----

    st, h, b = req("/")
    check("index served", st == 200 and b"Blazor App" in b, f"{st}")
    check("html mime", h.get("Content-Type","").startswith("text/html"), h.get("Content-Type"))

    st, h, b = req("/_framework/blazor.webassembly.js")
    check("framework 200", st == 200)
    check("immutable cache", "immutable" in h.get("Cache-Control",""), h.get("Cache-Control"))
    check("js mime", "javascript" in h.get("Content-Type",""))

    st, h, b = req("/_framework/wasm/dotnet.wasm", {"Accept-Encoding": "gzip, deflate, br"})
    check("wasm br encoding", h.get("Content-Encoding") == "br", str(h))
    check("wasm mime", h.get("Content-Type") == "application/wasm", h.get("Content-Type"))
    check("br body", b.startswith(b"BRII"), repr(b[:8]))

    st, h, b = req("/_framework/wasm/dotnet.wasm", {"Accept-Encoding": "gzip"})
    check("no br -> identity (no .gz present)", "Content-Encoding" not in h, str(h))

    st, h, b = req("/_framework/_bin/MyApp.dll")
    check("dll octet-stream", h.get("Content-Type") == "application/octet-stream")

    st, h, b = req("/")
    etag = h.get("ETag")
    check("etag present", bool(etag), str(h))
    st2, h2, _ = req("/", {"If-None-Match": etag})
    check("304 on matching etag", st2 == 304, st2)

    st, h, b = req("/counter/42")
    check("spa fallback serves index", st == 200 and b"Blazor App" in b, f"{st}")

    st, h, b = req("/missing.png")
    check("404 for missing asset", st == 404)

    st, h, b = req("/..%2f..%2fwindows%2fwin.ini")
    check("traversal blocked", st in (403, 404), st)

    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.3); first = s.recv(65536)
    s.sendall(b"GET /css/app.css HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    time.sleep(0.3); second = b""; s.settimeout(2)
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk: break
            second += chunk
    except socket.timeout: pass
    s.close()
    check("keep-alive two requests", b"200 OK" in first and b"200 OK" in second,
          repr(first[:60]))

    st, h, b = req("/", method="HEAD")
    check("HEAD no body", st == 200 and b == b"", (st, b[:20]))

    st, h, b = req("/", method="POST")
    check("POST handled without crash", st in (403,404,405), st)

    st, h, b = req("/sub/")
    check("dir index", st == 200 and b"sub index" in b, f"{st}")

    # ---- BLAZE v2 features ----

    st, h, b = req("/_framework/wasm/dotnet.wasm", {"Range": "bytes=100-199"})
    check("range 206", st == 206, st)
    check("range content-range", h.get("Content-Range") == "bytes 100-199/2004", h.get("Content-Range"))
    check("range length", len(b) == 100, len(b))

    st, h, b = req("/_framework/wasm/dotnet.wasm", {"Range": "bytes=-50"})
    check("suffix range", st == 206 and len(b) == 50 and h.get("Content-Range") == "bytes 1954-2003/2004",
          (st, len(b), h.get("Content-Range")))

    st, h, b = req("/_framework/wasm/dotnet.wasm", {"Range": "bytes=99999-"})
    check("416 unsatisfiable", st == 416, st)

    st, h, b = req("/")
    check("nosniff", h.get("X-Content-Type-Options") == "nosniff", str(h))
    check("frame-deny", h.get("X-Frame-Options") == "DENY")

    st1, h1, _ = req("/cache-fresh.css")
    tag1 = h1.get("X-Blaze-Cache")
    st2, h2, _ = req("/cache-fresh.css")
    tag2 = h2.get("X-Blaze-Cache")
    check("cache miss->hit", tag1 in ("MISS", None) and tag2 == "HIT", (tag1, tag2))

    # ---- WebSocket ----
    import base64, hashlib
    key = base64.b64encode(os.urandom(16)).decode()
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.sendall((f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               f"Sec-WebSocket-Version: 13\r\n\r\n").encode())
    time.sleep(0.3)
    resp = s.recv(4096).decode(errors="replace")
    expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    check("ws 101", "101 Switching Protocols" in resp, resp[:80])
    check("ws accept-key correct", expected in resp, (expected, resp[:200]))
    payload = b"hello blaze"
    mask = b"\x01\x02\x03\x04"
    masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    frame = bytes([0x81, 0x80 | len(payload)]) + mask + masked
    s.sendall(frame)
    time.sleep(0.3)
    echoed = s.recv(4096)
    check("ws echo frame", len(echoed) >= 2 and echoed[0] == 0x81 and
          echoed[2:2+len(payload)] == payload, repr(echoed[:20]))
    s.close()

    # ---- Live stats & benchmark APIs ----
    st, h, b = req("/api/stats")
    check("stats 200 json", st == 200 and "application/json" in h.get("Content-Type",""), st)
    import json as _json
    d = _json.loads(b)
    check("stats has uptime", d["uptime_seconds"] >= 0)
    check("stats counts requests", d["total_requests"] > 0)
    check("stats cache counters", "hit_rate_pct" in d["cache"])
    check("stats top_paths populated", len(d["top_paths"]) > 0)
    check("stats rate window 60", len(d["requests_per_second"]) == 60)

    st, h, b = req("/api/bench")
    check("bench 200 json", st == 200 and "application/json" in h.get("Content-Type",""), st)
    d = _json.loads(b)
    check("bench static latency sane", 0 < d["static_us_per_request"] < 10000,
          d["static_us_per_request"])
    check("bench sha1 throughput sane", d["sha1_throughput_mb_s"] > 10,
          d["sha1_throughput_mb_s"])

    # ---- Hacker quirks (LAST — they escalate 127.0.0.1 to punish mode) ----

    st, h, b = req("/")
    check("marshmallow server header",
          "MarshmallowStack" in h.get("Server","") and "hopes and dreams" in h.get("Server",""),
          h.get("Server"))
    check("decoy X-Powered-By", h.get("X-Powered-By") == "hopes-and-dreams/2.0", h.get("X-Powered-By"))
    check("decoy X-Backend-Stack", "nginx" in h.get("X-Backend-Stack","") and "PHP" in h.get("X-Backend-Stack",""))

    # Strikes 1-3: bait served with fake leak
    st, h, b = req("/.env")
    check("honeypot 200 (strike 1)", st == 200, st)
    check("honeypot bait", b"Hunter2ButForMarshmallows" in b and b"AKIA-MARSHMALLOW-NOT-REAL" in b)
    check("honeypot marker header", h.get("X-Honeypot") == "you-lost-the-game")

    st, h, b = req("/wp-admin")
    check("strike 2 still baited", st == 200 and b"Hunter2ButForMarshmallows" in b)

    # Strike 3 hits the threshold -> that very request flips to punish mode.
    st, h, b = req("/phpmyadmin/")
    check("strike 3 escalates to punish", st == 404 and h.get("X-Punished") == "true",
          (st, h.get("X-Punished")))

    # And EVERY path afterwards — even legit ones — stays punished.
    st, h, b = req("/etc/passwd")
    check("subsequent baits punished", st == 404 and h.get("X-Punished") == "true")
    check("punish taunt body", b"we remembered you" in b)

    st, h, b = req("/index.html")
    check("offender remembered on legit path",
          st == 404 and h.get("X-Punished") == "true", (st,))

    # Punish mode blocks EVERYTHING for the offender — even /api/stats.
    # (By design: offenders get nothing.) The stats assertions above already
    # verified tracking while we were clean.

finally:
    proc.terminate()
    try: proc.wait(timeout=3)
    except Exception: proc.kill()

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
