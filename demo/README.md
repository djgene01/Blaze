# BlazeDemo — sample Blazor WASM app for BLAZE ⚡

A stock `dotnet new blazorwasm --pwa` app used to demonstrate that BLAZE
serves real published Blazor applications correctly.

## Build & run

```bash
cd demo/BlazeDemo
dotnet publish -c Release -o publish

# from repo root — serve the published wwwroot with Blaze:
../HttpServerC++/build/blaze.exe -p 8080 -r demo/BlazeDemo/publish/wwwroot
```

Open http://localhost:8080 — then try:

- **Deep links**: http://localhost:8080/counter works (SPA fallback).
- **Compression**: responses arrive brotli-compressed (`.br` siblings from
  `dotnet publish` are negotiated automatically).
- **Caching**: check DevTools → Network — `_framework/*` assets come back
  `Cache-Control: public, max-age=31536000, immutable`; reloads hit 304.
- **Hacker quirks**: visit http://localhost:8080/.env a few times and watch
  the console — strike 3 flips your IP into punish mode.
