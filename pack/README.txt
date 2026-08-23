# BLAZE ⚡ — Hostable Pack

A ready-to-run bundle: the BLAZE HTTP server (Windows x64) plus a complete
Branded Blazor WebAssembly website it serves.

## Run (Windows)

    double-click start.bat
    -- or --
    blaze.exe -p 8080 -r wwwroot

Then open http://localhost:8080

## Options

Any blaze flag works on start.bat:

    start.bat -p 9000                 different port
    start.bat --log-access            Apache-style access log
    start.bat --tarpit                slow-drip scanner punishment
    start.bat --signature "nginx"     custom Server header
    start.bat --serious               disable hacker quirks

## Swap in your own site

Replace the contents of `wwwroot/` with any static site or a published
Blazor app (`dotnet publish -c Release` → `bin/Release/*/publish/wwwroot`).

## What's inside

    blaze.exe        the server (~100 KB, zero dependencies)
    start.bat / .sh  launchers
    wwwroot/         branded BLAZE demo site (Blazor WASM PWA)

Full docs: https://github.com/djgene01/Blaze
