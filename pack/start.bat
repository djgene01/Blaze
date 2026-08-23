@echo off
rem ============================================================
rem  BLAZE pack launcher
rem  Serves the bundled demo website on http://localhost:8080
rem  Options: pass any blaze.exe flags, e.g.
 rem    start.bat -p 9000 --tarpit --log-access
rem ============================================================
cd /d "%~dp0"
blaze.exe -p 8080 -r wwwroot %*
