@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d D:\Master\Personal\HttpServerC--master\HttpServerC++
if not exist build mkdir build
cl /nologo /std:c++17 /EHsc /O2 /W4 /utf-8 /Iinclude /c src\http_server_impl.cpp src\server_impl.cpp src\ws_impl.cpp src\main.cpp /Fobuild\
if errorlevel 1 exit /b 1
link /nologo /OUT:build\blaze.exe build\http_server_impl.obj build\server_impl.obj build\ws_impl.obj build\main.obj ws2_32.lib
if errorlevel 1 exit /b 1
echo BUILD OK
