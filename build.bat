@echo off
setlocal
cd /d %~dp0

where g++ >nul 2>nul
if not errorlevel 1 goto :MINGW_BUILD
where cl >nul 2>nul
if not errorlevel 1 goto :MSVC_DIRECT
where cmake >nul 2>nul
if not errorlevel 1 goto :CMAKE_BUILD
echo [x] No compiler found.
exit /b 1

:MINGW_BUILD
if not exist bin mkdir bin
g++ -std=c++17 -O2 -municode -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN -DNOMINMAX -I include src/main.cpp src/AppWindow.cpp src/ProcessMemory.cpp src/MemoryScanner.cpp src/HttpClient.cpp src/AiAgent.cpp src/InjectHook.cpp src/LocalApi.cpp src/DynamicAnalyzer.cpp -o bin/MemDebug.exe -lcomctl32 -ladvapi32 -lpsapi -lshlwapi -luser32 -lgdi32 -lwinhttp -lshell32 -lcomdlg32 -lws2_32 -mwindows
if errorlevel 1 exit /b 1
g++ -std=c++17 -O2 -DWIN32_LEAN_AND_MEAN -DNOMINMAX -I include src/agent_api_selftest.cpp src/LocalApi.cpp src/DynamicAnalyzer.cpp -o bin/MemDebugAgentApiTest.exe -lws2_32 -ladvapi32
if errorlevel 1 exit /b 1
g++ -std=c++17 -O2 -DWIN32_LEAN_AND_MEAN -DNOMINMAX src/sample_target.cpp -o bin/SampleTarget.exe
if errorlevel 1 exit /b 1
g++ -std=c++17 -O2 -shared -DWIN32_LEAN_AND_MEAN -DNOMINMAX src/sample_inject_dll.cpp -o bin/SampleInjectDll.dll -luser32
if errorlevel 1 exit /b 1
echo Build OK: bin\MemDebug.exe / SampleTarget.exe / SampleInjectDll.dll
exit /b 0

:MSVC_DIRECT
if not exist bin mkdir bin
cl /nologo /EHsc /std:c++17 /O2 /utf-8 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /I include src\main.cpp src\AppWindow.cpp src\ProcessMemory.cpp src\MemoryScanner.cpp src\HttpClient.cpp src\AiAgent.cpp src\InjectHook.cpp src\LocalApi.cpp src\DynamicAnalyzer.cpp /Fe:bin\MemDebug.exe /link /SUBSYSTEM:WINDOWS Comctl32.lib Advapi32.lib Psapi.lib Shlwapi.lib User32.lib Gdi32.lib Winhttp.lib Shell32.lib Comdlg32.lib Ws2_32.lib
if errorlevel 1 exit /b 1
cl /nologo /EHsc /std:c++17 /O2 /utf-8 /DWIN32_LEAN_AND_MEAN /DNOMINMAX /I include src\agent_api_selftest.cpp src\LocalApi.cpp src\DynamicAnalyzer.cpp /Fe:bin\MemDebugAgentApiTest.exe /link /SUBSYSTEM:CONSOLE Ws2_32.lib Advapi32.lib
if errorlevel 1 exit /b 1
cl /nologo /EHsc /std:c++17 /O2 /utf-8 /DWIN32_LEAN_AND_MEAN /DNOMINMAX src\sample_target.cpp /Fe:bin\SampleTarget.exe /link /SUBSYSTEM:CONSOLE
if errorlevel 1 exit /b 1
cl /nologo /EHsc /std:c++17 /O2 /utf-8 /DWIN32_LEAN_AND_MEAN /DNOMINMAX /LD src\sample_inject_dll.cpp /Fe:bin\SampleInjectDll.dll /link User32.lib
if errorlevel 1 exit /b 1
echo Build OK
exit /b 0

:CMAKE_BUILD
if not exist build mkdir build
cmake -S . -B build -A x64
cmake --build build --config Release
exit /b %ERRORLEVEL%
