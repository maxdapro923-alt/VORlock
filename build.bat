@echo off
setlocal

if not exist build mkdir build

echo [1/2] Compiling Win32 resources (icon + version info)...
windres res\resource.rc -O coff -o build\resource.res
if errorlevel 1 (
    echo Resource compilation failed! Check that res\vorlock.ico exists.
    exit /b 1
)

echo [2/2] Compiling VORlock.exe with MinGW GCC...
gcc -Wall -Wextra -O2 -municode -Iinclude ^
    src\main.c ^
    src\sec_mem.c ^
    src\crypto_engine.c ^
    src\envelope.c ^
    src\stream_io.c ^
    src\gui.c ^
    build\resource.res ^
    -o build\VORlock.exe ^
    -lbcrypt -ldwmapi -lole32 -luuid -lcomdlg32 -lshell32 -lgdi32 -luser32 -mwindows

if errorlevel 1 (
    echo Build failed!
    exit /b 1
)

echo.
echo Build succeeded: build\VORlock.exe
endlocal