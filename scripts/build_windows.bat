@echo off
setlocal enabledelayedexpansion

set BINARY_NAME=Alfannan.exe

echo.
echo   ===============================================
echo          Alfannan - Windows Build
echo        Al-Wahsh-Lab ^| Palestine
echo   ===============================================
echo.

REM Check Go
where go >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo   [!] Go is not installed. Please install Go 1.26+ first.
    echo       https://go.dev/dl/
    pause
    exit /b 1
)

for /f "tokens=3" %%i in ('go version') do set GOVERSION=%%i
echo   [v] Go %GOVERSION%

REM Download dependencies
echo.
echo   [*] Downloading Go dependencies...
call go mod download
echo   [v] Go dependencies downloaded

call go mod tidy
echo   [v] Go modules tidied

REM Build for Windows
echo.
echo   [*] Building for Windows (amd64)...
set GOOS=windows
set GOARCH=amd64
go build -ldflags="-s -w" -o %BINARY_NAME% .

if %ERRORLEVEL% neq 0 (
    echo   [!] Build failed!
    pause
    exit /b 1
)
echo   [v] Build complete: %BINARY_NAME%

REM Success
echo.
echo   ===============================================
echo             BUILD SUCCESSFUL
echo   ===============================================
echo.
echo   Author: Ahmed Ayman Fikry
echo   Phone:  +20 10 36795229
echo   Team:   Al-Wahsh-Lab
echo.
echo   Usage:
echo       %BINARY_NAME% --target https://example.com
echo       %BINARY_NAME% --target https://example.com --deep --all
echo.
echo   Press any key to exit...
pause >nul
