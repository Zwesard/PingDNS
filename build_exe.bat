@echo off
chcp 65001 >nul
cd /d "%~dp0"
where go >nul 2>nul || (echo Go не найден. Установите с https://go.dev/dl/ & pause & exit /b 1)
if not exist dist mkdir dist
go build -trimpath -ldflags "-s -w -H=windowsgui" -o dist\PingDNS-Portable.exe . || (pause & exit /b 1)
echo.
echo Готово: dist\PingDNS-Portable.exe
pause
