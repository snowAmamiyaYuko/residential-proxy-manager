@echo off
setlocal
chcp 65001 >nul
title ProxyManager Reimport Clash Config
set "NODE_BIN=D:\vue\node.exe"
if not exist "%NODE_BIN%" (
    for %%I in (node.exe) do set "NODE_BIN=%%~$PATH:I"
)
if not defined NODE_BIN (
    echo [ERROR] Node.js not found. Please check D:\vue\node.exe or PATH.
    pause
    exit /b 1
)
"%NODE_BIN%" "%~dp0runtime\desktop-client.cjs" --reimport %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [ERROR] Reimport exited with code %RC%. See standalone-client\state\launcher.log
    pause
)
exit /b %RC%
