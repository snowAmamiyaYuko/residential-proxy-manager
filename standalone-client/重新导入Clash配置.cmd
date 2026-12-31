@echo off
setlocal
chcp 65001 >nul
title ProxyManager Reimport Clash Config
set "RESOLVED_NODE="
if defined NODE_BIN (
    if exist "%NODE_BIN%" set "RESOLVED_NODE=%NODE_BIN%"
)
if not defined RESOLVED_NODE (
    if exist "%~dp0native-test-build\ProxyManager-portable\resources\line-engine\node.exe" (
        set "RESOLVED_NODE=%~dp0native-test-build\ProxyManager-portable\resources\line-engine\node.exe"
    )
)
if not defined RESOLVED_NODE (
    for %%I in (node.exe) do if not "%%~$PATH:I"=="" set "RESOLVED_NODE=%%~$PATH:I"
)
if not defined RESOLVED_NODE (
    if exist "D:\vue\node.exe" set "RESOLVED_NODE=D:\vue\node.exe"
)
if not defined RESOLVED_NODE (
    echo [ERROR] Node.js not found. Please install Node.js in PATH or set NODE_BIN.
    pause
    exit /b 1
)
"%RESOLVED_NODE%" "%~dp0runtime\desktop-client.cjs" --reimport %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [ERROR] Reimport exited with code %RC%. See standalone-client\state\launcher.log
    pause
)
exit /b %RC%
