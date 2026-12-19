@echo off
setlocal
chcp 65001 >nul
title 代理管理 · 独立客户端
set "NODE_BIN=D:\vue\node.exe"
if not exist "%NODE_BIN%" (
    for %%I in (node.exe) do set "NODE_BIN=%%~$PATH:I"
)
if not defined NODE_BIN (
    echo 未找到 Node.js，请确认 D:\vue\node.exe 或系统 PATH 中存在 node.exe。
    pause
    exit /b 1
)
"%NODE_BIN%" "%~dp0runtime\desktop-client.cjs" %*
if errorlevel 1 (
    echo.
    echo 客户端异常退出，请查看上方报错信息。
    pause
)
exit /b %errorlevel%
