@echo off
setlocal
chcp 65001 >nul
echo 正在从本机 Clash Verge 只读重新导入配置到独立 state 目录...
call "%~dp0代理管理.cmd" --reimport %*
exit /b %errorlevel%
