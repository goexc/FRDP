@echo off
chcp 65001 >nul
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "REPO_ROOT=%%~fI"
set "PS_SCRIPT=%SCRIPT_DIR%collect-diagnostics.ps1"
set "DIAG_DIR=%REPO_ROOT%\.diagnostics"
set "CFG_FILE=%DIAG_DIR%\server.local.cfg"

echo ========================================================
echo   FRDP 全链路协议切换日志 · 一键采集与三端分析工具
echo ========================================================
echo.

if not exist "%PS_SCRIPT%" (
    echo [错误] 未找到核心采集脚本：%PS_SCRIPT%
    pause
    exit /b 1
)

set "SERVER_HOST="
set "SSH_PORT=22"
set "SSH_USER=root"
set "KEY_PATH="
set "SINCE=7 days ago"

if exist "%CFG_FILE%" (
    for /f "usebackq tokens=1,* delims==" %%A in ("%CFG_FILE%") do (
        if /i "%%A"=="SERVER_HOST" set "SERVER_HOST=%%B"
        if /i "%%A"=="SSH_PORT" set "SSH_PORT=%%B"
        if /i "%%A"=="SSH_USER" set "SSH_USER=%%B"
        if /i "%%A"=="KEY_PATH" set "KEY_PATH=%%B"
        if /i "%%A"=="SINCE" set "SINCE=%%B"
    )
)

set "MODE="
if defined SERVER_HOST (
    echo 检测到本地已记住的公网服务器配置（位于 .diagnostics，不会提交 Git）：
    echo   服务器地址 : %SERVER_HOST%:%SSH_PORT%  （账号: %SSH_USER%）
    if defined KEY_PATH echo   SSH 私钥   : %KEY_PATH%
    echo   采集范围   : %SINCE%
    echo.
    echo   [1] 使用上述配置：同时拉取服务端 + 汇聚多端客户端 + 本机日志（直接回车）
    echo   [2] 重新填写公网服务器连接信息
    echo   [3] 仅采集并分析本机主/被控端日志（跳过 SSH）
    echo.
    set /p "MODE=请选择 [1/2/3]（默认 1）: "
    if not defined MODE set "MODE=1"
) else (
    echo 提示：直接回车留空服务器地址，将仅采集并分析本机主/被控端日志。
    echo.
    set "MODE=2"
)

if "%MODE%"=="3" goto :LOCAL_ONLY
if "%MODE%"=="1" goto :RUN_SERVER

:PROMPT_CONFIG
set "NEW_HOST="
set /p "NEW_HOST=公网中转服务器 IP 或域名（留空则仅分析本机）: "
if not defined NEW_HOST goto :LOCAL_ONLY
set "SERVER_HOST=%NEW_HOST%"

set "NEW_PORT="
set /p "NEW_PORT=SSH 端口（默认 %SSH_PORT%）: "
if defined NEW_PORT set "SSH_PORT=%NEW_PORT%"

set "NEW_USER="
set /p "NEW_USER=SSH 登录账号（默认 %SSH_USER%）: "
if defined NEW_USER set "SSH_USER=%NEW_USER%"

set "NEW_KEY="
set /p "NEW_KEY=SSH 私钥路径（可选，留空走系统默认或密码登录）: "
if defined NEW_KEY (
    set "NEW_KEY=%NEW_KEY:"=%"
    set "KEY_PATH=%NEW_KEY%"
) else (
    set "KEY_PATH="
)

set "NEW_SINCE="
set /p "NEW_SINCE=拉取服务端日志时间窗口（默认 %SINCE%）: "
if defined NEW_SINCE set "SINCE=%NEW_SINCE%"

if not exist "%DIAG_DIR%" mkdir "%DIAG_DIR%"
(
    echo SERVER_HOST=%SERVER_HOST%
    echo SSH_PORT=%SSH_PORT%
    echo SSH_USER=%SSH_USER%
    echo KEY_PATH=%KEY_PATH%
    echo SINCE=%SINCE%
) > "%CFG_FILE%"
echo.
echo [已保存本地配置至 .diagnostics\server.local.cfg（已被 .gitignore 忽略）]
echo.

:RUN_SERVER
if defined KEY_PATH (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -ServerHost "%SERVER_HOST%" -SshPort %SSH_PORT% -SshUser "%SSH_USER%" -IdentityFile "%KEY_PATH%" -Since "%SINCE%"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -ServerHost "%SERVER_HOST%" -SshPort %SSH_PORT% -SshUser "%SSH_USER%" -Since "%SINCE%"
)
set "EXIT_CODE=%ERRORLEVEL%"
goto :AFTER_RUN

:LOCAL_ONLY
echo.
echo 正在仅采集并分析本机主/被控端诊断日志...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -SkipServer
set "EXIT_CODE=%ERRORLEVEL%"

:AFTER_RUN
echo.
if not "%EXIT_CODE%"=="0" (
    echo [失败] 采集或分析过程返回错误码：%EXIT_CODE%
    pause
    exit /b %EXIT_CODE%
)

set "LATEST_DIR="
if exist "%DIAG_DIR%\LATEST.txt" (
    set /p LATEST_DIR=<"%DIAG_DIR%\LATEST.txt"
)
if defined LATEST_DIR (
    echo 诊断报告已生成：%LATEST_DIR%\report.md
    echo.
    set "OPEN_NOW="
    set /p "OPEN_NOW=是否立即打开分析报告 report.md？[Y/N]（默认 N）: "
    if /i "%OPEN_NOW%"=="Y" start "" "%LATEST_DIR%\report.md"
)

echo.
pause
exit /b 0
