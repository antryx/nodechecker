@echo off
chcp 65001 >nul
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title node-checker 构建
echo [构建] 正在编译 Windows 64位可执行文件...
if not exist release mkdir release
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=amd64
go build -trimpath -ldflags="-s -w" -o release\node-checker-windows-amd64.exe .
if %errorlevel% neq 0 (
    echo [失败] 编译出错，请确认已安装 go.mod 要求的 Go 版本。
    exit /b %errorlevel%
)
echo [打包] 复制仓库根目录的 README.md、run.bat、config.yaml 和 docs\config.md 到 release\ ...
for %%F in (README.md run.bat config.yaml) do (
    if not exist "..\%%F" (
        echo [失败] 找不到仓库根目录的 ..\%%F，无法组成可运行的 release 目录。
        exit /b 1
    )
    copy /Y "..\%%F" "release\" >nul
    if errorlevel 1 (
        echo [失败] 复制 ..\%%F 到 release\ 失败（目标可能被占用或只读）。
        exit /b 1
    )
)
if not exist "..\docs\config.md" (
    echo [失败] 找不到仓库根目录的 ..\docs\config.md，无法组成可运行的 release 目录。
    exit /b 1
)
if not exist "release\docs" mkdir "release\docs"
copy /Y "..\docs\config.md" "release\docs\" >nul
if errorlevel 1 (
    echo [失败] 复制 ..\docs\config.md 到 release\docs\ 失败（目标可能被占用或只读）。
    exit /b 1
)
echo [完成] 已输出至 release\node-checker-windows-amd64.exe，并附带 README.md、run.bat、config.yaml 和 docs\config.md。
echo        release\ 目录可直接双击 run.bat 运行，布局与 Release ZIP 一致。
