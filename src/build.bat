@echo off
chcp 65001 >nul
echo [构建] 正在编译 Windows 64位可执行文件...
if not exist release mkdir release
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=amd64
go build -trimpath -ldflags="-s -w" -o release\node-checker-windows-amd64.exe .
if %errorlevel% neq 0 (
    echo [失败] 编译出错，请确认已安装 Go 1.27.0 或更新版本 环境。
    exit /b %errorlevel%
)
echo [完成] 已输出至 release\node-checker-windows-amd64.exe
