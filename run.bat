@echo off
chcp 65001 >nul 2>&1
setlocal EnableExtensions DisableDelayedExpansion
title node-checker 节点测速与 IP 情报检测
cd /d "%~dp0"
set "EXE=node-checker-windows-amd64.exe"
set "CFG=config.yaml"
set "ARG_COUNT=0"
if not exist "%EXE%" goto missing_exe

:collect_args
if "%~1"=="" goto check_cfg
if /i "%~nx1"=="config.yaml" goto maybe_config
if /i "%~nx1"=="config.yml" goto maybe_config
goto add_node

:maybe_config
if not exist "%~1" goto missing_input
rem 仅按 basename 会把同名的节点文件误当配置；再检查配置根键。
findstr /i /c:"inputs:" "%~1" >nul
if not errorlevel 1 goto set_config
findstr /i /c:"advanced:" "%~1" >nul
if not errorlevel 1 goto set_config
goto add_node

:add_node
if not exist "%~1" goto missing_input
set /a ARG_COUNT+=1
set "ARG_%ARG_COUNT%=%~f1"
set "ITEM_NAME=%~nx1"
setlocal EnableDelayedExpansion
echo [节点] 已加入文件: !ITEM_NAME!
endlocal
shift
goto collect_args

:set_config
if not exist "%~1" goto missing_input
set "CFG=%~f1"
set "ITEM_NAME=%~nx1"
setlocal EnableDelayedExpansion
echo [配置] 使用拖入的配置文件: !ITEM_NAME!
endlocal
shift
goto collect_args

:missing_input
set "ITEM_NAME=%~1"
setlocal EnableDelayedExpansion
echo [错误] 找不到输入文件: !ITEM_NAME!
endlocal
goto fail

:check_cfg
if not exist "%CFG%" goto missing_cfg
setlocal EnableDelayedExpansion
set "CMD_ARGS="
if !ARG_COUNT! gtr 0 (
    for /l %%I in (1,1,!ARG_COUNT!) do (
        set "CMD_ARGS=!CMD_ARGS! -f "!ARG_%%I!""
    )
)
set "OUTCOME=ok"
echo [1/2] 正在检查配置文件...
"!EXE!" -validate -c "!CFG!"!CMD_ARGS!
set "VAL_RC=!ERRORLEVEL!"
if not "!VAL_RC!"=="0" (
    set "OUTCOME=validation_error"
) else (
    echo [2/2] 开始检测...
    "!EXE!" -c "!CFG!"!CMD_ARGS!
    set "RUN_RC=!ERRORLEVEL!"
    if not "!RUN_RC!"=="0" set "OUTCOME=run_error"
)
for /f "tokens=*" %%P in ("!OUTCOME!") do endlocal & set "OUTCOME=%%P"
if "%OUTCOME%"=="validation_error" goto validation_error
if "%OUTCOME%"=="run_error" goto run_error

echo 检测完成。请查看程序上方输出的结果路径。
if exist "output\" echo 默认结果文件夹为 output；自定义路径以配置和程序输出为准。
pause
exit /b 0

:missing_exe
echo [错误] 找不到 %EXE%。请把程序与脚本放在同一目录。
goto fail
:missing_cfg
setlocal EnableDelayedExpansion
echo [错误] 找不到配置文件 !CFG!。
endlocal
goto fail
:validation_error
echo [已中止] 配置存在错误，请先修复。
goto fail
:run_error
echo [错误] 检测失败，请查看上面的提示。
:fail
pause
exit /b 1
