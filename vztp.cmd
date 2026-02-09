@echo off
setlocal

rem Wrapper so you can run `vztp <command>` from this repo root in cmd.exe.
rem It builds the debug binary if needed and then runs it.

set "ROOT=%~dp0"
set "EXE=%ROOT%target\debug\vztp.exe"

if exist "%EXE%" goto :run

echo [vztp] Building debug binary...
pushd "%ROOT%"
cargo build
if errorlevel 1 exit /b %errorlevel%
popd

:run
"%EXE%" %*

