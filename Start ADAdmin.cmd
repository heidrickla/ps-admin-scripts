@echo off
rem Opens ADAdmin. The first time, it asks for what it needs to set up.
rem Scripts are allowed for this window only; the computer's own setting stays as it is.
title ADAdmin
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0adm.ps1" gui -Setup
if errorlevel 1 (
    echo.
    echo ADAdmin did not start. The message above says why.
    pause
)
