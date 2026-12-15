@echo off
REM Installe/verifie tout ce qu'il faut pour compiler et lancer RDX (sans admin), puis compile.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Install-RDX.ps1"
pause
