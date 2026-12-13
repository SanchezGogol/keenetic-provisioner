@echo off
REM Keenetic AmneziaWG Provisioner - web UI launcher (Windows)
REM Auto-detects Python: %PYTHON% -> python3 -> py -3 -> python
setlocal
set "HERE=%~dp0"
set "PY=%PYTHON%"
if not defined PY ( where python3 >nul 2>nul && set "PY=python3" )
if not defined PY ( where py >nul 2>nul && set "PY=py -3" )
if not defined PY ( set "PY=python" )

echo Starting Keenetic AmneziaWG Provisioner...
echo UI: http://127.0.0.1:8088
%PY% "%HERE%app.py" --host 127.0.0.1 --port 8088
endlocal
