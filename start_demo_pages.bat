@echo off
REM Yerel demo sayfalarını http://127.0.0.1:8080 üzerinde sunar.
REM Firefox *.localhost adlarını otomatik olarak 127.0.0.1'e çözer.
chcp 65001 >nul
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
echo Demo senaryolari: http://kutuphane.localhost:8080/index.html
%PY% -m http.server 8080 --bind 127.0.0.1 --directory demo_pages
