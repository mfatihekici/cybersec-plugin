@echo off
REM Gercek dunya phishing test seti icin feed toplar (siteleri ZIYARET ETMEZ).
REM 3-4 gun boyunca gunde 2 kez calistirin veya Gorev Zamanlayici'ya ekleyin.
chcp 65001 >nul
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set "PY=.venv\Scripts\python.exe") else (set "PY=python")
%PY% -m scripts.collect_feeds
