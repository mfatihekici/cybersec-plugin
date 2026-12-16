@echo off
REM PhishGuard AI - Windows başlatma betiği
REM İlk çalıştırmada sanal ortam oluşturur ve bağımlılıkları kurar,
REM ardından backend'i YALNIZCA 127.0.0.1:8000 adresinde başlatır.
chcp 65001 >nul
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (set "PY=py -3") else (set "PY=python")

if not exist ".venv\Scripts\python.exe" (
    echo [kurulum] Sanal ortam olusturuluyor...
    %PY% -m venv .venv || goto :error
    echo [kurulum] Bagimliliklar kuruluyor - birkac dakika surebilir...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :error
)

if not exist "machine_learning\models\url_model.joblib" (
    echo.
    echo [uyari] Egitilmis model bulunamadi: machine_learning\models\url_model.joblib
    echo         Backend yalnizca kural + kara liste ile calisacak.
    echo         Egitim icin: README.md ^> "Model egitimi"
    echo.
)

echo [baslat] http://127.0.0.1:8000  (API belgeleri: http://127.0.0.1:8000/docs)
echo          Durdurmak icin Ctrl+C
".venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
goto :eof

:error
echo [HATA] Kurulum basarisiz oldu. Python 3.11+ kurulu oldugundan emin olun.
pause
exit /b 1
