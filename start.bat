@echo off
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10+ is required. Install Python and add it to PATH.
  pause
  exit /b 1
)
python -c "import torch" >nul 2>nul
if errorlevel 1 (
  echo PyTorch is required. Run: python -m pip install -r requirements.txt
  pause
  exit /b 1
)
echo Open http://127.0.0.1:8765 in your browser.
python main.py serve --open
pause
