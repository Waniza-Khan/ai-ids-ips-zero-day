@echo off
REM One-click demo: train, detect, evaluate, verify logs, open dashboard. No internet needed.
cd /d "%~dp0"
echo [1/5] Training on normal traffic...
python scripts\train.py || goto :err
echo [2/5] Replaying test traffic through the IDS/IPS...
python scripts\run_ids.py || goto :err
echo [3/5] Evaluating (metrics, graphs, reports, dashboard data)...
python -m scripts.evaluate || goto :err
echo [4/5] Verifying log integrity...
python scripts\verify_logs.py || goto :err
echo [5/5] Opening dashboard at http://127.0.0.1:8000/dashboard/  (Ctrl+C to stop)
start "" cmd /c "timeout /t 3 >nul & start http://127.0.0.1:8000/dashboard/"
python scripts\serve_dashboard.py
goto :eof
:err
echo.
echo Something failed. Did you run: pip install -r requirements.txt ?
pause
