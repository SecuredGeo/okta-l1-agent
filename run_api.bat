@echo off
cd /d %~dp0
echo Starting API on http://127.0.0.1:8000  (docs: http://127.0.0.1:8000/docs)
python -m uvicorn api:app --host 127.0.0.1 --port 8000
pause
