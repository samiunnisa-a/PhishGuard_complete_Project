@echo off
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  python -m venv venv
  call venv\Scripts\activate
  pip install -r requirements.txt
)
call venv\Scripts\activate
if not exist models\phishing_model.joblib python ml\train_model.py
python app.py
pause
