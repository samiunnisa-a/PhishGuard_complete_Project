# PhishGuard — Complete Phishing URL & Data Breach Intelligence Project

## Features
1. Futuristic HTML/CSS/JavaScript dashboard.
2. Flask + SQLite backend.
3. ML phishing URL classifier.
4. URL feature extraction and explainable reasons.
5. Last 20 scan history.
6. Bulk CSV scanning.
7. PDF security report.
8. Email/phone breach-intelligence DEMO endpoint.
9. Chrome Manifest V3 extension:
   - detects the active tab URL
   - sends it to the Flask API
   - redirects phishing URLs to a local warning page
   - toolbar popup shows Protected / Threats Blocked / URLs Scanned
   - Navigation Shield / AI-ML Analysis / Phishing Blocking status
   - Reset Statistics

## Windows setup
```bat
cd PhishGuard_Complete_Project
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python ml\train_model.py
python app.py
```
Open http://127.0.0.1:5000

## Chrome extension
1. Keep Flask running.
2. Open chrome://extensions
3. Enable Developer mode.
4. Load unpacked.
5. Select `browser_extension`.
6. Pin PhishGuard.

The extension requires the Flask server at 127.0.0.1:5000.

## Important
The breach checker is an educational DEMO and does not access a live breach database. For real deployment, connect a lawful breach-intelligence provider and do not store plaintext passwords.
