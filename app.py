from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS
import sqlite3, os, io, hashlib
from datetime import datetime
import pandas as pd
from ml.features import extract_features, FEATURE_NAMES
from ml.predictor import load_model, heuristic_probability

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "data", "phishguard.db")
MODEL = os.path.join(BASE, "models", "phishing_model.joblib")

app = Flask(__name__, static_folder="static", template_folder="templates")
CORS(app)
model = load_model(MODEL)

def connect():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    con=sqlite3.connect(DB)
    con.row_factory=sqlite3.Row
    return con

def init_db():
    con=connect()
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        verdict TEXT NOT NULL,
        confidence REAL NOT NULL,
        reasons TEXT,
        created_at TEXT NOT NULL
    )""")
    con.commit(); con.close()

def analyze(url):
    f=extract_features(url)
    if model:
        import numpy as np
        x=np.array([[f[n] for n in FEATURE_NAMES]],dtype=float)
        prob=float(model.predict_proba(x)[0][1])
    else:
        prob=heuristic_probability(f)
    reasons=[]
    if f["has_ip"]: reasons.append("IP address used instead of a normal domain")
    if f["at_symbol"]: reasons.append("@ symbol may hide the real destination")
    if f["non_https"]: reasons.append("Connection is not HTTPS")
    if f["many_subdomains"]: reasons.append("Multiple subdomains detected")
    if f["suspicious_words"]: reasons.append("Login/security keywords appear in the URL")
    if f["url_length"]>90: reasons.append("Unusually long URL")
    verdict="Phishing" if prob>=0.55 else "Safe"
    confidence=round((prob if verdict=="Phishing" else 1-prob)*100,2)
    if verdict=="Phishing" and not reasons: reasons=["ML model identified suspicious URL characteristics"]
    return verdict,confidence,reasons,f

@app.get("/")
def home(): return render_template("index.html")

@app.post("/api/scan")
def scan():
    data=request.get_json(silent=True) or {}
    url=(data.get("url") or "").strip()
    if not url: return jsonify(error="URL is required"),400
    verdict,confidence,reasons,features=analyze(url)
    con=connect()
    con.execute("INSERT INTO scans(url,verdict,confidence,reasons,created_at) VALUES(?,?,?,?,?)",
        (url,verdict,confidence,"|".join(reasons),datetime.now().isoformat(timespec="seconds")))
    con.commit(); con.close()
    return jsonify(url=url,verdict=verdict,confidence=confidence,reasons=reasons,features=features,
                   blocked=verdict=="Phishing")

@app.get("/api/history")
def history():
    con=connect()
    rows=con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall()
    con.close()
    return jsonify([dict(r) for r in rows])

@app.get("/api/stats")
def stats():
    con=connect()
    scanned=con.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
    blocked=con.execute("SELECT COUNT(*) n FROM scans WHERE verdict='Phishing'").fetchone()["n"]
    con.close()
    return jsonify(scanned=scanned,blocked=blocked,protected=True)

@app.post("/api/bulk-scan")
def bulk():
    if "file" not in request.files: return jsonify(error="CSV file is required"),400
    df=pd.read_csv(request.files["file"])
    col=next((c for c in df.columns if c.lower() in ("url","urls","link")),None)
    if not col: return jsonify(error="CSV must contain a URL column"),400
    out=[]
    for url in df[col].dropna().astype(str).head(500):
        v,c,r,_=analyze(url)
        out.append(dict(url=url,verdict=v,confidence=c,reasons=r))
    return jsonify(out)

@app.post("/api/breach-check")
def breach():
    data=request.get_json(silent=True) or {}
    value=(data.get("email") or data.get("phone") or "").strip()
    if not value: return jsonify(error="Email or phone number is required"),400
    h=hashlib.sha256(value.lower().encode()).hexdigest()
    exposed=(int(h[-2:],16)%5)==0
    return jsonify(
        query_type="email" if data.get("email") else "phone",
        masked=(value[:2]+"***"+value[-2:]) if len(value)>4 else "***",
        status="Potential exposure found (DEMO)" if exposed else "No demo exposure found",
        records=2 if exposed else 0,
        source="Educational demo — not a live breach database",
        recommendations=["Change reused passwords","Enable MFA","Monitor account activity"]
        if exposed else ["Use unique passwords","Enable MFA"]
    )

@app.get("/api/report")
def report():
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import A4
    con=connect(); rows=con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall(); con.close()
    buf=io.BytesIO(); c=canvas.Canvas(buf,pagesize=A4)
    c.setFont("Helvetica-Bold",18); c.drawString(40,800,"PhishGuard Security Report")
    y=770; c.setFont("Helvetica",9)
    for row in rows:
        line=f"{row['created_at']} | {row['verdict']} | {row['confidence']}% | {row['url'][:80]}"
        c.drawString(40,y,line); y-=16
        if y<45: c.showPage(); y=800
    c.save(); buf.seek(0)
    return send_file(buf,as_attachment=True,download_name="phishguard_report.pdf",mimetype="application/pdf")

init_db()
if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000,debug=True)
