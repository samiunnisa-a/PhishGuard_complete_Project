import os, pandas as pd, joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from features import extract_features, FEATURE_NAMES

BASE=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
df=pd.read_csv(os.path.join(BASE,"data","phishing_urls.csv"))
X=pd.DataFrame([extract_features(u) for u in df.url])[FEATURE_NAMES]
y=df.label.astype(int)
Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
model=RandomForestClassifier(n_estimators=250,random_state=42,class_weight="balanced")
model.fit(Xtr,ytr)
print("Validation accuracy:",round(accuracy_score(yte,model.predict(Xte))*100,2),"%")
print(classification_report(yte,model.predict(Xte),zero_division=0))
os.makedirs(os.path.join(BASE,"models"),exist_ok=True)
joblib.dump(model,os.path.join(BASE,"models","phishing_model.joblib"))
print("Saved models/phishing_model.joblib")
