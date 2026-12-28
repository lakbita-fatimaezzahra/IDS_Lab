"""Analyse un PCAP : prediction ML et regles heuristiques, dans deux champs separes."""
import sys, json
from datetime import datetime
import joblib
import os
from common import FEATURES
from extract import read_flows, features

CIBLE = "192.168.195.128"

def regles(df):
    out = []
    for _, r in df.iterrows():
        win = df[(df.src == r.src) & (df.time <= r.time) & (df.time >= r.time - 30)]
        alertes = []
        if win[win.protocol_type == "tcp"].dport.nunique() >= 4: alertes.append("scan de ports TCP")
        if win[win.protocol_type == "udp"].dport.nunique() >= 3: alertes.append("sondage UDP")
        if len(win[(win.protocol_type == "tcp") & (win.dport == r.dport)]) >= 15: alertes.append("connexions repetees")
        out.append(", ".join(alertes))
    return out

df = features(read_flows(sys.argv[1]))
df = df[df.dst == CIBLE].reset_index(drop=True)
if df.empty: sys.exit("Aucun flux vers " + CIBLE)
model = joblib.load("modele_simulation.joblib")          # ne charger que VOTRE fichier
nom = type(model.named_steps["clf"]).__name__
if nom != "XGBClassifier": sys.exit("Modele inattendu : " + nom)
print("Modele utilise pour la simulation : XGBoost")
df["proba_ml"] = model.predict_proba(df[FEATURES])[:, 1].astype(float).round(3)
df["ml"] = ["attaque" if p >= 0.5 else "normal" for p in df.proba_ml]
df["regle"] = regles(df)
scenario = os.path.splitext(os.path.basename(sys.argv[1]))[0]
with open("events.jsonl", "a", encoding="utf-8") as out:
    for r in df.to_dict("records"):
        r["time"] = datetime.fromtimestamp(r["time"]).strftime("%H:%M:%S")
        r["scenario"] = scenario
        out.write(json.dumps(r) + "\n")
print(df[["src", "dport", "protocol_type", "flag", "ml", "proba_ml", "regle"]].to_string(index=False))
