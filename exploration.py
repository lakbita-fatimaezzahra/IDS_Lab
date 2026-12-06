"""Exploration et pretraitement de NSL-KDD."""
import os
import numpy as np, pandas as pd, joblib
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from common import COLS, CAT, FEATURES

os.makedirs("figures", exist_ok=True)
train = pd.read_csv("data/KDDTrain+.txt", names=COLS)
test = pd.read_csv("data/KDDTest+.txt", names=COLS)

# --- 1. Exploration ---
print("Dimensions :", train.shape, test.shape)
print(train.head())
print(train.dtypes.value_counts())
print("Valeurs manquantes :", train.isna().sum().sum())
print("Doublons :", train.drop(columns="difficulty").duplicated().sum())
print(train[["duration", "src_bytes", "dst_bytes", "count"]].describe().round(1))
print(train.label.value_counts().head(10))
print("Constantes :", [c for c in train.columns if train[c].nunique() == 1])
nouvelles = set(test.label) - set(train.label)
print("Attaques presentes seulement dans le test :", len(nouvelles), sorted(nouvelles))

for df in (train, test):
    df["classe"] = np.where(df.label == "normal", "normal", "attaque")
print(train.classe.value_counts())

def figure(serie, nom, titre):
    plt.figure(figsize=(7, 4)); serie.plot.bar(); plt.title(titre); plt.tight_layout()
    plt.savefig(f"figures/{nom}.png", dpi=110); plt.close()

figure(train.classe.value_counts(), "classes", "Normal / attaque (train)")
figure(train.protocol_type.value_counts(), "protocoles", "Protocoles")
figure(train.flag.value_counts(), "flags", "Flags de connexion")
corr = train[FEATURES].drop(columns=CAT).corrwith((train.classe == "attaque").astype(int))
figure(corr.sort_values(), "correlation", "Correlation avec la classe attaque")

# --- 2. Pretraitement ---
X, y = train[FEATURES], (train.classe == "attaque").astype(int)
X_test, y_test = test[FEATURES], (test.classe == "attaque").astype(int)
X_tr, X_val, y_tr, y_val = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

num = [c for c in FEATURES if c not in CAT]
pre = ColumnTransformer([
    ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CAT),
    ("num", StandardScaler(), num)])
A = pre.fit_transform(X_tr).astype("float32")      # fit sur l'entrainement seulement
B = pre.transform(X_val).astype("float32")
C = pre.transform(X_test).astype("float32")
print("Apres encodage :", A.shape, B.shape, C.shape)
np.savez("donnees.npz", X_tr=A, y_tr=y_tr, X_val=B, y_val=y_val, X_test=C, y_test=y_test)
joblib.dump(pre, "pretraitement.joblib")