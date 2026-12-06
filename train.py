"""Entraine 5 modeles, choisit le meilleur sur la validation, teste une seule fois."""
import joblib, pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from xgboost import XGBClassifier
from common import load, CAT, FEATURES

X, y = load("data/KDDTrain+.txt")
X_test, y_test = load("data/KDDTest+.txt")
X_tr, X_val, y_tr, y_val = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

models = {
    "DecisionTree": DecisionTreeClassifier(max_depth=20, random_state=42),
    "RandomForest": RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42),
    "ExtraTrees": ExtraTreesClassifier(n_estimators=100, n_jobs=-1, random_state=42),
    "XGBoost": XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, n_jobs=-1, random_state=42),
    "MLP": MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=60, early_stopping=True, random_state=42),
}

def scores(pipe, X_, y_):
    p = pipe.predict(X_)
    tn, fp, fn, tp = confusion_matrix(y_, p, labels=[0, 1]).ravel()
    return dict(Accuracy=accuracy_score(y_, p), Precision=precision_score(y_, p),
                Recall=recall_score(y_, p), F1=f1_score(y_, p), FPR=fp / (fp + tn))

fitted, val = {}, {}
for name, clf in models.items():
    pre = ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CAT),
        ("num", StandardScaler(), [c for c in FEATURES if c not in CAT])])
    fitted[name] = Pipeline([("pre", pre), ("clf", clf)]).fit(X_tr, y_tr)
    val[name] = scores(fitted[name], X_val, y_val)

val_df = pd.DataFrame(val).T
test_df = pd.DataFrame({n: scores(m, X_test, y_test) for n, m in fitted.items()}).T
best = val_df["F1"].idxmax()
print("VALIDATION\n", val_df.round(4), "\n\nTEST KDDTest+\n", test_df.round(4), "\n\nChoisi :", best)
val_df.to_csv("resultats_validation.csv"); test_df.to_csv("resultats_test.csv")
joblib.dump(fitted[best], "modele_ids.joblib")