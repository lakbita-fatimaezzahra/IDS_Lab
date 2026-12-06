"""Deep Learning : MLP supervise et autoencodeur (detection d'anomalies)."""
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

keras.utils.set_random_seed(42)
d = np.load("donnees.npz")
X_tr, y_tr, X_val, y_val, X_test, y_test = (d[k] for k in ["X_tr","y_tr","X_val","y_val","X_test","y_test"])
n = X_tr.shape[1]
stop = lambda: keras.callbacks.EarlyStopping(patience=4, restore_best_weights=True)

def courbe(h, nom):
    plt.figure(figsize=(7, 4)); plt.plot(h.history["loss"], label="train")
    plt.plot(h.history["val_loss"], label="validation"); plt.xlabel("epoque"); plt.ylabel("perte")
    plt.legend(); plt.title(nom); plt.tight_layout(); plt.savefig(f"figures/{nom}.png", dpi=110); plt.close()

def scores(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return dict(Accuracy=accuracy_score(y, p), Precision=precision_score(y, p),
                Recall=recall_score(y, p), F1=f1_score(y, p), FPR=fp / (fp + tn))

# 1. MLP
mlp = keras.Sequential([layers.Input((n,)),
    layers.Dense(128, activation="relu"), layers.Dropout(0.3),
    layers.Dense(64, activation="relu"), layers.Dropout(0.2),
    layers.Dense(32, activation="relu"),
    layers.Dense(1, activation="sigmoid")])
mlp.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
h = mlp.fit(X_tr, y_tr, validation_data=(X_val, y_val), epochs=30, batch_size=256, callbacks=[stop()], verbose=2)
courbe(h, "mlp")
mlp.save("mlp.keras")

# 2. Autoencodeur : entraine uniquement sur le trafic normal
normal_tr, normal_val = X_tr[y_tr == 0], X_val[y_val == 0]
ae = keras.Sequential([layers.Input((n,)),
    layers.Dense(64, activation="relu"), layers.Dense(32, activation="relu"),
    layers.Dense(8, activation="relu"),
    layers.Dense(32, activation="relu"), layers.Dense(64, activation="relu"),
    layers.Dense(n)])
ae.compile(optimizer="adam", loss="mse")
h = ae.fit(normal_tr, normal_tr, validation_data=(normal_val, normal_val), epochs=30, batch_size=256, callbacks=[stop()], verbose=2)
courbe(h, "autoencodeur")
ae.save("autoencodeur.keras")
erreur = lambda X: np.mean((X - ae.predict(X, verbose=0)) ** 2, axis=1)
seuil = np.percentile(erreur(normal_val), 95)       # choisi sur la validation
print("Seuil :", seuil)

res = {}
for nom, X_, y_ in [("validation", X_val, y_val), ("test", X_test, y_test)]:
    t = pd.DataFrame({
        "MLP Keras": scores(y_, (mlp.predict(X_, verbose=0).ravel() >= 0.5).astype(int)),
        "Autoencodeur": scores(y_, (erreur(X_) > seuil).astype(int))}).T
    print(nom.upper()); print(t.round(4)); t.to_csv(f"resultats_dl_{nom}.csv")