"""Compare les modeles ML et DL sur la validation et enregistre le gagnant pour la simulation."""
import sys, shutil
import pandas as pd

ml = pd.read_csv("resultats_validation.csv", index_col=0).rename(index={"MLP": "MLP (scikit-learn)"})
dl = pd.read_csv("resultats_dl_validation.csv", index_col=0)
tous = pd.concat([ml, dl]).sort_values("F1", ascending=False)
print(tous.round(4))
meilleur = tous.index[0]
print("Meilleur modele (F1 validation) :", meilleur)
if meilleur != "XGBoost":
    sys.exit("Le gagnant n'est pas XGBoost sur cette machine : voir la section 8 du guide.")
shutil.copyfile("modele_ids.joblib", "modele_simulation.joblib")
print("Enregistre pour la simulation : modele_simulation.joblib")