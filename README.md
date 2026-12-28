
# Laboratoire IDS avec Machine Learning — README

Projet : détection d'intrusion réseau (NSL-KDD, ML/DL) testée sur un laboratoire
VMware à 2 VM (Windows 11 = cible/IDS, Kali = générateur d'attaques).
Le guide complet est dans `Guide_IDS_Laboratoire.html`. Ce fichier résume
le rôle de chaque dossier/fichier et l'ordre des commandes.

## Arborescence attendue

```
ids-lab/
├── data/
│   ├── KDDTrain+.txt
│   └── KDDTest+.txt
├── figures/              (créé automatiquement par exploration.py et deep.py)
├── www/                  (créé manuellement pour le serveur de test)
│   └── index.html
├── common.py
├── exploration.py
├── train.py
├── deep.py
├── choisir.py
├── extract.py
├── detect.py
├── dashboard.py
├── modele_ids.joblib          (créé par train.py)
├── modele_simulation.joblib   (créé par choisir.py, utilisé par detect.py)
├── resultats_validation.csv   (créé par train.py)
├── resultats_test.csv         (créé par train.py)
├── resultats_dl_validation.csv (créé par deep.py)
├── resultats_dl_test.csv      (créé par deep.py)
├── mlp.keras                  (créé par deep.py)
├── autoencodeur.keras         (créé par deep.py)
├── pretraitement.joblib       (créé par exploration.py)
├── donnees.npz                (créé par exploration.py)
├── capture.pcapng             (exportée depuis Wireshark)
├── flux.csv                   (créé par extract.py)
└── events.jsonl                (créé par detect.py, lu par dashboard.py)
```

## Rôle des dossiers

| Dossier | Rôle |
|---|---|
| `data/` | Contient les deux fichiers NSL-KDD téléchargés (entraînement et test) |
| `figures/` | Graphiques générés (répartition des classes, protocoles, flags, corrélation, courbes d'apprentissage) |
| `www/` | Page web minimale servie par le serveur HTTP de test sur la VM Windows |
| `.venv/` | Environnement Python isolé du projet (créé par `py -m venv .venv`) |

## Rôle de chaque fichier Python

| Fichier | Rôle | Entrées | Sorties |
|---|---|---|---|
| `common.py` | Colonnes NSL-KDD et sélection des 15 caractéristiques calculables depuis un PCAP ; importé par les autres scripts | — | — |
| `exploration.py` | Explore le dataset (dimensions, doublons, valeurs manquantes, répartition des classes) puis prétraite les données (encodage, normalisation, découpage 80/20) | `data/KDD*.txt` | `figures/*.png`, `donnees.npz`, `pretraitement.joblib` |
| `train.py` | Entraîne 5 modèles ML (Decision Tree, Random Forest, Extra Trees, XGBoost, MLP) et garde le meilleur sur la validation | `data/KDD*.txt` | `resultats_validation.csv`, `resultats_test.csv`, `modele_ids.joblib` |
| `deep.py` | Entraîne un MLP Keras et un autoencodeur (Deep Learning) | `donnees.npz` | `figures/mlp.png`, `figures/autoencodeur.png`, `mlp.keras`, `autoencodeur.keras`, `resultats_dl_validation.csv`, `resultats_dl_test.csv` |
| `choisir.py` | Compare les 7 modèles (ML + DL) sur la validation et enregistre le meilleur pour la simulation | `resultats_validation.csv`, `resultats_dl_validation.csv`, `modele_ids.joblib` | `modele_simulation.joblib` |
| `extract.py` | Transforme un fichier PCAP en flux réseau avec les 15 caractéristiques (approximation de la méthode NSL-KDD) ; aussi importé par `detect.py` | `capture.pcapng` | `flux.csv` |
| `detect.py` | Charge `modele_simulation.joblib`, prédit chaque flux (ML) et applique des règles heuristiques (scan de ports, sondage UDP, connexions répétées) | `capture.pcapng`, `modele_simulation.joblib` | `events.jsonl`, affichage console |
| `dashboard.py` | Serveur web local (Flask) qui affiche `events.jsonl` sous forme de tableau, rafraîchi toutes les 5 secondes | `events.jsonl` | page sur `http://127.0.0.1:5000` |

## Commandes nécessaires

### 1. Préparer l'environnement (VM Windows, une seule fois)

```powershell
mkdir C:\ids-lab\data
cd C:\ids-lab
py -m venv .venv
.\.venv\Scripts\python -m pip install pandas scikit-learn xgboost scapy flask joblib matplotlib tensorflow
```

### 2. Télécharger NSL-KDD

```powershell
$u = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master"
Invoke-WebRequest "$u/KDDTrain+.txt" -OutFile data\KDDTrain+.txt
Invoke-WebRequest "$u/KDDTest+.txt"  -OutFile data\KDDTest+.txt
```

### 3. Placer les 8 fichiers `.py` dans `C:\ids-lab` (copiés depuis le guide HTML)

```powershell
dir *.py   # doit lister : common.py exploration.py train.py deep.py
           # choisir.py extract.py detect.py dashboard.py (taille non nulle)
```

### 4. Exécuter dans cet ordre

```powershell
.\.venv\Scripts\python exploration.py
.\.venv\Scripts\python train.py
.\.venv\Scripts\python deep.py
.\.venv\Scripts\python choisir.py
```

### 5. Démarrer le serveur de test (fenêtre séparée, à laisser ouverte)

```powershell
mkdir C:\ids-lab\www
"test IDS" | Set-Content C:\ids-lab\www\index.html
py -m http.server 8000 --bind 192.168.100.10 --directory C:\ids-lab\www
```

### 6. Capturer le trafic

- Démarrer Wireshark sur la carte réseau de la VM Windows (VMnet1).
- Lancer les scénarios depuis la VM Kali (`ping`, `curl`, `nmap`, boucle de requêtes — section 9 du guide).
- Enregistrer la capture : `File → Save As → capture.pcapng`, dans `C:\ids-lab`.

### 7. Analyser la capture

```powershell
.\.venv\Scripts\python detect.py capture.pcapng
```

### 8. Lancer le tableau de bord

```powershell
.\.venv\Scripts\python dashboard.py
```
Puis ouvrir `http://127.0.0.1:5000` dans un navigateur.

## Notes importantes

- `detect.py` doit systématiquement trouver `modele_simulation.joblib` dans le
  même dossier : ce fichier n'existe qu'après avoir lancé `choisir.py`.
- Relancer `detect.py` après chaque nouvelle capture (`capture.pcapng`) pour
  mettre à jour `events.jsonl`.
- Toutes les commandes PowerShell s'exécutent dans la VM Windows, jamais sur
  la machine physique.

# IDS_Lab

