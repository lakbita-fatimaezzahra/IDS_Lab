"""Tableau de bord local : http://127.0.0.1:5000"""

import json, os
from flask import Flask, render_template_string, request

app = Flask(__name__)
PAGE = """<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tableau de bord IDS</title>
<style>
  :root{--bg:#0f1720;--panel:#17212c;--panel2:#1e2a37;--text:#e6edf3;--muted:#8a99a8;
        --border:#2b3a4d;--accent:#2f6fdb;--ok:#2fae66;--bad:#e5484d;--bad-bg:#3a1f22}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
  header{padding:22px 28px;border-bottom:1px solid var(--border);
         display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
  header h1{margin:0;font-size:20px;font-weight:600}
  header .maj{color:var(--muted);font-size:13px}
  main{padding:20px 28px 40px}
  .cartes{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-bottom:22px}
  .carte{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px 18px}
  .carte .n{font-size:28px;font-weight:700;line-height:1.1}
  .carte .l{color:var(--muted);font-size:13px;margin-top:4px}
  .carte.alerte .n{color:var(--bad)}
  .carte.ok .n{color:var(--ok)}
  .tablewrap{background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden}
  table{width:100%;border-collapse:collapse;font-size:13.5px}
  thead th{position:sticky;top:0;background:var(--panel2);text-align:left;padding:10px 12px;
           color:var(--muted);font-weight:600;border-bottom:1px solid var(--border)}
  tbody td{padding:9px 12px;border-bottom:1px solid var(--border);white-space:nowrap}
  tbody tr:last-child td{border-bottom:none}
  tbody tr:hover{background:#1b2735}
  tbody tr.alerte{background:var(--bad-bg)}
  tbody tr.alerte:hover{background:#452429}
  .badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
  .badge.normal{background:#163a2a;color:var(--ok)}
  .badge.attaque{background:#3a1f22;color:var(--bad)}
  .regle{color:var(--bad);font-size:12.5px}
  .vide{padding:40px;text-align:center;color:var(--muted)}
  .barre{display:inline-block;width:48px;height:6px;border-radius:3px;background:#2b3a4d;overflow:hidden;
         vertical-align:middle;margin-right:6px}
  .barre i{display:block;height:100%;background:var(--bad)}
</style>
<header>
  <h1>🛡️ Tableau de bord IDS</h1>
  <span class="maj">Actualisation automatique toutes les 5 s</span>
</header>
<div style="padding:12px 28px 0"><select onchange="location.href='/?scenario='+this.value" style="background:#17212c;color:#e6edf3;border:1px solid #2b3a4d;border-radius:6px;padding:6px 10px">
  <option value="">Tous les scénarios</option>
  {% for s in scenarios %}<option value="{{s}}" {{'selected' if s==filtre}}>{{s}}</option>{% endfor %}
</select></div>
<main>
  <div class="cartes">
    <div class="carte"><div class="n">{{e|length}}</div><div class="l">Flux affichés</div></div>
    <div class="carte {{'alerte' if ml else 'ok'}}"><div class="n">{{ml}}</div><div class="l">Alertes ML (XGBoost)</div></div>
    <div class="carte {{'alerte' if rg else 'ok'}}"><div class="n">{{rg}}</div><div class="l">Alertes règles</div></div>
  </div>
<div class="tablewrap" style="margin-bottom:22px;padding:18px">
  <canvas id="graphe" height="90"></canvas>
</div>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.0/chart.umd.min.js"></script>
<script>
new Chart(document.getElementById('graphe'), {
  type: 'bar',
  data: {
    labels: {{ scenarios|tojson }},
    datasets: [
      {label: 'Alertes ML', backgroundColor: '#2f6fdb',
       data: {{ scenarios|map('from_scenario_ml')|list|tojson if false else compte_ml|tojson }}},
      {label: 'Alertes règles', backgroundColor: '#e5484d',
       data: {{ compte_regles|tojson }}}
    ]
  },
  options: {scales: {y: {beginAtZero: true}}, plugins: {legend: {labels: {color: '#e6edf3'}}}}
});
</script>
  <div class="tablewrap">
  {% if e %}
  <table>
    <thead><tr><th>Scénario</th><th>Heure</th><th>Source</th><th>Port</th><th>Proto</th><th>Flag</th><th>ML</th><th>Probabilité</th><th>Règle</th></tr></thead>
    <tbody>
    {% for x in e|reverse %}
      <tr class="{{'alerte' if x.ml=='attaque' or x.regle}}">
  <td>{{x.scenario}}</td><td>{{x.time}}</td><td>{{x.src}}</td><td>{{x.dport}}</td><td>{{x.protocol_type}}</td><td>{{x.flag}}</td>
  <td><span class="badge {{x.ml}}">{{x.ml}}</span></td>
  <td><span class="barre"><i style="width:{{(x.proba_ml*100)|round|int}}%"></i></span>{{"%.3f"|format(x.proba_ml)}}</td>
  <td class="regle">{{x.regle}}</td>
</tr>
{% endfor %}
    </tbody>
  </table>
  {% else %}
    <div class="vide">Aucun événement pour l'instant — lancez detect.py sur une capture.</div>
  {% endif %}
  </div>
</main>"""

@app.route("/")
@app.route("/")

def index():
    e = []
    if os.path.exists("events.jsonl"):
        with open("events.jsonl", encoding="utf-8") as f:
            e = [json.loads(l) for l in f if l.strip()]
    scenarios = sorted(set(x["scenario"] for x in e))
    filtre = request.args.get("scenario", "")
    if filtre:
        e = [x for x in e if x["scenario"] == filtre]
    compte_ml = [sum(1 for x in e if x["scenario"] == s and x["ml"] == "attaque") for s in scenarios]
    compte_regles = [sum(1 for x in e if x["scenario"] == s and x["regle"]) for s in scenarios]
    return render_template_string(PAGE, e=e, scenarios=scenarios, filtre=filtre,
                                  compte_ml=compte_ml, compte_regles=compte_regles,
                                  ml=sum(x["ml"] == "attaque" for x in e),
                                  rg=sum(bool(x["regle"]) for x in e))
    
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)