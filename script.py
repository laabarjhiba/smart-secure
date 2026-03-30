import socket
import random
import threading
import time
import json
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import plotly.express as px
import plotly.utils
import shap
from datetime import datetime
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import cross_val_score
from flask import Flask, render_template_string, jsonify, send_file
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
import sqlite3
import os

# Créer les dossiers nécessaires
os.makedirs('static', exist_ok=True)
os.makedirs('data', exist_ok=True)

# ==============================
# 1. BASE DE DONNÉES PERSISTANTE
# ==============================

def init_database():
    conn = sqlite3.connect('data/smartcity.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            failed_logins INTEGER,
            open_ports INTEGER,
            vulnerabilities INTEGER,
            network_anomaly REAL,
            time_hour INTEGER,
            risk_score REAL,
            status TEXT,
            prediction_explanation TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_database()

def log_to_db(data):
    conn = sqlite3.connect('data/smartcity.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO security_logs 
        (timestamp, failed_logins, open_ports, vulnerabilities, network_anomaly, time_hour, risk_score, status, prediction_explanation)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        data['timestamp'], data['failed_logins'], data['open_ports'],
        data['vulnerabilities'], data['network_anomaly'], data['time_hour'],
        data['risk_score'], data['status'], data['explanation']
    ))
    conn.commit()
    conn.close()

# ==============================
# 2. GÉNÉRATION DATASET RÉALISTE
# ==============================

print("[*] Génération du dataset d'entraînement...")

np.random.seed(42)
n_samples = 1000

# Dataset synthétique réaliste pour Smart City
data = pd.DataFrame({
    'failed_logins': np.random.poisson(3, n_samples),
    'open_ports': np.random.randint(0, 15, n_samples),
    'vulns': np.random.poisson(1, n_samples),
    'network_anomaly': np.random.beta(2, 5, n_samples),
    'time_hour': np.random.randint(0, 24, n_samples),
})

# Détection d'anomalies avec Isolation Forest pour enrichir les labels
iso_forest = IsolationForest(contamination=0.1, random_state=42)
anomaly_scores = iso_forest.fit_predict(data[['failed_logins', 'open_ports', 'vulns', 'network_anomaly']])
data['is_anomaly'] = (anomaly_scores == -1).astype(int)

# Label : attaque si combinaison critique OU anomalie détectée
data['attack'] = (
    (data['failed_logins'] > 5) | 
    (data['vulns'] > 3) | 
    ((data['time_hour'] < 6) & (data['failed_logins'] > 3)) |
    (data['is_anomaly'] == 1)
).astype(int)

print(f"[*] Dataset: {n_samples} échantillons, {data['attack'].sum()} attaques simulées")

# ==============================
# 3. MODÈLE IA AVANCÉ
# ==============================

X = data[['failed_logins', 'open_ports', 'vulns', 'network_anomaly', 'time_hour']]
y = data['attack']

# Validation croisée
model = RandomForestClassifier(n_estimators=200, max_depth=10, random_state=42)
scores = cross_val_score(model, X, y, cv=5)
print(f"[+] Accuracy CV: {scores.mean():.2f} (+/- {scores.std()*2:.2f})")

model.fit(X, y)

# SHAP pour explicabilité
explainer = shap.TreeExplainer(model)

def get_prediction_explanation(features):
    """Génère une explication textuelle de la prédiction"""
    shap_values = explainer.shap_values(features)
    feature_names = ['Failed Logins', 'Open Ports', 'Vulns', 'Network Anomaly', 'Hour']
    
    # Feature la plus importante
    importances = np.abs(shap_values[1][0]) if len(shap_values) > 1 else np.abs(shap_values[0][0])
    top_idx = np.argmax(importances)
    top_feature = feature_names[top_idx]
    top_value = features.iloc[0, top_idx]
    
    explanation = f"Facteur principal: {top_feature}={top_value:.2f} (impact: {importances[top_idx]:.2f})"
    return explanation

# ==============================
# 4. SCAN DE SÉCURITÉ AVANCÉ
# ==============================

class SecurityScanner:
    def __init__(self, target="127.0.0.1"):
        self.target = target
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080]
        self.history = []
        
    def scan_ports(self):
        """Scan TCP connect avec timeout adaptatif"""
        open_ports = []
        for port in self.common_ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                result = s.connect_ex((self.target, port))
                if result == 0:
                    open_ports.append(port)
                s.close()
            except Exception as e:
                continue
        return open_ports
    
    def simulate_network_metrics(self):
        """Simule des métriques réseau pour la démo"""
        return {
            'failed_logins': np.random.poisson(4),
            'open_ports_count': random.randint(1, 8),
            'vulnerabilities': np.random.poisson(1.5),
            'network_anomaly': np.random.beta(2, 5),
            'time_hour': datetime.now().hour
        }

scanner = SecurityScanner()

# ==============================
# 5. SYSTÈME DE MONITORING TEMPS RÉEL
# ==============================

class SmartCityMonitor:
    def __init__(self):
        self.history = []
        self.alert_threshold = 0.6
        self.critical_threshold = 0.85
        self.current_status = "INITIALIZING"
        self.current_risk = 0.0
        self.current_explanation = ""
        self.lock = threading.Lock()
        
    def collect_metrics(self):
        """Collecte les métriques de sécurité"""
        metrics = scanner.simulate_network_metrics()
        open_ports = scanner.scan_ports()
        metrics['open_ports'] = len(open_ports)
        metrics['open_ports_list'] = open_ports
        return metrics
    
    def predict_risk(self, metrics):
        """Prédit le risque avec le modèle IA"""
        input_data = pd.DataFrame([[
            metrics['failed_logins'],
            metrics['open_ports'],
            metrics['vulnerabilities'],
            metrics['network_anomaly'],
            metrics['time_hour']
        ]], columns=['failed_logins', 'open_ports', 'vulns', 'network_anomaly', 'time_hour'])
        
        proba = model.predict_proba(input_data)[0][1]
        explanation = get_prediction_explanation(input_data)
        return proba, explanation
    
    def determine_status(self, risk_score):
        """Détermine le statut de sécurité"""
        if risk_score > self.critical_threshold:
            return "CRITICAL - ATTACK IMMINENT"
        elif risk_score > self.alert_threshold:
            return "WARNING - SUSPICIOUS ACTIVITY"
        else:
            return "NORMAL"
    
    def trigger_alert(self, risk, metrics, explanation):
        """Déclenche les alertes"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n[!] ALERTE [{timestamp}]")
        print(f"    Risque: {risk*100:.1f}% | Status: {self.current_status}")
        print(f"    Explication: {explanation}")
        
        # Log dans la base de données
        log_data = {
            'timestamp': timestamp,
            'failed_logins': metrics['failed_logins'],
            'open_ports': metrics['open_ports'],
            'vulnerabilities': metrics['vulnerabilities'],
            'network_anomaly': metrics['network_anomaly'],
            'time_hour': metrics['time_hour'],
            'risk_score': risk,
            'status': self.current_status,
            'explanation': explanation
        }
        log_to_db(log_data)
    
    def continuous_monitor(self):
        """Boucle de monitoring continue"""
        print("[*] Démarrage du monitoring temps réel...")
        while True:
            try:
                metrics = self.collect_metrics()
                risk, explanation = self.predict_risk(metrics)
                
                with self.lock:
                    self.current_risk = risk * 100
                    self.current_status = self.determine_status(risk)
                    self.current_explanation = explanation
                
                # Déclencher alerte si nécessaire
                if risk > self.alert_threshold:
                    self.trigger_alert(risk, metrics, explanation)
                
                # Historique pour visualisation (garder 100 derniers points)
                self.history.append({
                    'timestamp': datetime.now(),
                    'risk_score': risk * 100,
                    'failed_logins': metrics['failed_logins'],
                    'open_ports': metrics['open_ports'],
                    'vulnerabilities': metrics['vulnerabilities']
                })
                
                if len(self.history) > 100:
                    self.history.pop(0)
                
                time.sleep(5)  # Scan toutes les 5 secondes pour la démo
                
            except Exception as e:
                print(f"[X] Erreur monitoring: {e}")
                time.sleep(5)

# Initialiser et démarrer le monitoring
monitor = SmartCityMonitor()
monitor_thread = threading.Thread(target=monitor.continuous_monitor, daemon=True)
monitor_thread.start()

# Attendre que le monitoring démarre
time.sleep(2)

# ==============================
# 6. GÉNÉRATION DES GRAPHIQUES
# ==============================

def generate_charts():
    """Génère les graphiques de métriques"""
    with monitor.lock:
        if len(monitor.history) == 0:
            return
        
        latest = monitor.history[-1]
        
        # Graphique des métriques actuelles
        plt.figure(figsize=(10, 6))
        categories = ['Failed Logins', 'Open Ports', 'Vulns', 'Network Anomaly']
        values = [
            latest['failed_logins'],
            latest['open_ports'],
            latest['vulnerabilities'],
            monitor.history[-1]['risk_score'] / 20  # Normalisé pour l'affichage
        ]
        colors_bar = ['red' if v > 5 else 'orange' if v > 2 else 'green' for v in values[:3]] + ['blue']
        
        plt.bar(categories, values, color=colors_bar)
        plt.title('Smart Secure City - Métriques de Sécurité Temps Réel')
        plt.ylabel('Valeur')
        plt.tight_layout()
        plt.savefig("static/metrics.png")
        plt.close()
        
        # Graphique d'évolution du risque
        if len(monitor.history) > 1:
            plt.figure(figsize=(12, 6))
            timestamps = [h['timestamp'] for h in monitor.history]
            risk_scores = [h['risk_score'] for h in monitor.history]
            
            plt.plot(timestamps, risk_scores, 'b-', linewidth=2, label='Risk Score')
            plt.axhline(y=60, color='orange', linestyle='--', label='Alert Threshold')
            plt.axhline(y=85, color='red', linestyle='--', label='Critical Threshold')
            plt.fill_between(timestamps, risk_scores, alpha=0.3)
            plt.title('Évolution du Score de Risque')
            plt.ylabel('Risk Score (%)')
            plt.xticks(rotation=45)
            plt.legend()
            plt.tight_layout()
            plt.savefig("static/risk_trend.png")
            plt.close()

# Générer les premiers graphiques
generate_charts()

# ==============================
# 7. GÉNÉRATION RAPPORT PDF AVANCÉ
# ==============================

def generate_pdf_report():
    """Génère un rapport PDF professionnel"""
    with monitor.lock:
        status = monitor.current_status
        risk = monitor.current_risk
        explanation = monitor.current_explanation
        
        if len(monitor.history) > 0:
            latest = monitor.history[-1]
            open_ports = latest['open_ports']
            failed_logins = latest['failed_logins']
            vulns = latest['vulnerabilities']
        else:
            open_ports = failed_logins = vulns = 0
    
    doc = SimpleDocTemplate("static/report.pdf")
    styles = getSampleStyleSheet()
    
    # Style personnalisé pour les alertes
    alert_style = styles['Heading2']
    if "CRITICAL" in status:
        alert_style.textColor = colors.red
    elif "WARNING" in status:
        alert_style.textColor = colors.orange
    else:
        alert_style.textColor = colors.green
    
    content = []
    
    # Titre
    content.append(Paragraph("SMART SECURE CITY", styles['Title']))
    content.append(Paragraph("Système Intelligent de Détection des Attaques Urbaines", styles['Heading2']))
    content.append(Spacer(1, 20))
    
    # Date et heure
    content.append(Paragraph(f"Rapport généré le: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    content.append(Spacer(1, 12))
    
    # Status
    content.append(Paragraph(f"STATUS: {status}", alert_style))
    content.append(Spacer(1, 12))
    
    # Score de risque
    risk_color = colors.red if risk > 85 else colors.orange if risk > 60 else colors.green
    content.append(Paragraph(f"Risk Score: <font color='{risk_color.hexval()}'>{risk:.2f}%</font>", styles['Heading3']))
    content.append(Spacer(1, 12))
    
    # Explication IA
    content.append(Paragraph("Analyse IA (XAI):", styles['Heading3']))
    content.append(Paragraph(explanation, styles['Normal']))
    content.append(Spacer(1, 12))
    
    # Tableau des métriques
    content.append(Paragraph("Métriques de Sécurité:", styles['Heading3']))
    table_data = [
        ['Métrique', 'Valeur', 'Niveau'],
        ['Failed Logins', str(failed_logins), 'HIGH' if failed_logins > 5 else 'MEDIUM' if failed_logins > 2 else 'LOW'],
        ['Open Ports', str(open_ports), 'HIGH' if open_ports > 8 else 'MEDIUM' if open_ports > 4 else 'LOW'],
        ['Vulnerabilities', str(vulns), 'HIGH' if vulns > 3 else 'MEDIUM' if vulns > 1 else 'LOW']
    ]
    
    table = Table(table_data)
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 14),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    content.append(table)
    
    # Recommandations
    content.append(Spacer(1, 20))
    content.append(Paragraph("Recommandations:", styles['Heading3']))
    
    if risk > 85:
        rec = "ACTION IMMÉDIATE REQUISE: Isoler les systèmes critiques et alerter les équipes de réponse."
    elif risk > 60:
        rec = "SURVEILLANCE RENFORCÉE: Investiguer les connexions suspectes et renforcer la monitoring."
    else:
        rec = "MAINTENIR LA VIGILANCE: Continuer la surveillance standard et mettre à jour les signatures."
    
    content.append(Paragraph(rec, styles['Normal']))
    
    doc.build(content)
    print("[+] Rapport PDF généré: static/report.pdf")

# Générer le premier rapport
generate_pdf_report()

# ==============================
# 8. DASHBOARD WEB INTERACTIF
# ==============================

app = Flask(__name__)
app.config['SECRET_KEY'] = 'smartcity-secret-key-2026'

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Smart Secure City Dashboard</title>
    <meta http-equiv="refresh" content="10">
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f0f0f0; }
        .header { background: linear-gradient(135deg, #1e3c72, #2a5298); color: white; padding: 20px; border-radius: 10px; }
        .status-box { 
            padding: 20px; margin: 20px 0; border-radius: 10px; text-align: center;
            font-size: 24px; font-weight: bold;
        }
        .normal { background: #d4edda; color: #155724; }
        .warning { background: #fff3cd; color: #856404; }
        .critical { background: #f8d7da; color: #721c24; animation: pulse 2s infinite; }
        @keyframes pulse { 0% { opacity: 1; } 50% { opacity: 0.7; } 100% { opacity: 1; } }
        .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }
        .metric-card { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        .metric-value { font-size: 32px; font-weight: bold; color: #2a5298; }
        .chart-container { background: white; padding: 20px; margin: 20px 0; border-radius: 10px; }
        .xai-box { background: #e3f2fd; padding: 15px; border-left: 4px solid #2196f3; margin: 20px 0; }
        .btn { 
            display: inline-block; padding: 10px 20px; margin: 5px; 
            background: #2a5298; color: white; text-decoration: none; border-radius: 5px;
        }
        .btn:hover { background: #1e3c72; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🏙️ Smart Secure City</h1>
        <p>Système Intelligent de Détection des Attaques Urbaines</p>
    </div>
    
    <div class="status-box {{status_class}}">
        Status: {{status}}
    </div>
    
    <div class="metrics">
        <div class="metric-card">
            <h3>Risk Score</h3>
            <div class="metric-value">{{risk}}%</div>
        </div>
        <div class="metric-card">
            <h3>Failed Logins</h3>
            <div class="metric-value">{{failed_logins}}</div>
        </div>
        <div class="metric-card">
            <h3>Open Ports</h3>
            <div class="metric-value">{{open_ports}}</div>
        </div>
        <div class="metric-card">
            <h3>Vulnerabilities</h3>
            <div class="metric-value">{{vulns}}</div>
        </div>
    </div>
    
    <div class="xai-box">
        <h4>🔍 Explication IA (XAI)</h4>
        <p>{{explanation}}</p>
    </div>
    
    <div style="text-align: center; margin: 20px 0;">
        <a href="/download/pdf" class="btn">📄 Télécharger PDF</a>
        <a href="/api/data" class="btn">📊 API JSON</a>
        <a href="/refresh" class="btn">🔄 Rafraîchir</a>
    </div>
    
    <div class="chart-container">
        <h3>Métriques Actuelles</h3>
        <img src="/static/metrics.png" style="width: 100%; max-width: 800px;">
    </div>
    
    <div class="chart-container">
        <h3>Évolution du Risque (Temps Réel)</h3>
        <img src="/static/risk_trend.png" style="width: 100%; max-width: 800px;">
    </div>
    
    <div class="chart-container">
        <h3>Graphique Interactif Plotly</h3>
        <div id="plotly-chart"></div>
    </div>
    
    <script>
        // Graphique Plotly interactif
        var trace = {
            x: {{timestamps | safe}},
            y: {{risk_scores | safe}},
            type: 'scatter',
            mode: 'lines+markers',
            name: 'Risk Score',
            line: { color: '#2a5298', width: 3 },
            fill: 'tozeroy'
        };
        
        var layout = {
            title: 'Historique du Score de Risque',
            yaxis: { title: 'Risk Score (%)', range: [0, 100] },
            xaxis: { title: 'Temps' },
            shapes: [
                { type: 'line', x0: 0, x1: 1, xref: 'paper', y0: 60, y1: 60, 
                  line: { color: 'orange', dash: 'dash' } },
                { type: 'line', x0: 0, x1: 1, xref: 'paper', y0: 85, y1: 85, 
                  line: { color: 'red', dash: 'dash' } }
            ]
        };
        
        Plotly.newPlot('plotly-chart', [trace], layout);
    </script>
    
    <footer style="text-align: center; margin-top: 40px; color: #666;">
        <p>Smart Secure City &copy; 2026 | Propulsé par IA Explicable (XAI)</p>
        <p>Dernière mise à jour: {{timestamp}}</p>
    </footer>
</body>
</html>
"""

@app.route("/")
def home():
    with monitor.lock:
        status = monitor.current_status
        risk = monitor.current_risk
        explanation = monitor.current_explanation
        
        if len(monitor.history) > 0:
            latest = monitor.history[-1]
            failed_logins = latest['failed_logins']
            open_ports = latest['open_ports']
            vulns = latest['vulnerabilities']
        else:
            failed_logins = open_ports = vulns = 0
        
        # Déterminer la classe CSS du status
        if "CRITICAL" in status:
            status_class = "critical"
        elif "WARNING" in status:
            status_class = "warning"
        else:
            status_class = "normal"
        
        # Données pour Plotly
        timestamps = [h['timestamp'].strftime('%H:%M:%S') for h in monitor.history[-20:]]
        risk_scores = [h['risk_score'] for h in monitor.history[-20:]]
    
    return render_template_string(
        HTML_TEMPLATE,
        status=status,
        status_class=status_class,
        risk=round(risk, 2),
        failed_logins=failed_logins,
        open_ports=open_ports,
        vulns=vulns,
        explanation=explanation,
        timestamps=json.dumps(timestamps),
        risk_scores=json.dumps(risk_scores),
        timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    )

@app.route("/api/data")
def api_data():
    """API REST pour les données temps réel"""
    with monitor.lock:
        data = {
            'timestamp': datetime.now().isoformat(),
            'status': monitor.current_status,
            'risk_score': monitor.current_risk,
            'explanation': monitor.current_explanation,
            'history': [
                {
                    'timestamp': h['timestamp'].isoformat(),
                    'risk_score': h['risk_score'],
                    'failed_logins': h['failed_logins'],
                    'open_ports': h['open_ports'],
                    'vulnerabilities': h['vulnerabilities']
                }
                for h in monitor.history[-10:]
            ]
        }
    return jsonify(data)

@app.route("/download/pdf")
def download_pdf():
    """Téléchargement du rapport PDF"""
    generate_pdf_report()
    return send_file("static/report.pdf", as_attachment=True)

@app.route("/refresh")
def refresh():
    """Force le rafraîchissement des graphiques"""
    generate_charts()
    generate_pdf_report()
    return "Données rafraîchies! <a href='/'>Retour au dashboard</a>"

# Thread pour rafraîchir les graphiques périodiquement
def chart_refresh_loop():
    while True:
        time.sleep(10)
        generate_charts()
        generate_pdf_report()

chart_thread = threading.Thread(target=chart_refresh_loop, daemon=True)
chart_thread.start()

# ==============================
# 9. LANCEMENT
# ==============================

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  SMART SECURE CITY - Système de Détection d'Attaques")
    print("  Propulsé par Intelligence Artificielle Explicable (XAI)")
    print("="*60)
    print(f"\n[+] Modèle IA entraîné: {len(X)} échantillons")
    print(f"[+] Accuracy validation croisée: {scores.mean():.2f}")
    print(f"[+] Seuil d'alerte: {monitor.alert_threshold*100}%")
    print(f"[+] Seuil critique: {monitor.critical_threshold*100}%")
    print("\n[+] Démarrage du dashboard: http://127.0.0.1:5000")
    print("[+] API REST: http://127.0.0.1:5000/api/data")
    print("[+] Rapport PDF: http://127.0.0.1:5000/download/pdf")
    print("\n[*] Monitoring actif (Ctrl+C pour arrêter)\n")
    
    # Désactiver le reloader pour éviter les doubles threads
    app.run(debug=False, use_reloader=False, host='0.0.0.0', port=5000)
