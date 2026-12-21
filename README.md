# IntegraSec — Mini-SIEM, FIM & SOAR en Python (PPE 301 — IPNet)

**IntegraSec** est une plateforme réelle et opérationnelle de **Mini-SIEM + File Integrity Monitoring (FIM) + Orchestration SOAR** développée en Python (**FastAPI + SQLite + Agent Python multiplateforme Linux/Windows**).  
Aucune donnée factice : la base démarre vierge et chaque machine, empreinte SHA-256, alerte et action SOAR provient de vos vrais équipements.

---

## 1. Fonctionnalités clés

- **FIM Temps Réel (SHA-256)** : calcul d’empreintes SHA-256, taille, permissions et date de modification. Détection en temps réel (Watchdog/Inotify + fallback polling) des créations, altérations (hash mismatch), suppressions et dérives de permissions, avec **comparateur SHA-256 caractère par caractère** dans l’interface web.
- **Mini-SIEM & Corrélation** :
  - Récepteur **Syslog UDP** intégré (port `5140` par défaut, configurable sur `514`) + ingestion HTTP `POST /api/logs/ingest`.
  - Suivi des journaux d’authentification (`/var/log/auth.log`, etc.) par l’agent.
  - Moteur à fenêtre glissante : détection **Brute-Force SSH/RDP** (≥ 5 échecs / 60s) et **Scan de ports** (≥ 10 ports distincts / 60s).
- **SOAR intégré & Webhook Shuffle / TheHive** :
  - **Playbook 1 — Auto-Blocage IP** : ajout automatique à la blocklist + exécution configurable (`dry_run`, `pfSense SSH easyrule` ou pare-feu local `iptables`/`netsh`).
  - **Playbook 2 — Quarantaine Fichier Compromis** : commande distante `quarantine_file` vers l’agent qui déplace réellement le fichier suspect en quarantaine et retire les droits (`chmod 000` sous Linux).
  - **Playbook 3 — Ticket d’Incident** : ouverture automatique d’un ticket `INC-YYYYMMDD-NNNN` + transfert optionnel vers **TheHive**.
  - **Webhook Shuffle SOAR** : envoi HTTP POST JSON structuré à chaque alerte (configurable et testable depuis *Règles & Paramètres*).
- **Agent Python multiplateforme** (`agent/integrasec_agent.py`) : fonctionne sur **Linux et Windows** sans dépendance obligatoire (bibliothèque standard Python 3 ; utilise `watchdog` s’il est installé).

---

## 2. Démarrage rapide (2 commandes)

### Sur Windows (PowerShell) ou Linux / Ubuntu (VM 2)

```bash
pip install -r requirements.txt
python run_server.py
```

Ouvrez ensuite l’interface web dans votre navigateur : **`http://127.0.0.1:9092`** (ou `http://192.168.20.10:9092` depuis votre PC hôte vers VM 2).

Le serveur écoute `0.0.0.0` et respecte la variable d’environnement **`PORT`** (défaut `9092`). Derrière un reverse-proxy HTTPS, les installateurs `/install.sh` et `/install.ps1` dérivent l’URL publique depuis `PUBLIC_BASE_URL`, puis `X-Forwarded-Host` / `X-Forwarded-Proto`.

En publication Grok Build, le tableau de bord est protégé par la connexion Grok Bot. Les installateurs et les API agents restent joignables, authentifiés par les clés HMAC d’enrôlement. En local, une identité simulée (`Dev Viewer`) permet d’ouvrir la console.

### Avec Docker (sur VM 2 — `192.168.20.10`)

```bash
docker compose up -d --build
```

---

## 3. Enrôler une machine réelle (Agent Linux ou Windows)

1. Ouvrez **Déployer un agent** dans la barre latérale.
2. Choisissez l’OS (Linux ou Windows), saisissez le nom de la machine et les dossiers à surveiller.
3. Cliquez sur **Générer la clé HMAC et les commandes**.
4. Exécutez la commande générée sur la machine cible :
   - **Linux (installateur automatique systemd)** :
     ```bash
     curl -sSL http://<IP_SERVEUR>:9092/install.sh | sudo bash -s -- --server http://<IP_SERVEUR>:9092 --key <VOTRE_CLE> --name vm3-cible --paths "/etc,/var/www" --realtime
     ```
   - **Windows / Linux (lancement direct Python sans root)** :
     ```bash
     python integrasec_agent.py --server http://<IP_SERVEUR>:9092 --key <VOTRE_CLE> --name pc-cible --paths "C:\Users\Public" --realtime
     ```
5. L’assistant détecte automatiquement le premier heartbeat et affiche la machine en ligne !

---

## 4. Connexion à Shuffle SOAR & pfSense (Lab PPE 301)

- **pfSense (VM 1 — `192.168.20.1`)** : dans *Status > System Logs > Settings*, activez *Remote Logging* vers `192.168.20.10:5140` (UDP).
- **Shuffle SOAR (VM 2)** : dans IntegraSec > *Règles & Paramètres*, collez votre URL de Webhook Shuffle (`http://192.168.20.10:3001/api/v1/hooks/...`), cliquez sur **Tester le Webhook** puis **Enregistrer**.

---

## 5. Réinitialiser la base de données & Lancer les tests E2E

```bash
# Remettre la base SQLite à zéro (base vierge)
python reset_db.py

# Lancer la suite de tests End-to-End (serveur démarré sur 9092)
python tests/test_e2e.py
```
