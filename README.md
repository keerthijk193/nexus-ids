# 🛡 NEXUS IDS — Enterprise Intrusion Detection System v6.0

##  Project Structure

```
nexus-ids/
├── server.js                  ← Main server (run this)
├── package.json
├── .env.example               ← Copy to .env and fill in your keys
│
├── public/
│   └── dashboard.html         ← Frontend (the file you already have)
│
├── modules/
│   ├── attack_analyzer.js     ← Classifies attacks, MITRE mapping
│   ├── email_alert.js         ← Sends real email alerts via SMTP
│   ├── slack_alert.js         ← Sends Slack block-kit notifications
│   ├── geo_ip.js              ← IP → Country lookup
│   ├── logger.js              ← Coloured console + file logging
│   └── report_gen.js          ← JSON security report generator
│
├── scripts/
│   └── test_attacks.js        ← Simulates 18 real attacks for testing
│
├── reports/                   ← Auto-created, stores JSON reports
└── logs/                      ← Auto-created if LOG_TO_FILE=true
```

---

##  Quick Start (5 minutes)

### Step 1 — Install Node.js
Download from https://nodejs.org (version 16 or newer)

### Step 2 — Get the files
```bash
mkdir nexus-ids && cd nexus-ids
# paste all provided files into the correct folders
```

### Step 3 — Install dependencies
```bash
npm install
```

### Step 4 — Copy dashboard
```bash
mkdir public
# copy dashboard.html into the public/ folder
```

### Step 5 — Run
```bash
node server.js
```

Open http://localhost:3001 — dashboard is live!

---

##  Configuration

### Method A — Environment variables (recommended)
```bash
cp .env.example .env
# edit .env with your values
```
Then at the very top of server.js add:
```js
require('dotenv').config();  // add this as the first line
```
Install dotenv: `npm install dotenv`

### Method B — Edit files directly
Open `modules/email_alert.js` and `modules/slack_alert.js` and fill in the CONFIG objects at the top.

---

##  Email Alerts Setup

### Gmail (easiest)
1. Go to your Google Account → Security
2. Enable **2-Step Verification** (required for App Passwords)
3. Go to Security → **App Passwords**
4. Select app: **Mail** → Select device: **Other** → name it "NEXUS IDS"
5. Copy the 16-character password
6. Set in `.env`:
```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-gmail@gmail.com
SMTP_PASS=abcd efgh ijkl mnop    ← the 16-char app password
ALERT_TO=where-you-want-alerts@example.com
```

### Other providers
| Provider     | SMTP_HOST              | SMTP_PORT | SMTP_SECURE |
|-------------|------------------------|-----------|-------------|
| Gmail        | smtp.gmail.com         | 587       | false       |
| Outlook/365  | smtp.office365.com     | 587       | false       |
| Yahoo        | smtp.mail.yahoo.com    | 465       | true        |
| SendGrid     | smtp.sendgrid.net      | 587       | false       |
| Mailgun      | smtp.mailgun.org       | 587       | false       |

### Test email is working
```bash
node -e "
const e = require('./modules/email_alert');
e.init();
setTimeout(() => e.sendAlert({
  source_ip:'1.2.3.4', attack_type:'Test Alert',
  severity:'CRITICAL', service:'SSH', target_port:22,
  attack_id:'TEST-001', timestamp:new Date().toISOString(),
  mitre_technique:'T1046', mitre_tactic:'Discovery', confidence:'0.95'
}), 1000);
"
```

---

##  Slack Alerts Setup

1. Go to https://api.slack.com/apps
2. Click **Create New App** → **From Scratch** → give it a name
3. In the left sidebar → **Incoming Webhooks** → toggle ON
4. Click **Add New Webhook to Workspace** → choose your channel
5. Copy the Webhook URL (starts with `https://hooks.slack.com/services/...`)
6. Set in `.env`:
```
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T.../B.../xxx
SLACK_CHANNEL=#security-alerts
```

### Test Slack is working
```bash
node -e "
const s = require('./modules/slack_alert');
s.init();
s.sendAlert({
  source_ip:'185.130.5.1', attack_type:'Redis Unauthorized Access',
  severity:'CRITICAL', service:'Redis', target_port:6379,
  attack_id:'TEST-001', timestamp:new Date().toISOString(),
  mitre_technique:'T1021', mitre_tactic:'Lateral Movement',
  confidence:'0.95', country:{flag:'🇨🇳',name:'China'}
});
"
```

---

## ⚔️ Testing Attacks (How It All Works)

### Run the built-in simulator
With server.js running in Terminal 1:
```bash
# Terminal 2
node scripts/test_attacks.js
```
This fires 18 different real attack patterns at your honeypot — SSH brute force, Redis exploits, SQL injection, directory traversal, and more. Watch the dashboard light up.

### Manual test commands
```bash
# SSH brute-force (run 3× from same IP → auto-block triggers)
echo "root" | nc localhost 22
echo "admin" | nc localhost 22
echo "ubuntu" | nc localhost 22

# Redis attack
echo "CONFIG GET *" | nc localhost 6379
echo "FLUSHALL" | nc localhost 6379

# phpMyAdmin exploit probe
echo -e "GET /phpmyadmin HTTP/1.0\r\nHost: target\r\n\r\n" | nc localhost 80

# Sensitive file grab
echo -e "GET /.env HTTP/1.0\r\nHost: target\r\n\r\n" | nc localhost 80

# SQL injection
echo -e "GET /login?id=1' UNION SELECT 1-- HTTP/1.0\r\n\r\n" | nc localhost 80

# MySQL probe
nc localhost 3306

# RDP probe
nc localhost 3389
```

### What happens step by step
```
1. Attacker connects to honeypot port
         ↓
2. server.js accepts connection
         ↓
3. attack_analyzer.js classifies it
   (SSH brute-force? SQL injection? Port scan?)
         ↓
4. geo_ip.js looks up the country
         ↓
5. Attack logged to memory + Socket.io broadcast
         ↓
6. Dashboard updates in real-time (no reload needed)
         ↓
7. If CRITICAL or HIGH:
   → email_alert.js sends HTML email
   → slack_alert.js sends Slack notification
         ↓
8. If same IP hits 3× → auto-block triggers
   → IP added to blockedIPs set
   → Future connections from that IP → 403 + destroyed
   → Email + Slack "Auto-Block" notification sent
         ↓
9. All attacks stored in memory (up to 500)
   → GET /api/alerts returns them
   → GET /api/stats returns aggregated data
```

---

##  API Reference

| Method | Endpoint                  | Description                              |
|--------|---------------------------|------------------------------------------|
| GET    | `/api/alerts`             | All alerts (query: `?limit=100&severity=CRITICAL`) |
| GET    | `/api/stats`              | Aggregated stats, top attackers, hourly trend |
| GET    | `/api/timeline`           | Chronological event timeline             |
| GET    | `/api/replay`             | Recorded attack sequences                |
| POST   | `/api/replay/start`       | Replay recorded attacks in dashboard     |
| POST   | `/api/generate-report`    | Generate and save JSON report            |
| POST   | `/api/clear-alerts`       | Wipe all in-memory alerts                |
| POST   | `/api/block-ip`           | `{"ip":"1.2.3.4"}` — manually block IP  |
| POST   | `/api/unblock-ip`         | `{"ip":"1.2.3.4"}` — unblock IP         |
| GET    | `/health`                 | Health check + uptime                    |

---

##  Running on a Real Server (Linux VPS)

```bash
# Install Node.js
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs

# Allow honeypot ports through firewall
# (only do this on a dedicated server — these are BAIT ports)
sudo ufw allow 21,22,23,80,443,3306,3389,5432,6379,8080,8443/tcp

# Run as background service with PM2
npm install -g pm2
pm2 start server.js --name nexus-ids
pm2 save
pm2 startup   # auto-start on reboot

# View logs
pm2 logs nexus-ids
```

 **Warning:** Only run on a dedicated/isolated machine or VM.
Do NOT run on your main machine's ports 80, 22, 3306 etc — those
are used by real services. Use a VPS or a VM for real deployment.

---

##  How Attack Classification Works

`modules/attack_analyzer.js` has three layers:

**Layer 1 — Threat Intel check**
Matches source IP prefix against a list of known bad actors (scanners, botnets, APT nodes). If matched → severity escalates to that threat's risk level.

**Layer 2 — Signature matching**
Each port has a list of regex patterns. The raw data sent by the attacker is matched:
- `/root|admin|ubuntu/i` on port 22 → "SSH Credential Brute Force"
- `/phpmyadmin/i` on port 80 → "phpMyAdmin Exploit Attempt"
- `/FLUSHALL|CONFIG/i` on port 6379 → "Redis Command Injection"
- etc.

**Layer 3 — Behavioural analysis**
If the same IP hits 3+ different ports → "Multi-Port Reconnaissance" (HIGH).

Each result includes a MITRE ATT&CK technique ID and tactic name.

---

##  Optional Upgrades

```bash
# Better geo-IP (offline, no rate limit)
npm install geoip-lite
# then update modules/geo_ip.js to use it (commented block at bottom)

# Auto-load .env file
npm install dotenv
# add require('dotenv').config() as first line of server.js

# Development auto-reload
npm install -D nodemon
npm run dev

# PDF reports (instead of JSON)
npm install pdfkit
```

---

##  Troubleshooting

**"Port already in use"** — Another service is using that port. The IDS will skip it and log a warning. Common conflict: port 80 (Apache/Nginx) or 22 (real SSH).

**No emails arriving** — Check spam folder. Verify App Password (not your normal Gmail password). Try `EMAIL_THROTTLE=0` to bypass rate limiting during testing.

**Slack not working** — Make sure the Webhook URL is the full `https://hooks.slack.com/services/...` URL. Check the channel exists and the app is invited.

**Dashboard shows "no data"** — Make sure you're opening http://localhost:**3001** (not 3000). The honeypot and dashboard server run on the same port.
