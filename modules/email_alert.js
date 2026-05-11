// ═══════════════════════════════════════════════════════════════════
//  modules/email_alert.js
//  Sends real security alert emails via Nodemailer (SMTP / Gmail)
//
//  SETUP:
//    npm install nodemailer
//    Fill in config below OR use environment variables (recommended)
// ═══════════════════════════════════════════════════════════════════

const nodemailer = require('nodemailer');

// ── Configuration ──────────────────────────────────────────────────
// Option A: edit directly here (not recommended for production)
// Option B: set environment variables (recommended)
const CONFIG = {
  // SMTP transport
  host:     process.env.SMTP_HOST     || 'smtp.gmail.com',
  port:     parseInt(process.env.SMTP_PORT || '587'),
  secure:   process.env.SMTP_SECURE   === 'true',   // true for port 465
  user:     process.env.SMTP_USER     || 'your-email@gmail.com',
  pass:     process.env.SMTP_PASS     || 'your-app-password',   // Gmail App Password

  // Alert recipients
  from:     process.env.ALERT_FROM    || 'NEXUS IDS <your-email@gmail.com>',
  to:       process.env.ALERT_TO      || 'security-team@yourcompany.com',
  cc:       process.env.ALERT_CC      || '',          // optional CC

  // Throttle: minimum seconds between emails for the same IP
  throttleSeconds: parseInt(process.env.EMAIL_THROTTLE || '60'),

  // Only email these severities (comma-separated)
  alertSeverities: (process.env.EMAIL_SEVERITIES || 'CRITICAL,HIGH').split(','),
};
// ──────────────────────────────────────────────────────────────────

let transporter = null;
const recentAlerts = new Map(); // ip → last-sent timestamp

function init() {
  transporter = nodemailer.createTransport({
    host:   CONFIG.host,
    port:   CONFIG.port,
    secure: CONFIG.secure,
    auth:   { user: CONFIG.user, pass: CONFIG.pass },
  });

  // verify connection (non-fatal)
  transporter.verify((err) => {
    if (err) {
      console.warn(`[Email] ⚠  SMTP connection failed: ${err.message}`);
      console.warn('[Email]    Alerts will be logged to console only.');
    } else {
      console.log(`[Email] ✓  SMTP ready → ${CONFIG.to}`);
    }
  });
}

function shouldSend(attack) {
  if (!CONFIG.alertSeverities.includes(attack.severity)) return false;
  const key  = attack.source_ip;
  const last = recentAlerts.get(key);
  const now  = Date.now();
  if (last && (now - last) / 1000 < CONFIG.throttleSeconds) return false;
  recentAlerts.set(key, now);
  return true;
}

function buildHTML(attack) {
  const sevColor = {
    CRITICAL: '#ff2d55', HIGH: '#ff6b35', MEDIUM: '#ffd60a', LOW: '#00d4aa',
  }[attack.severity] || '#888';

  return `
<!DOCTYPE html>
<html>
<head>
<style>
  body { font-family: Arial, sans-serif; background:#f4f4f4; margin:0; padding:20px; }
  .card { background:#fff; border-radius:8px; max-width:600px; margin:auto; overflow:hidden; box-shadow:0 2px 8px rgba(0,0,0,.1); }
  .hdr  { background:#0d0f1a; padding:20px 24px; color:#fff; }
  .hdr h2 { margin:0; font-size:18px; }
  .hdr p  { margin:4px 0 0; color:#9095b0; font-size:13px; }
  .sev-badge { display:inline-block; padding:4px 12px; border-radius:20px; font-weight:700; font-size:12px; background:${sevColor}22; color:${sevColor}; border:1px solid ${sevColor}66; margin-top:8px; }
  .body { padding:24px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  td    { padding:9px 12px; border-bottom:1px solid #eee; }
  td:first-child { color:#666; width:140px; font-weight:600; }
  .footer { padding:16px 24px; background:#f9f9f9; font-size:11px; color:#999; border-top:1px solid #eee; }
  .footer a { color:#5e6ff5; text-decoration:none; }
</style>
</head>
<body>
<div class="card">
  <div class="hdr">
    <h2>🛡 NEXUS IDS — Security Alert</h2>
    <p>Automated threat notification</p>
    <div class="sev-badge">${attack.severity}</div>
  </div>
  <div class="body">
    <table>
      <tr><td>Attack Type</td><td><strong>${attack.attack_type}</strong></td></tr>
      <tr><td>Source IP</td><td><code>${attack.source_ip}</code>${attack.country ? ' ' + attack.country.flag : ''}</td></tr>
      <tr><td>Target Service</td><td>${attack.service || '?'} : ${attack.target_port || '?'}</td></tr>
      <tr><td>MITRE Technique</td><td>${attack.mitre_technique || 'N/A'} — ${attack.mitre_tactic || 'N/A'}</td></tr>
      <tr><td>Confidence</td><td>${Math.round((parseFloat(attack.confidence) || 0) * 100)}%</td></tr>
      <tr><td>Timestamp</td><td>${new Date(attack.timestamp).toUTCString()}</td></tr>
      <tr><td>Alert ID</td><td><code>${attack.attack_id}</code></td></tr>
      ${attack.threat_intel ? `<tr><td>Threat Intel</td><td style="color:#ff2d55">⚠ ${attack.threat_intel}</td></tr>` : ''}
      ${attack.blocked ? '<tr><td>Action Taken</td><td style="color:#00d4aa">✓ IP Auto-Blocked</td></tr>' : ''}
    </table>
  </div>
  <div class="footer">
    NEXUS IDS Enterprise v6.0 — This is an automated alert. 
    <a href="http://localhost:3001">Open Dashboard</a>
  </div>
</div>
</body>
</html>`;
}

async function sendAlert(attack) {
  if (!transporter) {
    console.log(`[Email] (no transport) ${attack.severity} — ${attack.attack_type} from ${attack.source_ip}`);
    return;
  }
  if (!shouldSend(attack)) return;

  const subject = `[${attack.severity}] ${attack.attack_type} — ${attack.source_ip}`;

  try {
    await transporter.sendMail({
      from:    CONFIG.from,
      to:      CONFIG.to,
      cc:      CONFIG.cc || undefined,
      subject,
      html:    buildHTML(attack),
      text:    `${attack.severity} ALERT\n\nType: ${attack.attack_type}\nIP: ${attack.source_ip}\nTime: ${attack.timestamp}\nID: ${attack.attack_id}`,
    });
    console.log(`[Email] ✓ Alert sent → ${CONFIG.to} (${attack.attack_id})`);
  } catch (err) {
    console.error(`[Email] ✗ Failed to send: ${err.message}`);
  }
}

module.exports = { init, sendAlert };
