// ═══════════════════════════════════════════════════════════════════
//  modules/slack_alert.js
//  Sends rich Slack block-kit notifications via Incoming Webhook
//
//  SETUP:
//    1. Go to https://api.slack.com/apps → Create App → Incoming Webhooks
//    2. Activate → Add to workspace → Copy Webhook URL
//    3. Set SLACK_WEBHOOK_URL environment variable
// ═══════════════════════════════════════════════════════════════════

const https = require('https');
const url   = require('url');

const CONFIG = {
  webhookUrl: process.env.SLACK_WEBHOOK_URL || '',    // paste your webhook here
  channel:    process.env.SLACK_CHANNEL     || '#security-alerts',
  username:   'NEXUS IDS',
  iconEmoji:  ':shield:',
  throttleSeconds: parseInt(process.env.SLACK_THROTTLE || '30'),
  alertSeverities: (process.env.SLACK_SEVERITIES || 'CRITICAL,HIGH').split(','),
};

const recentAlerts = new Map();

function init() {
  if (!CONFIG.webhookUrl) {
    console.warn('[Slack] ⚠  SLACK_WEBHOOK_URL not set — Slack alerts disabled.');
  } else {
    console.log(`[Slack] ✓  Webhook configured → ${CONFIG.channel}`);
  }
}

function shouldSend(attack) {
  if (!CONFIG.webhookUrl) return false;
  if (!CONFIG.alertSeverities.includes(attack.severity)) return false;
  const key  = attack.source_ip;
  const last = recentAlerts.get(key);
  const now  = Date.now();
  if (last && (now - last) / 1000 < CONFIG.throttleSeconds) return false;
  recentAlerts.set(key, now);
  return true;
}

function sevColor(sev) {
  return { CRITICAL: '#ff2d55', HIGH: '#ff6b35', MEDIUM: '#ffd60a', LOW: '#00d4aa' }[sev] || '#888888';
}

function buildPayload(attack) {
  const ts    = Math.floor(new Date(attack.timestamp).getTime() / 1000);
  const flag  = attack.country ? attack.country.flag + ' ' : '';
  const blocked = attack.blocked ? '\n✅ *IP Auto-Blocked*' : '';

  return {
    username:   CONFIG.username,
    icon_emoji: CONFIG.iconEmoji,
    attachments: [{
      color: sevColor(attack.severity),
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `🛡 ${attack.severity} — ${attack.attack_type}`, emoji: true },
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Source IP*\n\`${flag}${attack.source_ip}\`` },
            { type: 'mrkdwn', text: `*Service*\n${attack.service || '?'} : ${attack.target_port || '?'}` },
            { type: 'mrkdwn', text: `*MITRE*\n${attack.mitre_technique || 'N/A'} (${attack.mitre_tactic || 'N/A'})` },
            { type: 'mrkdwn', text: `*Confidence*\n${Math.round((parseFloat(attack.confidence)||0)*100)}%` },
          ],
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Alert ID:* \`${attack.attack_id}\`${attack.threat_intel ? `\n⚠ *Threat Intel:* ${attack.threat_intel}` : ''}${blocked}`,
          },
        },
        { type: 'context', elements: [{ type: 'plain_text', text: `<!date^${ts}^{date_short_pretty} {time_secs}|${attack.timestamp}>  •  NEXUS IDS v6.0` }] },
      ],
    }],
  };
}

function sendAlert(attack) {
  if (!shouldSend(attack)) return;

  const payload  = JSON.stringify(buildPayload(attack));
  const parsed   = url.parse(CONFIG.webhookUrl);

  const options = {
    hostname: parsed.hostname,
    path:     parsed.path,
    method:   'POST',
    headers:  { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
  };

  const req = https.request(options, (res) => {
    let body = '';
    res.on('data', d => body += d);
    res.on('end', () => {
      if (res.statusCode === 200) {
        console.log(`[Slack] ✓ Alert sent (${attack.attack_id})`);
      } else {
        console.error(`[Slack] ✗ HTTP ${res.statusCode}: ${body}`);
      }
    });
  });
  req.on('error', (e) => console.error(`[Slack] ✗ Request error: ${e.message}`));
  req.write(payload);
  req.end();
}

module.exports = { init, sendAlert };
