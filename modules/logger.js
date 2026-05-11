// ═══════════════════════════════════════════════════════════════════
//  modules/logger.js
//  Coloured console output + optional file logging
// ═══════════════════════════════════════════════════════════════════

const fs   = require('fs');
const path = require('path');

const COLORS = {
  reset:    '\x1b[0m',
  bright:   '\x1b[1m',
  red:      '\x1b[31m',
  yellow:   '\x1b[33m',
  cyan:     '\x1b[36m',
  green:    '\x1b[32m',
  grey:     '\x1b[90m',
  magenta:  '\x1b[35m',
};

const SEV_COLOR = {
  CRITICAL: COLORS.red,
  HIGH:     COLORS.yellow,
  MEDIUM:   COLORS.cyan,
  LOW:      COLORS.green,
  INFO:     COLORS.grey,
};

// ── file log (optional) ───────────────────────────────────────────
const LOG_TO_FILE = process.env.LOG_TO_FILE === 'true';
const LOG_DIR     = path.join(__dirname, '..', 'logs');
let   logStream   = null;

if (LOG_TO_FILE) {
  if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });
  const logFile = path.join(LOG_DIR, `ids-${new Date().toISOString().slice(0,10)}.log`);
  logStream = fs.createWriteStream(logFile, { flags: 'a' });
}

function write(line) {
  if (logStream) logStream.write(line.replace(/\x1b\[[0-9;]*m/g, '') + '\n');
}

function timestamp() {
  return new Date().toLocaleTimeString('en', { hour12: false });
}

function info(msg) {
  const line = `${COLORS.grey}[${timestamp()}]${COLORS.reset} ${COLORS.cyan}INFO${COLORS.reset}  ${msg}`;
  console.log(line); write(line);
}

function warn(msg) {
  const line = `${COLORS.grey}[${timestamp()}]${COLORS.reset} ${COLORS.yellow}WARN${COLORS.reset}  ${msg}`;
  console.warn(line); write(line);
}

function error(msg) {
  const line = `${COLORS.grey}[${timestamp()}]${COLORS.reset} ${COLORS.red}ERROR${COLORS.reset} ${msg}`;
  console.error(line); write(line);
}

function logAttack(attack, country) {
  const col  = SEV_COLOR[attack.severity] || COLORS.reset;
  const flag = country ? country.flag : '🌐';
  const line = [
    `${COLORS.grey}[${timestamp()}]${COLORS.reset}`,
    `${col}${attack.severity.padEnd(8)}${COLORS.reset}`,
    attack.attack_type.padEnd(42),
    `from ${attack.source_ip} ${flag}`,
    attack.threat_intel ? `${COLORS.red}[THREAT INTEL: ${attack.threat_intel}]${COLORS.reset}` : '',
    attack.blocked       ? `${COLORS.green}[BLOCKED]${COLORS.reset}` : '',
  ].filter(Boolean).join(' ');
  console.log(line); write(line);
}

function banner(port, honeypotCount) {
  const b = `
${COLORS.cyan}${COLORS.bright}
╔═══════════════════════════════════════════════════════════════════╗
║       🛡  NEXUS IDS — ENTERPRISE THREAT DEFENSE v6.0  🛡         ║
╠═══════════════════════════════════════════════════════════════════╣
║  🌐 Dashboard  →  http://localhost:${String(port).padEnd(33)}║
║  🍯 Honeypots  →  ${String(honeypotCount + ' services active').padEnd(46)}║
║                                                                   ║
║  Features: Email Alerts · Slack · AI Analyst · MITRE ATT&CK      ║
║            Auto-Block · PDF Reports · Replay · Threat Intel       ║
╚═══════════════════════════════════════════════════════════════════╝

💡 Test commands (run in another terminal):
   echo "root" | nc localhost 22         → SSH brute-force
   echo "GET /phpmyadmin" | nc localhost 80  → Web exploit
   echo "CONFIG GET *" | nc localhost 6379   → Redis attack
   (run same IP 3× to trigger auto-block)
${COLORS.reset}`;
  console.log(b);
}

module.exports = { info, warn, error, logAttack, banner };
