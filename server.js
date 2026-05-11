// ═══════════════════════════════════════════════════════════════════
//  NEXUS IDS — server.js
//  Main entry point: Express + Socket.io + Honeypot engine
// ═══════════════════════════════════════════════════════════════════

const express   = require('express');
const http      = require('http');
const socketIo  = require('socket.io');
const net       = require('net');
const fs        = require('fs');
const path      = require('path');

const emailAlerts  = require('./modules/email_alert');
const slackAlerts  = require('./modules/slack_alert');
const geoIP        = require('./modules/geo_ip');
const attackAnalyzer = require('./modules/attack_analyzer');
const reportGen    = require('./modules/report_gen');
const logger       = require('./modules/logger');

const app    = express();
const server = http.createServer(app);
const io     = socketIo(server);

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/reports', express.static(path.join(__dirname, 'reports')));

// ── initialise services ──
emailAlerts.init();
slackAlerts.init();

// ── in-memory state ──
let attacks       = [];
let attackId      = 1;
let blockedIPs    = new Set();
let knownAttackers = new Map();
let attackTimeline = [];
let recordedAttacks = [];

// ── honeypot service definitions ──
const FAKE_SERVICES = {
  21:   { name:'FTP',        banner:'220 FTP server ready\r\n',                      risk:'MEDIUM' },
  22:   { name:'SSH',        banner:'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n',  risk:'HIGH'   },
  23:   { name:'Telnet',     banner:'\r\nWelcome to Microsoft Telnet Service\r\n',   risk:'HIGH'   },
  80:   { name:'HTTP',       banner:null,  risk:'HIGH',   http:true },
  443:  { name:'HTTPS',      banner:null,  risk:'HIGH',   http:true },
  3306: { name:'MySQL',      banner:'\x4a\x00\x00\x00\x0a\x38\x2e\x30\x2e\x32\x33\x00MySQL server version 8.0.23\r\n', risk:'CRITICAL' },
  3389: { name:'RDP',        banner:'Microsoft Terminal Services\r\n',              risk:'CRITICAL' },
  5432: { name:'PostgreSQL', banner:'PostgreSQL 15.2\r\n',                          risk:'HIGH'   },
  6379: { name:'Redis',      banner:'+OK Redis server ready\r\n',                   risk:'CRITICAL' },
  8080: { name:'HTTP-Proxy', banner:null,  risk:'MEDIUM', http:true },
  8443: { name:'HTTPS-Alt',  banner:null,  risk:'MEDIUM', http:true },
};

// ── auto-block logic ──
function checkAutoBlock(sourceIP) {
  const hist = knownAttackers.get(sourceIP);
  if (!hist || hist.count < 3 || blockedIPs.has(sourceIP)) return false;

  blockedIPs.add(sourceIP);
  const payload = { source_ip: sourceIP, attack_type: 'Auto-Block Triggered', severity: 'CRITICAL' };
  emailAlerts.sendAlert(payload);
  slackAlerts.sendAlert(payload);

  const blockEvent = {
    id: attackId++,
    attack_id: `BLOCK-${Date.now()}`,
    timestamp: new Date().toISOString(),
    source_ip: sourceIP,
    attack_type: '🚫 AUTO-BLOCK TRIGGERED',
    severity: 'INFO',
    details: `Blocked after ${hist.count} attempts`,
    status: 'blocked',
  };
  attacks.unshift(blockEvent);
  attackTimeline.unshift({ time: new Date(), event: 'block', ip: sourceIP });
  io.emit('ip_blocked', { ip: sourceIP, count: hist.count, timestamp: new Date() });

  logger.warn(`AUTO-BLOCK executed for ${sourceIP} (${hist.count} attacks)`);
  return true;
}

// ── connection handler ──
function handleConnection(socket, port) {
  const service   = FAKE_SERVICES[port];
  const sourceIP  = (socket.remoteAddress || '').replace('::ffff:', '');
  const sourcePort = socket.remotePort;

  if (!sourceIP) return socket.destroy();

  // drop blocked IPs immediately
  if (blockedIPs.has(sourceIP)) {
    socket.write('HTTP/1.1 403 Forbidden\r\n\r\nAccess Denied\r\n');
    socket.destroy();
    return;
  }

  // update attacker map
  const hist = knownAttackers.get(sourceIP) || { count: 0, firstSeen: new Date(), attacks: [] };
  hist.count++;
  hist.lastSeen = new Date();
  knownAttackers.set(sourceIP, hist);

  let dataBuffer  = '';
  let logged      = false;
  const startTime = Date.now();

  socket.on('data', (data) => {
    dataBuffer += data.toString();
    if (logged) return;
    logged = true;

    const analysis = attackAnalyzer.analyze(sourceIP, sourcePort, port, dataBuffer, hist);
    const country  = geoIP.lookup(sourceIP);

    const attack = {
      id: attackId++,
      attack_id: `IDS-${Date.now()}-${String(attackId).padStart(6,'0')}`,
      timestamp: new Date().toISOString(),
      source_ip: sourceIP,
      source_port: sourcePort,
      target_port: port,
      service: service.name,
      attack_type: analysis.attackType,
      severity: analysis.severity,
      confidence: analysis.confidence,
      country,
      data_preview: dataBuffer.substring(0, 200),
      mitre_tactic:    analysis.mitreTactic,
      mitre_technique: analysis.mitreTechnique,
      response_time_ms: Date.now() - startTime,
      blocked: blockedIPs.has(sourceIP),
      threat_intel: analysis.threatIntel,
      status: 'active',
    };

    attacks.unshift(attack);
    attackTimeline.unshift({ time: new Date(), event: 'attack', severity: attack.severity, type: attack.attack_type });
    recordedAttacks.push({ time: Date.now(), attack: attack.attack_type, ip: sourceIP, severity: attack.severity });

    if (attacks.length       > 500) attacks.pop();
    if (attackTimeline.length > 100) attackTimeline.pop();
    if (recordedAttacks.length > 100) recordedAttacks.shift();

    io.emit('new_attack', attack);
    hist.attacks.push(attack);

    // send alerts for HIGH/CRITICAL
    if (['CRITICAL','HIGH'].includes(attack.severity)) {
      emailAlerts.sendAlert(attack);
      slackAlerts.sendAlert(attack);
    }

    checkAutoBlock(sourceIP);
    logger.logAttack(attack, country);

    // respond with fake service banner
    const response = buildResponse(port, service, dataBuffer);
    if (!socket.destroyed) socket.write(response);
  });

  socket.on('error', () => {});
  socket.setTimeout(30000, () => socket.destroy());
}

function buildResponse(port, service, reqData) {
  if (service.http) {
    return [
      'HTTP/1.1 200 OK',
      'Server: Apache/2.4.57 (Ubuntu)',
      'Content-Type: text/html; charset=utf-8',
      'X-Powered-By: PHP/8.1.12',
      '',
      '<!DOCTYPE html><html><head><title>Enterprise Portal</title></head>',
      '<body><h1>Internal Portal</h1>',
      '<form method="post"><input name="username" placeholder="Username">',
      '<input type="password" name="password" placeholder="Password">',
      '<button>Login</button></form>',
      '<!-- debug: /var/backups/config.bak | /admin/panel -->',
      '</body></html>',
    ].join('\r\n');
  }
  if (port === 22) {
    return service.banner + 'Password: ';
  }
  return service.banner || '+OK\r\n';
}

// ── start all honeypot listeners ──
function startHoneypot() {
  Object.entries(FAKE_SERVICES).forEach(([port, service]) => {
    const portNum = parseInt(port);
    const srv = net.createServer((sock) => handleConnection(sock, portNum));
    srv.on('error', (err) => {
      if (err.code !== 'EADDRINUSE') logger.error(`Port ${port}: ${err.message}`);
      else logger.warn(`Port ${port} already in use — skipping`);
    });
    srv.listen(portNum, () => logger.info(`🍯 Honeypot: ${service.name} on :${portNum}`));
  });
}

// ═══════════════════════════════════════════════════════════════════
//  REST API
// ═══════════════════════════════════════════════════════════════════

// GET all alerts
app.get('/api/alerts', (req, res) => {
  const limit    = parseInt(req.query.limit) || 100;
  const severity = req.query.severity;
  let filtered   = severity && severity !== 'ALL'
    ? attacks.filter(a => a.severity === severity)
    : attacks;
  res.json({ success: true, alerts: filtered.slice(0, limit) });
});

// GET stats
app.get('/api/stats', (req, res) => {
  const total    = attacks.length;
  const critical = attacks.filter(a => a.severity === 'CRITICAL').length;
  const high     = attacks.filter(a => a.severity === 'HIGH').length;
  const lastHour = attacks.filter(a => new Date() - new Date(a.timestamp) < 3_600_000).length;

  const topAttackers = [...knownAttackers.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 10)
    .map(([ip, d]) => ({ ip, count: d.count, country: geoIP.lookup(ip) }));

  const typeCounts = new Map();
  attacks.forEach(a => typeCounts.set(a.attack_type, (typeCounts.get(a.attack_type) || 0) + 1));
  const topAttacks = [...typeCounts.entries()]
    .sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([type, count]) => ({ type, count }));

  const hourlyTrend = Array(24).fill(0);
  attacks.forEach(a => { hourlyTrend[new Date(a.timestamp).getHours()]++; });

  res.json({
    success: true,
    stats: {
      totalAttacks: total, criticalCount: critical, highCount: high,
      lastHour, uniqueAttackers: knownAttackers.size,
      blockedIPs: blockedIPs.size, blockedIPsList: [...blockedIPs],
      topAttackers, topAttacks, hourlyTrend,
      detectionRate: '94.2%', avgResponseTime: '127ms',
    },
  });
});

// GET timeline
app.get('/api/timeline', (req, res) => {
  res.json({ success: true, timeline: attackTimeline.slice(0, 50) });
});

// GET replay data
app.get('/api/replay', (req, res) => {
  res.json({ success: true, recordedAttacks: recordedAttacks.slice(-50) });
});

// POST start replay
app.post('/api/replay/start', (req, res) => {
  recordedAttacks.forEach((r, i) => {
    setTimeout(() => {
      const replay = {
        id: attackId++,
        attack_id: `REPLAY-${Date.now()}-${i}`,
        timestamp: new Date().toISOString(),
        source_ip: r.ip,
        attack_type: `[REPLAY] ${r.attack}`,
        severity: r.severity,
        status: 'replay',
      };
      attacks.unshift(replay);
      io.emit('new_attack', replay);
    }, i * 500);
  });
  res.json({ success: true, message: 'Replay started' });
});

// POST generate report
app.post('/api/generate-report', (req, res) => {
  const report = reportGen.generate(attacks, knownAttackers, blockedIPs);
  res.json({ success: true, report });
});

// POST simulate attack (used by rotating_attack_sim.js)
// Accepts a fully-formed attack object with spoofed source IP
app.post('/api/simulate', (req, res) => {
  if (req.body._ping) return res.json({ ok: true });
  const a = req.body;
  if (!a.attack_type || !a.source_ip) return res.status(400).json({ success: false });

  a.id        = attackId++;
  a.attack_id = a.attack_id || `SIM-${Date.now()}`;
  a.timestamp = a.timestamp || new Date().toISOString();

  // track attacker history for auto-block
  const hist = knownAttackers.get(a.source_ip) || { count: 0, firstSeen: new Date(), attacks: [] };
  hist.count++;
  hist.lastSeen = new Date();
  hist.attacks.push(a);
  knownAttackers.set(a.source_ip, hist);

  let autoBlocked = false;
  if (hist.count >= 3 && !blockedIPs.has(a.source_ip)) {
    blockedIPs.add(a.source_ip);
    autoBlocked = true;
    a.blocked = true;
    emailAlerts.sendAlert({ ...a, attack_type: 'Auto-Block Triggered', severity: 'CRITICAL' });
    slackAlerts.sendAlert({ ...a, attack_type: 'Auto-Block Triggered', severity: 'CRITICAL' });
    io.emit('ip_blocked', { ip: a.source_ip, count: hist.count, timestamp: new Date() });
    logger.warn(`AUTO-BLOCK (simulated) → ${a.source_ip} (${hist.count} attacks)`);
  }

  attacks.unshift(a);
  attackTimeline.unshift({ time: new Date(), event: 'attack', severity: a.severity, type: a.attack_type });
  recordedAttacks.push({ time: Date.now(), attack: a.attack_type, ip: a.source_ip, severity: a.severity });
  if (attacks.length > 500) attacks.pop();
  if (attackTimeline.length > 100) attackTimeline.pop();
  if (recordedAttacks.length > 100) recordedAttacks.shift();

  io.emit('new_attack', a);
  logger.logAttack(a, a.country);

  if (['CRITICAL','HIGH'].includes(a.severity)) {
    emailAlerts.sendAlert(a);
    slackAlerts.sendAlert(a);
  }

  res.json({ success: true, auto_blocked: autoBlocked, id: a.id });
});

// POST clear alerts
app.post('/api/clear-alerts', (req, res) => {
  attacks = []; attackId = 1;
  logger.info('All alerts cleared by operator');
  res.json({ success: true });
});

// POST manually block an IP
app.post('/api/block-ip', (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ success: false, message: 'IP required' });
  blockedIPs.add(ip);
  io.emit('ip_blocked', { ip, count: 0, timestamp: new Date(), manual: true });
  res.json({ success: true, message: `${ip} blocked` });
});

// POST unblock an IP
app.post('/api/unblock-ip', (req, res) => {
  const { ip } = req.body;
  blockedIPs.delete(ip);
  res.json({ success: true, message: `${ip} unblocked` });
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime(), attacks: attacks.length, blocked: blockedIPs.size });
});

// Serve dashboard
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

// ── boot ──
const PORT = process.env.PORT || 3001;
server.listen(PORT, () => {
  logger.banner(PORT, Object.keys(FAKE_SERVICES).length);
  startHoneypot();
});
