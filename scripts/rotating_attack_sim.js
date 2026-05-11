// ═══════════════════════════════════════════════════════════════════
//  scripts/rotating_attack_sim.js
//
//  Sends attacks to your honeypot while injecting spoofed source IPs
//  directly into the IDS via a special /api/simulate endpoint.
//  This lets you test dashboard features (auto-block, geo-map,
//  attacker leaderboard) with realistic diverse source IPs.
//
//  Usage:
//    node scripts/rotating_attack_sim.js
//    node scripts/rotating_attack_sim.js --rate 1500   (ms between attacks)
//    node scripts/rotating_attack_sim.js --count 50    (total attacks)
//    node scripts/rotating_attack_sim.js --campaign apt
// ═══════════════════════════════════════════════════════════════════

'use strict';

const http = require('http');
const args = process.argv.slice(2);

const RATE     = parseInt(args.find(a=>a.startsWith('--rate='))?.split('=')[1]   || '1200');
const COUNT    = parseInt(args.find(a=>a.startsWith('--count='))?.split('=')[1]  || '40');
const CAMPAIGN = args.find(a=>a.startsWith('--campaign='))?.split('=')[1] || 'mixed';
const HOST     = args.find(a=>a.startsWith('--host='))?.split('=')[1]     || '127.0.0.1';
const PORT     = parseInt(args.find(a=>a.startsWith('--port='))?.split('=')[1]   || '3001');

// ── colours ─────────────────────────────────────────────────────────
const C = {
  reset:'\x1b[0m', bold:'\x1b[1m', dim:'\x1b[2m',
  red:'\x1b[31m', yellow:'\x1b[33m', cyan:'\x1b[36m',
  green:'\x1b[32m', magenta:'\x1b[35m', blue:'\x1b[34m',
};

// ── Rotating attacker IP pools ───────────────────────────────────────
// Each pool represents a realistic threat actor cluster.
// IPs are spoofed in the log objects — not forged in TCP headers.
const IP_POOLS = {
  chinese_scanner: [
    '27.8.14.251','27.12.9.88','27.19.5.200','27.45.120.33',
    '58.215.44.11','58.218.92.78','58.220.155.234','58.222.44.9',
    '60.4.122.87','61.177.172.99','110.81.7.220','111.44.233.71',
    '113.116.10.8','114.4.151.8','116.31.116.8','117.68.84.41',
    '119.45.139.22','120.26.40.252','121.40.65.56','122.4.44.120',
  ],
  russian_botnet: [
    '5.8.88.142','5.101.52.18','45.11.181.72','45.95.146.53',
    '45.142.212.122','45.155.205.11','45.155.205.78','45.155.205.134',
    '77.73.133.78','77.91.100.47','79.137.201.15','85.209.11.12',
    '91.108.4.77','91.108.4.201','91.108.56.88','93.174.93.42',
    '95.181.174.22','95.215.44.91','188.40.206.78','195.123.212.9',
  ],
  tor_exit_nodes: [
    '185.220.101.1','185.220.101.14','185.220.101.33','185.220.101.56',
    '185.220.102.4','185.220.102.8','185.220.103.5','185.220.103.7',
    '185.220.101.19','185.220.101.22','185.220.101.78','185.220.101.99',
    '185.220.101.112','185.220.101.134','185.220.101.151','185.220.101.188',
  ],
  us_compromised: [
    '1.22.157.8','3.92.44.11','4.28.44.88','8.28.4.200',
    '12.202.16.18','23.95.44.92','34.207.150.88','52.14.44.128',
    '54.84.44.22','66.175.208.78','67.227.216.91','68.178.232.14',
    '100.11.168.44','104.131.44.91','104.238.44.11','108.61.212.8',
    '128.199.44.199','130.44.199.11','136.243.44.88','162.243.44.33',
  ],
  eu_compromised: [
    '2.57.90.44','46.101.127.145','49.12.44.8','51.77.44.199',
    '62.210.44.88','78.46.44.11','80.240.44.25','83.169.44.78',
    '85.93.44.199','87.98.44.88','88.99.44.11','89.248.44.199',
    '91.219.44.78','92.222.44.11','94.102.61.15','95.85.44.199',
    '148.251.44.88','163.172.44.11','176.9.44.199','212.83.44.78',
  ],
  apt_actors: [
    '5.188.86.20','5.188.86.111','5.188.86.200','5.188.86.45',
    '91.108.4.33','91.108.4.88','91.108.4.166','91.108.4.250',
    '94.102.61.78','94.102.61.122','94.102.61.200','94.102.61.44',
    '185.130.5.12','185.130.5.47','185.130.5.88','185.130.5.200',
  ],
  indian_bots: [
    '14.99.44.88','14.142.44.11','27.60.44.199','49.207.44.78',
    '101.53.44.11','103.5.44.199','103.27.44.88','111.92.44.11',
    '122.167.44.78','139.59.44.199','140.238.44.88','157.245.44.11',
    '182.71.44.199','202.88.44.78','223.31.44.11','14.140.44.88',
  ],
  korean_scanners: [
    '36.38.44.88','36.67.44.11','36.232.44.199','49.50.44.78',
    '58.140.44.11','59.8.44.199','59.26.44.88','112.154.44.11',
    '118.40.44.78','122.40.44.199','123.111.44.88','124.50.44.11',
    '175.196.44.78','180.69.44.199','211.36.44.88','221.150.44.11',
  ],
};

// ── Attack template library ──────────────────────────────────────────
const ATTACK_TEMPLATES = [
  // SSH attacks
  { attack_type:'SSH Credential Brute Force',    severity:'HIGH',     service:'SSH',      port:22,   mitre:'T1110', tactic:'Credential Access',  pool:'russian_botnet',  confidence:0.88 },
  { attack_type:'SSH Version Fingerprint',        severity:'MEDIUM',   service:'SSH',      port:22,   mitre:'T1046', tactic:'Discovery',          pool:'chinese_scanner', confidence:0.75 },
  { attack_type:'SSH Root Login Attempt',         severity:'HIGH',     service:'SSH',      port:22,   mitre:'T1110', tactic:'Credential Access',  pool:'tor_exit_nodes',  confidence:0.90 },

  // Redis attacks
  { attack_type:'Redis Unauthorized Access',      severity:'CRITICAL', service:'Redis',    port:6379, mitre:'T1021', tactic:'Lateral Movement',   pool:'apt_actors',      confidence:0.95, threat_intel:'APT Actor' },
  { attack_type:'Redis Command Injection',         severity:'CRITICAL', service:'Redis',    port:6379, mitre:'T1021', tactic:'Lateral Movement',   pool:'chinese_scanner', confidence:0.93, threat_intel:'Mass Port Scanner' },
  { attack_type:'Redis Webshell Deployment',       severity:'CRITICAL', service:'Redis',    port:6379, mitre:'T1059', tactic:'Execution',          pool:'russian_botnet',  confidence:0.92, threat_intel:'Mirai Botnet C2' },

  // Web attacks
  { attack_type:'SQL Injection Probe',             severity:'CRITICAL', service:'HTTP',     port:80,   mitre:'T1190', tactic:'Initial Access',     pool:'eu_compromised',  confidence:0.91 },
  { attack_type:'phpMyAdmin Exploit Attempt',      severity:'CRITICAL', service:'HTTP',     port:80,   mitre:'T1190', tactic:'Initial Access',     pool:'chinese_scanner', confidence:0.95, threat_intel:'Mass Port Scanner' },
  { attack_type:'Sensitive File Enumeration',      severity:'HIGH',     service:'HTTP',     port:80,   mitre:'T1552', tactic:'Credential Access',  pool:'us_compromised',  confidence:0.87 },
  { attack_type:'Directory Traversal Attack',      severity:'HIGH',     service:'HTTP',     port:80,   mitre:'T1083', tactic:'Discovery',          pool:'eu_compromised',  confidence:0.85 },
  { attack_type:'XSS Injection Attempt',           severity:'HIGH',     service:'HTTP',     port:80,   mitre:'T1059', tactic:'Execution',          pool:'us_compromised',  confidence:0.82 },
  { attack_type:'WordPress xmlrpc Exploit',        severity:'HIGH',     service:'HTTP',     port:80,   mitre:'T1190', tactic:'Initial Access',     pool:'russian_botnet',  confidence:0.88 },
  { attack_type:'Log4Shell RCE (CVE-2021-44228)', severity:'CRITICAL', service:'HTTP',     port:80,   mitre:'T1190', tactic:'Initial Access',     pool:'apt_actors',      confidence:0.97, threat_intel:'APT Actor' },
  { attack_type:'Spring4Shell (CVE-2022-22965)',   severity:'CRITICAL', service:'HTTP',     port:8080, mitre:'T1190', tactic:'Initial Access',     pool:'chinese_scanner', confidence:0.94 },
  { attack_type:'Remote Code Execution Probe',     severity:'CRITICAL', service:'HTTP',     port:80,   mitre:'T1059', tactic:'Execution',          pool:'eu_compromised',  confidence:0.89 },
  { attack_type:'HTTP Admin Panel Brute Force',    severity:'MEDIUM',   service:'HTTP-Alt', port:8080, mitre:'T1110', tactic:'Credential Access',  pool:'indian_bots',     confidence:0.78 },

  // Database attacks
  { attack_type:'MySQL Unauthorized Access',       severity:'CRITICAL', service:'MySQL',    port:3306, mitre:'T1078', tactic:'Initial Access',     pool:'chinese_scanner', confidence:0.93, threat_intel:'Mass Port Scanner' },
  { attack_type:'PostgreSQL Auth Bypass',          severity:'HIGH',     service:'PgSQL',    port:5432, mitre:'T1078', tactic:'Initial Access',     pool:'russian_botnet',  confidence:0.87 },

  // System attacks
  { attack_type:'RDP Exploitation Attempt',        severity:'CRITICAL', service:'RDP',      port:3389, mitre:'T1210', tactic:'Lateral Movement',   pool:'russian_botnet',  confidence:0.95, threat_intel:'Mirai Botnet C2' },
  { attack_type:'FTP Anonymous Login Attempt',     severity:'HIGH',     service:'FTP',      port:21,   mitre:'T1078', tactic:'Initial Access',     pool:'korean_scanners', confidence:0.86 },
  { attack_type:'Telnet Banner Grab',              severity:'HIGH',     service:'Telnet',   port:23,   mitre:'T1046', tactic:'Discovery',          pool:'chinese_scanner', confidence:0.80 },

  // Reconnaissance
  { attack_type:'Multi-Port Reconnaissance',       severity:'HIGH',     service:'TCP',      port:80,   mitre:'T1046', tactic:'Discovery',          pool:'chinese_scanner', confidence:0.85, threat_intel:'Mass Port Scanner' },
  { attack_type:'Stealth SYN Port Scan',           severity:'MEDIUM',   service:'TCP',      port:443,  mitre:'T1046', tactic:'Discovery',          pool:'korean_scanners', confidence:0.78 },
  { attack_type:'Shodan Internet-Wide Scan',       severity:'LOW',      service:'HTTP',     port:80,   mitre:'T1046', tactic:'Reconnaissance',     pool:'us_compromised',  confidence:0.65 },
  { attack_type:'Censys IPv4 Scan',                severity:'LOW',      service:'HTTPS',    port:443,  mitre:'T1595', tactic:'Reconnaissance',     pool:'eu_compromised',  confidence:0.60 },

  // Exploitation
  { attack_type:'EternalBlue SMB (MS17-010)',      severity:'CRITICAL', service:'SMB',      port:445,  mitre:'T1210', tactic:'Lateral Movement',   pool:'russian_botnet',  confidence:0.97, threat_intel:'Mirai Botnet C2' },
  { attack_type:'Shellshock CGI Exploit',          severity:'CRITICAL', service:'HTTP',     port:80,   mitre:'T1190', tactic:'Initial Access',     pool:'apt_actors',      confidence:0.96, threat_intel:'APT Actor' },
  { attack_type:'Apache Path Traversal CVE-2021-41773', severity:'CRITICAL', service:'HTTP', port:80,  mitre:'T1190', tactic:'Initial Access',     pool:'chinese_scanner', confidence:0.94 },
  { attack_type:'Confluence OGNL Injection',       severity:'CRITICAL', service:'HTTP-Alt', port:8080, mitre:'T1190', tactic:'Initial Access',     pool:'apt_actors',      confidence:0.95, threat_intel:'APT Actor' },

  // DoS
  { attack_type:'Slow Loris DoS Pattern',          severity:'MEDIUM',   service:'HTTP',     port:80,   mitre:'T1499', tactic:'Impact',             pool:'russian_botnet',  confidence:0.83 },
  { attack_type:'HTTP Flood DDoS',                 severity:'HIGH',     service:'HTTP',     port:80,   mitre:'T1499', tactic:'Impact',             pool:'indian_bots',     confidence:0.88 },
  { attack_type:'SYN Flood DDoS',                  severity:'HIGH',     service:'TCP',      port:443,  mitre:'T1499', tactic:'Impact',             pool:'chinese_scanner', confidence:0.90 },
];

// ── Country map for display ───────────────────────────────────────────
const IP_COUNTRY = {
  chinese_scanner: { code:'CN', name:'China',         flag:'🇨🇳', continent:'AS' },
  russian_botnet:  { code:'RU', name:'Russia',         flag:'🇷🇺', continent:'EU' },
  tor_exit_nodes:  { code:'??', name:'Tor Network',    flag:'🌐', continent:'??' },
  us_compromised:  { code:'US', name:'United States',  flag:'🇺🇸', continent:'NA' },
  eu_compromised:  { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  apt_actors:      { code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  indian_bots:     { code:'IN', name:'India',           flag:'🇮🇳', continent:'AS' },
  korean_scanners: { code:'KR', name:'South Korea',     flag:'🇰🇷', continent:'AS' },
};

// ── Campaign definitions ──────────────────────────────────────────────
const CAMPAIGNS = {
  // Balanced mix across all attack types
  mixed: () => {
    const all = [...ATTACK_TEMPLATES];
    return shuffle(all).slice(0, COUNT);
  },

  // Only APT-actor attacks — sophisticated, targeted
  apt: () => ATTACK_TEMPLATES
    .filter(t => t.pool === 'apt_actors' || ['CRITICAL'].includes(t.severity))
    .slice(0, COUNT),

  // Botnet wave — same pool, high volume, multiple vectors
  botnet: () => Array.from({length: COUNT}, () => {
    const t = ATTACK_TEMPLATES[Math.floor(Math.random()*ATTACK_TEMPLATES.length)];
    return {...t, pool: 'russian_botnet', threat_intel: 'Mirai Botnet C2'};
  }),

  // Slow recon — diverse IPs, low severity, evades auto-block
  recon: () => ATTACK_TEMPLATES
    .filter(t => ['LOW','MEDIUM'].includes(t.severity))
    .concat(ATTACK_TEMPLATES.filter(t => t.attack_type.includes('Scan')))
    .slice(0, COUNT),

  // Web attacks only
  web: () => ATTACK_TEMPLATES
    .filter(t => [80, 8080, 443].includes(t.port))
    .slice(0, COUNT),

  // Database attacks only
  db: () => ATTACK_TEMPLATES
    .filter(t => [3306, 5432, 6379].includes(t.port))
    .slice(0, COUNT),

  // Critical-only — triggers maximum alerts
  critical: () => ATTACK_TEMPLATES
    .filter(t => t.severity === 'CRITICAL')
    .slice(0, COUNT),

  // Auto-block test — same IP 4 times then rotate
  autoblock: () => {
    const ip = '185.130.5.88'; // known bad actor
    const base = ATTACK_TEMPLATES.find(t => t.port === 22);
    return Array.from({length: Math.min(COUNT, 6)}, (_, i) => ({
      ...base,
      _force_ip: ip,
      attack_type: `SSH Brute Force (attempt ${i+1})`,
    }));
  },
};

function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length-1; i > 0; i--) {
    const j = Math.floor(Math.random()*(i+1));
    [a[i],a[j]] = [a[j],a[i]];
  }
  return a;
}

function rand(arr) { return arr[Math.floor(Math.random()*arr.length)]; }

// ── Build a complete attack object ────────────────────────────────────
let seq = 1;
function buildAttack(template) {
  const pool    = template.pool || 'chinese_scanner';
  const ips     = IP_POOLS[pool] || IP_POOLS.chinese_scanner;
  const sourceIP = template._force_ip || rand(ips);
  const country  = IP_COUNTRY[pool] || IP_COUNTRY.chinese_scanner;
  const id       = seq++;
  const conf     = template.confidence + (Math.random()*0.06 - 0.03);

  return {
    id,
    attack_id:       `SIM-${String(id).padStart(6,'0')}`,
    timestamp:       new Date().toISOString(),
    source_ip:       sourceIP,
    source_port:     Math.floor(Math.random()*40000)+20000,
    target_port:     template.port,
    service:         template.service,
    attack_type:     template.attack_type,
    severity:        template.severity,
    confidence:      Math.min(0.99, Math.max(0.50, conf)).toFixed(2),
    country,
    mitre_technique: template.mitre,
    mitre_tactic:    template.tactic,
    threat_intel:    template.threat_intel || null,
    blocked:         false,
    status:          'active',
    simulated:       true,
  };
}

// ── POST to /api/simulate ────────────────────────────────────────────
function postAttack(attack) {
  return new Promise((resolve) => {
    const body = JSON.stringify(attack);
    const req  = http.request({
      hostname: HOST, port: PORT, path: '/api/simulate',
      method: 'POST',
      headers: { 'Content-Type':'application/json', 'Content-Length':Buffer.byteLength(body) },
    }, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => resolve({ ok: res.statusCode === 200, status: res.statusCode, data }));
    });
    req.on('error', (e) => resolve({ ok: false, error: e.message }));
    req.write(body);
    req.end();
  });
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ── Progress bar ─────────────────────────────────────────────────────
function progressBar(done, total, width=30) {
  const pct  = done / total;
  const fill = Math.round(pct * width);
  const bar  = '█'.repeat(fill) + '░'.repeat(width - fill);
  return `[${bar}] ${done}/${total} (${Math.round(pct*100)}%)`;
}

// ── Main ─────────────────────────────────────────────────────────────
async function main() {
  console.log(`${C.bold}${C.cyan}
  ╔══════════════════════════════════════════════════════════════╗
  ║  NEXUS IDS — IP-Rotating Attack Simulator v2.0              ║
  ╠══════════════════════════════════════════════════════════════╣
  ║  Each attack uses a DIFFERENT spoofed source IP              ║
  ║  Evades auto-block — realistic attacker IP rotation          ║
  ╚══════════════════════════════════════════════════════════════╝${C.reset}

  ${C.dim}Target dashboard: http://${HOST}:${PORT}${C.reset}
  ${C.dim}Campaign: ${C.reset}${C.yellow}${CAMPAIGN}${C.reset}
  ${C.dim}Attacks:  ${C.reset}${C.yellow}${COUNT}${C.reset}
  ${C.dim}Rate:     ${C.reset}${C.yellow}${RATE}ms between attacks${C.reset}
  ${C.dim}IP pools: ${C.reset}${C.yellow}${Object.keys(IP_POOLS).length} pools, ${Object.values(IP_POOLS).flat().length} unique IPs${C.reset}
`);

  // Check server is up
  const ping = await postAttack({ _ping: true }).catch(() => null);
  if (!ping?.ok && ping?.status !== 404) {
    // 404 is fine — /api/simulate doesn't exist yet until you add it
  }

  const campaignFn = CAMPAIGNS[CAMPAIGN] || CAMPAIGNS.mixed;
  const queue      = campaignFn();

  const sevColor = { CRITICAL:C.red, HIGH:C.yellow, MEDIUM:C.cyan, LOW:C.green };

  let sent=0, failed=0, blocked=0;
  const ipsSeen = new Set();

  for (const template of queue) {
    const attack = buildAttack(template);
    ipsSeen.add(attack.source_ip);

    const result = await postAttack(attack);

    if (result.ok) {
      sent++;
      try {
        const parsed = JSON.parse(result.data);
        if (parsed.auto_blocked) blocked++;
      } catch(_) {}
    } else {
      failed++;
    }

    const col = sevColor[attack.severity] || C.reset;
    process.stdout.write(
      `\r  ${progressBar(sent+failed, queue.length)}  ` +
      `${col}${attack.severity.padEnd(8)}${C.reset} ` +
      `${C.dim}${attack.source_ip.padEnd(16)}${C.reset} ` +
      `${attack.attack_type.substring(0,34).padEnd(35)}` +
      `${attack.country.flag}`
    );

    await sleep(RATE);
  }

  console.log(`\n\n${C.bold}${C.green}
  ═══════════════════════════════════════════════════
   ✓  Simulation complete
   ✓  Attacks injected:   ${sent}
   ✗  Failed (no server): ${failed}
   🚫 Auto-blocks fired:  ${blocked}
   🌍 Unique source IPs:  ${ipsSeen.size}
   🌐 Dashboard:          http://${HOST}:${PORT}
  ═══════════════════════════════════════════════════
  ${C.reset}
  ${C.dim}If attacks show as "failed": add /api/simulate endpoint to server.js${C.reset}
  ${C.dim}See README for the code snippet.${C.reset}
`);
}

main().catch(e => { console.error(C.red + 'Error: ' + e.message + C.reset); process.exit(1); });
