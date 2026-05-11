// ═══════════════════════════════════════════════════════════════════
//  modules/attack_analyzer.js
//  Classifies incoming connections → attack type, severity, MITRE
// ═══════════════════════════════════════════════════════════════════

// Known malicious IPs / CIDR prefixes (threat intelligence)
const THREAT_INTEL_IPS = [
  { prefix: '185.130', name: 'Mass Port Scanner',  risk: 'CRITICAL' },
  { prefix: '45.155',  name: 'Mirai Botnet C2',    risk: 'CRITICAL' },
  { prefix: '91.108',  name: 'Data Exfil Host',    risk: 'CRITICAL' },
  { prefix: '94.102',  name: 'Malware Dropper',    risk: 'HIGH'     },
  { prefix: '5.188',   name: 'APT Actor',          risk: 'HIGH'     },
  { prefix: '185.220', name: 'Tor Exit Node',      risk: 'MEDIUM'   },
  { prefix: '80.82',   name: 'Shodan Scanner',     risk: 'MEDIUM'   },
  { prefix: '198.20',  name: 'Censys Scanner',     risk: 'LOW'      },
];

// Port-specific attack signatures
const PORT_SIGNATURES = {
  22: [
    { pattern: /root|admin|ubuntu|pi|oracle|postgres|test|guest/i, type: 'SSH Credential Brute Force',   sev: 'HIGH',     mitreTechnique: 'T1110', mitreTactic: 'Credential Access' },
    { pattern: /SSH/,                                               type: 'SSH Version Probe',            sev: 'MEDIUM',   mitreTechnique: 'T1046', mitreTactic: 'Discovery' },
  ],
  21: [
    { pattern: /ANONYMOUS|anonymous/,                              type: 'FTP Anonymous Login Attempt',  sev: 'HIGH',     mitreTechnique: 'T1078', mitreTactic: 'Initial Access' },
    { pattern: /USER|PASS/i,                                       type: 'FTP Credential Brute Force',   sev: 'HIGH',     mitreTechnique: 'T1110', mitreTactic: 'Credential Access' },
  ],
  80: [
    { pattern: /\/phpmyadmin|\/pma|\/mysqladmin/i,                 type: 'phpMyAdmin Exploit Attempt',   sev: 'CRITICAL', mitreTechnique: 'T1190', mitreTactic: 'Initial Access' },
    { pattern: /\.env|config\.php|wp-config/i,                     type: 'Sensitive File Enumeration',   sev: 'CRITICAL', mitreTechnique: 'T1552', mitreTactic: 'Credential Access' },
    { pattern: /\.\.\/|\.\.%2F/,                                   type: 'Directory Traversal Attack',   sev: 'HIGH',     mitreTechnique: 'T1083', mitreTactic: 'Discovery' },
    { pattern: /UNION SELECT|1=1|OR 1/i,                           type: 'SQL Injection Probe',          sev: 'CRITICAL', mitreTechnique: 'T1190', mitreTactic: 'Initial Access' },
    { pattern: /<script>|onerror=|javascript:/i,                   type: 'XSS Injection Attempt',        sev: 'HIGH',     mitreTechnique: 'T1059', mitreTactic: 'Execution' },
    { pattern: /\/wp-login|\/wp-admin|xmlrpc/i,                    type: 'WordPress Exploit Attempt',    sev: 'HIGH',     mitreTechnique: 'T1190', mitreTactic: 'Initial Access' },
    { pattern: /\/admin|\/login|\/dashboard/i,                     type: 'Admin Panel Brute Force',      sev: 'MEDIUM',   mitreTechnique: 'T1110', mitreTactic: 'Credential Access' },
    { pattern: /eval\(|base64_decode|cmd\.exe|\/bin\/bash/i,       type: 'Remote Code Execution Probe',  sev: 'CRITICAL', mitreTechnique: 'T1059', mitreTactic: 'Execution' },
  ],
  8080: [
    { pattern: /\/phpmyadmin|\.env/i,                              type: 'HTTP-Proxy Exploit Attempt',   sev: 'HIGH',     mitreTechnique: 'T1190', mitreTactic: 'Initial Access' },
    { pattern: /CONNECT .* HTTP/,                                  type: 'Open Proxy Abuse Attempt',     sev: 'MEDIUM',   mitreTechnique: 'T1090', mitreTactic: 'Command and Control' },
  ],
  3306: [
    { pattern: /.*/,                                               type: 'MySQL Unauthorized Access',    sev: 'CRITICAL', mitreTechnique: 'T1078', mitreTactic: 'Initial Access' },
  ],
  6379: [
    { pattern: /CONFIG|SLAVEOF|FLUSHALL|SAVE/i,                    type: 'Redis Command Injection',      sev: 'CRITICAL', mitreTechnique: 'T1021', mitreTactic: 'Lateral Movement' },
    { pattern: /.*/,                                               type: 'Redis Unauthorized Access',    sev: 'CRITICAL', mitreTechnique: 'T1021', mitreTactic: 'Lateral Movement' },
  ],
  3389: [
    { pattern: /.*/,                                               type: 'RDP Exploitation Attempt',     sev: 'CRITICAL', mitreTechnique: 'T1210', mitreTactic: 'Lateral Movement' },
  ],
  5432: [
    { pattern: /.*/,                                               type: 'PostgreSQL Auth Bypass',       sev: 'HIGH',     mitreTechnique: 'T1078', mitreTactic: 'Initial Access' },
  ],
  23: [
    { pattern: /.*/,                                               type: 'Telnet Banner Grab',           sev: 'HIGH',     mitreTechnique: 'T1046', mitreTactic: 'Discovery' },
  ],
};

function checkThreatIntel(ip) {
  for (const entry of THREAT_INTEL_IPS) {
    if (ip.startsWith(entry.prefix)) {
      return { isMalicious: true, name: entry.name, risk: entry.risk };
    }
  }
  return { isMalicious: false };
}

function matchSignature(port, data) {
  const sigs = PORT_SIGNATURES[port] || [];
  for (const sig of sigs) {
    if (sig.pattern.test(data)) {
      return {
        attackType:      sig.type,
        severity:        sig.sev,
        mitreTechnique:  sig.mitreTechnique,
        mitreTactic:     sig.mitreTactic,
        confidence:      0.88,
      };
    }
  }
  return null;
}

function detectMultiPortScan(hist) {
  if (!hist || hist.attacks.length < 3) return false;
  const ports = new Set(hist.attacks.map(a => a.target_port));
  return ports.size >= 3;
}

/**
 * Main entry point called by server.js
 * @param {string} sourceIP
 * @param {number} sourcePort
 * @param {number} targetPort
 * @param {string} data       raw bytes received as string
 * @param {object} hist       knownAttackers entry
 */
function analyze(sourceIP, sourcePort, targetPort, data, hist) {
  const intel = checkThreatIntel(sourceIP);

  // 1. check port-specific signatures first
  let match = matchSignature(targetPort, data);

  // 2. check multi-port scan pattern
  if (!match && detectMultiPortScan(hist)) {
    match = {
      attackType:     'Multi-Port Reconnaissance',
      severity:       'HIGH',
      mitreTechnique: 'T1046',
      mitreTactic:    'Discovery',
      confidence:     0.85,
    };
  }

  // 3. fall back to generic connection attempt
  if (!match) {
    match = {
      attackType:     'Connection Attempt',
      severity:       intel.isMalicious ? intel.risk : 'LOW',
      mitreTechnique: 'T1046',
      mitreTactic:    'Discovery',
      confidence:     intel.isMalicious ? 0.90 : 0.35,
    };
  }

  // escalate severity if threat intel hit
  if (intel.isMalicious) {
    const sevOrder = ['LOW','MEDIUM','HIGH','CRITICAL'];
    const intelIdx = sevOrder.indexOf(intel.risk);
    const matchIdx = sevOrder.indexOf(match.severity);
    if (intelIdx > matchIdx) {
      match.severity = intel.risk;
      match.confidence = Math.max(match.confidence, 0.90);
    }
  }

  return {
    attackType:     match.attackType,
    severity:       match.severity,
    mitreTechnique: match.mitreTechnique,
    mitreTactic:    match.mitreTactic,
    confidence:     match.confidence.toFixed(2),
    threatIntel:    intel.isMalicious ? intel.name : null,
  };
}

module.exports = { analyze, checkThreatIntel };
