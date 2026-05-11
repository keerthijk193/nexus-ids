// ═══════════════════════════════════════════════════════════════════
//  scripts/test_attacks.js
//  Simulates real attack traffic against your running honeypot.
//  Run AFTER starting server.js in another terminal.
//
//  Usage:  node scripts/test_attacks.js
//          node scripts/test_attacks.js --ip 127.0.0.1
// ═══════════════════════════════════════════════════════════════════

const net  = require('net');
const args = process.argv.slice(2);

const TARGET_IP = args.includes('--ip')
  ? args[args.indexOf('--ip') + 1]
  : '127.0.0.1';

const DELAY = parseInt(args.find(a => a.startsWith('--delay='))?.split('=')[1] || '800');

// ── attack definitions ────────────────────────────────────────────
const ATTACKS = [
  // SSH brute-force
  { label:'SSH — root login',         port:22,   data:'root\npassword123\n' },
  { label:'SSH — admin login',        port:22,   data:'admin\nadmin\n' },
  { label:'SSH — ubuntu login',       port:22,   data:'ubuntu\nubuntu\n' },

  // Redis attacks
  { label:'Redis — CONFIG dump',       port:6379, data:'CONFIG GET *\r\n' },
  { label:'Redis — SLAVEOF attack',    port:6379, data:'SLAVEOF 192.168.1.1 9999\r\n' },
  { label:'Redis — FLUSHALL',          port:6379, data:'FLUSHALL\r\n' },

  // HTTP exploits
  { label:'HTTP — phpMyAdmin probe',   port:80,   data:'GET /phpmyadmin HTTP/1.0\r\nHost: target\r\n\r\n' },
  { label:'HTTP — .env file grab',     port:80,   data:'GET /.env HTTP/1.0\r\nHost: target\r\n\r\n' },
  { label:'HTTP — directory traversal',port:80,   data:'GET /../../../../etc/passwd HTTP/1.0\r\n\r\n' },
  { label:'HTTP — SQL injection',      port:80,   data:"GET /login?id=1' UNION SELECT 1,2,3-- HTTP/1.0\r\n\r\n" },
  { label:'HTTP — XSS probe',          port:80,   data:'GET /search?q=<script>alert(1)</script> HTTP/1.0\r\n\r\n' },
  { label:'HTTP — WordPress xmlrpc',   port:80,   data:'POST /xmlrpc.php HTTP/1.0\r\nHost: target\r\nContent-Length: 0\r\n\r\n' },
  { label:'HTTP — RCE probe',          port:80,   data:'GET /shell.php?cmd=eval(base64_decode(...)) HTTP/1.0\r\n\r\n' },

  // FTP
  { label:'FTP — anonymous login',     port:21,   data:'USER anonymous\r\nPASS test@test.com\r\n' },

  // MySQL
  { label:'MySQL — connection probe',  port:3306, data:'\x00\x00\x00\x01\x85\xa6\x03\x00' },

  // RDP
  { label:'RDP — connection probe',    port:3389, data:'\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00' },

  // Port scan (connect to multiple ports from same source perspective)
  { label:'Scan — FTP port',           port:21,   data:'' },
  { label:'Scan — Telnet port',        port:23,   data:'' },
  { label:'Scan — HTTP-proxy port',    port:8080, data:'GET / HTTP/1.0\r\n\r\n' },
];

// ── runner ────────────────────────────────────────────────────────
let idx = 0;

function runNext() {
  if (idx >= ATTACKS.length) {
    console.log('\n✅ All test attacks sent! Check your dashboard at http://localhost:3001\n');
    return;
  }
  const attack = ATTACKS[idx++];
  const sock   = new net.Socket();

  sock.setTimeout(3000);
  sock.connect(attack.port, TARGET_IP, () => {
    if (attack.data) {
      sock.write(attack.data);
    }
    setTimeout(() => {
      sock.destroy();
      console.log(`  ✓ [${String(idx).padStart(2,'0')}/${ATTACKS.length}] ${attack.label} → :${attack.port}`);
      setTimeout(runNext, DELAY);
    }, 300);
  });

  sock.on('error', (err) => {
    console.log(`  ✗ [${String(idx).padStart(2,'0')}/${ATTACKS.length}] ${attack.label} → :${attack.port}  (${err.code})`);
    setTimeout(runNext, DELAY);
  });
  sock.on('timeout', () => {
    sock.destroy();
    setTimeout(runNext, DELAY);
  });
}

console.log(`
╔══════════════════════════════════════════════════════════╗
║   NEXUS IDS — Attack Simulator                          ║
║   Target: ${TARGET_IP.padEnd(14)} | ${ATTACKS.length} attacks | ${DELAY}ms delay   ║
║   Make sure server.js is running first!                 ║
╚══════════════════════════════════════════════════════════╝

Sending attacks...
`);

runNext();
