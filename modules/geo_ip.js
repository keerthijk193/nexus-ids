// ═══════════════════════════════════════════════════════════════════
//  modules/geo_ip.js
//  IP → Country lookup
//
//  Two modes:
//   1. FREE ONLINE  — calls ip-api.com (no key needed, 45 req/min)
//   2. OFFLINE MAP  — uses first-octet heuristic (always works)
//
//  For production: install `geoip-lite`  →  npm install geoip-lite
//  and uncomment the geoip-lite block below.
// ═══════════════════════════════════════════════════════════════════

const https = require('https');

// ── Offline fallback map (first octet → country) ──────────────────
const OCTET_MAP = {
  1:  { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  2:  { code:'FR', name:'France',          flag:'🇫🇷', continent:'EU' },
  3:  { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  4:  { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  5:  { code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  8:  { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  9:  { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  12: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  14: { code:'IN', name:'India',           flag:'🇮🇳', continent:'AS' },
  24: { code:'CA', name:'Canada',          flag:'🇨🇦', continent:'NA' },
  27: { code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  31: { code:'NL', name:'Netherlands',     flag:'🇳🇱', continent:'EU' },
  36: { code:'KR', name:'South Korea',     flag:'🇰🇷', continent:'AS' },
  40: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  41: { code:'ZA', name:'South Africa',    flag:'🇿🇦', continent:'AF' },
  45: { code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  46: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  49: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  50: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  54: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  58: { code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  59: { code:'JP', name:'Japan',           flag:'🇯🇵', continent:'AS' },
  60: { code:'AU', name:'Australia',       flag:'🇦🇺', continent:'OC' },
  61: { code:'AU', name:'Australia',       flag:'🇦🇺', continent:'OC' },
  62: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  66: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  67: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  68: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  70: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  72: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  74: { code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  77: { code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  78: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  79: { code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  80: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  81: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  82: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  83: { code:'GB', name:'United Kingdom',  flag:'🇬🇧', continent:'EU' },
  84: { code:'GB', name:'United Kingdom',  flag:'🇬🇧', continent:'EU' },
  85: { code:'NL', name:'Netherlands',     flag:'🇳🇱', continent:'EU' },
  86: { code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  87: { code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  91: { code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  92: { code:'FR', name:'France',          flag:'🇫🇷', continent:'EU' },
  93: { code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  94: { code:'NL', name:'Netherlands',     flag:'🇳🇱', continent:'EU' },
  95: { code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  96: { code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  100:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  101:{ code:'IN', name:'India',           flag:'🇮🇳', continent:'AS' },
  103:{ code:'IN', name:'India',           flag:'🇮🇳', continent:'AS' },
  104:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  106:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  110:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  111:{ code:'IN', name:'India',           flag:'🇮🇳', continent:'AS' },
  113:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  114:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  115:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  116:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  117:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  118:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  119:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  120:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  121:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  122:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  123:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  124:{ code:'JP', name:'Japan',           flag:'🇯🇵', continent:'AS' },
  125:{ code:'JP', name:'Japan',           flag:'🇯🇵', continent:'AS' },
  126:{ code:'JP', name:'Japan',           flag:'🇯🇵', continent:'AS' },
  128:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  130:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  134:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  136:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  140:{ code:'IN', name:'India',           flag:'🇮🇳', continent:'AS' },
  141:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  143:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  150:{ code:'AU', name:'Australia',       flag:'🇦🇺', continent:'OC' },
  151:{ code:'AU', name:'Australia',       flag:'🇦🇺', continent:'OC' },
  162:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  163:{ code:'US', name:'United States',   flag:'🇺🇸', continent:'NA' },
  170:{ code:'MX', name:'Mexico',          flag:'🇲🇽', continent:'NA' },
  177:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  185:{ code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  186:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  187:{ code:'MX', name:'Mexico',          flag:'🇲🇽', continent:'NA' },
  188:{ code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  190:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  193:{ code:'FR', name:'France',          flag:'🇫🇷', continent:'EU' },
  194:{ code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  195:{ code:'GB', name:'United Kingdom',  flag:'🇬🇧', continent:'EU' },
  196:{ code:'ZA', name:'South Africa',    flag:'🇿🇦', continent:'AF' },
  197:{ code:'ZA', name:'South Africa',    flag:'🇿🇦', continent:'AF' },
  200:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  201:{ code:'BR', name:'Brazil',          flag:'🇧🇷', continent:'SA' },
  202:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  203:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  210:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  211:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  212:{ code:'DE', name:'Germany',         flag:'🇩🇪', continent:'EU' },
  213:{ code:'RU', name:'Russia',          flag:'🇷🇺', continent:'EU' },
  217:{ code:'FR', name:'France',          flag:'🇫🇷', continent:'EU' },
  218:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  219:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  220:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
  221:{ code:'CN', name:'China',           flag:'🇨🇳', continent:'AS' },
};

const UNKNOWN = { code: '??', name: 'Unknown', flag: '🌐', continent: '??' };
const LOCAL   = { code: 'LOCAL', name: 'Localhost', flag: '🏠', continent: 'LOCAL' };

// Cache for online lookups
const cache = new Map();

function lookupOffline(ip) {
  if (!ip || ip === '127.0.0.1' || ip === '::1') return LOCAL;
  const first = parseInt(ip.split('.')[0]);
  return OCTET_MAP[first] || UNKNOWN;
}

/**
 * Look up IP country.
 * Uses cache → offline map.
 * Optionally enriches with online API (non-blocking).
 */
function lookup(ip) {
  if (!ip || ip === '127.0.0.1' || ip === '::1') return LOCAL;
  if (cache.has(ip)) return cache.get(ip);
  const offline = lookupOffline(ip);
  cache.set(ip, offline);
  // optional async enrichment — uncomment if you want live lookup
  // enrichOnline(ip);
  return offline;
}

// ── Optional: live lookup via ip-api.com (free, 45 req/min) ──────
function enrichOnline(ip) {
  // Skip private ranges
  if (/^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|::1)/.test(ip)) return;

  const path = `/json/${ip}?fields=countryCode,country,regionName,city,isp`;
  const req  = https.get({ hostname: 'ip-api.com', path }, (res) => {
    let body = '';
    res.on('data', d => body += d);
    res.on('end', () => {
      try {
        const data = JSON.parse(body);
        if (data.status === 'success') {
          const flags = {
            US:'🇺🇸',CN:'🇨🇳',RU:'🇷🇺',DE:'🇩🇪',FR:'🇫🇷',GB:'🇬🇧',
            IN:'🇮🇳',BR:'🇧🇷',JP:'🇯🇵',KR:'🇰🇷',AU:'🇦🇺',NL:'🇳🇱',
            CA:'🇨🇦',IT:'🇮🇹',ES:'🇪🇸',SE:'🇸🇪',NO:'🇳🇴',PL:'🇵🇱',
            UA:'🇺🇦',TR:'🇹🇷',MX:'🇲🇽',AR:'🇦🇷',ZA:'🇿🇦',SG:'🇸🇬',
          };
          const enriched = {
            code:      data.countryCode,
            name:      data.country,
            flag:      flags[data.countryCode] || '🌐',
            continent: '??',
            city:      data.city,
            region:    data.regionName,
            isp:       data.isp,
          };
          cache.set(ip, enriched);
        }
      } catch (_) {}
    });
  });
  req.on('error', () => {});
  req.end();
}

module.exports = { lookup, lookupOffline, enrichOnline };
