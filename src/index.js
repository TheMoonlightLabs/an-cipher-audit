const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

const TLS13_SUITES = {
  'TLS_AES_256_GCM_SHA384': { kex: 'ECDHE/X25519 (TLS 1.3)', auth: 'Cert-Based', enc: 'AES-256-GCM', mac: 'AEAD (SHA384)', pfs: true, aead: true, fips: true, tls13: true, grade: 'A+', score: 100, notes: ['Modern TLS 1.3 AEAD suite', 'FIPS 140-3 approved'] },
  'TLS_AES_128_GCM_SHA256': { kex: 'ECDHE/X25519 (TLS 1.3)', auth: 'Cert-Based', enc: 'AES-128-GCM', mac: 'AEAD (SHA256)', pfs: true, aead: true, fips: true, tls13: true, grade: 'A+', score: 98, notes: ['Modern TLS 1.3 AEAD suite', 'FIPS 140-3 approved'] },
  'TLS_CHACHA20_POLY1305_SHA256': { kex: 'ECDHE/X25519 (TLS 1.3)', auth: 'Cert-Based', enc: 'CHACHA20-POLY1305', mac: 'AEAD (SHA256)', pfs: true, aead: true, fips: false, tls13: true, grade: 'A+', score: 99, notes: ['Modern TLS 1.3 AEAD suite', 'High performance without AES-NI', 'Non-FIPS cipher'] },
  'TLS_AES_128_CCM_SHA256': { kex: 'ECDHE/X25519 (TLS 1.3)', auth: 'Cert-Based', enc: 'AES-128-CCM', mac: 'AEAD (SHA256)', pfs: true, aead: true, fips: true, tls13: true, grade: 'A', score: 94, notes: ['TLS 1.3 AEAD suite (CCM)', 'FIPS 140-3 approved'] }
};

function parseCipherToken(raw) {
  const name = raw.trim().toUpperCase().replace(/^TLS_/, 'TLS_');
  if (!name) return null;
  if (TLS13_SUITES[name]) {
    return { name, ...TLS13_SUITES[name], warnings: [] };
  }

  const norm = name.replace(/^TLS_/, '').replace(/_/g, '-');
  const warnings = [];
  const notes = [];
  let score = 90;

  let kex = 'RSA (Static)';
  let pfs = false;
  if (norm.includes('ECDHE')) {
    kex = 'ECDHE';
    pfs = true;
  } else if (norm.includes('DHE') || norm.includes('EDH')) {
    kex = 'DHE';
    pfs = true;
  } else if (norm.includes('ADH') || norm.includes('AECDH') || norm.includes('ANON')) {
    kex = 'Anonymous';
    pfs = false;
    warnings.push('Anonymous key exchange allows trivial MITM');
    score -= 60;
  } else if (norm.includes('PSK')) {
    kex = 'PSK';
    pfs = norm.includes('ECDHE') || norm.includes('DHE');
  } else {
    warnings.push('No Perfect Forward Secrecy (Static RSA key exchange)');
    score -= 22;
  }

  let auth = 'RSA';
  if (norm.includes('ECDSA')) auth = 'ECDSA';
  else if (norm.includes('DSS') || norm.includes('DSA')) auth = 'DSS';
  else if (kex === 'Anonymous') auth = 'None';
  else if (norm.includes('PSK')) auth = 'PSK';

  let enc = 'Unknown';
  let aead = false;
  let fips = true;

  if (norm.includes('NULL') || norm.includes('ENULL')) {
    enc = 'NULL';
    fips = false;
    warnings.push('NULL encryption transmits plaintext');
    score = 0;
  } else if (norm.includes('RC4')) {
    enc = 'RC4';
    fips = false;
    warnings.push('Broken stream cipher (RC4 / Bar-Mitzvah / NOMORE)');
    score = Math.min(score, 10);
  } else if (norm.includes('3DES') || norm.includes('DES-CBC3')) {
    enc = '3DES-CBC';
    fips = false;
    warnings.push('64-bit block cipher vulnerable to SWEET32');
    score = Math.min(score, 25);
  } else if (norm.includes('DES')) {
    enc = 'DES';
    fips = false;
    warnings.push('56-bit DES is trivially brute-forceable');
    score = 0;
  } else if (norm.includes('CHACHA20')) {
    enc = 'CHACHA20-POLY1305';
    aead = true;
    fips = false;
    notes.push('Modern AEAD cipher (non-FIPS)');
    score += 6;
  } else if (norm.includes('AES256-GCM') || norm.includes('AES-256-GCM')) {
    enc = 'AES-256-GCM';
    aead = true;
    notes.push('Strong AEAD cipher');
    score += 8;
  } else if (norm.includes('AES128-GCM') || norm.includes('AES-128-GCM')) {
    enc = 'AES-128-GCM';
    aead = true;
    notes.push('Strong AEAD cipher');
    score += 6;
  } else if (norm.includes('AES256-CCM') || norm.includes('AES-256-CCM')) {
    enc = 'AES-256-CCM';
    aead = true;
    score += 5;
  } else if (norm.includes('AES128-CCM') || norm.includes('AES-128-CCM')) {
    enc = 'AES-128-CCM';
    aead = true;
    score += 4;
  } else if (norm.includes('AES256') || norm.includes('AES-256')) {
    enc = 'AES-256-CBC';
    warnings.push('CBC mode is susceptible to padding oracle attacks (Lucky13)');
    score -= 18;
  } else if (norm.includes('AES128') || norm.includes('AES-128')) {
    enc = 'AES-128-CBC';
    warnings.push('CBC mode is susceptible to padding oracle attacks (Lucky13)');
    score -= 20;
  } else if (norm.includes('CAMELLIA')) {
    enc = 'CAMELLIA';
    fips = false;
    warnings.push('Non-FIPS cipher suite');
    score -= 10;
  } else {
    warnings.push('Unrecognized encryption primitive');
    fips = false;
    score -= 25;
  }

  let mac = aead ? 'AEAD' : 'SHA256';
  if (norm.endsWith('-MD5') || norm.includes('-MD5-')) {
    mac = 'MD5';
    fips = false;
    warnings.push('Weak MAC hash (MD5)');
    score = Math.min(score, 15);
  } else if (norm.endsWith('-SHA384')) {
    mac = aead ? 'AEAD (SHA384)' : 'SHA384';
  } else if (norm.endsWith('-SHA256')) {
    mac = aead ? 'AEAD (SHA256)' : 'SHA256';
  } else if (norm.endsWith('-SHA') || norm.endsWith('-SHA1')) {
    mac = 'SHA1';
    fips = false;
    warnings.push('Deprecated SHA-1 MAC');
    score -= 20;
  }

  if (!pfs) fips = false;
  score = Math.max(0, Math.min(100, score));

  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 50) grade = 'C';
  else if (score >= 30) grade = 'D';

  return {
    name,
    kex,
    auth,
    enc,
    mac,
    pfs,
    aead,
    fips,
    tls13: false,
    grade,
    score,
    warnings,
    notes
  };
}

function auditCipherList(input, profile) {
  const tokens = String(input || '')
    .split(/[\s:,;]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0 && !t.startsWith('!') && !t.startsWith('-'));

  const uniqueTokens = Array.from(new Set(tokens)).slice(0, 64);
  const suites = uniqueTokens.map(parseCipherToken).filter(Boolean);

  if (suites.length === 0) {
    return { error: 'Provide at least one OpenSSL or IANA cipher suite name.' };
  }

  const avgScore = Math.round(suites.reduce((acc, s) => acc + s.score, 0) / suites.length);
  const minScore = Math.min(...suites.map((s) => s.score));
  const pfsCount = suites.filter((s) => s.pfs).length;
  const aeadCount = suites.filter((s) => s.aead).length;
  const fipsCount = suites.filter((s) => s.fips).length;
  const tls13Count = suites.filter((s) => s.tls13).length;
  const weakSuites = suites.filter((s) => s.score < 50);

  let overallScore = Math.round(avgScore * 0.65 + minScore * 0.35);
  const profileIssues = [];

  if (profile === 'fips-140-3') {
    const nonFips = suites.filter((s) => !s.fips);
    if (nonFips.length > 0) {
      profileIssues.push(`${nonFips.length} suite(s) fail FIPS 140-3 requirements.`);
      overallScore = Math.min(overallScore, 60);
    }
  } else if (profile === 'modern-tls13') {
    if (tls13Count === 0) {
      profileIssues.push('Modern profile expects at least one TLS 1.3 cipher suite.');
      overallScore = Math.min(overallScore, 75);
    }
    const nonAead = suites.filter((s) => !s.aead);
    if (nonAead.length > 0) {
      profileIssues.push(`${nonAead.length} non-AEAD suite(s) present in Modern profile.`);
      overallScore = Math.min(overallScore, 68);
    }
  }

  if (weakSuites.length > 0) {
    profileIssues.push(`${weakSuites.length} weak/broken suite(s) detected (score < 50).`);
  }

  let overallGrade = 'F';
  if (overallScore >= 93 && weakSuites.length === 0) overallGrade = 'A+';
  else if (overallScore >= 85 && weakSuites.length === 0) overallGrade = 'A';
  else if (overallScore >= 70) overallGrade = 'B';
  else if (overallScore >= 50) overallGrade = 'C';
  else if (overallScore >= 30) overallGrade = 'D';

  const recommendedTls13 = profile === 'fips-140-3'
    ? 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256'
    : 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256';

  const recommendedTls12 = profile === 'fips-140-3'
    ? 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256'
    : 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';

  const nginxSnippet = [
    'ssl_protocols TLSv1.2 TLSv1.3;',
    `ssl_ciphers '${recommendedTls12}';`,
    'ssl_prefer_server_ciphers off;',
    `ssl_conf_command Ciphersuites ${recommendedTls13};`
  ].join('\n');

  return {
    profile,
    summary: {
      total: suites.length,
      overallScore,
      overallGrade,
      pfsPercent: Math.round((pfsCount / suites.length) * 100),
      aeadPercent: Math.round((aeadCount / suites.length) * 100),
      fipsReady: fipsCount === suites.length,
      fipsCount,
      tls13Count,
      weakCount: weakSuites.length
    },
    profileIssues,
    suites,
    recommendations: {
      tls13: recommendedTls13,
      tls12: recommendedTls12,
      nginx: nginxSnippet
    }
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CipherAudit — TLS & OpenSSL Cipher Suite Auditor</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #131a26;
    --panel-2: #1a2333;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --border: #263248;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --good: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  [data-theme="light"] {
    --bg: #f4f7fb;
    --panel: #ffffff;
    --panel-2: #edf2f8;
    --text: #0f172a;
    --muted: #475569;
    --border: #cbd5e1;
    --accent: #0284c7;
    --accent-2: #4f46e5;
    --good: #16a34a;
    --warn: #d97706;
    --bad: #dc2626;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }
  .wrap { width: 100%; max-width: 1040px; margin: 0 auto; padding: 16px; }
  header { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 0 20px; border-bottom: 1px solid var(--border); flex-wrap: wrap; }
  .brand h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }
  .brand p { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
  .theme-btn { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; cursor: pointer; font-size: 0.85rem; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-top: 16px; }
  .presets { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
  .chip { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 999px; padding: 6px 12px; font-size: 0.8rem; cursor: pointer; }
  .chip:hover { border-color: var(--accent); }
  label { display: block; font-size: 0.85rem; font-weight: 600; margin-bottom: 6px; color: var(--muted); }
  textarea { width: 100%; min-height: 92px; background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: var(--mono); font-size: 0.85rem; resize: vertical; }
  .controls { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; margin-top: 12px; }
  .field { flex: 1 1 200px; min-width: 0; }
  select { width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 9px 10px; font-size: 0.9rem; }
  .btn-primary { background: linear-gradient(135deg, var(--accent), var(--accent-2)); color: #fff; border: none; border-radius: 8px; padding: 10px 18px; font-weight: 600; font-size: 0.92rem; cursor: pointer; }
  .btn-primary:disabled { opacity: 0.6; cursor: wait; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-top: 16px; }
  .kpi { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
  .kpi .k { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .v { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
  .issues { margin-top: 12px; padding: 10px 12px; border-radius: 8px; background: rgba(245, 158, 11, 0.12); border: 1px solid var(--warn); font-size: 0.88rem; }
  .table-wrap { width: 100%; overflow-x: auto; margin-top: 14px; border: 1px solid var(--border); border-radius: 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; min-width: 620px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { background: var(--panel-2); color: var(--muted); font-weight: 600; }
  .mono { font-family: var(--mono); word-break: break-all; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 0.75rem; font-weight: 700; }
  .b-good { background: rgba(34, 197, 94, 0.16); color: var(--good); }
  .b-warn { background: rgba(245, 158, 11, 0.16); color: var(--warn); }
  .b-bad { background: rgba(239, 68, 68, 0.16); color: var(--bad); }
  pre { margin: 8px 0 0; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-family: var(--mono); font-size: 0.8rem; }
  .err { color: var(--bad); font-size: 0.9rem; margin-top: 10px; }
  .hidden { display: none; }
  footer { margin: 24px 0 12px; text-align: center; color: var(--muted); font-size: 0.8rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>CipherAudit</h1>
      <p>TLS &amp; OpenSSL Cipher Suite Hardening Inspector</p>
    </div>
    <button class="theme-btn" id="themeBtn" type="button">Toggle Theme</button>
  </header>

  <section class="card">
    <div class="presets">
      <button class="chip" type="button" data-preset="modern">Modern TLS 1.3 + 1.2</button>
      <button class="chip" type="button" data-preset="fips">FIPS 140-3 Strict</button>
      <button class="chip" type="button" data-preset="legacy">Legacy Insecure Mix</button>
    </div>
    <label for="ciphersInput">OpenSSL Cipher String or IANA Suite List (colon, comma, or newline separated)</label>
    <textarea id="ciphersInput" spellcheck="false">TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:RC4-MD5</textarea>
    <div class="controls">
      <div class="field">
        <label for="profileSelect">Compliance Profile</label>
        <select id="profileSelect">
          <option value="modern-tls13">Modern (TLS 1.3 + AEAD)</option>
          <option value="intermediate">Intermediate (Broad Compatibility)</option>
          <option value="fips-140-3">FIPS 140-3 Strict</option>
        </select>
      </div>
      <button class="btn-primary" id="auditBtn" type="button">Audit Cipher Suites</button>
    </div>
    <div id="errBox" class="err hidden"></div>
  </section>

  <section id="resultsCard" class="card hidden">
    <div class="kpis" id="kpiGrid"></div>
    <div id="issuesBox" class="issues hidden"></div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Cipher Suite</th>
            <th>Grade</th>
            <th>Key Exch / Auth</th>
            <th>Encryption / MAC</th>
            <th>Flags &amp; Findings</th>
          </tr>
        </thead>
        <tbody id="suiteRows"></tbody>
      </table>
    </div>
    <div style="margin-top:16px;">
      <label>Hardened Nginx Configuration Snippet</label>
      <pre id="nginxOut"></pre>
    </div>
  </section>

  <footer>CipherAudit Edge Utility &bull; Zero external dependencies &bull; <code>POST /api/audit</code></footer>
</div>
<script>
const PRESETS = {
  modern: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256',
  fips: 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256',
  legacy: 'ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256:AES128-SHA:DES-CBC3-SHA:RC4-MD5:ADH-AES128-SHA'
};

const themeBtn = document.getElementById('themeBtn');
themeBtn.addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme');
  document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
});

document.querySelectorAll('[data-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const key = btn.getAttribute('data-preset');
    document.getElementById('ciphersInput').value = PRESETS[key];
    if (key === 'fips') document.getElementById('profileSelect').value = 'fips-140-3';
    else if (key === 'modern') document.getElementById('profileSelect').value = 'modern-tls13';
    runAudit();
  });
});

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function gradeClass(g) {
  if (g === 'A+' || g === 'A') return 'b-good';
  if (g === 'B' || g === 'C') return 'b-warn';
  return 'b-bad';
}

async function runAudit() {
  const btn = document.getElementById('auditBtn');
  const errBox = document.getElementById('errBox');
  const resultsCard = document.getElementById('resultsCard');
  errBox.classList.add('hidden');
  btn.disabled = true;
  try {
    const res = await fetch('/api/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ciphers: document.getElementById('ciphersInput').value,
        profile: document.getElementById('profileSelect').value
      })
    });
    const data = await res.json();
    if (!res.ok || data.error) {
      errBox.textContent = data.error || 'Audit failed';
      errBox.classList.remove('hidden');
      resultsCard.classList.add('hidden');
      return;
    }
    const s = data.summary;
    document.getElementById('kpiGrid').innerHTML = [
      { k: 'Overall Grade', v: s.overallGrade + ' (' + s.overallScore + '/100)' },
      { k: 'PFS Coverage', v: s.pfsPercent + '%' },
      { k: 'AEAD Coverage', v: s.aeadPercent + '%' },
      { k: 'FIPS 140-3', v: s.fipsReady ? 'Ready' : s.fipsCount + '/' + s.total }
    ].map((x) => '<div class="kpi"><div class="k">' + esc(x.k) + '</div><div class="v">' + esc(x.v) + '</div></div>').join('');

    const issuesBox = document.getElementById('issuesBox');
    if (data.profileIssues.length > 0) {
      issuesBox.innerHTML = '<strong>Profile Findings:</strong> ' + data.profileIssues.map(esc).join(' &bull; ');
      issuesBox.classList.remove('hidden');
    } else {
      issuesBox.classList.add('hidden');
    }

    document.getElementById('suiteRows').innerHTML = data.suites.map((st) => {
      const flags = [];
      if (st.pfs) flags.push('<span class="badge b-good">PFS</span>');
      if (st.aead) flags.push('<span class="badge b-good">AEAD</span>');
      if (st.fips) flags.push('<span class="badge b-good">FIPS</span>');
      const warns = st.warnings.map((w) => '<div style="color:var(--bad);margin-top:4px;">&bull; ' + esc(w) + '</div>').join('');
      return '<tr>' +
        '<td class="mono">' + esc(st.name) + '</td>' +
        '<td><span class="badge ' + gradeClass(st.grade) + '">' + esc(st.grade) + ' (' + st.score + ')</span></td>' +
        '<td>' + esc(st.kex) + '<br><span style="color:var(--muted)">' + esc(st.auth) + '</span></td>' +
        '<td>' + esc(st.enc) + '<br><span style="color:var(--muted)">' + esc(st.mac) + '</span></td>' +
        '<td>' + flags.join(' ') + warns + '</td>' +
      '</tr>';
    }).join('');

    document.getElementById('nginxOut').textContent = data.recommendations.nginx;
    resultsCard.classList.remove('hidden');
  } catch (e) {
    errBox.textContent = 'Network error running audit.';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
  }
}

document.getElementById('auditBtn').addEventListener('click', runAudit);
runAudit();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/api/audit') {
      try {
        const body = await request.json();
        const result = auditCipherList(body.ciphers, body.profile || 'modern-tls13');
        if (result.error) return jsonResponse(result, 400);
        return jsonResponse(result, 200);
      } catch {
        return jsonResponse({ error: 'Invalid JSON payload.' }, 400);
      }
    }

    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      return new Response(HTML_PAGE, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'public, max-age=300',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};