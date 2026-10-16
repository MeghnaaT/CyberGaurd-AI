let moduleChart;
let latestModuleResults = [];

function joinLines(lines = []) {
  return lines.filter(Boolean).join('\n');
}

function bulletList(items = []) {
  if (!items.length) return '  • None';
  return items.map((item) => `  • ${item}`).join('\n');
}

function renderLegacyFileResult(data) {
  return joinLines([
    `📁 File: ${data.filename || '-'}`,
    `📦 Size: ${data.size_bytes ?? '-'} bytes`,
    `🧪 Detected Type: ${data.detected_type || '-'}`,
    `📊 Entropy: ${data.entropy_percentage || '-'}`,
    `ℹ️ Status: ${data.status || '-'}${data.message ? ` (${data.message})` : ''}`
  ]);
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderUrlResultCard(data, box) {
  const isSafe = (data.risk_score ?? 0) < 25;
  const isSuspicious = (data.risk_score ?? 0) >= 25 && (data.risk_score ?? 0) < 50;
  const verdictClass = isSafe ? 'badge-safe' : (isSuspicious ? 'badge-warning' : 'badge-danger');
  const verdictText = isSafe ? 'Likely Safe ✅' : (isSuspicious ? 'Suspicious ⚠️' : 'High Threat 🚩');
  const barColor = isSafe ? '#22c55e' : (isSuspicious ? '#f59e0b' : '#ef4444');
  const riskScore = Math.min(100, Math.max(0, data.risk_score ?? 0));

  const isHttp = Boolean(data.is_http || (data.scheme === 'http') || (data.url && data.url.startsWith('http://')));
  const protocolBadge = isHttp
    ? '<span class="status-pill badge-warning" style="font-size:11px;">⚠️ HTTP (Unencrypted)</span>'
    : '<span class="status-pill badge-safe" style="font-size:11px;">🔒 HTTPS (TLS Encrypted)</span>';

  const protocolAdvisory = isHttp
    ? `<div class="alert-box warning" style="margin: 10px 0 14px; font-size: 13px; line-height: 1.5;">
         <strong>⚠️ Insecure Protocol Warning:</strong> This link uses unencrypted <strong>HTTP</strong> (port 80). Login credentials, session tokens, and passwords transmitted over this connection travel in plain text, making them vulnerable to Man-in-the-Middle (MitM) eavesdropping, packet sniffing, and session tampering.
       </div>`
    : `<div class="alert-box success" style="margin: 10px 0 14px; font-size: 13px; line-height: 1.5;">
         <strong>🔒 Secure Transport:</strong> Communication is secured with SSL/TLS encryption. Traffic is protected against network eavesdropping.
       </div>`;

  const sslStatus = data.ssl?.valid
    ? `<span style="color:#22c55e; font-weight:600;">Valid (${data.ssl.days_left ?? 'N/A'} days left)</span>`
    : `<span style="color:#ef4444; font-weight:600;">${escapeHtml(data.ssl?.error || 'No SSL Certificate')}</span>`;

  const findingsList = (data.findings && data.findings.length > 0)
    ? data.findings.map(f => `<div class="reason-chip">⚠️ ${escapeHtml(f)}</div>`).join('')
    : '<div class="reason-chip clean">✅ No suspicious indicators or brand typosquatting detected.</div>';

  box.innerHTML = `
    <div class="result-card-inner">
      <div class="result-header-row">
        <div>
          <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8;">Analyzed URL Target</div>
          <div style="font-size: 16px; font-weight: 700; color: #f1f5f9; word-break: break-all;">${escapeHtml(data.url || data.hostname)}</div>
        </div>
        <span class="status-pill ${verdictClass}">${verdictText}</span>
      </div>

      <div class="risk-meter-wrapper" style="margin: 12px 0;">
        <div class="meter-label-row">
          <span class="meter-label">Threat Risk Score</span>
          <span class="meter-value" style="font-weight:700;">${riskScore} / 100</span>
        </div>
        <div class="meter-bar-track">
          <div class="meter-bar-fill" style="width: ${Math.max(8, riskScore)}%; background: ${barColor};"></div>
        </div>
      </div>

      ${protocolAdvisory}

      <div class="mini-grid">
        <div class="mini-card">
          <span class="mini-card-label">Hostname</span>
          <span class="mini-card-value">${escapeHtml(data.hostname || '-')}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">Transport Protocol</span>
          <span class="mini-card-value">${protocolBadge}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">Network Port</span>
          <span class="mini-card-value">${data.port || (isHttp ? '80' : '443')}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">SSL Handshake</span>
          <span class="mini-card-value">${sslStatus}</span>
        </div>
      </div>

      <div class="rules-card" style="margin-top: 14px;">
        <div class="rules-title">🔍 Identified Threat Signals:</div>
        ${findingsList}
      </div>

      ${data.whois_excerpt ? `
        <div style="margin-top: 14px; border-top: 1px solid rgba(148,163,184,0.15); padding-top: 10px;">
          <details style="cursor: pointer;">
            <summary style="font-size: 12px; color: #38bdf8; font-weight: 600; outline: none;">
              📋 View Domain Registry & WHOIS Intelligence (${escapeHtml(data.whois_server || 'Registry')})
            </summary>
            <pre style="margin-top: 8px; font-size: 11px; max-height: 180px; overflow-y: auto; background: rgba(0,0,0,0.35); padding: 10px; border-radius: 6px; color: #94a3b8; white-space: pre-wrap; font-family: monospace;">${escapeHtml(data.whois_excerpt)}</pre>
          </details>
        </div>
      ` : ''}
    </div>
  `;
}

function renderFileModuleResult(data) {
  if (data.error) return `❌ ${data.error}`;
  return joinLines([
    `📁 File: ${data.filename || '-'}`,
    `📦 Size: ${data.size_bytes ?? '-'} bytes`,
    `🧪 Signature: ${data.signature || '-'}`,
    `🧬 MD5: ${data.md5 || '-'}`,
    `🔒 SHA256: ${data.sha256 || '-'}`,
    `📊 Entropy: ${data.entropy ?? '-'}`,
    `📈 Threat Score: ${data.threat_score ?? 0}/100`,
    `🛡 Verdict: ${data.threat_verdict || '-'}`,
    '',
    '⚠️ Triggered Rules:',
    bulletList(data.rules_triggered || [])
  ]);
}

function renderIpResult(data) {
  if (data.error) return `❌ ${data.error}`;
  const osint = data.osint || {};
  const dnsRecords = data.dns_records || {};
  const resolvedRecords = dnsRecords['A/AAAA'] || [];

  return joinLines([
    `🌍 Indicator: ${data.indicator || '-'}`,
    `🧭 Resolved IP: ${data.resolved_ip || 'Not resolved'}`,
    `📈 Risk Score: ${data.risk_score ?? 0}/100`,
    '',
    '🧾 DNS Records:',
    resolvedRecords.length ? bulletList(resolvedRecords) : (dnsRecords.error ? `  • Error: ${dnsRecords.error}` : '  • None'),
    '',
    '🛰 OSINT:',
    `  • Status: ${osint.status || 'N/A'}`,
    `  • Country: ${osint.country || 'N/A'}`,
    `  • Region: ${osint.regionName || 'N/A'}`,
    `  • City: ${osint.city || 'N/A'}`,
    `  • ISP: ${osint.isp || 'N/A'}`,
    `  • Org: ${osint.org || 'N/A'}`,
    `  • ASN: ${osint.as || 'N/A'}`,
    osint.error ? `  • Error: ${osint.error}` : ''
  ]);
}

function renderEmailResult(data) {
  if (data.error) return `❌ ${data.error}`;
  return joinLines([
    `📨 From: ${data.from || '-'}`,
    `↩️ Reply-To: ${data.reply_to || '-'}`,
    `📬 Received Hops: ${data.received_hops ?? 0}`,
    `🛡 Verdict: ${data.verdict || '-'}`,
    `📈 Risk Score: ${data.risk_score ?? 0}/100`,
    '',
    `SPF: ${String(data.spf || '-').toUpperCase()}`,
    `DKIM: ${String(data.dkim || '-').toUpperCase()}`,
    `DMARC: ${String(data.dmarc || '-').toUpperCase()}`,
    '',
    '🔍 Findings:',
    bulletList(data.findings || [])
  ]);
}

async function analyzeUrl() {
  const value = document.getElementById('urlInput')?.value.trim();
  const box = document.getElementById('urlResult');
  if (!box) return;
  if (!value) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please enter a URL or domain to analyze.</div>';
    return;
  }
  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Inspecting protocol security, SSL certificates, typosquatting heuristics, and WHOIS records...</div>';

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 7000);

    const res = await fetch('/api/url-analyzer', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url: value}),
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    const data = await res.json();
    if (data.error) {
      box.innerHTML = `<div class="alert-box danger">❌ ${escapeHtml(data.error)}</div>`;
      return;
    }

    renderUrlResultCard(data, box);
    latestModuleResults.push({module: 'URL Analyzer', score: data.risk_score || 0, summary: data.verdict});
    loadDashboard();
  } catch (err) {
    console.error('URL analysis error:', err);
    box.innerHTML = `<div class="alert-box danger">❌ ${err.name === 'AbortError' ? 'Analysis timed out (target host unreachable or query blocked).' : escapeHtml(err.message)}</div>`;
  }
}

let currentSimIndex = 0;
let currentSimScenario = null;

// Modern File Threat Scanner
async function scanFile() {
  const fileInput = document.getElementById('fileInput');
  const box = document.getElementById('fileResult');
  if (!fileInput || !box) return;
  if (!fileInput.files.length) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please choose a file to scan.</div>';
    return;
  }

  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Analyzing magic bytes and Shannon entropy...</div>';

  const formData = new FormData();
  formData.append('file', fileInput.files[0]);

  try {
    const res = await fetch('/scan-file', {method: 'POST', body: formData});
    const data = await res.json();
    if (data.error) {
      box.innerHTML = `<div class="alert-box danger">❌ ${data.error}</div>`;
      return;
    }

    const isClean = (data.threat_score ?? 0) < 25;
    const isSuspicious = (data.threat_score ?? 0) >= 25 && (data.threat_score ?? 0) < 60;
    const verdictClass = isClean ? 'badge-safe' : (isSuspicious ? 'badge-warning' : 'badge-danger');
    const verdictText = isClean ? 'Clean Document ✅' : (isSuspicious ? 'Suspicious ⚠️' : 'Malicious Binary 🚩');

    box.innerHTML = `
      <div class="result-card-inner">
        <div class="result-header-row">
          <div class="file-name-title">📄 <strong>${data.filename || 'File'}</strong></div>
          <span class="status-pill ${verdictClass}">${verdictText}</span>
        </div>
        <div class="mini-grid">
          <div class="mini-card">
            <span class="mini-label">DETECTED FORMAT</span>
            <span class="mini-val">${data.detected_type || 'Unknown'}</span>
          </div>
          <div class="mini-card">
            <span class="mini-label">FILE SIZE</span>
            <span class="mini-val">${data.size_bytes ? (data.size_bytes > 1024 ? `${(data.size_bytes/1024).toFixed(1)} KB` : `${data.size_bytes} B`) : '-'}</span>
          </div>
          <div class="mini-card">
            <span class="mini-label">ENTROPY RANDOMNESS</span>
            <span class="mini-val">${data.entropy ?? '-'} / 8.0</span>
          </div>
          <div class="mini-card">
            <span class="mini-label">THREAT SCORE</span>
            <span class="mini-val ${isClean ? 'text-safe' : (isSuspicious ? 'text-warning' : 'text-danger')}">${data.threat_score ?? 0}/100</span>
          </div>
        </div>
        <div class="entropy-explainer-card">
          ℹ️ <strong>Entropy Analysis:</strong> ${data.entropy_desc || 'Shannon entropy measures data randomness.'}
        </div>
        <div class="rules-card">
          <div class="rules-title">🛡️ Security Heuristic Audit:</div>
          ${(data.rules_triggered || []).length 
            ? data.rules_triggered.map(r => `<div class="rule-item">• ${r}</div>`).join('') 
            : '<div class="rule-item text-safe">• Clean signature. No threat triggers.</div>'}
        </div>
        ${data.sha256 ? `<div class="hash-tag"><code>SHA-256: ${data.sha256}</code></div>` : ''}
      </div>
    `;

    latestModuleResults.push({
      module: 'File Threat Scanner',
      score: data.threat_score || 0,
      summary: data.threat_verdict || (isClean ? 'Clean' : 'Threat Detected')
    });
    loadDashboard();
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Scan failed: ${err.message}</div>`;
  }
}

// File scanner used in dedicated module page
async function scanFileModule() {
  const fileInput = document.getElementById('moduleFileInput');
  const box = document.getElementById('moduleFileResult');
  if (!fileInput || !box) return;
  if (!fileInput.files.length) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please choose a file to scan.</div>';
    return;
  }
  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Analyzing file header magic bytes and Shannon entropy...</div>';

  const formData = new FormData();
  formData.append('file', fileInput.files[0]);

  try {
    const res = await fetch('/api/file-scanner', {method: 'POST', body: formData});
    const data = await res.json();
    if (data.error) {
      box.innerHTML = `<div class="alert-box danger">❌ ${escapeHtml(data.error)}</div>`;
      return;
    }

    const isClean = (data.threat_score ?? 0) < 25;
    const isSuspicious = (data.threat_score ?? 0) >= 25 && (data.threat_score ?? 0) < 60;
    const verdictClass = isClean ? 'badge-safe' : (isSuspicious ? 'badge-warning' : 'badge-danger');
    const verdictText = isClean ? 'Clean Document ✅' : (isSuspicious ? 'Suspicious ⚠️' : 'Malicious Binary 🚩');

    box.innerHTML = `
      <div class="result-card-inner">
        <div class="result-header-row">
          <div class="file-name-title">📄 <strong>${escapeHtml(data.filename || 'File')}</strong></div>
          <span class="status-pill ${verdictClass}">${verdictText}</span>
        </div>
        <div class="mini-grid">
          <div class="mini-card">
            <span class="mini-card-label">DETECTED FORMAT</span>
            <span class="mini-card-value">${escapeHtml(data.signature || 'Unknown')}</span>
          </div>
          <div class="mini-card">
            <span class="mini-card-label">FILE SIZE</span>
            <span class="mini-card-value">${data.size_bytes ? (data.size_bytes > 1024 ? `${(data.size_bytes/1024).toFixed(1)} KB` : `${data.size_bytes} B`) : '-'}</span>
          </div>
          <div class="mini-card">
            <span class="mini-card-label">ENTROPY RANDOMNESS</span>
            <span class="mini-card-value">${data.entropy ?? '-'} / 8.0</span>
          </div>
          <div class="mini-card">
            <span class="mini-card-label">THREAT SCORE</span>
            <span class="mini-card-value">${data.threat_score ?? 0} / 100</span>
          </div>
        </div>
        <div class="alert-box ${isClean ? 'success' : 'warning'}" style="margin: 12px 0; font-size: 13px;">
          ℹ️ <strong>Entropy Analysis:</strong> ${escapeHtml(data.entropy_desc || 'Shannon entropy measures data randomness.')}
        </div>
        <div class="rules-card">
          <div class="rules-title">🛡️ Security Heuristic Audit:</div>
          ${(data.rules_triggered || []).length 
            ? data.rules_triggered.map(r => `<div class="reason-chip">⚠️ ${escapeHtml(r)}</div>`).join('') 
            : '<div class="reason-chip clean">✅ Clean signature. No threat triggers.</div>'}
        </div>
        ${data.sha256 ? `<div style="margin-top: 10px; font-size: 11px; color: #94a3b8; word-break: break-all;"><code>SHA-256: ${escapeHtml(data.sha256)}</code></div>` : ''}
      </div>
    `;

    latestModuleResults.push({
      module: 'File Threat Scanner',
      score: data.threat_score || 0,
      summary: data.threat_verdict || (isClean ? 'Clean' : 'Threat Detected')
    });
    loadDashboard();
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Scan failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function analyzePhishing() {
  const text = document.getElementById('phishText')?.value.trim();
  const box = document.getElementById('phishResult');
  if (!box) return;
  if (!text) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please enter a URL or message to analyze.</div>';
    return;
  }

  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Analyzing domain homoglyphs and heuristics...</div>';

  try {
    const res = await fetch('/analyze-phishing', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({text})
    });
    const data = await res.json();
    if (data.error) {
      box.innerHTML = `<div class="alert-box danger">❌ ${data.error}</div>`;
      return;
    }

    const score = data.risk_score ?? 0;
    const isClean = score < 25;
    const isSuspicious = score >= 25 && score < 50;
    const verdictClass = isClean ? 'badge-safe' : (isSuspicious ? 'badge-warning' : 'badge-danger');
    const barColor = isClean ? '#22c55e' : (isSuspicious ? '#f59e0b' : '#ef4444');

    box.innerHTML = `
      <div class="result-card-inner">
        <div class="result-header-row">
          <span class="status-pill ${verdictClass}">${data.verdict || 'Analysis Complete'}</span>
          <span class="score-pill">Risk Score: <strong>${score}/100</strong></span>
        </div>
        <div class="meter-bar-track">
          <div class="meter-bar-fill" style="width: ${Math.max(8, score)}%; background: ${barColor};"></div>
        </div>
        <div class="rules-card">
          <div class="rules-title">🔍 Identified Threat Signals:</div>
          ${(data.reasons && data.reasons.length) 
            ? data.reasons.map(r => `<div class="reason-chip">🚩 ${r}</div>`).join('') 
            : '<div class="reason-chip clean">✅ No suspicious indicators or brand typosquatting detected.</div>'}
        </div>
      </div>
    `;

    latestModuleResults.push({module: 'Phishing Detector', score: score, summary: data.verdict});
    loadDashboard();
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Analysis failed: ${err.message}</div>`;
  }
}

async function checkPassword() {
  const pwd = document.getElementById('passwordInput')?.value || '';
  const box = document.getElementById('passwordResult');
  if (!box) return;
  if (!pwd.trim()) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please enter a password to evaluate.</div>';
    return;
  }

  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Evaluating password entropy and complexity...</div>';

  try {
    const res = await fetch('/check-password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: pwd})
    });
    const data = await res.json();
    const score = data.score ?? 0;
    const isStrong = score >= 80;
    const isModerate = score >= 50 && score < 80;
    const badgeClass = isStrong ? 'badge-safe' : (isModerate ? 'badge-warning' : 'badge-danger');
    const barColor = isStrong ? '#22c55e' : (isModerate ? '#f59e0b' : '#ef4444');

    box.innerHTML = `
      <div class="result-card-inner">
        <div class="result-header-row">
          <span class="status-pill ${badgeClass}">Strength: ${data.strength || 'Evaluated'}</span>
          <span class="score-pill">Complexity Score: <strong>${score}/100</strong></span>
        </div>
        <div class="meter-bar-track">
          <div class="meter-bar-fill" style="width: ${Math.max(8, score)}%; background: ${barColor};"></div>
        </div>
        <div class="pwd-feedback-box">
          ${(data.feedback && data.feedback.length) 
            ? data.feedback.map(f => `<div class="pwd-tip">⚠️ ${f}</div>`).join('') 
            : '<div class="pwd-tip clean">🛡️ Strong password! Meets length, case variety, numbers, and special symbol requirements.</div>'}
        </div>
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Evaluation failed: ${err.message}</div>`;
  }
}

async function startSimulation(idx = 0) {
  const box = document.getElementById('simulationResult');
  if (!box) return;
  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Loading interactive phishing scenario...</div>';

  try {
    const res = await fetch(`/start-simulation?index=${idx}`);
    const data = await res.json();
    currentSimScenario = data.scenario;
    currentSimIndex = idx;

    const s = currentSimScenario;
    box.innerHTML = `
      <div class="sim-card-inner">
        <div class="sim-banner">
          <span>🎯 Scenario ${s.id} of ${data.total_scenarios}: <strong>${s.title}</strong></span>
          <span class="category-pill">${s.category}</span>
        </div>
        <div class="sim-email-client">
          <div class="sim-email-header">
            <div class="sim-meta-line"><strong>From:</strong> ${s.sender_name} &lt;<span class="sim-sender-email">${s.sender_email}</span>&gt;</div>
            <div class="sim-meta-line"><strong>Subject:</strong> ${s.subject}</div>
            <div class="sim-meta-line"><strong>Date:</strong> ${s.date}</div>
          </div>
          <div class="sim-body-content">${s.body.replace(/\n/g, '<br>')}</div>
          <div class="sim-link-box">
            <span class="sim-link-label">Embedded Link:</span>
            <span class="sim-fake-link">${s.link_text}</span>
            <div class="sim-dest-preview">Destination: <code>${s.target_url}</code></div>
          </div>
        </div>
        <div class="sim-actions-row">
          <button onclick="handleSimAction('report')" class="btn-sim-report">🚩 Report as Phishing (Recommended)</button>
          <button onclick="handleSimAction('click')" class="btn-sim-trap">🔗 Click Link (Test Trap)</button>
          <button onclick="loadNextScenario()" class="btn-sim-next">🔄 Next Scenario</button>
        </div>
        <div id="simFeedbackBox" class="sim-feedback-box" style="display:none;"></div>
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Simulation failed to load: ${err.message}</div>`;
  }
}

async function loadNextScenario() {
  const total = 4;
  currentSimIndex = (currentSimIndex + 1) % total;
  startSimulation(currentSimIndex);
}

async function handleSimAction(action) {
  const fbBox = document.getElementById('simFeedbackBox');
  if (!fbBox || !currentSimScenario) return;

  fbBox.style.display = 'block';
  fbBox.innerHTML = '<div class="loading-state"><span class="spinner"></span> Evaluating your action...</div>';

  try {
    const res = await fetch('/api/simulation-action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action: action, scenario_id: currentSimScenario.id})
    });
    const data = await res.json();
    const isReport = data.outcome === 'reported';

    fbBox.className = `sim-feedback-box ${isReport ? 'reported' : 'trapped'}`;
    fbBox.innerHTML = `
      <div class="feedback-header">
        <h4>${data.title}</h4>
      </div>
      <p class="feedback-msg">${data.message}</p>
      <div class="red-flags-section">
        <strong>Red Flags in this Scenario:</strong>
        ${(data.red_flags || []).map(rf => `<div class="rf-item">• ${rf}</div>`).join('')}
      </div>
      <div class="security-advice-note">💡 <em>Takeaway:</em> ${data.security_advice}</div>
    `;
  } catch (err) {
    fbBox.innerHTML = `<div class="alert-box danger">❌ Feedback failed: ${err.message}</div>`;
  }
}

async function viewAttacks() {
  const box = document.getElementById('attackResult');
  if (!box) return;
  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Ingesting real-time network sensor telemetry...</div>';

  try {
    const res = await fetch('/view-attacks');
    const data = await res.json();
    const attacks = data.attacks || [];

    box.innerHTML = `
      <div class="attack-view-container">
        <div class="sensor-status-bar">
          <div class="sensor-badge">
            <span class="live-dot"></span>
            <strong>Active Telemetry:</strong> ${data.sensor || 'Simulated SOC Honeypot & IDS Sensor'}
          </div>
          <button onclick="viewAttacks()" class="btn-refresh-stream">🔄 Refresh Telemetry Stream</button>
        </div>
        <div class="attack-table-responsive">
          <table class="modern-threat-table">
            <thead>
              <tr>
                <th>TIMESTAMP</th>
                <th>THREAT CLASSIFICATION</th>
                <th>ORIGIN IP & REGION</th>
                <th>TARGET SERVICE</th>
                <th>FIREWALL ACTION</th>
                <th>DEFENSE ANALYSIS</th>
              </tr>
            </thead>
            <tbody>
              ${attacks.map(a => {
                const sevClass = a.severity === 'CRITICAL' ? 'sev-crit' : (a.severity === 'HIGH' ? 'sev-high' : 'sev-med');
                return `
                  <tr>
                    <td><code>${a.time}</code></td>
                    <td>
                      <span class="threat-name">${a.type}</span>
                      <span class="sev-tag ${sevClass}">${a.severity}</span>
                    </td>
                    <td><code>${a.src}</code> <span class="country-tag">(${a.country})</span></td>
                    <td><span class="target-val">${a.target}</span></td>
                    <td><span class="action-tag">${a.action}</span></td>
                    <td class="details-text">${a.details}</td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
        <div class="sensor-explainer">
          ℹ️ <strong>Educational Purpose:</strong> Demonstrates real-time detection signatures (DDoS, brute force, SQL injection, port scanning) and explains how enterprise IDS/IPS and WAF rules inspect and mitigate each threat vector.
        </div>
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Failed to fetch telemetry: ${err.message}</div>`;
  }
}

function renderIpResultCard(data, box) {
  if (data.error) {
    box.innerHTML = `<div class="alert-box danger">❌ ${escapeHtml(data.error)}</div>`;
    return;
  }
  const osint = data.osint || {};
  const dnsRecords = data.dns_records || {};
  const resolvedRecords = dnsRecords['A/AAAA'] || dnsRecords['PTR'] || [];
  const score = Math.min(100, Math.max(0, data.risk_score ?? 0));
  const isClean = score < 25;
  const isSuspicious = score >= 25 && score < 50;
  const verdictClass = isClean ? 'badge-safe' : (isSuspicious ? 'badge-warning' : 'badge-danger');
  const verdictText = isClean ? 'Clean / Low Risk ✅' : (isSuspicious ? 'Suspicious ⚠️' : 'High Threat 🚩');
  const barColor = isClean ? '#22c55e' : (isSuspicious ? '#f59e0b' : '#ef4444');

  const findingsList = (data.findings && data.findings.length > 0)
    ? data.findings.map(f => `<div class="reason-chip">⚠️ ${escapeHtml(f)}</div>`).join('')
    : '<div class="reason-chip clean">✅ Target is clean and routed normally on public DNS.</div>';

  const dnsStatusHtml = resolvedRecords.length
    ? resolvedRecords.map(r => `<div class="reason-chip">🌐 ${escapeHtml(r)}</div>`).join('')
    : (dnsRecords.error
        ? `<div class="alert-box warning" style="margin: 6px 0; font-size: 13px;">⚠️ ${escapeHtml(dnsRecords.error)}</div>`
        : '<div class="reason-chip clean">No special DNS records reported.</div>');

  box.innerHTML = `
    <div class="result-card-inner">
      <div class="result-header-row">
        <div>
          <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8;">Investigated Target</div>
          <div style="font-size: 16px; font-weight: 700; color: #f1f5f9; word-break: break-all;">
            ${escapeHtml(data.target || data.indicator || '-')}
            ${data.target && data.indicator && data.target !== data.indicator ? `<span style="font-size:12px; font-weight:normal; color:#94a3b8;"> (from ${escapeHtml(data.indicator)})</span>` : ''}
          </div>
        </div>
        <span class="status-pill ${verdictClass}">${verdictText}</span>
      </div>

      <div class="risk-meter-wrapper" style="margin: 12px 0;">
        <div class="meter-label-row">
          <span class="meter-label">Threat Risk Score</span>
          <span class="meter-value" style="font-weight:700;">${score} / 100</span>
        </div>
        <div class="meter-bar-track">
          <div class="meter-bar-fill" style="width: ${Math.max(8, score)}%; background: ${barColor};"></div>
        </div>
      </div>

      ${score >= 50 
        ? `<div class="alert-box danger" style="margin: 10px 0; font-size: 13px;">
             🚨 <strong>Active Threat Intelligence Flag:</strong> This host is actively listed across global abuse databases (AbuseIPDB, Spamhaus, IPsum) for unauthorized network intrusion, brute-forcing, or botnet activity.
           </div>`
        : (isSuspicious 
            ? `<div class="alert-box warning" style="margin: 10px 0; font-size: 13px;">
                 ⚠️ <strong>Elevated Risk Warning:</strong> Anomalous behavior or suspicious infrastructure signals detected for this host.
               </div>`
            : `<div class="alert-box success" style="margin: 10px 0; font-size: 13px;">
                 🛡️ <strong>Threat Feeds Clear:</strong> Audited against 125,000+ known abusive hosts and multi-DNSBL reputation feeds with 0 active flags.
               </div>`
          )
      }

      <div class="mini-grid" style="margin: 12px 0;">
        <div class="mini-card">
          <span class="mini-card-label">Resolved IP</span>
          <span class="mini-card-value">${escapeHtml(data.resolved_ip || 'Unresolved / Dead')}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">Geolocation</span>
          <span class="mini-card-value">${escapeHtml(osint.city || osint.regionName ? `${osint.city || ''}, ${osint.country || ''}` : (osint.country || 'N/A'))}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">ISP / Network</span>
          <span class="mini-card-value">${escapeHtml(osint.isp || osint.org || 'N/A')}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">Autonomous System</span>
          <span class="mini-card-value">${escapeHtml(osint.as || 'N/A')}</span>
        </div>
      </div>

      <div class="rules-card" style="margin-top: 10px;">
        <div class="rules-title">🔍 Identified Threat Signals:</div>
        ${findingsList}
      </div>

      <div class="rules-card" style="margin-top: 10px;">
        <div class="rules-title">🧾 DNS Records & Infrastructure:</div>
        ${dnsStatusHtml}
      </div>
    </div>
  `;
}

async function lookupIP() {
  const indicator = document.getElementById('ipInput')?.value.trim();
  const box = document.getElementById('ipResult');
  if (!box) return;
  if (!indicator) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please enter an IP address or domain.</div>';
    return;
  }
  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Performing DNS query and OSINT threat reputation lookup...</div>';

  try {
    const res = await fetch('/api/ip-lookup', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({indicator})
    });
    const data = await res.json();
    renderIpResultCard(data, box);
    if (!data.error) latestModuleResults.push({module: 'IP Lookup', score: data.risk_score || 0, summary: 'Lookup complete'});
    loadDashboard();
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Lookup failed: ${escapeHtml(err.message)}</div>`;
  }
}

function renderEmailResultCard(data, box) {
  if (data.error) {
    box.innerHTML = `<div class="alert-box danger">❌ ${escapeHtml(data.error)}</div>`;
    return;
  }
  const score = data.risk_score ?? 0;
  const isClean = score < 25;
  const isSuspicious = score >= 25 && score < 50;
  const verdictClass = isClean ? 'badge-safe' : (isSuspicious ? 'badge-warning' : 'badge-danger');
  const verdictText = data.verdict || (isClean ? 'Likely Legitimate ✅' : 'Spoofed / Suspicious 🚩');

  const spfPassed = String(data.spf || '').toLowerCase().includes('pass');
  const dkimPassed = String(data.dkim || '').toLowerCase().includes('pass');
  const dmarcPassed = String(data.dmarc || '').toLowerCase().includes('pass');

  box.innerHTML = `
    <div class="result-card-inner">
      <div class="result-header-row">
        <div>
          <div style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8;">Email Header Authentication</div>
          <div style="font-size: 16px; font-weight: 700; color: #f1f5f9;">${escapeHtml(data.from || 'Unknown Sender')}</div>
        </div>
        <span class="status-pill ${verdictClass}">${escapeHtml(verdictText)}</span>
      </div>

      <div class="mini-grid" style="margin: 12px 0;">
        <div class="mini-card">
          <span class="mini-card-label">SPF Check</span>
          <span class="mini-card-value ${spfPassed ? 'badge-safe' : 'badge-warning'}" style="padding: 2px 8px; border-radius: 4px; display: inline-block;">${escapeHtml(String(data.spf || 'NONE').toUpperCase())}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">DKIM Signature</span>
          <span class="mini-card-value ${dkimPassed ? 'badge-safe' : 'badge-warning'}" style="padding: 2px 8px; border-radius: 4px; display: inline-block;">${escapeHtml(String(data.dkim || 'NONE').toUpperCase())}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">DMARC Policy</span>
          <span class="mini-card-value ${dmarcPassed ? 'badge-safe' : 'badge-warning'}" style="padding: 2px 8px; border-radius: 4px; display: inline-block;">${escapeHtml(String(data.dmarc || 'NONE').toUpperCase())}</span>
        </div>
        <div class="mini-card">
          <span class="mini-card-label">Relay Hops</span>
          <span class="mini-card-value">${data.received_hops ?? 0} Hops</span>
        </div>
      </div>

      <div class="rules-card" style="margin-top: 10px;">
        <div class="rules-title">🔍 Header Security Findings:</div>
        ${(data.findings && data.findings.length)
          ? data.findings.map(f => `<div class="reason-chip">⚠️ ${escapeHtml(f)}</div>`).join('')
          : '<div class="reason-chip clean">✅ All SPF/DKIM authentication checks passed cleanly.</div>'}
      </div>
    </div>
  `;
}

async function analyzeEmail() {
  const headers = document.getElementById('emailHeaders')?.value.trim();
  const box = document.getElementById('emailResult');
  if (!box) return;
  if (!headers) {
    box.style.display = 'block';
    box.innerHTML = '<div class="alert-box warning">⚠️ Please paste email headers to analyze.</div>';
    return;
  }
  box.style.display = 'block';
  box.innerHTML = '<div class="loading-state"><span class="spinner"></span> Parsing email headers, verifying DKIM/SPF signatures and relay hops...</div>';

  try {
    const res = await fetch('/api/email-analyzer', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({headers})
    });
    const data = await res.json();
    renderEmailResultCard(data, box);
    if (!data.error) latestModuleResults.push({module: 'Email Analyzer', score: data.risk_score || 0, summary: data.verdict});
    loadDashboard();
  } catch (err) {
    box.innerHTML = `<div class="alert-box danger">❌ Header analysis failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function loadDashboard() {
  const total = document.getElementById('totalScans');
  const finalThreat = document.getElementById('finalThreat');
  const recent = document.getElementById('recentScans');
  const chartEl = document.getElementById('moduleChart');

  if (!total && !finalThreat && !recent && !chartEl) return;

  try {
    const dash = await fetch('/api/dashboard-summary');
    const data = await dash.json();

    if (total) total.textContent = data.total_scans ?? 0;
    if (finalThreat) finalThreat.textContent = `${data.final_threat_score ?? 0}/100`;
    if (recent) {
      if (!data.recent_scans || data.recent_scans.length === 0) {
        recent.textContent = 'No telemetry yet. Analyze an indicator below to populate the feed.';
      } else {
        recent.textContent = data.recent_scans
          .map((s) => `[${s.timestamp ? s.timestamp.slice(11, 19) : '--:--:--'}] ${String(s.module).toUpperCase()}: ${s.target} (Score: ${s.score}/100)`)
          .join('\n');
      }
    }

    if (chartEl && window.Chart) {
      const labels = Object.keys(data.module_counts || {});
      const values = Object.values(data.module_counts || {});
      if (moduleChart) moduleChart.destroy();
      moduleChart = new Chart(chartEl, {
        type: 'bar',
        data: {
          labels: labels.length ? labels : ['No Scans'],
          datasets: [{
            label: 'Scans by Engine',
            data: values.length ? values : [0],
            backgroundColor: '#38bdf8',
            borderRadius: 6
          }]
        },
        options: {
          responsive: true,
          plugins: {
            legend: { display: false }
          },
          scales: {
            y: { beginAtZero: true, ticks: { precision: 0 } }
          }
        }
      });
    }
  } catch (err) {
    console.error('Failed to load dashboard summary:', err);
  }
}

async function exportThreatReport() {
  const res = await fetch('/api/report', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({modules: latestModuleResults})
  });
  const report = await res.json();

  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  let y = 10;
  doc.setFontSize(16);
  doc.text('Cyber Security Threat Report', 10, y);
  y += 10;
  doc.setFontSize(11);
  doc.text(`Generated: ${report.generated_at}`, 10, y); y += 8;
  doc.text(`Final Threat Score: ${report.final_threat_score}/100`, 10, y); y += 8;
  doc.text('Modules:', 10, y); y += 8;
  (report.modules || []).forEach((m) => {
    doc.text(`- ${m.module}: ${m.score} (${m.summary})`, 12, y);
    y += 7;
  });
  y += 5;
  doc.text('Recommendations:', 10, y); y += 8;
  (report.recommendations || []).forEach((r) => {
    doc.text(`- ${r}`, 12, y, {maxWidth: 180});
    y += 10;
  });
  doc.save('threat_report.pdf');
}

if (window.activePage === 'dashboard') {
  loadDashboard();
}


function initThemeToggle() {
  const themeToggle = document.getElementById('themeToggle');
  if (!themeToggle) return;

  const savedTheme = localStorage.getItem('theme');
  if (savedTheme === 'light') {
    document.body.classList.add('light-mode');
    themeToggle.innerText = '🌙';
  }

  themeToggle.addEventListener('click', () => {
    document.body.classList.toggle('light-mode');
    const isLight = document.body.classList.contains('light-mode');
    themeToggle.innerText = isLight ? '🌙' : '☀️';
    localStorage.setItem('theme', isLight ? 'light' : 'dark');
  });
}

function toggleChat() {
  const chat = document.getElementById('chat-widget');
  if (!chat) return;
  const isOpen = chat.classList.contains('open');
  if (isOpen) {
    chat.classList.remove('open');
  } else {
    chat.classList.add('open');
    setTimeout(() => {
      const input = document.getElementById('chat-text');
      if (input) input.focus();
    }, 60);
  }
}

function appendChatMessage(role, text) {
  const msgBox = document.getElementById('chat-messages');
  if (!msgBox) return;

  const bubble = document.createElement('div');
  bubble.className = `chat-msg ${role}`;
  bubble.textContent = text;
  msgBox.appendChild(bubble);
  msgBox.scrollTop = msgBox.scrollHeight;
}

async function sendChat() {
  const input = document.getElementById('chat-text');
  const msgBox = document.getElementById('chat-messages');
  if (!input || !msgBox) return;

  const text = input.value.trim();
  if (!text) return;

  appendChatMessage('user', text);
  input.value = '';

  try {
    const res = await fetch('/ask-ai', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({question: text})
    });
    const data = await res.json();
    if (!res.ok) {
      appendChatMessage('ai', data.answer || "I'm in offline mode right now.");
      return;
    }
    appendChatMessage('ai', data.answer || "I'm in offline mode right now.");
  } catch (err) {
    console.error(err);
    appendChatMessage('ai', "I'm in offline mode right now. Try questions like: What is phishing? How to stay safe from malware?");
  }
}

document.addEventListener('DOMContentLoaded', () => {
  initThemeToggle();

  const input = document.getElementById('chat-text');
  if (input) {
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        sendChat();
      }
    });
  }
});