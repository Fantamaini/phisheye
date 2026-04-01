const SCAN_STEPS = [
  'Initializing scan engine...',
  'Resolving domain...',
  'Checking HTTPS encryption...',
  'Analyzing URL structure...',
  'Scanning for suspicious keywords...',
  'Checking domain reputation...',
  'Inspecting SSL certificate...',
  'Detecting phishing patterns...',
  'Compiling results...'
];

// ── URL Scan ──
async function scanUrl() {
  const urlInput = document.getElementById('url-input');
  const url = urlInput.value.trim();
  if (!url) return showToast('Please enter a URL to scan.', 'warning');

  // Show animation, hide results
  document.getElementById('scan-result').style.display = 'none';
  const animEl = document.getElementById('scan-animation');
  animEl.classList.add('active');

  // Animate scan lines
  const linesEl = document.getElementById('scan-lines');
  linesEl.innerHTML = '';

  for (let i = 0; i < SCAN_STEPS.length; i++) {
    await new Promise(r => setTimeout(r, 300));
    const li = document.createElement('li');
    li.className = 'scan-line';
    li.style.animationDelay = '0s';
    li.innerHTML = `<span class="spinner"></span> ${SCAN_STEPS[i]}`;
    linesEl.appendChild(li);

    // Mark previous as complete
    if (i > 0) {
      const prev = linesEl.children[i - 1];
      prev.innerHTML = `<span class="check">✓</span> ${SCAN_STEPS[i - 1]}`;
    }
  }

  try {
    const result = await apiRequest('/api/scan/url', {
      method: 'POST',
      body: JSON.stringify({ url })
    });

    // Mark last step as complete
    const lastLine = linesEl.lastChild;
    lastLine.innerHTML = `<span class="check">✓</span> ${SCAN_STEPS[SCAN_STEPS.length - 1]}`;

    await new Promise(r => setTimeout(r, 500));
    animEl.classList.remove('active');
    displayUrlResult(result);

  } catch (err) {
    animEl.classList.remove('active');
    showToast(err.message, 'error');
  }
}

function displayUrlResult(result) {
  const container = document.getElementById('scan-result');
  container.style.display = 'block';

  const riskClass = result.riskScore <= 30 ? 'safe' : result.riskScore <= 60 ? 'suspicious' : 'phishing';

  container.innerHTML = `
    <div class="card risk-score-display risk-${riskClass}">
      <div class="risk-score-circle">${result.riskScore}</div>
      <h2>${result.classification}</h2>
      <p style="color:var(--text-secondary)">Risk Score: ${result.riskScore}/100</p>
      <div class="risk-bar">
        <div class="risk-bar-fill ${riskClass}" style="width:${result.riskScore}%"></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-header"><h3 class="card-title">Detected Issues</h3></div>
      <ul style="list-style:none;padding:0">
        ${result.reasons.map(r => `
          <li style="padding:8px 0;color:var(--text-secondary);display:flex;gap:8px;align-items:center">
            <span style="color:${riskClass === 'safe' ? 'var(--neon-green)' : 'var(--neon-red)'}">
              ${riskClass === 'safe' ? '✓' : '⚠'}
            </span>
            ${r}
          </li>
        `).join('')}
      </ul>
    </div>
    <div style="margin-top:16px;text-align:center">
      <button class="btn btn-secondary" onclick="scanUrl()">Scan Another URL</button>
    </div>
  `;
}

// ── Email Scan ──
async function scanEmail() {
  const content = document.getElementById('email-input').value.trim();
  if (!content) return showToast('Please paste email content to scan.', 'warning');

  const btn = document.querySelector('#email-scan-btn');
  btn.disabled = true;
  btn.textContent = 'Analyzing...';

  try {
    const result = await apiRequest('/api/scan/email', {
      method: 'POST',
      body: JSON.stringify({ content })
    });

    displayEmailResult(result);

  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Analyze Email';
  }
}

function displayEmailResult(result) {
  const container = document.getElementById('email-result');
  container.style.display = 'block';

  const riskClass = result.riskScore <= 25 ? 'safe' : result.riskScore <= 55 ? 'suspicious' : 'phishing';

  container.innerHTML = `
    <div class="card risk-score-display risk-${riskClass}">
      <div class="risk-score-circle">${result.riskScore}</div>
      <h2>${result.classification}</h2>
      <p style="color:var(--text-secondary)">Phishing Probability: ${result.riskScore}%</p>
      <div class="risk-bar">
        <div class="risk-bar-fill ${riskClass}" style="width:${result.riskScore}%"></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <div class="card-header"><h3 class="card-title">Phishing Indicators</h3></div>
      <ul style="list-style:none;padding:0">
        ${result.indicators.map(ind => `
          <li style="padding:10px 0;border-bottom:1px solid var(--border-color)">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong style="color:var(--text-primary)">${ind.type}</strong>
              <span class="badge badge-${ind.severity === 'critical' ? 'phishing' : ind.severity === 'high' ? 'suspicious' : 'safe'}">
                ${ind.severity}
              </span>
            </div>
            <p style="color:var(--text-secondary);font-size:0.85rem;margin-top:4px">${ind.details}</p>
          </li>
        `).join('')}
      </ul>
    </div>
  `;
}

// ── File Upload ──
async function uploadFile() {
  const fileInput = document.getElementById('file-input');
  if (!fileInput.files.length) return showToast('Please select a file.', 'warning');

  const formData = new FormData();
  formData.append('file', fileInput.files[0]);

  const extractedText = document.getElementById('extracted-text')?.value || '';
  formData.append('extractedText', extractedText);

  try {
    const token = localStorage.getItem('token');
    const response = await fetch('/api/scan/upload', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${token}` },
      body: formData
    });

    const result = await response.json();
    if (!response.ok) throw new Error(result.error);

    displayEmailResult(result);

  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ── QR Code Scan ──
async function scanQr() {
  const fileInput = document.getElementById('qr-file-input');
  if (!fileInput.files.length) return showToast('Please select a QR code image.', 'warning');

  const formData = new FormData();
  formData.append('image', fileInput.files[0]);

  const resultEl = document.getElementById('qr-result');
  resultEl.style.display = 'none';

  try {
    const token = localStorage.getItem('token');
    const response = await fetch('/api/scan/qr', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${token}` },
      body: formData
    });

    const result = await response.json();
    if (!response.ok) throw new Error(result.error);

    resultEl.style.display = 'block';
    const riskClass = result.riskScore <= 30 ? 'safe' : result.riskScore <= 60 ? 'suspicious' : 'phishing';
    resultEl.innerHTML = `
      <div class="card" style="margin-bottom:12px;">
        <p style="color:var(--text-secondary);font-size:13px;">Extracted URL:</p>
        <code style="word-break:break-all;">${escHtml(result.qrContent)}</code>
      </div>
      <div class="card risk-score-display risk-${riskClass}">
        <div class="risk-score-circle">${result.riskScore}</div>
        <h2>${result.classification}</h2>
        <div class="risk-bar"><div class="risk-bar-fill ${riskClass}" style="width:${result.riskScore}%"></div></div>
      </div>
      ${result.reasons.length ? `
        <div class="card" style="margin-top:12px;">
          <ul style="list-style:none;padding:0">
            ${result.reasons.map(r => `<li style="padding:6px 0;color:var(--text-secondary);">⚠ ${r}</li>`).join('')}
          </ul>
        </div>
      ` : ''}
    `;
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ── Email Header Analysis ──
async function scanHeaders() {
  const raw = document.getElementById('headers-input').value.trim();
  if (raw.length < 10) return showToast('Please paste email headers to analyze.', 'warning');

  const resultEl = document.getElementById('headers-result');
  resultEl.style.display = 'none';

  try {
    const result = await apiRequest('/api/scan/headers', {
      method: 'POST',
      body: JSON.stringify({ headers: raw })
    });

    resultEl.style.display = 'block';
    const riskClass = result.riskScore <= 30 ? 'safe' : result.riskScore <= 60 ? 'suspicious' : 'phishing';
    const statusIcon = v => ({ pass: '✅', fail: '❌', softfail: '⚠️', none: '❓' })[v] || '❓';

    resultEl.innerHTML = `
      <div class="card risk-score-display risk-${riskClass}" style="margin-bottom:16px;">
        <div class="risk-score-circle">${result.riskScore}</div>
        <h2>${result.classification}</h2>
        <div class="risk-bar"><div class="risk-bar-fill ${riskClass}" style="width:${result.riskScore}%"></div></div>
      </div>
      <div class="card" style="margin-bottom:16px;">
        <h3 class="card-title">Authentication Results</h3>
        <table style="width:100%;margin-top:12px;border-collapse:collapse;">
          <tr><td style="padding:8px;color:var(--text-secondary);">SPF</td><td>${statusIcon(result.spfResult)} ${result.spfResult}</td></tr>
          <tr><td style="padding:8px;color:var(--text-secondary);">DKIM</td><td>${statusIcon(result.dkimResult)} ${result.dkimResult}</td></tr>
          <tr><td style="padding:8px;color:var(--text-secondary);">DMARC</td><td>${statusIcon(result.dmarcPolicy)} ${result.dmarcPolicy}</td></tr>
        </table>
      </div>
      ${result.findings.length ? `
        <div class="card">
          <h3 class="card-title">Findings</h3>
          <ul style="list-style:none;padding:0;margin-top:12px;">
            ${result.findings.map(f => `<li style="padding:8px 0;border-bottom:1px solid var(--border-color);color:var(--text-secondary);">⚠ ${f}</li>`).join('')}
          </ul>
        </div>
      ` : '<div class="card"><p style="color:var(--neon-green);">No suspicious findings detected.</p></div>'}
    `;
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function escHtml(str) {
  return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── Tab Switching ──
function switchTab(tab) {
  document.querySelectorAll('.scan-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.scan-panel').forEach(p => p.style.display = 'none');

  document.querySelector(`[data-tab="${tab}"]`).classList.add('active');
  document.getElementById(`panel-${tab}`).style.display = 'block';
}
