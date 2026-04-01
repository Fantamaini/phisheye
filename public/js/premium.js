async function subscribePro() {
  if (!requireAuth()) return;

  const btn = document.getElementById('pro-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Redirecting to Stripe...'; }

  try {
    const data = await apiRequest('/api/premium/create-checkout', { method: 'POST' });
    if (data.url) {
      window.location.href = data.url;
    } else {
      throw new Error('No checkout URL returned.');
    }
  } catch (err) {
    showToast(err.message, 'error');
    if (btn) { btn.disabled = false; btn.textContent = 'Subscribe — $9.99/mo'; }
  }
}

async function cancelSubscription() {
  if (!confirm('Are you sure you want to cancel? You will keep access until the end of the billing period.')) return;

  try {
    const data = await apiRequest('/api/premium/cancel', { method: 'POST' });
    showToast(data.message, 'success');
    setTimeout(() => location.reload(), 1500);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function analyzeDomain() {
  const domain = document.getElementById('domain-input').value.trim();
  if (!domain) return showToast('Enter a domain.', 'warning');

  const container = document.getElementById('domain-result');
  container.style.display = 'block';
  container.innerHTML = '<p style="color:var(--text-muted);">Analyzing...</p>';

  try {
    const data = await apiRequest(`/api/premium/domain-analysis?domain=${encodeURIComponent(domain)}`);
    container.innerHTML = `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Domain: ${data.domain}</h3></div>
        <h4 style="color:var(--neon-blue);margin:12px 0 8px;">WHOIS Data</h4>
        <pre style="background:var(--bg-input);padding:16px;border-radius:8px;overflow-x:auto;color:var(--text-secondary);font-size:0.8rem;">${JSON.stringify(data.whois, null, 2)}</pre>
        <h4 style="color:var(--neon-blue);margin:12px 0 8px;">SSL Certificate</h4>
        <pre style="background:var(--bg-input);padding:16px;border-radius:8px;overflow-x:auto;color:var(--text-secondary);font-size:0.8rem;">${JSON.stringify(data.ssl, null, 2)}</pre>
      </div>
    `;
  } catch (err) {
    container.innerHTML = `<p style="color:var(--neon-red);">${err.message}</p>`;
  }
}
