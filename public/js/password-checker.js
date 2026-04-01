async function checkPassword() {
  const password = document.getElementById('password-input').value;
  if (!password) return;

  try {
    const result = await fetch('/api/password-checker/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password })
    }).then(r => r.json());

    displayPasswordResult(result);
  } catch (err) {
    showToast('Check failed.', 'error');
  }
}

function displayPasswordResult(result) {
  const container = document.getElementById('password-result');
  container.style.display = 'block';

  const strengthClass = result.strength.toLowerCase().replace(' ', '-');

  container.innerHTML = `
    <div class="card" style="text-align:center">
      <h2 style="margin-bottom:8px">${result.strength}</h2>
      <p style="color:var(--text-secondary)">Score: ${result.score}/100</p>

      <div class="strength-meter ${strengthClass}" style="margin:20px 0">
        <div class="bar"></div><div class="bar"></div><div class="bar"></div>
        <div class="bar"></div><div class="bar"></div>
      </div>

      <div style="display:flex;justify-content:space-around;margin:20px 0;flex-wrap:wrap;gap:16px">
        <div>
          <div style="font-size:0.8rem;color:var(--text-muted)">Entropy</div>
          <div style="font-size:1.3rem;color:var(--neon-blue)">${result.entropy} bits</div>
        </div>
        <div>
          <div style="font-size:0.8rem;color:var(--text-muted)">Crack Time</div>
          <div style="font-size:1.3rem;color:var(--neon-purple)">${result.crackTime}</div>
        </div>
        <div>
          <div style="font-size:0.8rem;color:var(--text-muted)">Length</div>
          <div style="font-size:1.3rem;color:var(--neon-green)">${result.checks.length}</div>
        </div>
      </div>

      <div style="text-align:left;margin-top:20px">
        <h4 style="color:var(--neon-blue);margin-bottom:12px">Suggestions</h4>
        <ul style="list-style:none">
          ${result.feedback.map(f => `
            <li style="padding:6px 0;color:var(--text-secondary);display:flex;gap:8px">
              <span>💡</span> ${f}
            </li>
          `).join('')}
        </ul>
      </div>
    </div>
  `;
}

// Real-time checking on input
document.addEventListener('DOMContentLoaded', () => {
  const input = document.getElementById('password-input');
  if (input) {
    input.addEventListener('input', () => {
      if (input.value.length > 0) checkPassword();
    });
  }
});
