async function loadDashboard() {
  if (!requireAuth()) return;

  try {
    const data = await apiRequest('/api/dashboard');
    renderDashboard(data);
  } catch (err) {
    showToast('Failed to load dashboard: ' + err.message, 'error');
  }
}

function renderDashboard(data) {
  // Stats
  document.getElementById('stat-url-scans').textContent = data.stats.totalUrlScans;
  document.getElementById('stat-email-scans').textContent = data.stats.totalEmailScans;
  document.getElementById('stat-phishing-urls').textContent = data.stats.phishingUrlsDetected;
  document.getElementById('stat-phishing-emails').textContent = data.stats.phishingEmailsDetected;

  // Security Score
  const scoreEl = document.getElementById('security-score-value');
  const scoreFill = document.getElementById('security-score-fill');
  const scoreLabel = document.getElementById('security-score-label');

  scoreEl.textContent = data.user.securityScore;
  scoreFill.style.width = data.user.securityScore + '%';
  scoreLabel.textContent = `${data.user.scoreInterpretation.level} — ${data.user.scoreInterpretation.message}`;

  // Persona
  const personaEl = document.getElementById('persona-display');
  if (data.persona) {
    personaEl.innerHTML = `
      <div class="persona-type">${data.persona.persona_type}</div>
      <p style="color:var(--text-secondary)">Score: ${data.persona.score}%</p>
    `;
  } else {
    personaEl.innerHTML = `<p style="color:var(--text-muted)">Take the <a href="/persona">CyberPersona Quiz</a> to discover your security profile.</p>`;
  }

  // Recent Scans
  const recentEl = document.getElementById('recent-scans');
  if (data.recentScans.length > 0) {
    recentEl.innerHTML = data.recentScans.map(s => `
      <tr>
        <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${s.url}</td>
        <td>${s.risk_score}</td>
        <td>${getBadge(s.classification)}</td>
        <td>${formatDate(s.created_at)}</td>
      </tr>
    `).join('');
  } else {
    recentEl.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--text-muted)">No scans yet. <a href="/scan">Start scanning!</a></td></tr>';
  }

  // Charts
  renderWeeklyChart(data.charts.weeklyScanData);
  renderClassificationChart(data.charts.classificationBreakdown);
}

function renderWeeklyChart(weeklyData) {
  const ctx = document.getElementById('weekly-chart');
  if (!ctx) return;

  // Fill in missing days
  const labels = [];
  const values = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const dateStr = d.toISOString().split('T')[0];
    labels.push(d.toLocaleDateString('en-US', { weekday: 'short' }));
    const found = weeklyData.find(w => w.date === dateStr);
    values.push(found ? found.count : 0);
  }

  new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [{
        label: 'Scans',
        data: values,
        borderColor: '#00d4ff',
        backgroundColor: 'rgba(0, 212, 255, 0.1)',
        fill: true,
        tension: 0.4,
        pointBackgroundColor: '#00d4ff',
        pointBorderColor: '#00d4ff',
        pointRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#8892a4' } },
        y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#8892a4', stepSize: 1 }, beginAtZero: true }
      }
    }
  });
}

function renderClassificationChart(classData) {
  const ctx = document.getElementById('classification-chart');
  if (!ctx) return;

  const labels = classData.map(c => c.classification);
  const values = classData.map(c => c.count);
  const colors = labels.map(l => l === 'Safe' ? '#00ff88' : l === 'Suspicious' ? '#ffaa00' : '#ff4444');

  new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{
        data: values,
        backgroundColor: colors,
        borderColor: '#141b2d',
        borderWidth: 3
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: 'bottom',
          labels: { color: '#8892a4', padding: 16 }
        }
      }
    }
  });
}

document.addEventListener('DOMContentLoaded', loadDashboard);
