document.addEventListener('DOMContentLoaded', async () => {
  const token = localStorage.getItem('token');
  if (!token) return window.location.href = '/login';

  const headers = { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' };

  try {
    // Load stats
    const statsRes = await fetch('/api/admin/stats', { headers });
    const stats = await statsRes.json();
    if (!statsRes.ok) throw new Error(stats.error || 'Failed to fetch stats.');

    document.getElementById('admin-total-users').textContent = stats.totalUsers || 0;
    document.getElementById('admin-total-scans').textContent = stats.totalScans || 0;
    document.getElementById('admin-phishing-detected').textContent = stats.phishingDetected || 0;
    document.getElementById('admin-premium-users').textContent = stats.premiumUsers || 0;

    // Scan trend chart
    if (Array.isArray(stats.scanTrend) && stats.scanTrend.length > 0) {
      new Chart(document.getElementById('admin-trend-chart'), {
        type: 'line',
        data: {
          labels: stats.scanTrend.map(s => s.date),
          datasets: [{
            label: 'Scans',
            data: stats.scanTrend.map(s => s.count),
            borderColor: '#6366f1',
            backgroundColor: 'rgba(99,102,241,0.1)',
            fill: true, tension: 0.3
          }]
        },
        options: { responsive: true, scales: { y: { beginAtZero: true } } }
      });
    }

    // Top domains chart
    if (Array.isArray(stats.topDomains) && stats.topDomains.length > 0) {
      new Chart(document.getElementById('admin-domains-chart'), {
        type: 'bar',
        data: {
          labels: stats.topDomains.map(d => d.domain),
          datasets: [{
            label: 'Phishing Count',
            data: stats.topDomains.map(d => d.count),
            backgroundColor: '#ef4444'
          }]
        },
        options: { responsive: true, indexAxis: 'y', scales: { x: { beginAtZero: true } } }
      });
    }

    // Load users
    const usersRes = await fetch('/api/admin/users', { headers });
    const usersData = await usersRes.json();
    if (!usersRes.ok) throw new Error(usersData.error || 'Failed to fetch users.');
    const { users } = usersData;
    const usersTable = document.getElementById('admin-users-table');
    usersTable.innerHTML = (users || []).map(u => `
      <tr>
        <td>${u.id}</td>
        <td>${u.username}</td>
        <td>${u.email}</td>
        <td>${u.role}</td>
        <td>${u.security_score}</td>
        <td>${u.is_premium ? '⭐' : '—'}</td>
        <td>${new Date(u.created_at).toLocaleDateString()}</td>
        <td>
          ${u.is_blocked
            ? `<button class="btn btn-sm" onclick="unblockUser(${u.id})">Unblock</button>`
            : `<button class="btn btn-sm btn-danger" onclick="blockUser(${u.id})">Block</button>`}
          <button class="btn btn-sm btn-danger" onclick="deleteUser(${u.id})">Delete</button>
        </td>
      </tr>
    `).join('');

    // Load recent scans
    const scansRes = await fetch('/api/admin/scans', { headers });
    const { scans } = await scansRes.json();
    const scansTable = document.getElementById('admin-scans-table');
    scansTable.innerHTML = (scans || []).map(s => `
      <tr>
        <td>${s.username}</td>
        <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis">${s.url}</td>
        <td>${s.risk_score}</td>
        <td><span class="badge badge-${s.classification === 'Safe' ? 'success' : s.classification === 'Suspicious' ? 'warning' : 'danger'}">${s.classification}</span></td>
        <td>${new Date(s.created_at).toLocaleDateString()}</td>
      </tr>
    `).join('');

  } catch (err) {
    console.error('Failed to load admin data:', err.message);
    alert('Failed to load admin data: ' + err.message);
  }
});

// Global action functions
async function blockUser(id) {
  const token = localStorage.getItem('token');
  await fetch(`/api/admin/users/${id}/block`, { method: 'PATCH', headers: { 'Authorization': `Bearer ${token}` } });
  location.reload();
}

async function unblockUser(id) {
  const token = localStorage.getItem('token');
  await fetch(`/api/admin/users/${id}/unblock`, { method: 'PATCH', headers: { 'Authorization': `Bearer ${token}` } });
  location.reload();
}

async function deleteUser(id) {
  if (!confirm('Are you sure you want to delete this user?')) return;
  const token = localStorage.getItem('token');
  await fetch(`/api/admin/users/${id}`, { method: 'DELETE', headers: { 'Authorization': `Bearer ${token}` } });
  location.reload();
}
