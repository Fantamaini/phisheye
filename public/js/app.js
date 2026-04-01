// ── PhishEye Core Client App ──

const API = '';

/**
 * Make authenticated API request
 */
async function apiRequest(url, options = {}) {
  const token = localStorage.getItem('token');
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const response = await fetch(`${API}${url}`, { ...options, headers });
  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error || 'Request failed');
  }
  return data;
}

/**
 * Show toast notification
 */
function showToast(message, type = 'success') {
  // Remove existing toasts
  document.querySelectorAll('.toast').forEach(t => t.remove());

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  document.body.appendChild(toast);

  setTimeout(() => toast.remove(), 4000);
}

/**
 * Check if user is logged in
 */
function isLoggedIn() {
  return !!localStorage.getItem('token');
}

/**
 * Get stored user data
 */
function getUser() {
  const data = localStorage.getItem('user');
  return data ? JSON.parse(data) : null;
}

/**
 * Logout
 */
async function logout() {
  try {
    await fetch('/api/auth/logout', { method: 'POST' });
  } catch (e) { /* ignore */ }
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  window.location.href = '/login';
}

/**
 * Require authentication — redirect to login if not logged in
 */
function requireAuth() {
  if (!isLoggedIn()) {
    window.location.href = '/login';
    return false;
  }
  return true;
}

/**
 * Render navigation bar based on auth state
 */
function renderNav() {
  const nav = document.getElementById('main-nav') || document.getElementById('navbar');
  if (!nav) return;

  const user = getUser();
  const loggedIn = isLoggedIn();
  const _t = typeof t === 'function' ? t : (k) => k;
  const currentLang = typeof getCurrentLang === 'function' ? getCurrentLang() : 'en';

  let mainLinks = [];
  let moreLinks = [];

  if (loggedIn) {
    mainLinks = [
      `<li><a href="/dashboard">${_t('nav.dashboard')}</a></li>`,
      `<li><a href="/scan">${_t('nav.scanner')}</a></li>`,
      `<li><a href="/history">${_t('nav.history')}</a></li>`,
    ];
    moreLinks = [
      `<a href="/monitor">${_t('nav.monitor')}</a>`,
      `<a href="/scheduled">${_t('nav.schedules')}</a>`,
      `<a href="/game">${_t('nav.game')}</a>`,
      `<a href="/leaderboard">${_t('nav.leaderboard')}</a>`,
      `<a href="/persona">${_t('nav.persona')}</a>`,
      `<a href="/education">${_t('nav.education')}</a>`,
      `<a href="/password-checker">${_t('nav.passwordCheck')}</a>`,
      `<a href="/premium">${_t('nav.premium')}</a>`,
      user?.role === 'admin' ? `<a href="/admin">${_t('nav.admin')}</a>` : ''
    ].filter(Boolean);
    mainLinks.push(`<li class="nav-more"><button class="nav-more-btn" onclick="toggleMoreMenu(event)">··· ▾</button><div class="nav-more-dropdown" id="nav-more-dropdown">${moreLinks.join('')}</div></li>`);
  } else {
    mainLinks = [
      `<li><a href="/">${_t('nav.home')}</a></li>`,
      `<li><a href="/education">${_t('nav.education')}</a></li>`,
      `<li><a href="/password-checker">${_t('nav.passwordCheck')}</a></li>`,
    ];
  }

  const langSwitcher = `
    <div class="lang-switcher">
      <button onclick="setLanguage('en')" class="lang-btn ${currentLang === 'en' ? 'active' : ''}" title="English">EN</button>
      <button onclick="setLanguage('fr')" class="lang-btn ${currentLang === 'fr' ? 'active' : ''}" title="Français">FR</button>
      <button onclick="setLanguage('zh')" class="lang-btn ${currentLang === 'zh' ? 'active' : ''}" title="中文">中</button>
    </div>
  `;

  let userSection = '';
  if (loggedIn) {
    userSection = `
      <div class="nav-user">
        <span class="username">👤 ${user?.username || 'User'}</span>
        ${user?.is_premium ? '<span class="badge badge-premium">PRO</span>' : ''}
        <button class="btn btn-sm btn-secondary" onclick="logout()">${_t('nav.logout')}</button>
      </div>
    `;
  } else {
    userSection = `
      <div class="nav-user">
        <a href="/login" class="btn btn-sm btn-secondary">${_t('nav.login')}</a>
        <a href="/register" class="btn btn-sm btn-primary">${_t('nav.signup')}</a>
      </div>
    `;
  }

  nav.innerHTML = `
    <a href="/" class="navbar-brand"><span class="icon">🛡️</span> PhishEye</a>
    <button class="hamburger" onclick="toggleMobileNav()">
      <span></span><span></span><span></span>
    </button>
    <ul class="nav-links" id="nav-links">${mainLinks.join('')}</ul>
    ${langSwitcher}
    ${userSection}
  `;

  // Highlight active link
  const currentPath = window.location.pathname;
  nav.querySelectorAll('.nav-links a').forEach(a => {
    if (a.getAttribute('href') === currentPath) a.classList.add('active');
  });
}

function toggleMobileNav() {
  document.getElementById('nav-links')?.classList.toggle('open');
}

function toggleMoreMenu(e) {
  e.stopPropagation();
  document.getElementById('nav-more-dropdown')?.classList.toggle('open');
}

document.addEventListener('click', () => {
  document.getElementById('nav-more-dropdown')?.classList.remove('open');
});

/**
 * Format date
 */
function formatDate(dateStr) {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
  });
}

/**
 * Get classification badge HTML
 */
function getBadge(classification) {
  const cls = classification.toLowerCase();
  return `<span class="badge badge-${cls}">${classification}</span>`;
}

// Initialize nav on page load
document.addEventListener('DOMContentLoaded', renderNav);
