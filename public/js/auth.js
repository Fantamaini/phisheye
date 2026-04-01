// ── Login Form Handler ──
async function handleLogin(e) {
  e.preventDefault();
  const email = document.getElementById('email').value;
  const password = document.getElementById('password').value;
  const btn = e.target.querySelector('button[type="submit"]');

  try {
    btn.disabled = true;
    btn.textContent = t('login.loggingIn');

    const data = await apiRequest('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password })
    });

    // Store token and user data
    localStorage.setItem('token', data.token);
    localStorage.setItem('user', JSON.stringify(data.user));

    showToast('Login successful! Welcome back.', 'success');
    setTimeout(() => window.location.href = '/dashboard', 500);

  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = t('login.submit');
  }
}

// ── Register Form Handler ──
async function handleRegister(e) {
  e.preventDefault();
  const username = document.getElementById('username').value;
  const email = document.getElementById('email').value;
  const password = document.getElementById('password').value;
  const confirmPassword = document.getElementById('confirm-password').value;
  const btn = e.target.querySelector('button[type="submit"]');

  if (password !== confirmPassword) {
    return showToast(t('register.passwordMismatch'), 'error');
  }

  try {
    btn.disabled = true;
    btn.textContent = t('register.creating');

    const data = await apiRequest('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, email, password })
    });

    showToast(data.message, 'success');
    setTimeout(() => window.location.href = '/login', 1500);

  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = t('register.submit');
  }
}

// ── Forgot Password Handler ──
async function handleForgotPassword(e) {
  e.preventDefault();
  const email = document.getElementById('email').value;
  const btn = e.target.querySelector('button[type="submit"]');

  try {
    btn.disabled = true;
    btn.textContent = 'Sending...';

    const data = await apiRequest('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email })
    });

    showToast(data.message, 'success');

  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Send Reset Link';
  }
}

// ── Resend Verification Handler ──
async function resendVerification(e) {
  e.preventDefault();
  const email = document.getElementById('email').value;
  if (!email) return showToast(t('login.noVerif'), 'error');

  try {
    const data = await apiRequest('/api/auth/resend-verification', {
      method: 'POST',
      body: JSON.stringify({ email })
    });
    showToast(data.message, 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ── Reset Password Handler ──
async function handleResetPassword(e) {
  e.preventDefault();
  const password = document.getElementById('password').value;
  const confirmPassword = document.getElementById('confirm-password').value;
  const btn = e.target.querySelector('button[type="submit"]');

  if (password !== confirmPassword) {
    return showToast(t('reset.passwordMismatch'), 'error');
  }

  const urlParams = new URLSearchParams(window.location.search);
  const token = urlParams.get('token');

  if (!token) {
    return showToast(t('reset.invalidLink'), 'error');
  }

  try {
    btn.disabled = true;
    btn.textContent = 'Resetting...';

    const data = await apiRequest('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, password })
    });

    showToast(data.message, 'success');
    setTimeout(() => window.location.href = '/login', 1500);

  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Reset Password';
  }
}
