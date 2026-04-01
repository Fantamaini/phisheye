const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { authenticator } = require('otplib');
const QRCode = require('qrcode');
const db = require('../config/db');
const { sendVerificationEmail, sendResetEmail } = require('../utils/mailer');
const authenticate = require('../middleware/auth');
const validate = require('../middleware/validate');
const { register: registerSchema, login: loginSchema, forgotPassword: forgotSchema, resetPassword: resetSchema, totpVerify: totpSchema } = require('../validators/auth');
const { logAction } = require('../utils/auditLogger');

// ── Helpers ──────────────────────────────────────────────────────────────────

function generateAccessToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, email: user.email, role: user.role, is_premium: user.is_premium },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '15m' }
  );
}

async function generateRefreshToken(userId) {
  const rawToken = crypto.randomBytes(40).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000); // 30 days
  await db.query(
    'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
    [userId, tokenHash, expiresAt]
  );
  return rawToken;
}

// ── POST /api/auth/register ───────────────────────────────────────────────────
router.post('/register', validate(registerSchema), async (req, res) => {
  try {
    const { username, email, password } = req.body;

    const [existing] = await db.query(
      'SELECT id FROM users WHERE email = ? OR username = ?',
      [email, username]
    );
    if (existing.length > 0) {
      return res.status(409).json({ error: 'Username or email already exists.' });
    }

    const salt = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);
    const verificationToken = crypto.randomBytes(32).toString('hex');

    const [result] = await db.query(
      'INSERT INTO users (username, email, password_hash, verification_token) VALUES (?, ?, ?, ?)',
      [username, email, passwordHash, verificationToken]
    );

    sendVerificationEmail(email, verificationToken).catch(err => {
      console.error('Failed to send verification email:', err.message);
    });

    logAction(result.insertId, 'register', 'user', result.insertId, { username, email }, req.ip);

    return res.status(201).json({
      message: 'Account created! Please check your email to verify your account.',
      userId: result.insertId
    });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Registration failed.' });
  }
});

// ── GET /api/auth/verify?token=xxx ───────────────────────────────────────────
router.get('/verify', async (req, res) => {
  try {
    const { token } = req.query;
    if (!token) return res.status(400).json({ error: 'Token required.' });

    const [users] = await db.query(
      'SELECT id FROM users WHERE verification_token = ?',
      [token]
    );
    if (users.length === 0) {
      return res.status(400).json({ error: 'Invalid or expired verification token.' });
    }

    await db.query(
      'UPDATE users SET is_verified = 1, verification_token = NULL WHERE id = ?',
      [users[0].id]
    );

    return res.redirect('/login?verified=true');
  } catch (err) {
    console.error('Verify error:', err);
    return res.status(500).json({ error: 'Verification failed.' });
  }
});

// ── POST /api/auth/login ──────────────────────────────────────────────────────
router.post('/login', validate(loginSchema), async (req, res) => {
  try {
    const { email, password, totpCode } = req.body;

    const [users] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
    if (users.length === 0) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = users[0];

    if (user.is_blocked) {
      return res.status(403).json({ error: 'Your account has been blocked. Contact an administrator.' });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    if (!user.is_verified) {
      return res.status(403).json({ error: 'Please verify your email first.' });
    }

    // ── 2FA check ──
    if (user.totp_enabled) {
      if (!totpCode) {
        return res.status(200).json({ requiresTOTP: true });
      }
      const isValidOTP = authenticator.check(totpCode, user.totp_secret);
      if (!isValidOTP) {
        return res.status(401).json({ error: 'Invalid 2FA code.' });
      }
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = await generateRefreshToken(user.id);

    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 30 * 24 * 60 * 60 * 1000 // 30 days
    });

    logAction(user.id, 'login', 'user', user.id, { email }, req.ip);

    return res.json({
      message: 'Login successful!',
      token: accessToken,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        is_premium: user.is_premium,
        totp_enabled: !!user.totp_enabled
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Login failed.' });
  }
});

// ── POST /api/auth/refresh ────────────────────────────────────────────────────
router.post('/refresh', async (req, res) => {
  try {
    const rawToken = req.cookies.refreshToken || req.body.refreshToken;
    if (!rawToken) return res.status(401).json({ error: 'Refresh token required.' });

    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const [rows] = await db.query(
      'SELECT rt.*, u.id as uid, u.username, u.email, u.role, u.is_premium, u.is_blocked FROM refresh_tokens rt JOIN users u ON rt.user_id = u.id WHERE rt.token_hash = ? AND rt.expires_at > NOW()',
      [tokenHash]
    );

    if (rows.length === 0) return res.status(401).json({ error: 'Invalid or expired refresh token.' });
    const row = rows[0];
    if (row.is_blocked) return res.status(403).json({ error: 'Account blocked.' });

    const accessToken = generateAccessToken({
      id: row.uid, username: row.username, email: row.email, role: row.role, is_premium: row.is_premium
    });

    return res.json({ token: accessToken });
  } catch (err) {
    console.error('Refresh error:', err);
    return res.status(500).json({ error: 'Token refresh failed.' });
  }
});

// ── POST /api/auth/logout ─────────────────────────────────────────────────────
router.post('/logout', async (req, res) => {
  try {
    const rawToken = req.cookies.refreshToken || req.body.refreshToken;
    if (rawToken) {
      const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
      await db.query('DELETE FROM refresh_tokens WHERE token_hash = ?', [tokenHash]);
    }
    res.clearCookie('token');
    res.clearCookie('refreshToken');
    logAction(null, 'logout', null, null, null, req.ip);
    return res.json({ message: 'Logged out successfully.' });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ error: 'Logout failed.' });
  }
});

// ── POST /api/auth/resend-verification ───────────────────────────────────────
router.post('/resend-verification', async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email required.' });

    const [users] = await db.query('SELECT id, is_verified, verification_token FROM users WHERE email = ?', [email]);
    if (users.length === 0) return res.json({ message: 'If an account exists, a verification email has been sent.' });

    const user = users[0];
    if (user.is_verified) return res.status(400).json({ error: 'Account is already verified.' });

    const verificationToken = crypto.randomBytes(32).toString('hex');
    await db.query('UPDATE users SET verification_token = ? WHERE id = ?', [verificationToken, user.id]);

    sendVerificationEmail(email, verificationToken).catch(err => {
      console.error('Failed to send verification email:', err.message);
    });

    return res.json({ message: 'Verification email sent! Check your inbox.' });
  } catch (err) {
    console.error('Resend verification error:', err);
    return res.status(500).json({ error: 'Failed to resend verification email.' });
  }
});

// ── POST /api/auth/forgot-password ───────────────────────────────────────────
router.post('/forgot-password', validate(forgotSchema), async (req, res) => {
  try {
    const { email } = req.body;

    const [users] = await db.query('SELECT id FROM users WHERE email = ?', [email]);
    if (users.length === 0) {
      return res.json({ message: 'If an account exists with this email, a reset link has been sent.' });
    }

    const resetToken = crypto.randomBytes(32).toString('hex');
    const expires = new Date(Date.now() + 3600000); // 1 hour

    await db.query(
      'UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?',
      [resetToken, expires, users[0].id]
    );

    sendResetEmail(email, resetToken).catch(err => {
      console.error('Failed to send reset email:', err.message);
    });

    return res.json({ message: 'If an account exists with this email, a reset link has been sent.' });
  } catch (err) {
    console.error('Forgot password error:', err);
    return res.status(500).json({ error: 'Request failed.' });
  }
});

// ── POST /api/auth/reset-password ────────────────────────────────────────────
router.post('/reset-password', validate(resetSchema), async (req, res) => {
  try {
    const { token, password } = req.body;

    const [users] = await db.query(
      'SELECT id FROM users WHERE reset_token = ? AND reset_token_expires > NOW()',
      [token]
    );
    if (users.length === 0) {
      return res.status(400).json({ error: 'Invalid or expired reset token.' });
    }

    const salt = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);

    await db.query(
      'UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?',
      [passwordHash, users[0].id]
    );

    return res.json({ message: 'Password reset successful! You can now log in.' });
  } catch (err) {
    console.error('Reset password error:', err);
    return res.status(500).json({ error: 'Password reset failed.' });
  }
});

// ── GET /api/auth/me ──────────────────────────────────────────────────────────
router.get('/me', authenticate, async (req, res) => {
  try {
    const [users] = await db.query(
      'SELECT id, username, email, role, is_premium, is_verified, totp_enabled, security_score, created_at FROM users WHERE id = ?',
      [req.user.id]
    );
    if (users.length === 0) return res.status(404).json({ error: 'User not found.' });
    return res.json({ user: users[0] });
  } catch (err) {
    console.error('Get me error:', err);
    return res.status(500).json({ error: 'Failed to fetch user.' });
  }
});

// ── POST /api/auth/2fa/setup ──────────────────────────────────────────────────
router.post('/2fa/setup', authenticate, async (req, res) => {
  try {
    const [users] = await db.query('SELECT totp_enabled FROM users WHERE id = ?', [req.user.id]);
    if (users[0].totp_enabled) {
      return res.status(400).json({ error: '2FA is already enabled.' });
    }

    const secret = authenticator.generateSecret();
    const otpAuthUrl = authenticator.keyuri(req.user.email, 'PhishEye', secret);
    const qrCodeDataUrl = await QRCode.toDataURL(otpAuthUrl);

    // Store secret temporarily (not yet confirmed)
    await db.query('UPDATE users SET totp_secret = ? WHERE id = ?', [secret, req.user.id]);

    return res.json({ secret, qrCode: qrCodeDataUrl });
  } catch (err) {
    console.error('2FA setup error:', err);
    return res.status(500).json({ error: '2FA setup failed.' });
  }
});

// ── POST /api/auth/2fa/confirm ────────────────────────────────────────────────
router.post('/2fa/confirm', authenticate, validate(totpSchema), async (req, res) => {
  try {
    const { code } = req.body;
    const [users] = await db.query('SELECT totp_secret FROM users WHERE id = ?', [req.user.id]);

    if (!users[0].totp_secret) {
      return res.status(400).json({ error: 'Run 2FA setup first.' });
    }

    const isValid = authenticator.check(code, users[0].totp_secret);
    if (!isValid) {
      return res.status(400).json({ error: 'Invalid code. Please try again.' });
    }

    await db.query('UPDATE users SET totp_enabled = 1 WHERE id = ?', [req.user.id]);
    return res.json({ message: '2FA enabled successfully.' });
  } catch (err) {
    console.error('2FA confirm error:', err);
    return res.status(500).json({ error: '2FA confirmation failed.' });
  }
});

// ── POST /api/auth/2fa/disable ────────────────────────────────────────────────
router.post('/2fa/disable', authenticate, validate(totpSchema), async (req, res) => {
  try {
    const { code } = req.body;
    const [users] = await db.query('SELECT totp_secret, totp_enabled FROM users WHERE id = ?', [req.user.id]);

    if (!users[0].totp_enabled) {
      return res.status(400).json({ error: '2FA is not enabled.' });
    }

    const isValid = authenticator.check(code, users[0].totp_secret);
    if (!isValid) {
      return res.status(400).json({ error: 'Invalid code.' });
    }

    await db.query('UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?', [req.user.id]);
    return res.json({ message: '2FA disabled successfully.' });
  } catch (err) {
    console.error('2FA disable error:', err);
    return res.status(500).json({ error: '2FA disable failed.' });
  }
});

module.exports = router;
