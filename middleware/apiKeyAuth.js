const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('../config/db');

/**
 * Attempt JWT authentication first; if it fails, try X-API-Key header.
 * Populates req.user with { id, username, email, role, is_premium } on success.
 */
async function apiKeyOrJwt(req, res, next) {
  // 1. Try JWT first (same logic as middleware/auth.js)
  let token = null;
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.split(' ')[1];
  } else if (req.cookies && req.cookies.token) {
    token = req.cookies.token;
  }

  if (token) {
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      req.user = decoded;
      return next();
    } catch {
      // Fall through to API key check
    }
  }

  // 2. Try X-API-Key header
  const apiKey = req.headers['x-api-key'];
  if (!apiKey) {
    return res.status(401).json({ error: 'Access denied. No token or API key provided.' });
  }

  try {
    const keyHash = crypto.createHash('sha256').update(apiKey).digest('hex');
    const [rows] = await db.query(
      `SELECT u.id, u.username, u.email, u.role, u.is_premium, u.is_blocked,
              ak.id AS key_id
       FROM api_keys ak
       JOIN users u ON ak.user_id = u.id
       WHERE ak.key_hash = ? AND ak.is_active = 1`,
      [keyHash]
    );

    if (!rows.length) {
      return res.status(401).json({ error: 'Invalid or inactive API key.' });
    }

    const user = rows[0];
    if (user.is_blocked) {
      return res.status(403).json({ error: 'Account is blocked.' });
    }

    // Update last_used_at (non-blocking)
    db.query('UPDATE api_keys SET last_used_at = NOW() WHERE id = ?', [user.key_id]).catch(() => {});

    req.user = {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
      is_premium: user.is_premium
    };

    return next();
  } catch (err) {
    console.error('[ApiKeyAuth] Error:', err.message);
    return res.status(500).json({ error: 'Authentication error.' });
  }
}

module.exports = { apiKeyOrJwt };
