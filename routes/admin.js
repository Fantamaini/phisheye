const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const db = require('../config/db');
const adminAuth = require('../middleware/adminAuth');
const validate = require('../middleware/validate');
const { logAction } = require('../utils/auditLogger');
const { createUser: createUserSchema, updateUser: updateUserSchema, pagination: paginationSchema, auditQuery: auditQuerySchema } = require('../validators/admin');

// All routes require admin
router.use(adminAuth);

// ── GET /api/admin/users ── List all users (paginated)
router.get('/users', validate(paginationSchema, 'query'), async (req, res) => {
  try {
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));
    const offset = (page - 1) * limit;

    const [[{ total }]] = await db.query('SELECT COUNT(*) as total FROM users');
    const [users] = await db.query(
      'SELECT id, username, email, role, is_premium, is_verified, is_blocked, security_score, created_at, updated_at FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?',
      [limit, offset]
    );
    res.json({ users, total, page, totalPages: Math.ceil(total / limit) });
  } catch (err) {
    console.error('Admin list users error:', err);
    res.status(500).json({ error: 'Failed to fetch users.' });
  }
});

// ── GET /api/admin/users/:id ── Get single user
router.get('/users/:id', async (req, res) => {
  try {
    const [users] = await db.query(
      'SELECT id, username, email, role, is_premium, is_verified, security_score, created_at, updated_at FROM users WHERE id = ?',
      [req.params.id]
    );
    if (users.length === 0) return res.status(404).json({ error: 'User not found.' });
    res.json({ user: users[0] });
  } catch (err) {
    console.error('Admin get user error:', err);
    res.status(500).json({ error: 'Failed to fetch user.' });
  }
});

// ── POST /api/admin/users ── Add new user
router.post('/users', validate(createUserSchema), async (req, res) => {
  try {
    const { username, email, password, role } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Username, email, and password are required.' });
    }

    const [existing] = await db.query('SELECT id FROM users WHERE email = ? OR username = ?', [email, username]);
    if (existing.length > 0) {
      return res.status(409).json({ error: 'Username or email already exists.' });
    }

    const salt = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);

    const [result] = await db.query(
      'INSERT INTO users (username, email, password_hash, role, is_verified) VALUES (?, ?, ?, ?, 1)',
      [username, email, passwordHash, role || 'user']
    );

    logAction(req.user.id, 'user_create', 'user', result.insertId, { username, email, role }, req.ip);
    res.status(201).json({ message: 'User created.', userId: result.insertId });
  } catch (err) {
    console.error('Admin add user error:', err);
    res.status(500).json({ error: 'Failed to create user.' });
  }
});

// ── PUT /api/admin/users/:id ── Edit user
router.put('/users/:id', validate(updateUserSchema), async (req, res) => {
  try {
    const { username, email, role, is_premium, password } = req.body;
    const userId = req.params.id;

    // Prevent admin from demoting themselves
    if (parseInt(userId) === req.user.id && role && role !== 'admin') {
      return res.status(400).json({ error: 'You cannot change your own role.' });
    }

    const fields = [];
    const values = [];

    if (username) { fields.push('username = ?'); values.push(username); }
    if (email) { fields.push('email = ?'); values.push(email); }
    if (role) { fields.push('role = ?'); values.push(role); }
    if (is_premium !== undefined) { fields.push('is_premium = ?'); values.push(is_premium ? 1 : 0); }
    if (password) {
      const salt = await bcrypt.genSalt(12);
      const hash = await bcrypt.hash(password, salt);
      fields.push('password_hash = ?');
      values.push(hash);
    }

    if (fields.length === 0) {
      return res.status(400).json({ error: 'No fields to update.' });
    }

    values.push(userId);
    await db.query(`UPDATE users SET ${fields.join(', ')} WHERE id = ?`, values);

    logAction(req.user.id, 'user_update', 'user', parseInt(userId), { fields: Object.keys(req.body) }, req.ip);
    res.json({ message: 'User updated.' });
  } catch (err) {
    console.error('Admin edit user error:', err);
    res.status(500).json({ error: 'Failed to update user.' });
  }
});

// ── DELETE /api/admin/users/:id ── Delete user
router.delete('/users/:id', async (req, res) => {
  try {
    const userId = req.params.id;

    if (parseInt(userId) === req.user.id) {
      return res.status(400).json({ error: 'You cannot delete your own account.' });
    }

    const [result] = await db.query('DELETE FROM users WHERE id = ?', [userId]);
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'User not found.' });
    }

    logAction(req.user.id, 'user_delete', 'user', parseInt(userId), null, req.ip);
    res.json({ message: 'User deleted.' });
  } catch (err) {
    console.error('Admin delete user error:', err);
    res.status(500).json({ error: 'Failed to delete user.' });
  }
});

// ── PATCH /api/admin/users/:id/block ── Block user
router.patch('/users/:id/block', async (req, res) => {
  try {
    const userId = req.params.id;

    if (parseInt(userId) === req.user.id) {
      return res.status(400).json({ error: 'You cannot block yourself.' });
    }

    await db.query('UPDATE users SET is_blocked = 1 WHERE id = ?', [userId]);
    logAction(req.user.id, 'user_block', 'user', parseInt(userId), null, req.ip);
    res.json({ message: 'User blocked.' });
  } catch (err) {
    console.error('Admin block user error:', err);
    res.status(500).json({ error: 'Failed to block user.' });
  }
});

// ── PATCH /api/admin/users/:id/unblock ── Unblock user
router.patch('/users/:id/unblock', async (req, res) => {
  try {
    await db.query('UPDATE users SET is_blocked = 0 WHERE id = ?', [req.params.id]);
    logAction(req.user.id, 'user_unblock', 'user', parseInt(req.params.id), null, req.ip);
    res.json({ message: 'User unblocked.' });
  } catch (err) {
    console.error('Admin unblock user error:', err);
    res.status(500).json({ error: 'Failed to unblock user.' });
  }
});

// ── GET /api/admin/stats ── Dashboard stats
router.get('/stats', async (req, res) => {
  try {
    let totalUsers = 0, blockedUsers = 0, premiumUsers = 0, totalScans = 0, phishingDetected = 0;
    let scanTrend = [], topDomains = [];

    try {
      const [[r]] = await db.query('SELECT COUNT(*) as c FROM users');
      totalUsers = r.c;
    } catch(e) { console.error('stats: users count failed', e.message); }

    try {
      const [[r]] = await db.query('SELECT COUNT(*) as c FROM users WHERE is_blocked = 1');
      blockedUsers = r.c;
    } catch(e) { console.error('stats: blocked count failed', e.message); }

    try {
      const [[r]] = await db.query('SELECT COUNT(*) as c FROM users WHERE is_premium = 1');
      premiumUsers = r.c;
    } catch(e) { console.error('stats: premium count failed', e.message); }

    try {
      const [[r]] = await db.query('SELECT COUNT(*) as c FROM url_scans');
      totalScans = r.c;
    } catch(e) { console.error('stats: scans count failed', e.message); }

    try {
      const [[r]] = await db.query("SELECT COUNT(*) as c FROM url_scans WHERE classification = 'Phishing'");
      phishingDetected = r.c;
    } catch(e) { console.error('stats: phishing count failed', e.message); }

    try {
      const [rows] = await db.query(
        `SELECT DATE(created_at) as date, COUNT(*) as count 
         FROM url_scans 
         WHERE created_at >= DATE_SUB(CURDATE(), INTERVAL 30 DAY) 
         GROUP BY DATE(created_at) 
         ORDER BY date ASC`
      );
      scanTrend = rows;
    } catch(e) { console.error('stats: scan trend failed', e.message); }

    try {
      const [rows] = await db.query(
        `SELECT SUBSTRING_INDEX(SUBSTRING_INDEX(REPLACE(REPLACE(url, 'https://', ''), 'http://', ''), '/', 1), '?', 1) as domain, COUNT(*) as count 
         FROM url_scans 
         WHERE classification = 'Phishing' 
         GROUP BY domain 
         ORDER BY count DESC 
         LIMIT 10`
      );
      topDomains = rows;
    } catch(e) { console.error('stats: top domains failed', e.message); }

    res.json({ totalUsers, blockedUsers, premiumUsers, totalScans, phishingDetected, scanTrend, topDomains });
  } catch (err) {
    console.error('Admin stats error:', err);
    res.status(500).json({ error: 'Failed to fetch stats.' });
  }
});

// ── GET /api/admin/audit-logs ── Audit trail
router.get('/audit-logs', validate(auditQuerySchema, 'query'), async (req, res) => {
  try {
    const { page, limit, userId, action } = req.query;
    const offset = (page - 1) * limit;
    const conditions = [];
    const values = [];
    if (userId) { conditions.push('a.user_id = ?'); values.push(userId); }
    if (action) { conditions.push('a.action = ?'); values.push(action); }
    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    const [[{ total }]] = await db.query(`SELECT COUNT(*) as total FROM audit_logs a ${where}`, values);
    const [logs] = await db.query(
      `SELECT a.*, u.username FROM audit_logs a LEFT JOIN users u ON a.user_id = u.id ${where} ORDER BY a.created_at DESC LIMIT ? OFFSET ?`,
      [...values, limit, offset]
    );
    res.json({ logs, total, page, totalPages: Math.ceil(total / limit) });
  } catch (err) {
    console.error('Audit logs error:', err);
    res.status(500).json({ error: 'Failed to fetch audit logs.' });
  }
});

// ── GET /api/admin/scans ── Recent scans (all users)
router.get('/scans', async (req, res) => {
  try {
    const [scans] = await db.query(
      `SELECT s.id, s.url, s.risk_score, s.classification, s.created_at, u.username 
       FROM url_scans s 
       JOIN users u ON s.user_id = u.id 
       ORDER BY s.created_at DESC 
       LIMIT 50`
    );
    res.json({ scans });
  } catch (err) {
    console.error('Admin scans error:', err);
    res.status(500).json({ error: 'Failed to fetch scans.' });
  }
});

module.exports = router;
