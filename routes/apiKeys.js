const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const Joi = require('joi');
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const validate = require('../middleware/validate');

const createKeySchema = Joi.object({
  name: Joi.string().min(1).max(100).required()
});

/**
 * @swagger
 * /api/user/api-keys:
 *   get:
 *     summary: List API keys for the authenticated user
 *     tags: [API Keys]
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT id, name, last_used_at, created_at, is_active
       FROM api_keys WHERE user_id = ? ORDER BY created_at DESC`,
      [req.user.id]
    );
    res.json({ keys: rows });
  } catch (err) {
    console.error('[ApiKeys] GET error:', err.message);
    res.status(500).json({ error: 'Failed to fetch API keys.' });
  }
});

/**
 * @swagger
 * /api/user/api-keys:
 *   post:
 *     summary: Create a new API key (returned only once)
 *     tags: [API Keys]
 */
router.post('/', authenticate, validate(createKeySchema), async (req, res) => {
  try {
    const { name } = req.body;

    // Max 5 active keys
    const [[{ count }]] = await db.query(
      'SELECT COUNT(*) AS count FROM api_keys WHERE user_id = ? AND is_active = 1',
      [req.user.id]
    );
    if (count >= 5) {
      return res.status(400).json({ error: 'Maximum 5 active API keys allowed.' });
    }

    const rawKey = crypto.randomBytes(32).toString('hex');
    const keyHash = crypto.createHash('sha256').update(rawKey).digest('hex');

    const [result] = await db.query(
      'INSERT INTO api_keys (user_id, key_hash, name) VALUES (?, ?, ?)',
      [req.user.id, keyHash, name]
    );

    res.status(201).json({
      id: result.insertId,
      name,
      key: rawKey, // shown only once
      message: 'Store this key securely — it will not be shown again.'
    });
  } catch (err) {
    console.error('[ApiKeys] POST error:', err.message);
    res.status(500).json({ error: 'Failed to create API key.' });
  }
});

/**
 * @swagger
 * /api/user/api-keys/{id}:
 *   patch:
 *     summary: Rename an API key
 *     tags: [API Keys]
 */
router.patch('/:id', authenticate, validate(createKeySchema), async (req, res) => {
  try {
    const [result] = await db.query(
      'UPDATE api_keys SET name = ? WHERE id = ? AND user_id = ?',
      [req.body.name, req.params.id, req.user.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'API key not found.' });
    res.json({ message: 'API key renamed.' });
  } catch (err) {
    console.error('[ApiKeys] PATCH error:', err.message);
    res.status(500).json({ error: 'Failed to rename API key.' });
  }
});

/**
 * @swagger
 * /api/user/api-keys/{id}:
 *   delete:
 *     summary: Revoke an API key
 *     tags: [API Keys]
 */
router.delete('/:id', authenticate, async (req, res) => {
  try {
    const [result] = await db.query(
      'UPDATE api_keys SET is_active = 0 WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'API key not found.' });
    res.json({ message: 'API key revoked.' });
  } catch (err) {
    console.error('[ApiKeys] DELETE error:', err.message);
    res.status(500).json({ error: 'Failed to revoke API key.' });
  }
});

module.exports = router;
