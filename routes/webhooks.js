const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const validate = require('../middleware/validate');
const { createWebhookSchema, updateWebhookSchema } = require('../validators/webhooks');

/**
 * @swagger
 * /api/webhooks:
 *   get:
 *     summary: List webhooks for the authenticated user
 *     tags: [Webhooks]
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT id, url, events, is_active, created_at
       FROM webhooks WHERE user_id = ? ORDER BY created_at DESC`,
      [req.user.id]
    );
    res.json({ webhooks: rows });
  } catch (err) {
    console.error('[Webhooks] GET error:', err.message);
    res.status(500).json({ error: 'Failed to fetch webhooks.' });
  }
});

/**
 * @swagger
 * /api/webhooks:
 *   post:
 *     summary: Create a new webhook (max 5 per user, HTTPS only)
 *     tags: [Webhooks]
 */
router.post('/', authenticate, validate(createWebhookSchema), async (req, res) => {
  try {
    const { url, events } = req.body;

    const [[{ count }]] = await db.query(
      'SELECT COUNT(*) AS count FROM webhooks WHERE user_id = ? AND is_active = 1',
      [req.user.id]
    );
    if (count >= 5) {
      return res.status(400).json({ error: 'Maximum 5 active webhooks allowed.' });
    }

    const secret = crypto.randomBytes(24).toString('hex');

    const [result] = await db.query(
      'INSERT INTO webhooks (user_id, url, secret, events) VALUES (?, ?, ?, ?)',
      [req.user.id, url, secret, JSON.stringify(events)]
    );

    res.status(201).json({
      id: result.insertId,
      url,
      events,
      secret, // shown once — user must store it to verify signatures
      message: 'Store the secret securely to verify webhook signatures.'
    });
  } catch (err) {
    console.error('[Webhooks] POST error:', err.message);
    res.status(500).json({ error: 'Failed to create webhook.' });
  }
});

/**
 * @swagger
 * /api/webhooks/{id}:
 *   patch:
 *     summary: Update a webhook (url, events, or active state)
 *     tags: [Webhooks]
 */
router.patch('/:id', authenticate, validate(updateWebhookSchema), async (req, res) => {
  try {
    const { url, events, is_active } = req.body;
    const fields = [];
    const values = [];

    if (url !== undefined)       { fields.push('url = ?');       values.push(url); }
    if (events !== undefined)    { fields.push('events = ?');    values.push(JSON.stringify(events)); }
    if (is_active !== undefined) { fields.push('is_active = ?'); values.push(is_active ? 1 : 0); }

    if (!fields.length) return res.status(400).json({ error: 'No fields to update.' });

    values.push(req.params.id, req.user.id);
    const [result] = await db.query(
      `UPDATE webhooks SET ${fields.join(', ')} WHERE id = ? AND user_id = ?`,
      values
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Webhook not found.' });
    res.json({ message: 'Webhook updated.' });
  } catch (err) {
    console.error('[Webhooks] PATCH error:', err.message);
    res.status(500).json({ error: 'Failed to update webhook.' });
  }
});

/**
 * @swagger
 * /api/webhooks/{id}:
 *   delete:
 *     summary: Delete a webhook
 *     tags: [Webhooks]
 */
router.delete('/:id', authenticate, async (req, res) => {
  try {
    const [result] = await db.query(
      'DELETE FROM webhooks WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Webhook not found.' });
    res.json({ message: 'Webhook deleted.' });
  } catch (err) {
    console.error('[Webhooks] DELETE error:', err.message);
    res.status(500).json({ error: 'Failed to delete webhook.' });
  }
});

module.exports = router;
