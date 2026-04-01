const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const validate = require('../middleware/validate');
const { addDomainSchema } = require('../validators/monitor');

/**
 * @swagger
 * /api/monitor/domains:
 *   get:
 *     summary: List monitored domains for the current user
 *     tags: [Monitor]
 */
router.get('/domains', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(
      'SELECT id, domain, created_at FROM monitored_domains WHERE user_id = ? ORDER BY domain',
      [req.user.id]
    );
    res.json({ domains: rows });
  } catch (err) {
    console.error('[Monitor] GET error:', err.message);
    res.status(500).json({ error: 'Failed to fetch monitored domains.' });
  }
});

/**
 * @swagger
 * /api/monitor/domains:
 *   post:
 *     summary: Add a domain to monitor
 *     tags: [Monitor]
 */
router.post('/domains', authenticate, validate(addDomainSchema), async (req, res) => {
  try {
    const { domain } = req.body;
    const domainLower = domain.toLowerCase();

    // Max 20 monitored domains per user
    const [[{ count }]] = await db.query(
      'SELECT COUNT(*) AS count FROM monitored_domains WHERE user_id = ?',
      [req.user.id]
    );
    if (count >= 20) {
      return res.status(400).json({ error: 'Maximum 20 monitored domains allowed.' });
    }

    try {
      const [result] = await db.query(
        'INSERT INTO monitored_domains (user_id, domain) VALUES (?, ?)',
        [req.user.id, domainLower]
      );
      res.status(201).json({ id: result.insertId, domain: domainLower });
    } catch (err) {
      if (err.code === 'ER_DUP_ENTRY') {
        return res.status(409).json({ error: 'Domain is already being monitored.' });
      }
      throw err;
    }
  } catch (err) {
    console.error('[Monitor] POST error:', err.message);
    res.status(500).json({ error: 'Failed to add monitored domain.' });
  }
});

/**
 * @swagger
 * /api/monitor/domains/{id}:
 *   delete:
 *     summary: Remove a monitored domain
 *     tags: [Monitor]
 */
router.delete('/domains/:id', authenticate, async (req, res) => {
  try {
    const [result] = await db.query(
      'DELETE FROM monitored_domains WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Domain not found.' });
    res.json({ message: 'Domain removed from monitoring.' });
  } catch (err) {
    console.error('[Monitor] DELETE error:', err.message);
    res.status(500).json({ error: 'Failed to remove domain.' });
  }
});

module.exports = router;
