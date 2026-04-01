const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');

/**
 * @swagger
 * /api/alerts:
 *   get:
 *     summary: Get unread security alerts for the current user
 *     tags: [Alerts]
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: List of alerts
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const [alerts] = await db.query(
      'SELECT * FROM security_alerts WHERE user_id = ? ORDER BY created_at DESC LIMIT 50',
      [req.user.id]
    );
    const unreadCount = alerts.filter(a => !a.is_read).length;
    res.json({ alerts, unreadCount });
  } catch (err) {
    console.error('Alerts fetch error:', err);
    res.status(500).json({ error: 'Failed to fetch alerts.' });
  }
});

/**
 * @swagger
 * /api/alerts/{id}/read:
 *   patch:
 *     summary: Mark an alert as read
 *     tags: [Alerts]
 */
router.patch('/:id/read', authenticate, async (req, res) => {
  try {
    await db.query(
      'UPDATE security_alerts SET is_read = 1 WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    res.json({ message: 'Alert marked as read.' });
  } catch (err) {
    console.error('Alert update error:', err);
    res.status(500).json({ error: 'Failed to update alert.' });
  }
});

// Mark all as read
router.patch('/read-all', authenticate, async (req, res) => {
  try {
    await db.query(
      'UPDATE security_alerts SET is_read = 1 WHERE user_id = ?',
      [req.user.id]
    );
    res.json({ message: 'All alerts marked as read.' });
  } catch (err) {
    console.error('Alert update error:', err);
    res.status(500).json({ error: 'Failed to update alerts.' });
  }
});

module.exports = router;
