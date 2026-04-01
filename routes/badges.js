const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');

/**
 * @swagger
 * /api/badges:
 *   get:
 *     summary: Get all badges with earned status for the current user
 *     tags: [Badges]
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT b.id, b.name, b.description, b.icon, b.condition_type, b.condition_value,
              ub.earned_at
       FROM badges b
       LEFT JOIN user_badges ub ON b.id = ub.badge_id AND ub.user_id = ?
       ORDER BY ub.earned_at IS NULL ASC, ub.earned_at DESC`,
      [req.user.id]
    );
    res.json({ badges: rows });
  } catch (err) {
    console.error('[Badges] error:', err.message);
    res.status(500).json({ error: 'Failed to fetch badges.' });
  }
});

module.exports = router;
