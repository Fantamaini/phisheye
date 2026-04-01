const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');

/**
 * @swagger
 * /api/leaderboard:
 *   get:
 *     summary: Get leaderboard by type and period
 *     tags: [Leaderboard]
 *     parameters:
 *       - in: query
 *         name: type
 *         schema:
 *           type: string
 *           enum: [scans, phishing, quiz]
 *       - in: query
 *         name: period
 *         schema:
 *           type: string
 *           enum: [week, month, all]
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const type = req.query.type || 'scans';
    const period = req.query.period || 'all';

    if (!['scans', 'phishing', 'quiz'].includes(type)) {
      return res.status(400).json({ error: 'type must be scans, phishing, or quiz.' });
    }
    if (!['week', 'month', 'all'].includes(period)) {
      return res.status(400).json({ error: 'period must be week, month, or all.' });
    }

    let dateFilter = '';
    if (period === 'week')  dateFilter = 'AND s.created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)';
    if (period === 'month') dateFilter = 'AND s.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)';

    let rows;

    if (type === 'scans') {
      [rows] = await db.query(
        `SELECT u.id AS user_id, u.username,
                COUNT(*) AS score,
                'total scans' AS label
         FROM url_scans s JOIN users u ON s.user_id = u.id
         WHERE 1=1 ${dateFilter}
         GROUP BY s.user_id, u.username
         ORDER BY score DESC LIMIT 20`
      );
    } else if (type === 'phishing') {
      [rows] = await db.query(
        `SELECT u.id AS user_id, u.username,
                SUM(s.classification = 'Phishing') AS score,
                'phishing found' AS label
         FROM url_scans s JOIN users u ON s.user_id = u.id
         WHERE 1=1 ${dateFilter}
         GROUP BY s.user_id, u.username
         ORDER BY score DESC LIMIT 20`
      );
    } else {
      // quiz — not time-filtered (sessions don't have easy period split)
      [rows] = await db.query(
        `SELECT u.id AS user_id, u.username,
                MAX(gs.score) AS score,
                'best quiz score' AS label
         FROM game_sessions gs JOIN users u ON gs.user_id = u.id
         GROUP BY gs.user_id, u.username
         ORDER BY score DESC LIMIT 20`
      );
    }

    // Mark current user's rank
    const currentUserId = req.user.id;
    const leaderboard = rows.map((r, i) => ({
      rank: i + 1,
      username: r.username,
      score: Number(r.score || 0),
      label: r.label,
      isCurrentUser: r.user_id === currentUserId
    }));

    res.json({ type, period, leaderboard });
  } catch (err) {
    console.error('[Leaderboard] error:', err.message);
    res.status(500).json({ error: 'Failed to fetch leaderboard.' });
  }
});

module.exports = router;
