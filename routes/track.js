const express = require('express');
const router = express.Router();
const db = require('../config/db');

/**
 * @swagger
 * /api/track/sim/{token}:
 *   get:
 *     summary: Track a simulation link click and redirect to education page
 *     tags: [Track]
 *     parameters:
 *       - in: path
 *         name: token
 *         required: true
 *         schema:
 *           type: string
 *       - in: query
 *         name: uid
 *         required: true
 *         schema:
 *           type: integer
 */
router.get('/sim/:token', async (req, res) => {
  try {
    const { token } = req.params;
    const userId = parseInt(req.query.uid, 10);

    if (!token || token.length !== 64 || !/^[a-f0-9]+$/.test(token)) {
      return res.redirect('/');
    }

    const [[sim]] = await db.query(
      'SELECT id FROM phishing_simulations WHERE token = ?',
      [token]
    );

    if (sim && userId) {
      // Log click (INSERT IGNORE prevents duplicate clicks from same user)
      await db.query(
        `INSERT IGNORE INTO simulation_clicks (simulation_id, user_id, ip_address)
         VALUES (?, ?, ?)`,
        [sim.id, isNaN(userId) ? null : userId, req.ip]
      ).catch(() => {}); // non-fatal
    }

    // Always redirect to education page
    res.redirect('/pages/education');
  } catch (err) {
    console.error('[Track] error:', err.message);
    res.redirect('/');
  }
});

module.exports = router;
