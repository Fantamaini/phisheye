const express = require('express');
const router = express.Router();
const db = require('../config/db');

/**
 * @swagger
 * /api/reputation/{domain}:
 *   get:
 *     summary: Get community reputation for a domain (public)
 *     tags: [Reputation]
 *     parameters:
 *       - in: path
 *         name: domain
 *         required: true
 *         schema:
 *           type: string
 */
router.get('/:domain', async (req, res) => {
  try {
    const domain = req.params.domain.toLowerCase().trim();

    const [rows] = await db.query(
      `SELECT domain, total_scans, phishing_count, community_score, last_seen
       FROM domain_reputation WHERE domain = ?`,
      [domain]
    );

    if (!rows.length) {
      return res.json({
        domain,
        total_scans: 0,
        phishing_count: 0,
        community_score: null,
        last_seen: null,
        verdict: 'Unknown'
      });
    }

    const rep = rows[0];
    let verdict = 'Clean';
    if (rep.community_score >= 70) verdict = 'Phishing';
    else if (rep.community_score >= 40) verdict = 'Suspicious';

    res.json({ ...rep, verdict });
  } catch (err) {
    console.error('[Reputation] Error:', err.message);
    res.status(500).json({ error: 'Failed to fetch reputation.' });
  }
});

module.exports = router;
