const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const adminAuth = require('../middleware/adminAuth');
const { transporter } = require('../utils/mailer');

/**
 * @swagger
 * /api/admin/simulations:
 *   post:
 *     summary: Create and send a phishing simulation (admin only)
 *     tags: [Simulations]
 */
router.post('/', authenticate, adminAuth, async (req, res) => {
  try {
    const { subject, body, target_type, target_user_ids } = req.body;

    if (!subject || !body) {
      return res.status(400).json({ error: 'subject and body are required.' });
    }
    if (!['all', 'specific'].includes(target_type)) {
      return res.status(400).json({ error: 'target_type must be "all" or "specific".' });
    }
    if (target_type === 'specific' && (!Array.isArray(target_user_ids) || !target_user_ids.length)) {
      return res.status(400).json({ error: 'target_user_ids required for specific targeting.' });
    }

    const token = crypto.randomBytes(32).toString('hex');

    const [simResult] = await db.query(
      'INSERT INTO phishing_simulations (admin_id, subject, body, target_type, token, status) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, subject, body, target_type, token, 'sent']
    );
    const simId = simResult.insertId;

    // Get target users
    let targetUsers;
    if (target_type === 'all') {
      const [rows] = await db.query(
        'SELECT id, email, username FROM users WHERE is_blocked = 0 AND is_verified = 1 AND role != "admin"'
      );
      targetUsers = rows;
    } else {
      const placeholders = target_user_ids.map(() => '?').join(',');
      const [rows] = await db.query(
        `SELECT id, email, username FROM users WHERE id IN (${placeholders}) AND is_blocked = 0`,
        target_user_ids
      );
      targetUsers = rows;

      // Record specific targets
      if (rows.length) {
        const values = rows.map(u => [simId, u.id]);
        await db.query(
          'INSERT INTO simulation_targets (simulation_id, user_id) VALUES ?',
          [values]
        );
      }
    }

    // Send emails (non-blocking, batched)
    const trackingBase = `${process.env.APP_URL}/api/track/sim/${token}`;
    let sent = 0;
    for (const user of targetUsers) {
      const trackUrl = `${trackingBase}?uid=${user.id}`;
      const emailBody = body.replace(/\{\{track_link\}\}/g, trackUrl);

      transporter.sendMail({
        from: `"PhishEye Security" <${process.env.FROM_EMAIL}>`,
        to: user.email,
        subject,
        html: emailBody
      }).then(() => { sent++; }).catch(err => {
        console.error(`[Simulations] Failed to send to ${user.email}:`, err.message);
      });
    }

    res.status(201).json({
      id: simId,
      token,
      targets: targetUsers.length,
      message: `Simulation created. Emails queued for ${targetUsers.length} users.`
    });
  } catch (err) {
    console.error('[Simulations] POST error:', err.message);
    res.status(500).json({ error: 'Failed to create simulation.' });
  }
});

/**
 * @swagger
 * /api/admin/simulations:
 *   get:
 *     summary: List all phishing simulations (admin only)
 *     tags: [Simulations]
 */
router.get('/', authenticate, adminAuth, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT ps.id, ps.subject, ps.target_type, ps.status, ps.created_at,
              COUNT(DISTINCT sc.id) AS total_clicks,
              COUNT(DISTINCT sc.user_id) AS unique_clickers
       FROM phishing_simulations ps
       LEFT JOIN simulation_clicks sc ON ps.id = sc.simulation_id
       WHERE ps.admin_id = ?
       GROUP BY ps.id
       ORDER BY ps.created_at DESC`,
      [req.user.id]
    );
    res.json({ simulations: rows });
  } catch (err) {
    console.error('[Simulations] GET error:', err.message);
    res.status(500).json({ error: 'Failed to fetch simulations.' });
  }
});

/**
 * @swagger
 * /api/admin/simulations/{id}/stats:
 *   get:
 *     summary: Get detailed stats for a simulation (admin only)
 *     tags: [Simulations]
 */
router.get('/:id/stats', authenticate, adminAuth, async (req, res) => {
  try {
    const [[sim]] = await db.query(
      'SELECT * FROM phishing_simulations WHERE id = ? AND admin_id = ?',
      [req.params.id, req.user.id]
    );
    if (!sim) return res.status(404).json({ error: 'Simulation not found.' });

    const [clicks] = await db.query(
      `SELECT sc.clicked_at, sc.ip_address, u.username, u.email
       FROM simulation_clicks sc
       JOIN users u ON sc.user_id = u.id
       WHERE sc.simulation_id = ?
       ORDER BY sc.clicked_at DESC`,
      [req.params.id]
    );

    const [[{ targets }]] = await db.query(
      `SELECT COUNT(*) AS targets FROM simulation_targets WHERE simulation_id = ?`,
      [req.params.id]
    );

    res.json({
      simulation: { id: sim.id, subject: sim.subject, target_type: sim.target_type, status: sim.status, created_at: sim.created_at },
      total_targets: Number(targets),
      total_clicks: clicks.length,
      unique_clickers: new Set(clicks.map(c => c.username)).size,
      clicks
    });
  } catch (err) {
    console.error('[Simulations] stats error:', err.message);
    res.status(500).json({ error: 'Failed to fetch stats.' });
  }
});

module.exports = router;
