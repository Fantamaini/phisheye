const db = require('../config/db');
const { getScoreInterpretation } = require('../utils/scoreCalculator');

async function getDashboard(req, res) {
  try {
    const userId = req.user.id;

    const [[user]] = await db.query(
      'SELECT id, username, email, role, is_premium, security_score FROM users WHERE id = ?',
      [userId]
    );

    const [[{ urlCount }]] = await db.query('SELECT COUNT(*) as urlCount FROM url_scans WHERE user_id = ?', [userId]);
    const [[{ emailCount }]] = await db.query('SELECT COUNT(*) as emailCount FROM email_scans WHERE user_id = ?', [userId]);

    const [[{ phishingUrls }]] = await db.query(
      "SELECT COUNT(*) as phishingUrls FROM url_scans WHERE user_id = ? AND classification = 'Phishing'",
      [userId]
    );
    const [[{ phishingEmails }]] = await db.query(
      "SELECT COUNT(*) as phishingEmails FROM email_scans WHERE user_id = ? AND classification = 'Phishing'",
      [userId]
    );

    const [weeklyData] = await db.query(
      `SELECT DATE(created_at) as date, COUNT(*) as count
       FROM url_scans WHERE user_id = ? AND created_at >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)
       GROUP BY DATE(created_at) ORDER BY date ASC`,
      [userId]
    );

    const [classificationData] = await db.query(
      'SELECT classification, COUNT(*) as count FROM url_scans WHERE user_id = ? GROUP BY classification',
      [userId]
    );

    const [personaRows] = await db.query(
      'SELECT persona_type, score FROM persona_results WHERE user_id = ? ORDER BY created_at DESC LIMIT 1',
      [userId]
    );

    const [recentScans] = await db.query(
      'SELECT id, url, risk_score, classification, created_at FROM url_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 5',
      [userId]
    );

    // Unread alert count
    const [[{ alertCount }]] = await db.query(
      'SELECT COUNT(*) as alertCount FROM security_alerts WHERE user_id = ? AND is_read = 0',
      [userId]
    );

    res.json({
      user: {
        ...user,
        scoreInterpretation: getScoreInterpretation(user.security_score)
      },
      stats: {
        totalUrlScans: urlCount,
        totalEmailScans: emailCount,
        phishingUrlsDetected: phishingUrls,
        phishingEmailsDetected: phishingEmails
      },
      charts: {
        weeklyScanData: weeklyData,
        classificationBreakdown: classificationData
      },
      persona: personaRows[0] || null,
      recentScans,
      unreadAlerts: alertCount
    });
  } catch (err) {
    console.error('Dashboard error:', err);
    res.status(500).json({ error: 'Failed to load dashboard.' });
  }
}

module.exports = { getDashboard };
