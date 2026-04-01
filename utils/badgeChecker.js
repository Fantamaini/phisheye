const db = require('../config/db');

/**
 * Check badge conditions for a user and award any newly earned badges.
 * Uses INSERT IGNORE — safe to call multiple times.
 *
 * @param {number} userId
 * @returns {Promise<Array>} Array of newly awarded badge objects { name, description, icon }
 */
async function checkAndAwardBadges(userId) {
  try {
    const [allBadges] = await db.query('SELECT * FROM badges');
    const [earnedRows] = await db.query(
      'SELECT badge_id FROM user_badges WHERE user_id = ?',
      [userId]
    );
    const alreadyEarned = new Set(earnedRows.map(r => r.badge_id));

    // Gather stats
    const [[scanStats]] = await db.query(
      `SELECT COUNT(*) AS total_scans, SUM(classification = 'Phishing') AS phishing_count
       FROM url_scans WHERE user_id = ?`,
      [userId]
    );
    const [[emailStats]] = await db.query(
      'SELECT COUNT(*) AS total FROM email_scans WHERE user_id = ?',
      [userId]
    );
    const [[bulkStats]] = await db.query(
      'SELECT COUNT(*) AS bulk_count FROM bulk_scan_batches WHERE user_id = ?',
      [userId]
    );
    const [[userInfo]] = await db.query(
      'SELECT totp_enabled, created_at FROM users WHERE id = ?',
      [userId]
    );
    const [[gameStats]] = await db.query(
      `SELECT COALESCE(MAX(score), 0) AS best_score, COALESCE(MAX(total), 0) AS best_total
       FROM game_sessions WHERE user_id = ?`,
      [userId]
    );

    const daysMember = userInfo
      ? Math.floor((Date.now() - new Date(userInfo.created_at).getTime()) / 86400000)
      : 0;

    const totalScans = Number(scanStats?.total_scans || 0) + Number(emailStats?.total || 0);
    const phishingCount = Number(scanStats?.phishing_count || 0);
    const bulkCount = Number(bulkStats?.bulk_count || 0);
    const bestScore = Number(gameStats?.best_score || 0);
    const bestTotal = Number(gameStats?.best_total || 0);
    const hasTOTP = userInfo?.totp_enabled === 1;

    function evaluate(badge) {
      switch (badge.condition_type) {
        case 'total_scans':        return totalScans >= badge.condition_value;
        case 'phishing_detected':  return phishingCount >= badge.condition_value;
        case 'bulk_scan':          return bulkCount >= badge.condition_value;
        case 'days_member':        return daysMember >= badge.condition_value;
        case 'totp_enabled':       return hasTOTP;
        case 'perfect_quiz':       return bestTotal > 0 && bestScore === bestTotal;
        default:                   return false;
      }
    }

    const newlyEarned = [];
    for (const badge of allBadges) {
      if (alreadyEarned.has(badge.id)) continue;
      if (!evaluate(badge)) continue;

      await db.query(
        'INSERT IGNORE INTO user_badges (user_id, badge_id) VALUES (?, ?)',
        [userId, badge.id]
      );
      newlyEarned.push({ name: badge.name, description: badge.description, icon: badge.icon });
    }

    return newlyEarned;
  } catch (err) {
    console.error('[BadgeChecker] Error:', err.message);
    return [];
  }
}

module.exports = { checkAndAwardBadges };
