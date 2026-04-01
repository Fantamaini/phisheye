const db = require('../config/db');
const { sendSecurityAlert } = require('./mailer');

/**
 * When a URL is classified as Phishing, notify other users who have
 * previously scanned the same domain.
 *
 * @param {string} domain  - The phishing domain (e.g. evil.com)
 * @param {number} scanId  - The triggering scan ID
 * @param {number} scannerUserId - The user who just scanned it (don't alert them)
 */
async function notifyUsersAboutDomain(domain, scanId, scannerUserId) {
  try {
    // Find users who previously scanned this domain (different from the scanner)
    const [rows] = await db.query(
      `SELECT DISTINCT u.id, u.email, u.username
       FROM url_scans s
       JOIN users u ON s.user_id = u.id
       WHERE s.url LIKE ? AND s.user_id != ? AND u.is_blocked = 0`,
      [`%${domain}%`, scannerUserId]
    );

    for (const user of rows) {
      const message = `A URL from domain <strong>${domain}</strong> was just flagged as phishing. You previously scanned a URL from this domain.`;

      // Insert into security_alerts table
      await db.query(
        'INSERT INTO security_alerts (user_id, domain, alert_type, message) VALUES (?, ?, ?, ?)',
        [user.id, domain, 'phishing_domain', message]
      );

      // Send email notification (non-blocking)
      sendSecurityAlert(user.email, domain, message).catch(err => {
        console.error(`[AlertService] Failed to send alert to ${user.email}:`, err.message);
      });
    }
  } catch (err) {
    console.error('[AlertService] Failed to notify users:', err.message);
  }
}

/**
 * Update community domain reputation after a URL scan.
 * Uses ON DUPLICATE KEY UPDATE for upsert behaviour.
 *
 * @param {string} domain
 * @param {boolean} isPhishing
 */
async function updateDomainReputation(domain, isPhishing) {
  try {
    await db.query(
      `INSERT INTO domain_reputation (domain, total_scans, phishing_count, last_seen)
       VALUES (?, 1, ?, NOW())
       ON DUPLICATE KEY UPDATE
         total_scans = total_scans + 1,
         phishing_count = phishing_count + ?,
         community_score = ROUND((phishing_count + ?) / (total_scans + 1) * 100),
         last_seen = NOW()`,
      [domain, isPhishing ? 1 : 0, isPhishing ? 1 : 0, isPhishing ? 1 : 0]
    );
  } catch (err) {
    console.error('[AlertService] updateDomainReputation error:', err.message);
  }
}

module.exports = { notifyUsersAboutDomain, updateDomainReputation };
