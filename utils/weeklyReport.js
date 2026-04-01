const db = require('../config/db');
const { transporter } = require('./mailer');

/**
 * Send weekly security report emails to all active, verified users.
 */
async function sendWeeklyReports() {
  console.log('[WeeklyReport] Starting weekly report job...');
  try {
    const [users] = await db.query(
      'SELECT id, username, email FROM users WHERE is_verified = 1 AND is_blocked = 0'
    );

    for (const user of users) {
      try {
        await sendReportToUser(user);
      } catch (err) {
        console.error(`[WeeklyReport] Failed for user ${user.id}:`, err.message);
      }
    }

    console.log(`[WeeklyReport] Sent reports to ${users.length} users.`);
  } catch (err) {
    console.error('[WeeklyReport] Fatal error:', err.message);
  }
}

async function sendReportToUser(user) {
  const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);

  const [[urlStats]] = await db.query(
    `SELECT COUNT(*) as total,
            SUM(classification = 'Phishing') as phishing,
            SUM(classification = 'Suspicious') as suspicious,
            SUM(classification = 'Safe') as safe
     FROM url_scans WHERE user_id = ? AND created_at >= ?`,
    [user.id, since]
  );

  const [[emailStats]] = await db.query(
    `SELECT COUNT(*) as total,
            SUM(classification = 'Phishing') as phishing
     FROM email_scans WHERE user_id = ? AND created_at >= ?`,
    [user.id, since]
  );

  const [[scoreRow]] = await db.query(
    'SELECT security_score FROM users WHERE id = ?',
    [user.id]
  );

  const score = scoreRow?.security_score ?? 50;
  const scoreColor = score >= 70 ? '#00ff88' : score >= 40 ? '#ffaa00' : '#ff4444';

  // Don't bother sending if user had no activity
  if (urlStats.total === 0 && emailStats.total === 0) return;

  const html = `
    <div style="background:#0a0e27;color:#e0e0e0;padding:40px;font-family:monospace;max-width:600px;">
      <h1 style="color:#00d4ff;">🛡️ PhishEye — Weekly Security Report</h1>
      <p style="color:#8892a4;">Week of ${since.toDateString()} — ${new Date().toDateString()}</p>
      <p>Hi <strong>${user.username}</strong>,</p>
      <p>Here's your security activity for the past week:</p>

      <table style="width:100%;border-collapse:collapse;margin:20px 0;">
        <tr style="background:#141b2d;">
          <td style="padding:12px;border:1px solid #1e2a45;">URL Scans</td>
          <td style="padding:12px;border:1px solid #1e2a45;color:#00d4ff;">${urlStats.total}</td>
        </tr>
        <tr>
          <td style="padding:12px;border:1px solid #1e2a45;">Phishing URLs detected</td>
          <td style="padding:12px;border:1px solid #1e2a45;color:#ff4444;">${urlStats.phishing || 0}</td>
        </tr>
        <tr style="background:#141b2d;">
          <td style="padding:12px;border:1px solid #1e2a45;">Email Scans</td>
          <td style="padding:12px;border:1px solid #1e2a45;color:#00d4ff;">${emailStats.total}</td>
        </tr>
        <tr>
          <td style="padding:12px;border:1px solid #1e2a45;">Phishing Emails detected</td>
          <td style="padding:12px;border:1px solid #1e2a45;color:#ff4444;">${emailStats.phishing || 0}</td>
        </tr>
        <tr style="background:#141b2d;">
          <td style="padding:12px;border:1px solid #1e2a45;">Security Score</td>
          <td style="padding:12px;border:1px solid #1e2a45;color:${scoreColor};font-weight:bold;">${score}/100</td>
        </tr>
      </table>

      <p style="color:#8892a4;font-size:12px;">
        Stay vigilant! Visit <a href="${process.env.APP_URL}/dashboard" style="color:#00d4ff;">your dashboard</a> for more details.
      </p>
    </div>
  `;

  await transporter.sendMail({
    from: `"PhishEye Reports" <${process.env.FROM_EMAIL}>`,
    to: user.email,
    subject: '🛡️ Your Weekly PhishEye Security Report',
    html
  });
}

module.exports = { sendWeeklyReports };
