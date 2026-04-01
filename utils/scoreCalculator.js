const db = require('../config/db');

/**
 * Calculate and update user's overall security score
 * Based on: scan activity, persona quiz, detection rates
 */
async function updateSecurityScore(userId) {
  let score = 50; // base score

  // Factor 1: Number of scans (more scanning = more aware, up to +15)
  const [urlScans] = await db.query('SELECT COUNT(*) as cnt FROM url_scans WHERE user_id = ?', [userId]);
  const [emailScans] = await db.query('SELECT COUNT(*) as cnt FROM email_scans WHERE user_id = ?', [userId]);
  const totalScans = urlScans[0].cnt + emailScans[0].cnt;
  score += Math.min(totalScans * 2, 15);

  // Factor 2: Phishing detection rate (finding phishing = learning, up to +15)
  const [phishingDetected] = await db.query(
    'SELECT COUNT(*) as cnt FROM url_scans WHERE user_id = ? AND classification = "Phishing"',
    [userId]
  );
  score += Math.min(phishingDetected[0].cnt * 3, 15);

  // Factor 3: CyberPersona quiz (up to +20)
  const [persona] = await db.query(
    'SELECT score FROM persona_results WHERE user_id = ? ORDER BY created_at DESC LIMIT 1',
    [userId]
  );
  if (persona.length > 0) {
    score += Math.round(persona[0].score / 5); // max +20 from quiz
  }

  // Cap between 0 and 100
  score = Math.max(0, Math.min(100, score));

  // Update in database
  await db.query('UPDATE users SET security_score = ? WHERE id = ?', [score, userId]);

  return score;
}

/**
 * Get interpretation text for a given security score
 */
function getScoreInterpretation(score) {
  if (score >= 80) return { level: 'Excellent', message: 'Highly secure user — great cybersecurity habits!' };
  if (score >= 60) return { level: 'Good', message: 'Moderately secure — keep improving your habits.' };
  if (score >= 40) return { level: 'Average', message: 'Some risky behaviors detected — review security tips.' };
  if (score >= 20) return { level: 'Poor', message: 'Risky user behavior — significant improvement needed.' };
  return { level: 'Critical', message: 'Very risky user behavior — immediate action recommended!' };
}

module.exports = { updateSecurityScore, getScoreInterpretation };
