const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const { checkAndAwardBadges } = require('../utils/badgeChecker');

/**
 * @swagger
 * /api/game/challenge:
 *   get:
 *     summary: Get a random phishing challenge (without revealing the answer)
 *     tags: [Game]
 *     parameters:
 *       - in: query
 *         name: exclude
 *         description: Comma-separated IDs of challenges already seen this session
 *         schema:
 *           type: string
 */
router.get('/challenge', authenticate, async (req, res) => {
  try {
    const excludeRaw = req.query.exclude || '';
    const excludeIds = excludeRaw
      .split(',')
      .map(id => parseInt(id, 10))
      .filter(id => !isNaN(id));

    let q = 'SELECT id, content, type FROM game_challenges';
    const params = [];
    if (excludeIds.length) {
      q += ` WHERE id NOT IN (${excludeIds.map(() => '?').join(',')})`;
      params.push(...excludeIds);
    }
    q += ' ORDER BY RAND() LIMIT 1';

    const [rows] = await db.query(q, params);
    if (!rows.length) {
      return res.json({ done: true, message: 'You have seen all available challenges!' });
    }

    res.json(rows[0]); // is_phishing intentionally omitted
  } catch (err) {
    console.error('[Game] challenge error:', err.message);
    res.status(500).json({ error: 'Failed to fetch challenge.' });
  }
});

/**
 * @swagger
 * /api/game/answer:
 *   post:
 *     summary: Submit an answer to a challenge
 *     tags: [Game]
 */
router.post('/answer', authenticate, async (req, res) => {
  try {
    const { challengeId, answer, sessionId } = req.body;
    if (typeof challengeId !== 'number' && !challengeId) {
      return res.status(400).json({ error: 'challengeId is required.' });
    }
    if (typeof answer !== 'boolean') {
      return res.status(400).json({ error: 'answer must be a boolean.' });
    }

    // Get the correct answer
    const [[challenge]] = await db.query(
      'SELECT id, is_phishing, explanation FROM game_challenges WHERE id = ?',
      [challengeId]
    );
    if (!challenge) return res.status(404).json({ error: 'Challenge not found.' });

    const correct = Boolean(challenge.is_phishing) === Boolean(answer);

    // Update or create game session
    let session;
    if (sessionId) {
      const [[existing]] = await db.query(
        'SELECT id, score, total FROM game_sessions WHERE id = ? AND user_id = ?',
        [sessionId, req.user.id]
      );
      session = existing;
    }

    let newScore, newTotal, currentSessionId;
    if (session) {
      newScore = session.score + (correct ? 1 : 0);
      newTotal = session.total + 1;
      await db.query(
        'UPDATE game_sessions SET score = ?, total = ? WHERE id = ?',
        [newScore, newTotal, session.id]
      );
      currentSessionId = session.id;
    } else {
      newScore = correct ? 1 : 0;
      newTotal = 1;
      const [result] = await db.query(
        'INSERT INTO game_sessions (user_id, score, total) VALUES (?, ?, ?)',
        [req.user.id, newScore, newTotal]
      );
      currentSessionId = result.insertId;
    }

    // After every 10 answers, check badges
    if (newTotal % 10 === 0) {
      checkAndAwardBadges(req.user.id).catch(() => {});
    }

    res.json({
      correct,
      correct_answer: Boolean(challenge.is_phishing),
      explanation: challenge.explanation,
      sessionId: currentSessionId,
      score: newScore,
      total: newTotal
    });
  } catch (err) {
    console.error('[Game] answer error:', err.message);
    res.status(500).json({ error: 'Failed to submit answer.' });
  }
});

/**
 * @swagger
 * /api/game/leaderboard:
 *   get:
 *     summary: Top 20 quiz players by best score (public)
 *     tags: [Game]
 */
router.get('/leaderboard', async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT u.username,
              MAX(gs.score) AS best_score,
              MAX(gs.total) AS total_answered,
              COUNT(gs.id) AS sessions
       FROM game_sessions gs
       JOIN users u ON gs.user_id = u.id
       GROUP BY gs.user_id, u.username
       ORDER BY best_score DESC, total_answered DESC
       LIMIT 20`
    );
    res.json({ leaderboard: rows });
  } catch (err) {
    console.error('[Game] leaderboard error:', err.message);
    res.status(500).json({ error: 'Failed to fetch leaderboard.' });
  }
});

module.exports = router;
