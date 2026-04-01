const db = require('../config/db');
const { getQuestions, calculatePersona } = require('../utils/personaEngine');
const { updateSecurityScore } = require('../utils/scoreCalculator');

async function getQuestionsHandler(req, res) {
  res.json({ questions: getQuestions() });
}

async function submitQuiz(req, res) {
  try {
    const { answers } = req.body;
    if (!Array.isArray(answers) || answers.length === 0) {
      return res.status(400).json({ error: 'Answers array is required.' });
    }

    const result = calculatePersona(answers);

    await db.query(
      'INSERT INTO persona_results (user_id, score, persona_type, answers) VALUES (?, ?, ?, ?)',
      [req.user.id, result.score, result.personaType, JSON.stringify(answers)]
    );

    await updateSecurityScore(req.user.id);

    res.json(result);
  } catch (err) {
    console.error('Persona submit error:', err);
    res.status(500).json({ error: 'Failed to submit quiz.' });
  }
}

async function getResult(req, res) {
  try {
    const [rows] = await db.query(
      'SELECT score, persona_type, answers, created_at FROM persona_results WHERE user_id = ? ORDER BY created_at DESC LIMIT 1',
      [req.user.id]
    );

    if (rows.length === 0) return res.json({ result: null });

    const row = rows[0];
    const answers = typeof row.answers === 'string' ? JSON.parse(row.answers) : (row.answers || []);
    const result = calculatePersona(answers);

    res.json({ result: { ...result, createdAt: row.created_at } });
  } catch (err) {
    console.error('Persona result error:', err);
    res.status(500).json({ error: 'Failed to fetch result.' });
  }
}

module.exports = { getQuestionsHandler, submitQuiz, getResult };
