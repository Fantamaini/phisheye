const express = require('express');
const router = express.Router();
const authenticate = require('../middleware/auth');
const { getQuestionsHandler, submitQuiz, getResult } = require('../controllers/personaController');

router.get('/questions', authenticate, getQuestionsHandler);
router.post('/submit', authenticate, submitQuiz);
router.get('/result', authenticate, getResult);

module.exports = router;
