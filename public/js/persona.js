let quizQuestions = [];
let currentAnswers = {};

async function loadQuiz() {
  if (!requireAuth()) return;

  try {
    const data = await apiRequest('/api/persona/questions');
    quizQuestions = data.questions;
    renderQuiz();
  } catch (err) {
    showToast('Failed to load quiz: ' + err.message, 'error');
  }
}

function renderQuiz() {
  const container = document.getElementById('quiz-container');
  container.innerHTML = quizQuestions.map((q, idx) => `
    <div class="quiz-question card">
      <h3>${idx + 1}. ${q.question}</h3>
      <div class="options">
        ${q.options.map(opt => `
          <label class="quiz-option" id="opt-${q.id}-${opt.id}" onclick="selectOption(${q.id}, ${opt.id})">
            ${opt.text}
          </label>
        `).join('')}
      </div>
    </div>
  `).join('');

  container.innerHTML += `
    <div style="text-align:center;margin-top:24px">
      <button class="btn btn-primary btn-lg" onclick="submitQuiz()">🛡️ Reveal My CyberPersona</button>
    </div>
  `;
}

function selectOption(questionId, optionId) {
  // Remove previous selection for this question
  document.querySelectorAll(`[id^="opt-${questionId}-"]`).forEach(el => el.classList.remove('selected'));
  document.getElementById(`opt-${questionId}-${optionId}`).classList.add('selected');
  currentAnswers[questionId] = optionId;
}

async function submitQuiz() {
  const answers = Object.entries(currentAnswers).map(([qId, oId]) => ({
    questionId: parseInt(qId),
    optionId: oId
  }));

  if (answers.length < quizQuestions.length) {
    return showToast('Please answer all questions before submitting.', 'warning');
  }

  try {
    const result = await apiRequest('/api/persona/submit', {
      method: 'POST',
      body: JSON.stringify({ answers })
    });

    displayPersonaResult(result);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function displayPersonaResult(result) {
  const container = document.getElementById('quiz-container');
  container.innerHTML = `
    <div class="card persona-result">
      <div style="font-size:4rem;margin-bottom:16px">🛡️</div>
      <h2>Your CyberPersona</h2>
      <div class="persona-type">${result.personaType}</div>
      <div style="margin:16px 0">
        <div class="risk-score-circle" style="margin:0 auto;width:120px;height:120px;font-size:2rem">${result.score}%</div>
      </div>
      <p class="persona-description">${result.description}</p>
      <h3 style="margin-bottom:16px;color:var(--neon-blue)">Tips to Improve</h3>
      <ul class="tips-list">
        ${result.tips.map(t => `<li>${t}</li>`).join('')}
      </ul>
      <div style="margin-top:32px">
        <a href="/dashboard" class="btn btn-primary">View Dashboard</a>
        <button class="btn btn-secondary" onclick="location.reload()" style="margin-left:8px">Retake Quiz</button>
      </div>
    </div>
  `;
}

document.addEventListener('DOMContentLoaded', loadQuiz);
