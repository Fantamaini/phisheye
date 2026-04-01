const express = require('express');
const router = express.Router();

// ── POST /api/password-checker/check ── Check password strength
router.post('/check', (req, res) => {
  const { password } = req.body;
  if (!password) return res.status(400).json({ error: 'Password is required.' });

  const result = analyzePassword(password);
  res.json(result);
});

/**
 * Analyze password strength
 */
function analyzePassword(password) {
  let score = 0;
  const feedback = [];
  const checks = {};

  // Length
  checks.length = password.length;
  if (password.length >= 8) { score += 15; }
  else { feedback.push('Use at least 8 characters'); }
  if (password.length >= 12) { score += 10; }
  if (password.length >= 16) { score += 10; }

  // Uppercase
  checks.hasUppercase = /[A-Z]/.test(password);
  if (checks.hasUppercase) { score += 10; }
  else { feedback.push('Add uppercase letters'); }

  // Lowercase
  checks.hasLowercase = /[a-z]/.test(password);
  if (checks.hasLowercase) { score += 10; }
  else { feedback.push('Add lowercase letters'); }

  // Numbers
  checks.hasNumbers = /\d/.test(password);
  if (checks.hasNumbers) { score += 10; }
  else { feedback.push('Add numbers'); }

  // Special characters
  checks.hasSpecial = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password);
  if (checks.hasSpecial) { score += 15; }
  else { feedback.push('Add special characters (!@#$%^&*)'); }

  // No common patterns
  const commonPasswords = ['password', '123456', 'qwerty', 'letmein', 'admin', 'welcome', 'monkey', 'dragon'];
  checks.isCommon = commonPasswords.some(cp => password.toLowerCase().includes(cp));
  if (checks.isCommon) {
    score -= 30;
    feedback.push('Avoid common password patterns');
  }

  // No repeated characters
  checks.hasRepeats = /(.)\1{2,}/.test(password);
  if (checks.hasRepeats) {
    score -= 10;
    feedback.push('Avoid repeating characters (e.g., aaa)');
  }

  // No sequential characters
  checks.hasSequential = /(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|012|123|234|345|456|567|678|789)/i.test(password);
  if (checks.hasSequential) {
    score -= 10;
    feedback.push('Avoid sequential characters (e.g., abc, 123)');
  }

  // Entropy estimation (simplified)
  let charsetSize = 0;
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/\d/.test(password)) charsetSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 32;
  const entropy = Math.round(password.length * Math.log2(charsetSize || 1));
  checks.entropy = entropy;

  if (entropy >= 60) score += 20;
  else if (entropy >= 40) score += 10;

  // Cap score
  score = Math.max(0, Math.min(100, score));

  // Strength label
  let strength;
  if (score >= 80) strength = 'Very Strong';
  else if (score >= 60) strength = 'Strong';
  else if (score >= 40) strength = 'Moderate';
  else if (score >= 20) strength = 'Weak';
  else strength = 'Very Weak';

  // Crack time estimation (very simplified)
  let crackTime;
  if (entropy >= 80) crackTime = 'Centuries';
  else if (entropy >= 60) crackTime = 'Years';
  else if (entropy >= 40) crackTime = 'Months';
  else if (entropy >= 28) crackTime = 'Days';
  else crackTime = 'Minutes or less';

  if (feedback.length === 0) {
    feedback.push('Excellent password! Keep it safe.');
  }

  return { score, strength, entropy, crackTime, checks, feedback };
}

module.exports = router;
