const { analyzeEmail } = require('../utils/emailAnalyzer');

describe('emailAnalyzer', () => {
  test('detects urgency language', async () => {
    const result = await analyzeEmail('Act now! Your account will be suspended within 24 hours.');
    const urgency = result.indicators.find(i => i.type === 'Urgency Language');
    expect(urgency).toBeDefined();
    expect(result.riskScore).toBeGreaterThan(0);
  });

  test('detects credential requests', async () => {
    const result = await analyzeEmail('Please verify your account and enter your password immediately.');
    const cred = result.indicators.find(i => i.type === 'Credential Request');
    expect(cred).toBeDefined();
  });

  test('detects phishing phrases', async () => {
    const result = await analyzeEmail('Congratulations! You have won. Click here to verify your prize.');
    const phishing = result.indicators.find(i => i.type === 'Phishing Phrases');
    expect(phishing).toBeDefined();
  });

  test('detects URL shorteners as suspicious links', async () => {
    const result = await analyzeEmail('Click here: http://bit.ly/abc123 to claim your reward.');
    const links = result.indicators.find(i => i.type === 'Suspicious Links');
    expect(links).toBeDefined();
  });

  test('detects spelling errors', async () => {
    const result = await analyzeEmail('Pleese verifiy your accont information.');
    const typos = result.indicators.find(i => i.type === 'Spelling Errors');
    expect(typos).toBeDefined();
  });

  test('detects generic greeting', async () => {
    const result = await analyzeEmail('Dear Customer, your account needs attention.');
    const greeting = result.indicators.find(i => i.type === 'Generic Greeting');
    expect(greeting).toBeDefined();
  });

  test('classifies clean email as Safe', async () => {
    const result = await analyzeEmail('Hi John, meeting at 3pm tomorrow in the conference room. Best regards, Sarah.');
    expect(result.classification).toBe('Safe');
  });

  test('classifies high-score email as Phishing', async () => {
    const content = `
      URGENT! Dear Customer, verify your account NOW!
      Enter your password and credit card number within 24 hours.
      Your account will be suspended! Click here: http://bit.ly/fake
      Act now or account will be closed! SSN required.
    `;
    const result = await analyzeEmail(content);
    expect(result.classification).toBe('Phishing');
    expect(result.riskScore).toBeGreaterThan(55);
  });

  test('score is capped at 100', async () => {
    const content = 'urgent act now verify account password ssn credit card winner congratulations click here dear customer';
    const result = await analyzeEmail(content);
    expect(result.riskScore).toBeLessThanOrEqual(100);
  });
});
