const { analyzeUrl } = require('../utils/phishingAnalyzer');

describe('phishingAnalyzer', () => {
  test('flags IP address URL as high risk', async () => {
    const result = await analyzeUrl('http://192.168.1.1/login');
    expect(result.riskScore).toBeGreaterThanOrEqual(35); // IP + no HTTPS + keyword
    expect(result.details.ipAddress).toBe(true);
    expect(result.details.https).toBe(false);
  });

  test('rejects invalid octets (255+1)', async () => {
    const result = await analyzeUrl('http://256.256.256.256/');
    // Should NOT flag as IP address — regex should reject 256
    expect(result.details.ipAddress).toBeUndefined();
  });

  test('flags suspicious TLD', async () => {
    const result = await analyzeUrl('https://example.tk/');
    expect(result.details.suspiciousTld).toBe('.tk');
    expect(result.riskScore).toBeGreaterThanOrEqual(10);
  });

  test('detects @ symbol in URL', async () => {
    const result = await analyzeUrl('http://google.com@evil.com/');
    expect(result.riskScore).toBeGreaterThanOrEqual(20);
  });

  test('detects typosquatting', async () => {
    const result = await analyzeUrl('https://paypa1.com/login');
    expect(result.details.typosquatting).toBeDefined();
    expect(result.riskScore).toBeGreaterThanOrEqual(40);
  });

  test('detects brand impersonation', async () => {
    const result = await analyzeUrl('https://paypal.verify-account.evil.com/');
    expect(result.details.brandImpersonation).toBeDefined();
  });

  test('classifies clean URL as Safe', async () => {
    const result = await analyzeUrl('https://example.com/about');
    expect(result.classification).toBe('Safe');
    expect(result.riskScore).toBeLessThanOrEqual(30);
  });

  test('classifies javascript: scheme as Phishing', async () => {
    const result = await analyzeUrl('javascript:alert(1)');
    expect(result.riskScore).toBeGreaterThanOrEqual(61);
    expect(result.classification).toBe('Phishing');
  });

  test('returns Suspicious for malformed URL', async () => {
    const result = await analyzeUrl('not-a-url-at-all');
    expect(result.classification).toBe('Suspicious');
  });

  test('detects excessive subdomains', async () => {
    const result = await analyzeUrl('https://a.b.c.d.evil.com/');
    expect(result.details.subdomainCount).toBeGreaterThan(2);
  });

  test('onStep callback is called for each check', async () => {
    const steps = [];
    await analyzeUrl('https://example.com/', (stepName) => steps.push(stepName));
    expect(steps).toContain('https_check');
    expect(steps).toContain('complete');
    expect(steps.length).toBeGreaterThan(5);
  });
});
