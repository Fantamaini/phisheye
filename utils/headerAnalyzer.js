/**
 * Email Header Analyzer
 * Parses raw email headers and evaluates SPF, DKIM, DMARC, Reply-To, Received chain, X-Mailer.
 */

/**
 * Parse raw email headers into a Map<lowerName, string[]>.
 * Handles folded headers (continuation lines starting with whitespace).
 *
 * @param {string} raw
 * @returns {Map<string, string[]>}
 */
function parseHeaders(raw) {
  const headers = new Map();
  // Unfold: replace CRLF or LF followed by whitespace with a single space
  const unfolded = raw.replace(/\r?\n[ \t]+/g, ' ');
  const lines = unfolded.split(/\r?\n/);

  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx < 1) continue;
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (!headers.has(name)) headers.set(name, []);
    headers.get(name).push(value);
  }
  return headers;
}

/**
 * Analyze parsed headers for phishing / spoofing indicators.
 *
 * @param {string} rawHeaders
 * @returns {{ spfResult: string, dkimResult: string, dmarcPolicy: string, riskScore: number, classification: string, findings: string[] }}
 */
function analyzeHeaders(rawHeaders) {
  const headers = parseHeaders(rawHeaders);
  const findings = [];
  let riskScore = 0;

  // --- SPF ---
  let spfResult = 'none';
  const receivedSpf = headers.get('received-spf')?.[0] || '';
  const authResults = (headers.get('authentication-results') || []).join(' ').toLowerCase();

  if (/\bpass\b/i.test(receivedSpf)) {
    spfResult = 'pass';
  } else if (/\bfail\b/i.test(receivedSpf)) {
    spfResult = 'fail';
    riskScore += 20;
    findings.push('SPF check failed — sender IP not authorised for this domain.');
  } else if (/\bsoftfail\b/i.test(receivedSpf)) {
    spfResult = 'softfail';
    riskScore += 10;
    findings.push('SPF soft-fail — sender IP is not recommended for this domain.');
  } else if (/\bneutral\b/i.test(receivedSpf)) {
    spfResult = 'neutral';
  } else {
    // Try authentication-results header
    if (/spf=pass/i.test(authResults)) spfResult = 'pass';
    else if (/spf=fail/i.test(authResults)) { spfResult = 'fail'; riskScore += 20; findings.push('SPF check failed (via Authentication-Results).'); }
    else if (/spf=softfail/i.test(authResults)) { spfResult = 'softfail'; riskScore += 10; findings.push('SPF soft-fail (via Authentication-Results).'); }
    else { spfResult = 'none'; riskScore += 10; findings.push('No SPF record found — sender domain may be spoofed.'); }
  }

  // --- DKIM ---
  let dkimResult = 'none';
  if (/dkim=pass/i.test(authResults)) {
    dkimResult = 'pass';
  } else if (/dkim=fail/i.test(authResults)) {
    dkimResult = 'fail';
    riskScore += 25;
    findings.push('DKIM signature verification failed — email may be tampered.');
  } else if (/dkim=(?:none|missing|neutral)/i.test(authResults) || !authResults.includes('dkim')) {
    dkimResult = 'none';
    riskScore += 15;
    findings.push('No DKIM signature — email authenticity cannot be verified.');
  }

  // --- DMARC ---
  let dmarcPolicy = 'none';
  if (/dmarc=pass/i.test(authResults)) {
    dmarcPolicy = 'pass';
  } else if (/dmarc=fail/i.test(authResults)) {
    dmarcPolicy = 'fail';
    riskScore += 20;
    findings.push('DMARC check failed — email does not comply with sender policy.');
  } else if (/dmarc=(?:none|missing)/i.test(authResults) || !authResults.includes('dmarc')) {
    dmarcPolicy = 'none';
    riskScore += 10;
    findings.push('No DMARC policy — domain has no enforcement against spoofing.');
  } else {
    const pMatch = authResults.match(/dmarc=(\w+)/i);
    if (pMatch) dmarcPolicy = pMatch[1].toLowerCase();
  }

  // --- Reply-To mismatch ---
  const from = headers.get('from')?.[0] || '';
  const replyTo = headers.get('reply-to')?.[0] || '';
  if (replyTo && from) {
    const fromDomain = extractEmailDomain(from);
    const replyDomain = extractEmailDomain(replyTo);
    if (fromDomain && replyDomain && fromDomain !== replyDomain) {
      riskScore += 30;
      findings.push(`Reply-To domain (${replyDomain}) differs from From domain (${fromDomain}) — common phishing tactic.`);
    }
  }

  // --- Received chain inconsistencies ---
  const received = headers.get('received') || [];
  if (received.length > 7) {
    riskScore += 10;
    findings.push(`Unusually long Received chain (${received.length} hops) — may indicate routing obfuscation.`);
  }
  // Check for IP-only senders in Received (no hostname)
  const ipOnlyPattern = /from\s+(\d{1,3}\.){3}\d{1,3}\s/i;
  const ipOnlyCount = received.filter(r => ipOnlyPattern.test(r)).length;
  if (ipOnlyCount > 0) {
    riskScore += 10;
    findings.push(`${ipOnlyCount} Received header(s) show IP-only sender with no hostname — suspicious.`);
  }

  // --- X-Mailer / User-Agent ---
  const xMailer = headers.get('x-mailer')?.[0] || headers.get('user-agent')?.[0] || '';
  const suspiciousMailers = ['massmailer', 'bulk', 'campaign', 'phpmailer', 'sendblaster'];
  if (xMailer && suspiciousMailers.some(s => xMailer.toLowerCase().includes(s))) {
    riskScore += 15;
    findings.push(`Suspicious mailer detected: "${xMailer}" — commonly used for bulk phishing campaigns.`);
  }

  // --- Subject urgency keywords ---
  const subject = headers.get('subject')?.[0] || '';
  const urgencyKeywords = ['urgent', 'action required', 'verify', 'suspended', 'confirm', 'account', 'password', 'login', 'click here', 'limited time'];
  const matchedKeywords = urgencyKeywords.filter(k => subject.toLowerCase().includes(k));
  if (matchedKeywords.length >= 2) {
    riskScore += 15;
    findings.push(`Subject contains urgency keywords: ${matchedKeywords.join(', ')}`);
  }

  // --- Classification ---
  let classification;
  if (riskScore >= 60) classification = 'Phishing';
  else if (riskScore >= 30) classification = 'Suspicious';
  else classification = 'Legitimate';

  return {
    spfResult,
    dkimResult,
    dmarcPolicy,
    riskScore: Math.min(riskScore, 100),
    classification,
    findings
  };
}

function extractEmailDomain(headerValue) {
  const match = headerValue.match(/<[^@]+@([^>]+)>/) || headerValue.match(/@([\w.-]+)/);
  return match ? match[1].toLowerCase() : null;
}

module.exports = { parseHeaders, analyzeHeaders };
