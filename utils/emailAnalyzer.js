const dns = require('dns').promises;

// ── Phishing indicator patterns ───────────────────────────────────────────────
const URGENCY_PHRASES = [
  'act now', 'immediate action', 'urgent', 'expires today',
  'last chance', 'limited time', "don't delay", 'as soon as possible',
  'within 24 hours', 'account will be suspended', 'account will be closed',
  'verify immediately', 'action required', 'respond immediately',
  'time sensitive', 'deadline', 'final warning', 'final notice',
  'respond within', 'hours remaining', 'minutes remaining', 'expires soon',
  'account suspended', 'access restricted', 'immediate attention required',
  // New
  'within 48 hours', 'within 72 hours', 'by end of day', 'today only',
  'your access will be', 'will be terminated', 'will be disabled',
  'must verify', 'must confirm', 'must update', 'must act',
  'failure to', 'if you do not', 'unless you', 'immediately or',
  'compte bloqué', 'vérification requise', 'action immédiate',
  '24 heures', 'complet bloqué', 'accès suspendu'
];

const CREDENTIAL_PHRASES = [
  'verify your account', 'confirm your identity', 'update your information',
  'enter your password', 'login credentials', 'social security number',
  'credit card number', 'bank account', 'verify your email',
  'confirm your password', 'update payment', 'billing information',
  'reset your password', 'unlock your account', 'ssn', 'date of birth',
  'mother\'s maiden name', 'security question', 'pin number',
  'routing number', 'account number', 'cvv', 'expiration date',
  'tax id', 'driver\'s license', 'passport number', 'provide your details',
  // New
  'private key', 'seed phrase', 'recovery phrase', 'wallet password',
  'enter your otp', 'enter the code', 'submit your details',
  'upload your id', 'photo id', 'identity document', 'selfie',
  'carte bancaire', 'numéro de carte', 'mot de passe', 'coordonnées bancaires',
  'numéro de sécurité', 'vérifiez votre identité', 'confirmez votre mot de passe'
];

const PHISHING_PHRASES = [
  'you have won', 'congratulations', 'selected as a winner',
  'claim your prize', 'inheritance', 'nigerian prince',
  'wire transfer', 'western union', 'moneygram',
  'click here to verify', 'click the link below', 'click here immediately',
  'dear customer', 'dear user', 'dear valued', 'dear member',
  'we noticed unusual activity', 'unauthorized access',
  'your account has been compromised', 'security alert',
  'free gift', 'free trial', 'you\'ve been selected', 'lucky winner',
  'unclaimed funds', 'pending package', 'verify your identity now',
  'your account will be deleted', 'reactivate your account',
  'one-time password', 'otp code', 'confirm your otp',
  // New
  'crypto giveaway', 'bitcoin giveaway', 'double your crypto',
  'investment opportunity', 'guaranteed returns', 'risk free',
  'cher client', 'cher utilisateur', 'votre compte a été',
  'cliquez ici pour', 'cliquez sur le lien', 'votre colis',
  'frais de douane', 'livraison en attente', 'remboursement fiscal',
  'prize winner', 'gift card', 'amazon gift', 'you have been selected',
  'account verification required', 'confirm your account',
  'your parcel', 'delivery failed', 'reschedule delivery',
  'unusual sign-in', 'suspicious activity detected',
  'we have locked your', 'temporarily suspended'
];

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'tiny.cc', 'lnkd.in', 'db.tt', 'qr.ae', 'cur.lv', 'u.to',
  'j.mp', 'prettylinkpro.com', 'clck.ru', 'vzturl.com', 'rb.gy', 'cutt.ly',
  'shorturl.at', 'snipurl.com', 'short.to', 'BudURL.com', 'ping.fm',
  'bc.vc', 'su.pr', 'twurl.nl', 'url.ie', 'x.co',
  // New
  'rebrand.ly', 'bl.ink', 'bitly.com', 'short.io', 'go2l.ink',
  'smarturl.it', 'yourls.org', 'v.gd', 'hyperurl.co', 'bom.so'
];

const TYPO_PATTERNS = [
  'recieve', 'verifiy', 'accont', 'pasword', 'securty', 'updaet',
  'conifirm', 'authenicate', 'suspicous', 'acount', 'informaton',
  'requred', 'immedately', 'notifcation', 'transacion', 'expried',
  'valdate', 'detials', 'provde', 'inportant', 'urgant', 'susspended',
  // New
  'paymant', 'recived', 'activaty', 'identiy', 'vaildate',
  'acccess', 'loging', 'signn', 'reveiew', 'controll'
];

// Suspicious sender patterns
const SUSPICIOUS_SENDER_PATTERNS = [
  /no[-_]?reply@(?!gmail|outlook|yahoo|hotmail|apple|microsoft|amazon|paypal|google|facebook|twitter|linkedin|github|netflix|spotify|adobe|zoom|stripe|uber|airbnb)/i,
  /support@(?!.*\.(com|org|net|gov|edu)$)/i,
  /security@(?!.*\.(com|org|net|gov|edu)$)/i,
  /admin@(?!.*\.(com|org|net|gov|edu)$)/i,
];

/**
 * Analyze email content for phishing indicators.
 * Optionally checks DNS for sender domain SPF/MX records.
 *
 * @param {string}      content      - The email text to analyze
 * @param {string|null} senderDomain - Optional sender domain for DNS checks
 */
async function analyzeEmail(content, senderDomain = null) {
  const indicators = [];
  let score = 0;
  const lowerContent = content.toLowerCase();

  // 1. Urgency language (0-20 points)
  const urgencyFound = URGENCY_PHRASES.filter(p => lowerContent.includes(p));
  if (urgencyFound.length > 0) {
    score += Math.min(urgencyFound.length * 4, 20);
    indicators.push({
      type: 'Urgency Language',
      severity: 'high',
      details: `Detected: ${urgencyFound.slice(0, 4).join(', ')}`
    });
  }

  // 2. Credential requests (0-25 points)
  const credentialFound = CREDENTIAL_PHRASES.filter(p => lowerContent.includes(p));
  if (credentialFound.length > 0) {
    score += Math.min(credentialFound.length * 7, 25);
    indicators.push({
      type: 'Credential Request',
      severity: 'critical',
      details: `Detected: ${credentialFound.slice(0, 4).join(', ')}`
    });
  }

  // 3. Common phishing phrases (0-20 points)
  const phishingFound = PHISHING_PHRASES.filter(p => lowerContent.includes(p));
  if (phishingFound.length > 0) {
    score += Math.min(phishingFound.length * 4, 20);
    indicators.push({
      type: 'Phishing Phrases',
      severity: 'high',
      details: `Detected: ${phishingFound.slice(0, 4).join(', ')}`
    });
  }

  // 4. Suspicious links in email (0-15 points)
  const urlRegex = /https?:\/\/[^\s<>"]+/gi;
  const links = content.match(urlRegex) || [];
  const suspiciousLinks = links.filter(link => {
    const l = link.toLowerCase();
    return l.includes('@') ||
           /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(l) ||
           URL_SHORTENERS.some(s => l.includes(s)) ||
           l.length > 100;
  });
  if (suspiciousLinks.length > 0) {
    score += 15;
    indicators.push({
      type: 'Suspicious Links',
      severity: 'high',
      details: `Found ${suspiciousLinks.length} suspicious link(s) (IP, shortener, or encoded URL)`
    });
  } else if (links.length > 0) {
    score += 3;
    indicators.push({
      type: 'Links Present',
      severity: 'low',
      details: `Found ${links.length} link(s) in email`
    });
  }

  // 5. Excessive capitalization (0-5 points)
  const capsWords = content.match(/\b[A-Z]{4,}\b/g) || [];
  if (capsWords.length >= 3) {
    score += 5;
    indicators.push({
      type: 'Excessive Capitalization',
      severity: 'medium',
      details: 'Multiple words in ALL CAPS detected'
    });
  }

  // 6. Spelling/grammar issues (0-5 points)
  const typosFound = TYPO_PATTERNS.filter(t => lowerContent.includes(t));
  if (typosFound.length > 0) {
    score += 5;
    indicators.push({
      type: 'Spelling Errors',
      severity: 'medium',
      details: `Possible spelling errors detected: ${typosFound.slice(0, 3).join(', ')}`
    });
  }

  // 7. Generic greeting (0-5 points)
  const genericGreetings = [
    'dear customer', 'dear user', 'dear valued', 'dear sir',
    'dear madam', 'dear account holder', 'dear member', 'hello user'
  ];
  if (genericGreetings.some(g => lowerContent.includes(g))) {
    score += 5;
    indicators.push({
      type: 'Generic Greeting',
      severity: 'low',
      details: 'Generic greeting used instead of personalized name'
    });
  }

  // 8b. Mismatched sender domain (0-15 points)
  // e.g. "From: support@paypal.com" but email is clearly not from paypal
  const fromMatch = content.match(/from:\s*[^<\n]*<([^>]+)>/i) || content.match(/from:\s*(\S+@\S+)/i);
  if (fromMatch) {
    const senderEmail = fromMatch[1].toLowerCase();
    const senderDomainFromHeader = senderEmail.split('@')[1];
    const brandNames = ['paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix', 'facebook', 'instagram', 'twitter', 'linkedin', 'chase', 'wellsfargo', 'citibank', 'bankofamerica', 'ebay', 'steam', 'dhl', 'fedex', 'usps'];
    for (const brand of brandNames) {
      // Brand appears in sender address but domain doesn't match official domain
      if (senderEmail.includes(brand) && !senderDomainFromHeader.endsWith(brand + '.com')) {
        score += 15;
        indicators.push({
          type: 'Sender Spoofing',
          severity: 'critical',
          details: `Sender claims to be "${brand}" but email domain is "${senderDomainFromHeader}"`
        });
        break;
      }
    }
    if (!senderDomain) senderDomain = senderDomainFromHeader;
  }

  // 8c. HTML-only email with no plain text (phishing technique) (0-5 points)
  const htmlTagCount = (content.match(/<[a-z]/gi) || []).length;
  if (htmlTagCount > 5) {
    score += 5;
    indicators.push({
      type: 'HTML-Heavy Email',
      severity: 'low',
      details: 'Email contains heavy HTML markup — common in phishing templates'
    });
  }

  // 8d. Suspicious attachment extensions mentioned (0-15 points)
  const dangerousExts = /\.(exe|zip|bat|ps1|vbs|msi|jar|apk|scr|dmg|doc|xls|ppt)(\s|$|"|')/gi;
  if (dangerousExts.test(content)) {
    score += 15;
    indicators.push({
      type: 'Dangerous Attachment',
      severity: 'critical',
      details: 'Email references potentially dangerous file attachment'
    });
  }

  // 8e. Multiple links count (0-10 points)
  const allLinks = content.match(/https?:\/\/[^\s<>"]+/gi) || [];
  if (allLinks.length > 5) {
    score += 10;
    indicators.push({
      type: 'Excessive Links',
      severity: 'medium',
      details: `Email contains ${allLinks.length} links — common in spam/phishing`
    });
  }

  // 8f. Deceptive link text (0-15 points) — visible text says one URL but href is different
  const deceptiveLink = /<a[^>]+href=["']([^"']+)["'][^>]*>([^<]+)<\/a>/gi;
  let match;
  let deceptiveFound = false;
  while ((match = deceptiveLink.exec(content)) !== null) {
    const href = match[1].toLowerCase();
    const text = match[2].toLowerCase().trim();
    if (text.startsWith('http') && !href.includes(text.split('/')[2])) {
      deceptiveFound = true;
      break;
    }
  }
  if (deceptiveFound) {
    score += 15;
    indicators.push({
      type: 'Deceptive Link',
      severity: 'critical',
      details: 'Link text shows a different URL than the actual href destination'
    });
  }

  // 8. DNS checks on sender domain (0-25 points)
  if (senderDomain) {
    try {
      // SPF check
      let hasSPF = false;
      try {
        const txtRecords = await dns.resolveTxt(senderDomain);
        hasSPF = txtRecords.some(r => r.join('').startsWith('v=spf1'));
      } catch { /* domain has no TXT records */ }

      if (!hasSPF) {
        score += 10;
        indicators.push({
          type: 'Missing SPF Record',
          severity: 'high',
          details: `Domain ${senderDomain} has no SPF record — may be spoofed`
        });
      }

      // MX check
      let hasMX = false;
      try {
        const mxRecords = await dns.resolveMx(senderDomain);
        hasMX = mxRecords.length > 0;
      } catch { /* no MX records */ }

      if (!hasMX) {
        score += 15;
        indicators.push({
          type: 'Missing MX Record',
          severity: 'critical',
          details: `Domain ${senderDomain} has no mail server (MX) record — likely spoofed`
        });
      }
    } catch {
      // DNS errors are non-fatal
    }
  }

  score = Math.min(score, 100);

  let classification;
  if (score <= 25) classification = 'Safe';
  else if (score <= 55) classification = 'Suspicious';
  else classification = 'Phishing';

  if (indicators.length === 0) {
    indicators.push({ type: 'No Issues', severity: 'none', details: 'No phishing indicators detected' });
  }

  return { riskScore: score, classification, indicators };
}

module.exports = { analyzeEmail };
