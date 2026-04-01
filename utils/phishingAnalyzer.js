const axios = require('axios');
const dns = require('dns').promises;
const { distance } = require('fastest-levenshtein');

// ── Suspicious keyword lists ──────────────────────────────────────────────────
const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'update', 'secure',
  'account', 'banking', 'confirm', 'password', 'credential', 'suspend',
  'alert', 'urgent', 'limited', 'expire', 'wallet', 'paypal', 'apple',
  'microsoft', 'amazon', 'netflix', 'facebook', 'instagram', 'whatsapp',
  'telegram', 'support', 'helpdesk', 'billing', 'invoice', 'refund',
  'payment', 'credit', 'debit', 'ssn', 'social-security', 'tax', 'irs',
  'government', 'official', 'authenticate', 'authentication', 'validate',
  'access', 'webmail', 'webscr', 'cmd', 'dispatch', 'track', 'tracking',
  'security', 'secure-login', 'online-banking', 'recovery', 'unlock',
  'reset-password', 'account-update', 'service', 'customer', 'client',
  'ebay', 'dropbox', 'google', 'gmail', 'outlook', 'yahoo', 'linkedin',
  // New additions
  'prize', 'winner', 'free-gift', 'lucky', 'claim', 'reward', 'bonus',
  'crypto', 'bitcoin', 'ethereum', 'nft', 'airdrop', 'metamask',
  'otp', 'one-time', 'passcode', 'totp', 'two-factor',
  'reactivate', 'suspended', 'disabled', 'blocked', 'restricted',
  'kyc', 'identity', 'document', 'upload-id', 'selfie',
  'cashout', 'withdraw', 'transfer', 'wire', 'western-union',
  'giveaway', 'survey', 'congratulation', 'selected', 'chosen'
];

const SUSPICIOUS_TLDS = [
  '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.work',
  '.date', '.loan', '.win', '.bid', '.stream', '.racing', '.click', '.link',
  '.info', '.buzz', '.rest', '.men', '.download', '.review', '.trade',
  '.accountant', '.science', '.party', '.faith', '.cricket', '.gdn',
  '.pw', '.country', '.kim', '.cricket', '.webcam', '.zip', '.mov',
  // New additions
  '.icu', '.cyou', '.cfd', '.sbs', '.digital', '.live', '.online',
  '.site', '.website', '.space', '.tech', '.store', '.shop',
  '.vip', '.ltd', '.cash', '.money', '.promo', '.gifts', '.gives'
];

// Brand → legitimate domains mapping for impersonation + typosquatting checks
const BRANDS = [
  { name: 'paypal',      domains: ['paypal.com', 'paypal.me'] },
  { name: 'apple',       domains: ['apple.com', 'icloud.com'] },
  { name: 'google',      domains: ['google.com', 'gmail.com', 'googleapis.com'] },
  { name: 'microsoft',   domains: ['microsoft.com', 'live.com', 'outlook.com', 'hotmail.com', 'office.com'] },
  { name: 'amazon',      domains: ['amazon.com', 'amazon.co.uk', 'amazon.fr', 'aws.amazon.com'] },
  { name: 'netflix',     domains: ['netflix.com'] },
  { name: 'facebook',    domains: ['facebook.com', 'fb.com', 'messenger.com'] },
  { name: 'instagram',   domains: ['instagram.com'] },
  { name: 'twitter',     domains: ['twitter.com', 'x.com'] },
  { name: 'linkedin',    domains: ['linkedin.com'] },
  { name: 'dropbox',     domains: ['dropbox.com'] },
  { name: 'chase',       domains: ['chase.com'] },
  { name: 'wellsfargo',  domains: ['wellsfargo.com'] },
  { name: 'citibank',    domains: ['citibank.com', 'citi.com'] },
  { name: 'bankofamerica', domains: ['bankofamerica.com'] },
  { name: 'ebay',        domains: ['ebay.com'] },
  { name: 'steam',       domains: ['steampowered.com', 'steamcommunity.com'] },
  { name: 'dhl',         domains: ['dhl.com'] },
  { name: 'fedex',       domains: ['fedex.com'] },
  { name: 'usps',        domains: ['usps.com'] },
  { name: 'irs',         domains: ['irs.gov'] },
  { name: 'whatsapp',    domains: ['whatsapp.com'] },
  { name: 'discord',     domains: ['discord.com', 'discordapp.com'] },
  { name: 'binance',     domains: ['binance.com'] },
  { name: 'coinbase',    domains: ['coinbase.com'] },
  { name: 'metamask',   domains: ['metamask.io'] },
  { name: 'kraken',     domains: ['kraken.com'] },
  { name: 'stripe',     domains: ['stripe.com'] },
  { name: 'uber',       domains: ['uber.com'] },
  { name: 'airbnb',     domains: ['airbnb.com'] },
  { name: 'tiktok',     domains: ['tiktok.com'] },
  { name: 'youtube',    domains: ['youtube.com'] },
  { name: 'netflix',    domains: ['netflix.com'] },
  { name: 'spotify',    domains: ['spotify.com'] },
  { name: 'adobe',      domains: ['adobe.com'] },
  { name: 'docusign',   domains: ['docusign.com'] },
  { name: 'zoom',       domains: ['zoom.us'] },
  { name: 'teams',      domains: ['teams.microsoft.com'] },
  { name: 'onedrive',   domains: ['onedrive.live.com'] },
  { name: 'icloud',     domains: ['icloud.com'] },
  { name: 'americanexpress', domains: ['americanexpress.com'] },
  { name: 'mastercard', domains: ['mastercard.com'] },
  { name: 'visa',       domains: ['visa.com'] }
];

/**
 * Analyze a URL for phishing indicators.
 * @param {string} url - The URL to analyze
 * @param {Function} [onStep] - Optional callback(stepName, result) called after each check
 */
async function analyzeUrl(url, onStep) {
  const step = onStep || (() => {});
  const reasons = [];
  let score = 0;
  const details = {};

  try {
    const urlObj = new URL(url);
    const hostname = urlObj.hostname.toLowerCase();
    const fullUrl = url.toLowerCase();

    // 1. HTTPS check (0-10 points)
    if (urlObj.protocol !== 'https:') {
      score += 10;
      reasons.push('No HTTPS encryption detected');
      details.https = false;
    } else {
      details.https = true;
    }
    step('https_check', { score, reason: details.https ? null : 'No HTTPS' });

    // 2. IP address instead of domain (0-25 points)
    const ipRegex = /^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)$/;
    if (ipRegex.test(hostname)) {
      score += 25;
      reasons.push('IP address used instead of domain name');
      details.ipAddress = true;
    }
    step('ip_check', { score });

    // 3. @ symbol in URL (0-20 points)
    if (url.includes('@')) {
      score += 20;
      reasons.push('@ symbol detected in URL (possible redirect attack)');
      details.atSymbol = true;
    }
    step('at_symbol_check', { score });

    // 4. URL length check (0-10 points)
    if (url.length > 75) score += 5;
    if (url.length > 150) {
      score += 5;
      reasons.push('Extremely long URL — common in phishing');
    } else if (url.length > 75) {
      reasons.push('Unusually long URL detected');
    }
    details.urlLength = url.length;
    step('length_check', { score });

    // 5. Subdomain count (0-15 points)
    const parts = hostname.split('.');
    const subdomains = parts.length - 2;
    if (subdomains > 2) {
      score += 10;
      reasons.push(`Excessive subdomains detected (${subdomains})`);
    }
    if (subdomains > 4) {
      score += 5;
      reasons.push('Very high number of subdomains — suspicious');
    }
    details.subdomainCount = subdomains;
    step('subdomain_check', { score });

    // 6. Suspicious keywords (0-15 points)
    const foundKeywords = SUSPICIOUS_KEYWORDS.filter(kw => fullUrl.includes(kw));
    if (foundKeywords.length > 0) {
      score += Math.min(foundKeywords.length * 3, 15);
      reasons.push(`Suspicious keywords detected: ${foundKeywords.slice(0, 5).join(', ')}`);
      details.suspiciousKeywords = foundKeywords;
    }
    step('keyword_check', { score });

    // 7. Suspicious TLD (0-10 points)
    const suspiciousTld = SUSPICIOUS_TLDS.find(tld => hostname.endsWith(tld));
    if (suspiciousTld) {
      score += 10;
      reasons.push(`Suspicious domain extension: ${suspiciousTld}`);
      details.suspiciousTld = suspiciousTld;
    }
    step('tld_check', { score });

    // 8. Hyphen abuse in domain (0-10 points)
    const mainDomain = parts[parts.length - 2] || '';
    const hyphenCount = (mainDomain.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      score += 10;
      reasons.push('Excessive hyphens in domain name');
      details.hyphenAbuse = true;
    }
    step('hyphen_check', { score });

    // 9. Brand impersonation + typosquatting (0-20 points)
    const registeredDomain = parts.slice(-2).join('.'); // e.g. paypa1.com
    let impersonated = null;
    let typosquatted = null;

    for (const brand of BRANDS) {
      const isLegit = brand.domains.includes(hostname) || brand.domains.includes(registeredDomain);
      if (isLegit) break;

      // Impersonation: brand name appears in hostname but registered domain is different
      if (hostname.includes(brand.name) && !brand.domains.includes(registeredDomain)) {
        impersonated = brand.name;
      }

      // Typosquatting: registered domain is close (distance ≤ 2) to a legitimate domain
      for (const legit of brand.domains) {
        const legitReg = legit.split('.')[0]; // 'paypal' from 'paypal.com'
        if (distance(registeredDomain.split('.')[0], legitReg) <= 2 &&
            registeredDomain !== legit) {
          typosquatted = { brand: brand.name, original: legit };
          break;
        }
      }
      if (impersonated || typosquatted) break;
    }

    if (impersonated) {
      score += 15;
      reasons.push(`Possible brand impersonation: ${impersonated}`);
      details.brandImpersonation = impersonated;
    }
    if (typosquatted) {
      score += 20;
      reasons.push(`Typosquatting detected — mimics ${typosquatted.original}`);
      details.typosquatting = typosquatted;
    }
    step('brand_check', { score });

    // 10. Encoded characters / URL tricks (0-10 points)
    if (url.includes('%') && (url.includes('%2F') || url.includes('%40') || url.includes('%3A'))) {
      score += 10;
      reasons.push('URL encoding tricks detected');
      details.encodedChars = true;
    }
    step('encoding_check', { score });

    // 11. Data URI or javascript scheme (0-25 points)
    if (fullUrl.startsWith('data:') || fullUrl.startsWith('javascript:')) {
      score += 25;
      reasons.push('Dangerous URL scheme detected');
    }

    // 12. Non-standard port (0-5 points)
    if (urlObj.port && urlObj.port !== '443' && urlObj.port !== '80') {
      score += 5;
      reasons.push(`Non-standard port detected: ${urlObj.port}`);
      details.nonStandardPort = urlObj.port;
    }
    step('port_check', { score });

    // 14. Punycode / homograph attack (0-20 points)
    if (hostname.includes('xn--')) {
      score += 20;
      reasons.push('Punycode domain detected — possible homograph attack');
      details.punycode = true;
    }
    step('punycode_check', { score });

    // 15. Sensitive file extensions in path (0-10 points)
    const dangerousExts = ['.exe', '.zip', '.bat', '.ps1', '.vbs', '.msi', '.jar', '.dmg', '.apk', '.scr'];
    const pathLower = urlObj.pathname.toLowerCase();
    const foundExt = dangerousExts.find(e => pathLower.endsWith(e));
    if (foundExt) {
      score += 10;
      reasons.push(`Suspicious file download detected: ${foundExt}`);
      details.dangerousExtension = foundExt;
    }
    step('extension_check', { score });

    // 16. Too many digits in domain (0-10 points)
    const digitCount = (hostname.match(/\d/g) || []).length;
    if (digitCount >= 5) {
      score += 10;
      reasons.push('Excessive digits in domain name — common in generated phishing domains');
      details.excessiveDigits = digitCount;
    }
    step('digits_check', { score });

    // 17. Combo-squatting: brand name + suspicious word (0-15 points)
    const comboWords = ['secure', 'update', 'login', 'verify', 'account', 'support', 'help', 'service', 'official', 'alert'];
    for (const brand of BRANDS) {
      if (hostname.includes(brand.name) && !brand.domains.some(d => hostname === d || hostname.endsWith('.' + d))) {
        const comboFound = comboWords.find(w => hostname.includes(w));
        if (comboFound) {
          score += 15;
          reasons.push(`Combo-squatting: "${brand.name}" + "${comboFound}" in domain`);
          details.comboSquatting = { brand: brand.name, word: comboFound };
          break;
        }
      }
    }
    step('combo_check', { score });

    // 18. URL shortener detection (0-10 points)
    const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rb.gy', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'clck.ru'];
    if (shorteners.some(s => hostname === s || hostname.endsWith('.' + s))) {
      score += 10;
      reasons.push('URL shortener detected — hides true destination');
      details.urlShortener = true;
    }
    step('shortener_check', { score });

    // 13. DNS resolution check (0-10 points)
    try {
      await dns.lookup(hostname);
      details.dnsResolvable = true;
    } catch {
      score += 10;
      reasons.push('Domain does not resolve in DNS — likely fake');
      details.dnsResolvable = false;
    }
    step('dns_check', { score });

    // ── Optional: VirusTotal API check ──
    if (process.env.VIRUSTOTAL_API_KEY && process.env.VIRUSTOTAL_API_KEY !== 'your_virustotal_api_key') {
      try {
        const vtResult = await checkVirusTotal(url);
        if (vtResult.malicious > 0) {
          score += Math.min(vtResult.malicious * 5, 20);
          reasons.push(`VirusTotal: ${vtResult.malicious} engines flagged as malicious`);
          details.virusTotal = vtResult;
        }
      } catch (e) {
        details.virusTotal = { error: 'API check failed' };
      }
      step('virustotal_check', { score });
    }

    // ── Optional: Google Safe Browsing check ──
    if (process.env.GOOGLE_SAFE_BROWSING_KEY && process.env.GOOGLE_SAFE_BROWSING_KEY !== 'your_google_safe_browsing_key') {
      try {
        const gsbResult = await checkGoogleSafeBrowsing(url);
        if (gsbResult.threat) {
          score += 20;
          reasons.push(`Google Safe Browsing: Threat detected (${gsbResult.type})`);
          details.googleSafeBrowsing = gsbResult;
        }
      } catch (e) {
        details.googleSafeBrowsing = { error: 'API check failed' };
      }
      step('gsb_check', { score });
    }

    // ── Optional: URLScan.io check ──
    if (process.env.URLSCAN_API_KEY) {
      try {
        const usResult = await checkURLScan(hostname);
        if (usResult.malicious) {
          score += 10;
          reasons.push(`URLScan.io: domain previously flagged as malicious`);
          details.urlScan = usResult;
        }
      } catch (e) {
        details.urlScan = { error: 'API check failed' };
      }
      step('urlscan_check', { score });
    }

    score = Math.min(score, 100);

    let classification;
    if (score <= 30) classification = 'Safe';
    else if (score <= 60) classification = 'Suspicious';
    else classification = 'Phishing';

    if (reasons.length === 0) reasons.push('No suspicious indicators detected');

    step('complete', { score, classification });
    return { url, riskScore: score, classification, reasons, details };

  } catch (err) {
    return {
      url,
      riskScore: 70,
      classification: 'Suspicious',
      reasons: ['Invalid or malformed URL'],
      details: { parseError: true }
    };
  }
}

async function checkVirusTotal(url) {
  // VT v3 requires URL-safe base64 without padding
  const encoded = Buffer.from(url).toString('base64url');
  const response = await axios.get(
    `https://www.virustotal.com/api/v3/urls/${encoded}`,
    { headers: { 'x-apikey': process.env.VIRUSTOTAL_API_KEY }, timeout: 10000 }
  );
  const stats = response.data?.data?.attributes?.last_analysis_stats || {};
  return { malicious: stats.malicious || 0, suspicious: stats.suspicious || 0 };
}

async function checkGoogleSafeBrowsing(url) {
  const response = await axios.post(
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${process.env.GOOGLE_SAFE_BROWSING_KEY}`,
    {
      client: { clientId: 'phisheye', clientVersion: '1.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url }]
      }
    },
    { timeout: 10000 }
  );
  if (response.data.matches && response.data.matches.length > 0) {
    return { threat: true, type: response.data.matches[0].threatType };
  }
  return { threat: false };
}

async function checkURLScan(domain) {
  const response = await axios.get(
    `https://urlscan.io/api/v1/search/?q=domain:${domain}&size=5`,
    { headers: { 'API-Key': process.env.URLSCAN_API_KEY }, timeout: 8000 }
  );
  const results = response.data?.results || [];
  const malicious = results.some(r => r.verdicts?.overall?.malicious);
  return { malicious, count: results.length };
}

module.exports = { analyzeUrl };
