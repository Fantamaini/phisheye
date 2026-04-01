const express = require('express');
const router = express.Router();
const multer = require('multer');
const { parse } = require('csv-parse/sync');
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const { apiKeyOrJwt } = require('../middleware/apiKeyAuth');
const validate = require('../middleware/validate');
const { analyzeUrl } = require('../utils/phishingAnalyzer');
const { analyzeEmail } = require('../utils/emailAnalyzer');
const { analyzeHeaders } = require('../utils/headerAnalyzer');
const { updateSecurityScore } = require('../utils/scoreCalculator');
const { getCachedScan, setCachedScan } = require('../utils/cache');
const { notifyUsersAboutDomain, updateDomainReputation } = require('../utils/alertService');
const { dispatchWebhook } = require('../utils/webhookDispatcher');
const { checkAndAwardBadges } = require('../utils/badgeChecker');
const { urlScan: urlScanSchema, emailScan: emailScanSchema } = require('../validators/scan');

// Multer for single file uploads (email text/image/QR)
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['text/plain', 'image/png', 'image/jpeg', 'image/jpg', 'text/csv', 'application/octet-stream'];
    if (allowed.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error(`File type not supported: ${file.mimetype}. Accepted: .txt, .png, .jpg, .csv`));
    }
  }
});

// ── Helper: send WS progress event ──
function sendWsProgress(req, payload) {
  const clients = req.app.get('wsClients');
  if (!clients) return;
  const ws = clients.get(req.user.id);
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(payload));
  }
}

// ── POST /api/scan/url ── Analyze a URL
/**
 * @swagger
 * /api/scan/url:
 *   post:
 *     summary: Analyze a URL for phishing indicators
 *     tags: [Scan]
 *     security:
 *       - bearerAuth: []
 *       - apiKeyAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               url:
 *                 type: string
 *                 example: https://example.com
 *     responses:
 *       200:
 *         description: Scan result
 */
router.post('/url', apiKeyOrJwt, validate(urlScanSchema), async (req, res) => {
  try {
    const { url } = req.body;
    const forceRescan = req.headers['x-force-rescan'] === 'true';

    // Cache check
    if (!forceRescan) {
      const cached = getCachedScan(url);
      if (cached) {
        sendWsProgress(req, { type: 'scan_complete', result: cached, cached: true });
        return res.json({ ...cached, fromCache: true });
      }
    }

    // Real-time WebSocket step callback
    const onStep = (stepName, data) => {
      sendWsProgress(req, { type: 'scan_progress', step: stepName, ...data });
    };

    const result = await analyzeUrl(url, onStep);

    // Store in DB
    const [dbResult] = await db.query(
      'INSERT INTO url_scans (user_id, url, risk_score, classification, reasons, details) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, url, result.riskScore, result.classification, JSON.stringify(result.reasons), JSON.stringify(result.details)]
    );

    // Cache the result
    setCachedScan(url, result);

    // Update security score
    await updateSecurityScore(req.user.id);

    // Community reputation update (non-blocking)
    try {
      const domain = new URL(url).hostname;
      updateDomainReputation(domain, result.classification === 'Phishing');

      // Alert other users if phishing
      if (result.classification === 'Phishing') {
        notifyUsersAboutDomain(domain, dbResult.insertId, req.user.id);
      }
    } catch { /* non-fatal */ }

    // Dispatch webhooks (non-blocking)
    dispatchWebhook(req.user.id, 'scan.complete', {
      url,
      classification: result.classification,
      riskScore: result.riskScore
    });
    if (result.classification === 'Phishing') {
      dispatchWebhook(req.user.id, 'scan.phishing', {
        url,
        riskScore: result.riskScore,
        reasons: result.reasons
      });
    }

    // Check badges (non-blocking)
    checkAndAwardBadges(req.user.id).then(newBadges => {
      if (newBadges.length) {
        sendWsProgress(req, { type: 'badges_earned', badges: newBadges });
      }
    }).catch(() => {});

    sendWsProgress(req, { type: 'scan_complete', result });
    res.json(result);
  } catch (err) {
    console.error('URL scan error:', err);
    res.status(500).json({ error: 'Scan failed.' });
  }
});

// ── POST /api/scan/email ── Analyze email content
/**
 * @swagger
 * /api/scan/email:
 *   post:
 *     summary: Analyze email content for phishing
 *     tags: [Scan]
 *     security:
 *       - bearerAuth: []
 *       - apiKeyAuth: []
 */
router.post('/email', apiKeyOrJwt, validate(emailScanSchema), async (req, res) => {
  try {
    const { content, senderDomain } = req.body;

    const result = await analyzeEmail(content, senderDomain || null);

    await db.query(
      'INSERT INTO email_scans (user_id, email_content, risk_score, classification, indicators) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, content.substring(0, 5000), result.riskScore, result.classification, JSON.stringify(result.indicators)]
    );

    await updateSecurityScore(req.user.id);

    // Check badges (non-blocking)
    checkAndAwardBadges(req.user.id).catch(() => {});

    res.json(result);
  } catch (err) {
    console.error('Email scan error:', err);
    res.status(500).json({ error: 'Email scan failed.' });
  }
});

// ── POST /api/scan/qr ── QR Code URL extraction + scan
/**
 * @swagger
 * /api/scan/qr:
 *   post:
 *     summary: Decode a QR code image and scan the extracted URL
 *     tags: [Scan]
 *     requestBody:
 *       required: true
 *       content:
 *         multipart/form-data:
 *           schema:
 *             type: object
 *             properties:
 *               image:
 *                 type: string
 *                 format: binary
 */
router.post('/qr', authenticate, upload.single('image'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Image file is required.' });

    // Dynamically require jimp and jsqr to avoid slowing startup
    const Jimp = require('jimp');
    const jsQR = require('jsqr');

    let image;
    try {
      image = await Jimp.read(req.file.buffer);
    } catch {
      return res.status(400).json({ error: 'Could not read image file.' });
    }

    const { data, width, height } = image.bitmap;
    const code = jsQR(new Uint8ClampedArray(data), width, height);

    if (!code) {
      return res.status(422).json({ error: 'No QR code detected in the image.' });
    }

    const extractedUrl = code.data.trim();

    // Validate it looks like a URL
    let parsedUrl;
    try {
      parsedUrl = new URL(extractedUrl);
      if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
        return res.status(422).json({
          error: 'QR code does not contain a web URL.',
          qrContent: extractedUrl
        });
      }
    } catch {
      return res.status(422).json({
        error: 'QR code content is not a valid URL.',
        qrContent: extractedUrl
      });
    }

    // Now analyze the URL
    const onStep = (stepName, data) => {
      sendWsProgress(req, { type: 'scan_progress', step: stepName, ...data });
    };

    const result = await analyzeUrl(extractedUrl, onStep);

    const [dbResult] = await db.query(
      'INSERT INTO url_scans (user_id, url, risk_score, classification, reasons, details) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, extractedUrl, result.riskScore, result.classification, JSON.stringify(result.reasons), JSON.stringify(result.details)]
    );

    setCachedScan(extractedUrl, result);
    await updateSecurityScore(req.user.id);

    try {
      const domain = parsedUrl.hostname;
      updateDomainReputation(domain, result.classification === 'Phishing');
      if (result.classification === 'Phishing') {
        notifyUsersAboutDomain(domain, dbResult.insertId, req.user.id);
      }
    } catch { /* non-fatal */ }

    dispatchWebhook(req.user.id, 'scan.complete', { url: extractedUrl, classification: result.classification, riskScore: result.riskScore });
    if (result.classification === 'Phishing') {
      dispatchWebhook(req.user.id, 'scan.phishing', { url: extractedUrl, riskScore: result.riskScore });
    }

    checkAndAwardBadges(req.user.id).catch(() => {});

    res.json({ ...result, qrContent: extractedUrl });
  } catch (err) {
    console.error('QR scan error:', err);
    res.status(500).json({ error: 'QR scan failed.' });
  }
});

// ── POST /api/scan/headers ── Email header analysis
/**
 * @swagger
 * /api/scan/headers:
 *   post:
 *     summary: Analyze raw email headers for SPF/DKIM/DMARC and spoofing indicators
 *     tags: [Scan]
 */
router.post('/headers', authenticate, async (req, res) => {
  try {
    const { headers: rawHeaders } = req.body;
    if (!rawHeaders || typeof rawHeaders !== 'string' || rawHeaders.trim().length < 10) {
      return res.status(400).json({ error: 'Raw email headers are required (min 10 characters).' });
    }
    if (rawHeaders.length > 100000) {
      return res.status(400).json({ error: 'Headers too large (max 100KB).' });
    }

    const result = analyzeHeaders(rawHeaders);

    await db.query(
      `INSERT INTO header_scans (user_id, raw_headers, spf_result, dkim_result, dmarc_policy, risk_score, classification, findings)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        req.user.id,
        rawHeaders.substring(0, 10000),
        result.spfResult,
        result.dkimResult,
        result.dmarcPolicy,
        result.riskScore,
        result.classification,
        JSON.stringify(result.findings)
      ]
    );

    checkAndAwardBadges(req.user.id).catch(() => {});

    res.json(result);
  } catch (err) {
    console.error('Header scan error:', err);
    res.status(500).json({ error: 'Header scan failed.' });
  }
});

// ── POST /api/scan/upload ── Upload email file
router.post('/upload', authenticate, (req, res, next) => {
  upload.single('file')(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    next();
  });
}, async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Please select a file (.txt, .png, .jpg).' });

    let content = '';
    const textMimes = ['text/plain', 'application/octet-stream', 'text/html', 'message/rfc822'];
    const isTextFile = textMimes.includes(req.file.mimetype) || req.file.originalname.endsWith('.txt') || req.file.originalname.endsWith('.eml');
    if (isTextFile) {
      content = req.file.buffer.toString('utf-8');
    } else {
      content = req.body.extractedText || '';
      if (!content) return res.status(400).json({ error: 'For image files, paste the extracted text in the text box below.' });
    }

    const result = await analyzeEmail(content);

    await db.query(
      'INSERT INTO email_scans (user_id, email_content, risk_score, classification, indicators) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, content.substring(0, 5000), result.riskScore, result.classification, JSON.stringify(result.indicators)]
    );

    await updateSecurityScore(req.user.id);
    checkAndAwardBadges(req.user.id).catch(() => {});

    res.json(result);
  } catch (err) {
    console.error('Upload scan error:', err);
    res.status(500).json({ error: 'Upload scan failed.' });
  }
});

// ── POST /api/scan/bulk ── Bulk URL scan from CSV
/**
 * @swagger
 * /api/scan/bulk:
 *   post:
 *     summary: Bulk scan multiple URLs from a CSV file
 *     tags: [Scan]
 */
router.post('/bulk', authenticate, upload.single('file'), async (req, res) => {
  const bulkScanLimiter = req.app.get('bulkScanLimiter');
  if (bulkScanLimiter) {
    await new Promise((resolve, reject) => bulkScanLimiter(req, res, (err) => err ? reject(err) : resolve()));
    if (res.headersSent) return;
  }

  try {
    if (!req.file) return res.status(400).json({ error: 'CSV file is required.' });

    const csvText = req.file.buffer.toString('utf-8');
    let records;
    try {
      records = parse(csvText, { skip_empty_lines: true, trim: true });
    } catch {
      return res.status(400).json({ error: 'Invalid CSV file.' });
    }

    const urls = records
      .map(row => Array.isArray(row) ? row[0] : row.url || row.URL)
      .filter(u => u && u.startsWith('http'))
      .slice(0, 100);

    if (urls.length === 0) {
      return res.status(400).json({ error: 'No valid URLs found in CSV.' });
    }

    const [batchResult] = await db.query(
      'INSERT INTO bulk_scan_batches (user_id, total, status) VALUES (?, ?, ?)',
      [req.user.id, urls.length, 'processing']
    );
    const batchId = batchResult.insertId;

    res.json({ batchId, total: urls.length, message: 'Batch started. Poll GET /api/scan/bulk/:batchId for results.' });

    // Process in background — batches of 5 concurrent
    (async () => {
      let safe = 0, suspicious = 0, phishing = 0;
      for (let i = 0; i < urls.length; i += 5) {
        const chunk = urls.slice(i, i + 5);
        const results = await Promise.allSettled(chunk.map(url => analyzeUrl(url)));

        for (let j = 0; j < chunk.length; j++) {
          const url = chunk[j];
          const r = results[j];
          if (r.status === 'fulfilled') {
            const result = r.value;
            if (result.classification === 'Safe') safe++;
            else if (result.classification === 'Suspicious') suspicious++;
            else phishing++;

            await db.query(
              'INSERT INTO url_scans (user_id, batch_id, url, risk_score, classification, reasons, details) VALUES (?, ?, ?, ?, ?, ?, ?)',
              [req.user.id, batchId, url, result.riskScore, result.classification, JSON.stringify(result.reasons), JSON.stringify(result.details)]
            ).catch(() => {});

            // Update reputation for bulk scans too
            try {
              const domain = new URL(url).hostname;
              updateDomainReputation(domain, result.classification === 'Phishing');
            } catch { /* non-fatal */ }
          }
        }

        sendWsProgress(req, { type: 'bulk_progress', batchId, processed: Math.min(i + 5, urls.length), total: urls.length });
      }

      await db.query(
        'UPDATE bulk_scan_batches SET safe_count=?, suspicious_count=?, phishing_count=?, status=? WHERE id=?',
        [safe, suspicious, phishing, 'done', batchId]
      );

      sendWsProgress(req, { type: 'bulk_complete', batchId, safe, suspicious, phishing });
      await updateSecurityScore(req.user.id);

      dispatchWebhook(req.user.id, 'bulk.complete', { batchId, safe, suspicious, phishing });
      checkAndAwardBadges(req.user.id).catch(() => {});
    })().catch(err => console.error('Bulk scan background error:', err));

  } catch (err) {
    console.error('Bulk scan error:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Bulk scan failed.' });
  }
});

// ── GET /api/scan/bulk/:batchId ── Get bulk scan results
router.get('/bulk/:batchId', authenticate, async (req, res) => {
  try {
    const [[batch]] = await db.query(
      'SELECT * FROM bulk_scan_batches WHERE id = ? AND user_id = ?',
      [req.params.batchId, req.user.id]
    );
    if (!batch) return res.status(404).json({ error: 'Batch not found.' });

    const [scans] = await db.query(
      'SELECT url, risk_score, classification, reasons, created_at FROM url_scans WHERE batch_id = ? ORDER BY risk_score DESC',
      [req.params.batchId]
    );

    res.json({ batch, scans });
  } catch (err) {
    console.error('Bulk results error:', err);
    res.status(500).json({ error: 'Failed to fetch batch results.' });
  }
});

// ── GET /api/scan/history ── Get user's scan history
router.get('/history', authenticate, async (req, res) => {
  try {
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, parseInt(req.query.limit) || 50);
    const offset = (page - 1) * limit;

    const [urlScans] = await db.query(
      'SELECT id, url, risk_score, classification, reasons, created_at FROM url_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?',
      [req.user.id, limit, offset]
    );
    const [emailScans] = await db.query(
      'SELECT id, SUBSTRING(email_content, 1, 100) as preview, risk_score, classification, indicators, created_at FROM email_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?',
      [req.user.id, limit, offset]
    );

    res.json({ urlScans, emailScans, page, limit });
  } catch (err) {
    console.error('History error:', err);
    res.status(500).json({ error: 'Failed to fetch history.' });
  }
});

module.exports = router;
