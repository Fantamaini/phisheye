const express = require('express');
const router = express.Router();
const { stringify } = require('csv-stringify/sync');
const PDFDocument = require('pdfkit');
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const validate = require('../middleware/validate');
const { exportSchema } = require('../validators/export');

/**
 * @swagger
 * /api/export/scans:
 *   get:
 *     summary: Export scan history as CSV or JSON
 *     tags: [Export]
 *     parameters:
 *       - in: query
 *         name: format
 *         schema:
 *           type: string
 *           enum: [csv, json]
 *       - in: query
 *         name: from
 *         schema:
 *           type: string
 *           format: date
 *       - in: query
 *         name: to
 *         schema:
 *           type: string
 *           format: date
 *       - in: query
 *         name: type
 *         schema:
 *           type: string
 *           enum: [url, email, all]
 */
router.get('/scans', authenticate, validate(exportSchema, 'query'), async (req, res) => {
  try {
    const { format, from, to, type } = req.query;
    const userId = req.user.id;

    // Build date conditions
    const dateFrom = from ? new Date(from) : null;
    const dateTo = to ? new Date(to) : null;

    const rows = [];

    if (type === 'url' || type === 'all') {
      let q = 'SELECT id, url AS content, risk_score, classification, created_at, "url" AS scan_type FROM url_scans WHERE user_id = ?';
      const params = [userId];
      if (dateFrom) { q += ' AND created_at >= ?'; params.push(dateFrom); }
      if (dateTo)   { q += ' AND created_at <= ?'; params.push(dateTo); }
      q += ' ORDER BY created_at DESC LIMIT 10000';
      const [urlRows] = await db.query(q, params);
      rows.push(...urlRows);
    }

    if (type === 'email' || type === 'all') {
      let q = 'SELECT id, SUBSTRING(email_content, 1, 200) AS content, risk_score, classification, created_at, "email" AS scan_type FROM email_scans WHERE user_id = ?';
      const params = [userId];
      if (dateFrom) { q += ' AND created_at >= ?'; params.push(dateFrom); }
      if (dateTo)   { q += ' AND created_at <= ?'; params.push(dateTo); }
      q += ' ORDER BY created_at DESC LIMIT 10000';
      const [emailRows] = await db.query(q, params);
      rows.push(...emailRows);
    }

    if (format === 'csv') {
      const csv = stringify(rows, {
        header: true,
        columns: ['id', 'scan_type', 'content', 'risk_score', 'classification', 'created_at']
      });
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="phisheye_scans_${Date.now()}.csv"`);
      return res.send(csv);
    }

    res.setHeader('Content-Disposition', `attachment; filename="phisheye_scans_${Date.now()}.json"`);
    res.json({ exported: rows.length, scans: rows });
  } catch (err) {
    console.error('[Export] Error:', err.message);
    res.status(500).json({ error: 'Export failed.' });
  }
});

// ── GET /api/export/pdf ── Export scan history as PDF
router.get('/pdf', authenticate, async (req, res) => {
  try {
    const userId = req.user.id;

    const [[user]] = await db.query('SELECT username, email FROM users WHERE id = ?', [userId]);
    const [urlScans] = await db.query(
      'SELECT url, risk_score, classification, created_at FROM url_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 100',
      [userId]
    );
    const [emailScans] = await db.query(
      'SELECT SUBSTRING(email_content, 1, 80) AS preview, risk_score, classification, created_at FROM email_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 100',
      [userId]
    );

    const doc = new PDFDocument({ margin: 40, size: 'A4' });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="phisheye_report_${Date.now()}.pdf"`);
    doc.pipe(res);

    // Header
    doc.fontSize(22).fillColor('#6366f1').text('🛡️ PhishEye Security Report', { align: 'center' });
    doc.moveDown(0.3);
    doc.fontSize(11).fillColor('#888').text(`Generated: ${new Date().toLocaleString()}  |  User: ${user.username} (${user.email})`, { align: 'center' });
    doc.moveDown(1);
    doc.moveTo(40, doc.y).lineTo(555, doc.y).strokeColor('#6366f1').stroke();
    doc.moveDown(0.8);

    // URL Scans
    doc.fontSize(14).fillColor('#6366f1').text('URL Scans', { underline: true });
    doc.moveDown(0.4);

    if (urlScans.length === 0) {
      doc.fontSize(10).fillColor('#888').text('No URL scans found.');
    } else {
      urlScans.forEach((s, i) => {
        const color = s.classification === 'Safe' ? '#22c55e' : s.classification === 'Suspicious' ? '#f59e0b' : '#ef4444';
        doc.fontSize(9).fillColor('#ccc').text(`${i + 1}. ${s.url}`, { continued: false });
        doc.fontSize(9).fillColor(color).text(`   ${s.classification}  |  Risk: ${s.risk_score}/100  |  ${new Date(s.created_at).toLocaleDateString()}`, { indent: 12 });
        doc.moveDown(0.3);
      });
    }

    doc.moveDown(0.5);
    doc.moveTo(40, doc.y).lineTo(555, doc.y).strokeColor('#333').stroke();
    doc.moveDown(0.8);

    // Email Scans
    doc.fontSize(14).fillColor('#6366f1').text('Email Scans', { underline: true });
    doc.moveDown(0.4);

    if (emailScans.length === 0) {
      doc.fontSize(10).fillColor('#888').text('No email scans found.');
    } else {
      emailScans.forEach((s, i) => {
        const color = s.classification === 'Safe' ? '#22c55e' : s.classification === 'Suspicious' ? '#f59e0b' : '#ef4444';
        doc.fontSize(9).fillColor('#ccc').text(`${i + 1}. ${s.preview}...`);
        doc.fontSize(9).fillColor(color).text(`   ${s.classification}  |  Risk: ${s.risk_score}/100  |  ${new Date(s.created_at).toLocaleDateString()}`, { indent: 12 });
        doc.moveDown(0.3);
      });
    }

    // Summary
    doc.moveDown(1);
    doc.moveTo(40, doc.y).lineTo(555, doc.y).strokeColor('#6366f1').stroke();
    doc.moveDown(0.5);
    doc.fontSize(12).fillColor('#6366f1').text('Summary');
    doc.fontSize(10).fillColor('#ccc')
      .text(`Total URL scans: ${urlScans.length}`)
      .text(`Total Email scans: ${emailScans.length}`)
      .text(`Phishing detected: ${[...urlScans, ...emailScans].filter(s => s.classification === 'Phishing').length}`);

    doc.end();
  } catch (err) {
    console.error('[Export PDF] Error:', err.message);
    if (!res.headersSent) res.status(500).json({ error: 'PDF generation failed.' });
  }
});

module.exports = router;
