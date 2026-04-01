const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const validate = require('../middleware/validate');
const { createScheduleSchema, updateScheduleSchema } = require('../validators/scheduledScans');

function nextRunDate(frequency) {
  const d = new Date();
  if (frequency === 'daily')   d.setDate(d.getDate() + 1);
  if (frequency === 'weekly')  d.setDate(d.getDate() + 7);
  if (frequency === 'monthly') d.setMonth(d.getMonth() + 1);
  return d;
}

/**
 * @swagger
 * /api/scheduled-scans:
 *   get:
 *     summary: List scheduled scans for the current user
 *     tags: [Scheduled Scans]
 */
router.get('/', authenticate, async (req, res) => {
  try {
    const [rows] = await db.query(
      'SELECT id, name, urls, frequency, next_run, last_run, is_active, created_at FROM scheduled_scans WHERE user_id = ? ORDER BY created_at DESC',
      [req.user.id]
    );
    res.json({ schedules: rows });
  } catch (err) {
    console.error('[ScheduledScans] GET error:', err.message);
    res.status(500).json({ error: 'Failed to fetch schedules.' });
  }
});

/**
 * @swagger
 * /api/scheduled-scans:
 *   post:
 *     summary: Create a new scheduled scan
 *     tags: [Scheduled Scans]
 */
router.post('/', authenticate, validate(createScheduleSchema), async (req, res) => {
  try {
    const { name, urls, frequency } = req.body;

    // Max 5 active schedules per user
    const [[{ count }]] = await db.query(
      'SELECT COUNT(*) AS count FROM scheduled_scans WHERE user_id = ? AND is_active = 1',
      [req.user.id]
    );
    if (count >= 5) {
      return res.status(400).json({ error: 'Maximum 5 active scheduled scans allowed.' });
    }

    const next = nextRunDate(frequency);
    const [result] = await db.query(
      'INSERT INTO scheduled_scans (user_id, name, urls, frequency, next_run) VALUES (?, ?, ?, ?, ?)',
      [req.user.id, name, JSON.stringify(urls), frequency, next]
    );

    res.status(201).json({ id: result.insertId, name, urls, frequency, next_run: next });
  } catch (err) {
    console.error('[ScheduledScans] POST error:', err.message);
    res.status(500).json({ error: 'Failed to create schedule.' });
  }
});

/**
 * @swagger
 * /api/scheduled-scans/{id}:
 *   patch:
 *     summary: Update a scheduled scan
 *     tags: [Scheduled Scans]
 */
router.patch('/:id', authenticate, validate(updateScheduleSchema), async (req, res) => {
  try {
    const { name, urls, frequency, is_active } = req.body;
    const fields = [];
    const values = [];

    if (name !== undefined)      { fields.push('name = ?');      values.push(name); }
    if (urls !== undefined)      { fields.push('urls = ?');      values.push(JSON.stringify(urls)); }
    if (frequency !== undefined) { fields.push('frequency = ?'); values.push(frequency); fields.push('next_run = ?'); values.push(nextRunDate(frequency)); }
    if (is_active !== undefined) { fields.push('is_active = ?'); values.push(is_active ? 1 : 0); }

    if (!fields.length) return res.status(400).json({ error: 'No fields to update.' });

    values.push(req.params.id, req.user.id);
    const [result] = await db.query(
      `UPDATE scheduled_scans SET ${fields.join(', ')} WHERE id = ? AND user_id = ?`,
      values
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Schedule not found.' });
    res.json({ message: 'Schedule updated.' });
  } catch (err) {
    console.error('[ScheduledScans] PATCH error:', err.message);
    res.status(500).json({ error: 'Failed to update schedule.' });
  }
});

/**
 * @swagger
 * /api/scheduled-scans/{id}:
 *   delete:
 *     summary: Delete a scheduled scan
 *     tags: [Scheduled Scans]
 */
router.delete('/:id', authenticate, async (req, res) => {
  try {
    const [result] = await db.query(
      'DELETE FROM scheduled_scans WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Schedule not found.' });
    res.json({ message: 'Schedule deleted.' });
  } catch (err) {
    console.error('[ScheduledScans] DELETE error:', err.message);
    res.status(500).json({ error: 'Failed to delete schedule.' });
  }
});

module.exports = router;
