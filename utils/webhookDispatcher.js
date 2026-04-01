const crypto = require('crypto');
const https = require('https');
const http = require('http');
const db = require('../config/db');

/**
 * Dispatch a webhook event to all active webhooks for a user that match the event type.
 * Fire-and-forget — never throws.
 *
 * @param {number} userId
 * @param {string} eventType  e.g. 'scan.phishing', 'scan.complete', 'alert.new'
 * @param {object} payload
 */
async function dispatchWebhook(userId, eventType, payload) {
  try {
    const [rows] = await db.query(
      `SELECT id, url, secret, events FROM webhooks
       WHERE user_id = ? AND is_active = 1`,
      [userId]
    );

    for (const hook of rows) {
      let events;
      try {
        events = typeof hook.events === 'string' ? JSON.parse(hook.events) : hook.events;
      } catch {
        events = [];
      }

      if (!Array.isArray(events) || (!events.includes(eventType) && !events.includes('*'))) {
        continue;
      }

      const body = JSON.stringify({
        event: eventType,
        timestamp: new Date().toISOString(),
        data: payload
      });

      const signature = crypto
        .createHmac('sha256', hook.secret)
        .update(body)
        .digest('hex');

      _sendWebhook(hook.url, body, signature, hook.id).catch(() => {});
    }
  } catch (err) {
    console.error('[WebhookDispatcher] DB error:', err.message);
  }
}

function _sendWebhook(url, body, signature, hookId) {
  return new Promise((resolve, reject) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      return reject(new Error(`Invalid webhook URL: ${url}`));
    }

    const options = {
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
      path: parsedUrl.pathname + parsedUrl.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        'X-PhishEye-Signature': `sha256=${signature}`,
        'X-PhishEye-Hook-ID': String(hookId),
        'User-Agent': 'PhishEye-Webhook/1.0'
      },
      timeout: 10000
    };

    const lib = parsedUrl.protocol === 'https:' ? https : http;
    const req = lib.request(options, (res) => {
      res.resume();
      resolve(res.statusCode);
    });

    req.on('timeout', () => { req.destroy(); reject(new Error('Webhook timeout')); });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

module.exports = { dispatchWebhook };
