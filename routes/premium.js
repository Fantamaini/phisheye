const express = require('express');
const router = express.Router();
const db = require('../config/db');
const authenticate = require('../middleware/auth');
const { generateUrlReport } = require('../utils/reportGenerator');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const PRO_PRICE = 999;   // $9.99 in cents
const PRO_LABEL = 'PhishEye Pro — Monthly';

// ── POST /api/premium/create-checkout ── Create Stripe Checkout session
router.post('/create-checkout', authenticate, async (req, res) => {
  try {
    const [users] = await db.query('SELECT email, is_premium FROM users WHERE id = ?', [req.user.id]);
    const user = users[0];

    if (user?.is_premium) {
      return res.status(400).json({ error: 'You already have an active Pro subscription.' });
    }

    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      mode: 'subscription',
      customer_email: user.email,
      line_items: [{
        price_data: {
          currency: 'usd',
          unit_amount: PRO_PRICE,
          recurring: { interval: 'month' },
          product_data: {
            name: PRO_LABEL,
            description: 'Advanced phishing detection: WHOIS, SSL, PDF reports & more.',
            images: []
          }
        },
        quantity: 1
      }],
      metadata: { user_id: String(req.user.id) },
      success_url: `${process.env.APP_URL}/premium?success=1`,
      cancel_url:  `${process.env.APP_URL}/premium?canceled=1`,
      allow_promotion_codes: true
    });

    res.json({ url: session.url });
  } catch (err) {
    console.error('[Stripe] create-checkout error:', err.message);
    res.status(500).json({ error: 'Failed to create checkout session.' });
  }
});

// ── POST /api/premium/webhook ── Stripe webhook (raw body required)
router.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

  let event;
  try {
    if (webhookSecret) {
      event = stripe.webhooks.constructEvent(req.body, sig, webhookSecret);
    } else {
      // Dev mode: parse without signature verification
      event = JSON.parse(req.body.toString());
    }
  } catch (err) {
    console.error('[Stripe] Webhook signature error:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  try {
    switch (event.type) {
      case 'checkout.session.completed': {
        const session = event.data.object;
        const userId = parseInt(session.metadata?.user_id);
        if (!userId) break;

        const customerId     = session.customer;
        const subscriptionId = session.subscription;

        // Activate premium
        await db.query('UPDATE users SET is_premium = 1 WHERE id = ?', [userId]);
        await db.query(
          `INSERT INTO subscriptions (user_id, plan, stripe_customer_id, stripe_subscription_id, status, starts_at, expires_at)
           VALUES (?, 'pro', ?, ?, 'active', NOW(), DATE_ADD(NOW(), INTERVAL 30 DAY))
           ON DUPLICATE KEY UPDATE
             stripe_customer_id = VALUES(stripe_customer_id),
             stripe_subscription_id = VALUES(stripe_subscription_id),
             status = 'active',
             expires_at = DATE_ADD(NOW(), INTERVAL 30 DAY)`,
          [userId, customerId, subscriptionId]
        );
        console.log(`[Stripe] ✅ Premium activated for user ${userId}`);
        break;
      }

      case 'invoice.paid': {
        const invoice = event.data.object;
        const subscriptionId = invoice.subscription;
        if (!subscriptionId) break;

        // Renew subscription for another 30 days
        await db.query(
          `UPDATE subscriptions SET status = 'active', expires_at = DATE_ADD(NOW(), INTERVAL 30 DAY)
           WHERE stripe_subscription_id = ?`,
          [subscriptionId]
        );

        // Also ensure user is still marked premium
        const [subs] = await db.query(
          'SELECT user_id FROM subscriptions WHERE stripe_subscription_id = ?',
          [subscriptionId]
        );
        if (subs[0]) {
          await db.query('UPDATE users SET is_premium = 1 WHERE id = ?', [subs[0].user_id]);
        }
        console.log(`[Stripe] 🔄 Subscription renewed: ${subscriptionId}`);
        break;
      }

      case 'customer.subscription.deleted': {
        const subscription = event.data.object;
        await db.query(
          `UPDATE subscriptions SET status = 'canceled' WHERE stripe_subscription_id = ?`,
          [subscription.id]
        );
        const [subs] = await db.query(
          'SELECT user_id FROM subscriptions WHERE stripe_subscription_id = ?',
          [subscription.id]
        );
        if (subs[0]) {
          await db.query('UPDATE users SET is_premium = 0 WHERE id = ?', [subs[0].user_id]);
        }
        console.log(`[Stripe] ❌ Subscription canceled: ${subscription.id}`);
        break;
      }

      case 'customer.subscription.updated': {
        const subscription = event.data.object;
        const status = subscription.status === 'active' ? 'active' : 'canceled';
        await db.query(
          'UPDATE subscriptions SET status = ? WHERE stripe_subscription_id = ?',
          [status, subscription.id]
        );
        if (status === 'canceled') {
          const [subs] = await db.query(
            'SELECT user_id FROM subscriptions WHERE stripe_subscription_id = ?',
            [subscription.id]
          );
          if (subs[0]) await db.query('UPDATE users SET is_premium = 0 WHERE id = ?', [subs[0].user_id]);
        }
        break;
      }
    }
  } catch (err) {
    console.error('[Stripe] Webhook handler error:', err.message);
  }

  res.json({ received: true });
});

// ── POST /api/premium/cancel ── Cancel active subscription
router.post('/cancel', authenticate, async (req, res) => {
  try {
    const [subs] = await db.query(
      `SELECT stripe_subscription_id FROM subscriptions WHERE user_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1`,
      [req.user.id]
    );

    if (!subs[0]?.stripe_subscription_id) {
      return res.status(400).json({ error: 'No active subscription found.' });
    }

    // Cancel at period end (user keeps access until expiry)
    await stripe.subscriptions.update(subs[0].stripe_subscription_id, {
      cancel_at_period_end: true
    });

    res.json({ message: 'Subscription will be canceled at the end of the billing period.' });
  } catch (err) {
    console.error('[Stripe] cancel error:', err.message);
    res.status(500).json({ error: 'Failed to cancel subscription.' });
  }
});

// ── GET /api/premium/status ── Get current subscription info
router.get('/status', authenticate, async (req, res) => {
  try {
    const [users] = await db.query('SELECT is_premium FROM users WHERE id = ?', [req.user.id]);
    const [subs] = await db.query(
      `SELECT plan, status, starts_at, expires_at, stripe_subscription_id
       FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1`,
      [req.user.id]
    );

    res.json({
      is_premium: !!users[0]?.is_premium,
      subscription: subs[0] || null
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch status.' });
  }
});

// ── GET /api/premium/domain-analysis?domain=xxx ── Advanced domain analysis
router.get('/domain-analysis', authenticate, async (req, res) => {
  try {
    const [users] = await db.query('SELECT is_premium FROM users WHERE id = ?', [req.user.id]);
    if (!users[0]?.is_premium) {
      return res.status(403).json({ error: 'Premium feature. Please upgrade your account.' });
    }

    const { domain } = req.query;
    if (!domain) return res.status(400).json({ error: 'Domain is required.' });

    let whoisData = null;
    try {
      const whois = require('whois-json');
      whoisData = await whois(domain);
    } catch (e) {
      whoisData = { error: 'WHOIS lookup unavailable' };
    }

    let sslData = null;
    try {
      const sslChecker = require('ssl-checker');
      sslData = await sslChecker(domain);
    } catch (e) {
      sslData = { valid: 'unknown' };
    }

    res.json({ domain, whois: whoisData, ssl: sslData });
  } catch (err) {
    console.error('Domain analysis error:', err);
    res.status(500).json({ error: 'Analysis failed.' });
  }
});

// ── GET /api/premium/report/:scanId ── Download PDF report (premium only)
router.get('/report/:scanId', authenticate, async (req, res) => {
  try {
    const [users] = await db.query('SELECT is_premium FROM users WHERE id = ?', [req.user.id]);
    if (!users[0]?.is_premium) {
      return res.status(403).json({ error: 'Premium feature. Please upgrade.' });
    }

    const [scans] = await db.query(
      'SELECT * FROM url_scans WHERE id = ? AND user_id = ?',
      [req.params.scanId, req.user.id]
    );
    if (scans.length === 0) return res.status(404).json({ error: 'Scan not found.' });

    const scan = scans[0];
    const pdfBuffer = await generateUrlReport({
      url: scan.url,
      riskScore: scan.risk_score,
      classification: scan.classification,
      reasons: JSON.parse(scan.reasons || '[]')
    });

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename=phisheye-report-${scan.id}.pdf`);
    res.send(pdfBuffer);
  } catch (err) {
    console.error('Report generation error:', err);
    res.status(500).json({ error: 'Report generation failed.' });
  }
});

module.exports = router;
