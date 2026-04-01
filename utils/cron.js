const cron = require('node-cron');
const { sendWeeklyReports } = require('./weeklyReport');
const db = require('../config/db');

function startCronJobs() {
  // ── Weekly report: every Monday at 9:00 AM ──
  cron.schedule('0 9 * * 1', async () => {
    console.log('[Cron] Running weekly report job...');
    await sendWeeklyReports();
  });

  // ── Data retention: every night at 2:00 AM ──
  cron.schedule('0 2 * * *', async () => {
    console.log('[Cron] Running data retention cleanup...');
    try {
      const [urlResult] = await db.query(
        'DELETE FROM url_scans WHERE created_at < DATE_SUB(NOW(), INTERVAL 365 DAY)'
      );
      const [emailResult] = await db.query(
        'DELETE FROM email_scans WHERE created_at < DATE_SUB(NOW(), INTERVAL 365 DAY)'
      );
      const [auditResult] = await db.query(
        'DELETE FROM audit_logs WHERE created_at < DATE_SUB(NOW(), INTERVAL 90 DAY)'
      );
      const [tokenResult] = await db.query(
        'DELETE FROM refresh_tokens WHERE expires_at < NOW()'
      );
      console.log(`[Cron] Retention: removed ${urlResult.affectedRows} URL scans, ${emailResult.affectedRows} email scans, ${auditResult.affectedRows} audit logs, ${tokenResult.affectedRows} expired tokens`);
    } catch (err) {
      console.error('[Cron] Retention job failed:', err.message);
    }
  });

  // ── Domain monitoring: every hour ──
  // Compare newly phishing-flagged domains against monitored domains via Levenshtein
  cron.schedule('0 * * * *', async () => {
    console.log('[Cron] Running domain monitoring check...');
    try {
      const { distance } = require('fastest-levenshtein');

      // Get domains flagged as Phishing in the last hour
      const [recentPhishing] = await db.query(
        `SELECT DISTINCT url FROM url_scans
         WHERE classification = 'Phishing' AND created_at >= DATE_SUB(NOW(), INTERVAL 1 HOUR)`
      );

      if (!recentPhishing.length) return;

      // Extract registered domains from URLs
      const phishingDomains = recentPhishing
        .map(r => { try { return new URL(r.url).hostname; } catch { return null; } })
        .filter(Boolean);

      // Get all monitored domains
      const [monitored] = await db.query(
        'SELECT md.id, md.user_id, md.domain, u.email FROM monitored_domains md JOIN users u ON md.user_id = u.id WHERE u.is_blocked = 0'
      );

      const alerts = [];
      for (const mon of monitored) {
        const monBase = mon.domain.replace(/^www\./, '');
        for (const phDomain of phishingDomains) {
          const phBase = phDomain.replace(/^www\./, '');
          if (phBase === monBase) continue; // exact match — skip, already covered by scan alerts
          if (distance(monBase.split('.')[0], phBase.split('.')[0]) <= 2) {
            alerts.push({ user_id: mon.user_id, monitored: mon.domain, phishing: phDomain });
          }
        }
      }

      // Deduplicate and insert alerts
      for (const alert of alerts) {
        const message = `A new phishing domain <strong>${alert.phishing}</strong> closely resembles your monitored domain <strong>${alert.monitored}</strong>.`;
        await db.query(
          `INSERT IGNORE INTO security_alerts (user_id, domain, alert_type, message)
           VALUES (?, ?, 'typosquat', ?)`,
          [alert.user_id, alert.phishing, message]
        ).catch(() => {});
      }

      if (alerts.length) {
        console.log(`[Cron] Domain monitoring: ${alerts.length} typosquat alert(s) created`);
      }
    } catch (err) {
      console.error('[Cron] Domain monitoring failed:', err.message);
    }
  });

  // ── Scheduled scans: every hour ──
  cron.schedule('15 * * * *', async () => {
    console.log('[Cron] Running scheduled scans...');
    try {
      const { analyzeUrl } = require('./phishingAnalyzer');
      const { updateDomainReputation } = require('./alertService');
      const { checkAndAwardBadges } = require('./badgeChecker');

      const [due] = await db.query(
        `SELECT * FROM scheduled_scans
         WHERE is_active = 1 AND next_run <= NOW()
         LIMIT 50`
      );

      for (const schedule of due) {
        let urls;
        try {
          urls = typeof schedule.urls === 'string' ? JSON.parse(schedule.urls) : schedule.urls;
        } catch {
          continue;
        }

        for (const url of urls) {
          try {
            const result = await analyzeUrl(url);
            await db.query(
              `INSERT INTO url_scans (user_id, scheduled_scan_id, url, risk_score, classification, reasons, details)
               VALUES (?, ?, ?, ?, ?, ?, ?)`,
              [schedule.user_id, schedule.id, url, result.riskScore, result.classification,
               JSON.stringify(result.reasons), JSON.stringify(result.details)]
            );
            try {
              const domain = new URL(url).hostname;
              updateDomainReputation(domain, result.classification === 'Phishing');
            } catch { /* non-fatal */ }
          } catch (err) {
            console.error(`[Cron] Scheduled scan failed for ${url}:`, err.message);
          }
        }

        // Calculate next_run
        const next = new Date();
        if (schedule.frequency === 'daily')   next.setDate(next.getDate() + 1);
        if (schedule.frequency === 'weekly')  next.setDate(next.getDate() + 7);
        if (schedule.frequency === 'monthly') next.setMonth(next.getMonth() + 1);

        await db.query(
          'UPDATE scheduled_scans SET last_run = NOW(), next_run = ? WHERE id = ?',
          [next, schedule.id]
        );

        checkAndAwardBadges(schedule.user_id).catch(() => {});
      }

      if (due.length) {
        console.log(`[Cron] Processed ${due.length} scheduled scan(s)`);
      }
    } catch (err) {
      console.error('[Cron] Scheduled scans failed:', err.message);
    }
  });

  console.log('[Cron] Jobs scheduled: weekly reports (Mon 9:00), retention (daily 2:00), domain monitor (hourly :00), scheduled scans (hourly :15)');
}

module.exports = { startCronJobs };
