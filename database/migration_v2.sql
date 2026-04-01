-- ============================================================
-- PhishHunter Migration v2
-- Run AFTER schema.sql (initial setup)
-- ============================================================

-- ── Indexes manquants ──────────────────────────────────────
ALTER TABLE url_scans ADD INDEX idx_url_scans_user_id (user_id);
ALTER TABLE url_scans ADD INDEX idx_url_scans_classification (classification);
ALTER TABLE url_scans ADD INDEX idx_url_scans_created_at (created_at);

ALTER TABLE email_scans ADD INDEX idx_email_scans_user_id (user_id);
ALTER TABLE email_scans ADD INDEX idx_email_scans_created_at (created_at);

ALTER TABLE persona_results ADD INDEX idx_persona_results_user_id (user_id);
ALTER TABLE persona_results ADD INDEX idx_persona_results_created_at (created_at);

-- Remove duplicate user subscriptions before adding unique constraint
DELETE s1 FROM subscriptions s1
  INNER JOIN subscriptions s2
  WHERE s1.id > s2.id AND s1.user_id = s2.user_id;
ALTER TABLE subscriptions ADD UNIQUE INDEX idx_subscriptions_user_id (user_id);

-- ── 2FA columns ────────────────────────────────────────────
ALTER TABLE users ADD COLUMN totp_secret VARCHAR(64) NULL AFTER security_score;
ALTER TABLE users ADD COLUMN totp_enabled TINYINT(1) NOT NULL DEFAULT 0 AFTER totp_secret;

-- ── Refresh tokens table ───────────────────────────────────
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  token_hash  VARCHAR(64) NOT NULL,
  expires_at  DATETIME NOT NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_rt_user_id (user_id),
  INDEX idx_rt_token_hash (token_hash),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ── Audit log table ────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_logs (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NULL,
  action      VARCHAR(64) NOT NULL,
  target_type VARCHAR(32) NULL,
  target_id   INT UNSIGNED NULL,
  metadata    JSON NULL,
  ip_address  VARCHAR(45) NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_audit_user_id (user_id),
  INDEX idx_audit_action (action),
  INDEX idx_audit_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ── Bulk scan batches table ────────────────────────────────
CREATE TABLE IF NOT EXISTS bulk_scan_batches (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  total       INT NOT NULL DEFAULT 0,
  safe_count  INT NOT NULL DEFAULT 0,
  suspicious_count INT NOT NULL DEFAULT 0,
  phishing_count   INT NOT NULL DEFAULT 0,
  status      ENUM('pending','processing','done') NOT NULL DEFAULT 'pending',
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_batch_user_id (user_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE url_scans ADD COLUMN batch_id INT UNSIGNED NULL AFTER user_id;
ALTER TABLE url_scans ADD INDEX idx_url_scans_batch_id (batch_id);
