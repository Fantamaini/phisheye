-- Create the database
CREATE DATABASE IF NOT EXISTS phisheye CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE phisheye;

-- ── Users Table ──
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  email VARCHAR(100) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('user', 'admin') DEFAULT 'user',
  is_premium TINYINT(1) DEFAULT 0,
  is_verified TINYINT(1) DEFAULT 0,
  is_blocked TINYINT(1) DEFAULT 0,
  verification_token VARCHAR(255) DEFAULT NULL,
  reset_token VARCHAR(255) DEFAULT NULL,
  reset_token_expires DATETIME DEFAULT NULL,
  security_score INT DEFAULT 50,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ── URL Scans Table ──
CREATE TABLE IF NOT EXISTS url_scans (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  url TEXT NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  classification ENUM('Safe', 'Suspicious', 'Phishing') NOT NULL,
  reasons JSON,
  details JSON,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ── Email Scans Table ──
CREATE TABLE IF NOT EXISTS email_scans (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  email_content TEXT NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  classification ENUM('Safe', 'Suspicious', 'Phishing') NOT NULL,
  indicators JSON,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ── CyberPersona Results Table ──
CREATE TABLE IF NOT EXISTS persona_results (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  score INT NOT NULL DEFAULT 0,
  persona_type VARCHAR(50) NOT NULL,
  answers JSON,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ── Premium Subscriptions Table ──
CREATE TABLE IF NOT EXISTS subscriptions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  plan ENUM('free', 'pro', 'enterprise') DEFAULT 'free',
  starts_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  expires_at TIMESTAMP NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ── Security Alerts Table ──
CREATE TABLE IF NOT EXISTS security_alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT,
  domain VARCHAR(255) NOT NULL,
  alert_type VARCHAR(100) NOT NULL,
  message TEXT,
  is_read TINYINT(1) DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- ── Insert default admin user (mot de passe: Admin@2024!) ──
-- Pour changer le mot de passe, regénérez le hash : node scripts/generateHash.js NouveauMotDePasse
INSERT IGNORE INTO users (username, email, password_hash, role, is_verified)
VALUES ('admin', 'admin@phisheye.com',
  '$2a$12$FUpz62RZx6JUTeTe1lQOieVEw5gydSFePgf/CNkeEU0tIurSAsJbm',
  'admin', 1);
