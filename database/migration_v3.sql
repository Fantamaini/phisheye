-- ============================================================
-- PhishHunter Migration v3
-- Run AFTER migration_v2.sql
-- ============================================================

-- Feature 3: Community domain reputation
CREATE TABLE IF NOT EXISTS domain_reputation (
  id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  domain          VARCHAR(255) NOT NULL UNIQUE,
  total_scans     INT UNSIGNED NOT NULL DEFAULT 0,
  phishing_count  INT UNSIGNED NOT NULL DEFAULT 0,
  community_score INT NOT NULL DEFAULT 0,
  last_seen       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_dr_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Feature 4: Monitored domains
CREATE TABLE IF NOT EXISTS monitored_domains (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NOT NULL,
  domain     VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_md_user_domain (user_id, domain),
  INDEX idx_md_user_id (user_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Feature 5: API Keys
CREATE TABLE IF NOT EXISTS api_keys (
  id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id      INT UNSIGNED NOT NULL,
  key_hash     VARCHAR(64) NOT NULL UNIQUE,
  name         VARCHAR(100) NOT NULL,
  created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at DATETIME NULL,
  is_active    TINYINT(1) NOT NULL DEFAULT 1,
  INDEX idx_ak_user_id (user_id),
  INDEX idx_ak_key_hash (key_hash),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Feature 6: Webhooks
CREATE TABLE IF NOT EXISTS webhooks (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NOT NULL,
  url        TEXT NOT NULL,
  secret     VARCHAR(64) NOT NULL,
  events     JSON NOT NULL,
  is_active  TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_wh_user_id (user_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Feature 2: Email header scans
CREATE TABLE IF NOT EXISTS header_scans (
  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id        INT UNSIGNED NOT NULL,
  raw_headers    TEXT NOT NULL,
  spf_result     ENUM('pass','fail','softfail','neutral','none') NOT NULL DEFAULT 'none',
  dkim_result    ENUM('pass','fail','none') NOT NULL DEFAULT 'none',
  dmarc_policy   ENUM('none','quarantine','reject','missing') NOT NULL DEFAULT 'missing',
  risk_score     INT NOT NULL DEFAULT 0,
  classification ENUM('Safe','Suspicious','Phishing') NOT NULL,
  findings       JSON NULL,
  created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_hs_user_id (user_id),
  INDEX idx_hs_created_at (created_at),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Feature 8: Scheduled scans
CREATE TABLE IF NOT EXISTS scheduled_scans (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NOT NULL,
  name       VARCHAR(100) NOT NULL DEFAULT 'My Schedule',
  urls       JSON NOT NULL,
  frequency  ENUM('daily','weekly','monthly') NOT NULL,
  next_run   DATETIME NOT NULL,
  last_run   DATETIME NULL,
  is_active  TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_ss_user_id (user_id),
  INDEX idx_ss_next_run (next_run),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE url_scans ADD COLUMN IF NOT EXISTS scheduled_scan_id INT UNSIGNED NULL AFTER batch_id;
ALTER TABLE url_scans ADD INDEX IF NOT EXISTS idx_url_scans_scheduled_id (scheduled_scan_id);

-- Feature 9: Phish-or-Legit game
CREATE TABLE IF NOT EXISTS game_challenges (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  content     TEXT NOT NULL,
  type        ENUM('url','email') NOT NULL,
  is_phishing TINYINT(1) NOT NULL,
  explanation TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS game_sessions (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NOT NULL,
  score      INT NOT NULL DEFAULT 0,
  total      INT NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_gs_user_id (user_id),
  INDEX idx_gs_score (score DESC),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Feature 10: Badges
CREATE TABLE IF NOT EXISTS badges (
  id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name            VARCHAR(100) NOT NULL UNIQUE,
  description     TEXT NOT NULL,
  icon            VARCHAR(10) NOT NULL DEFAULT '🏆',
  condition_type  VARCHAR(50) NOT NULL,
  condition_value INT NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS user_badges (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NOT NULL,
  badge_id   INT UNSIGNED NOT NULL,
  earned_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_ub_user_badge (user_id, badge_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (badge_id) REFERENCES badges(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Seed badges
INSERT IGNORE INTO badges (name, description, icon, condition_type, condition_value) VALUES
  ('First Scan',          'Completed your first scan',                '🎯', 'total_scans',       1),
  ('10 Scans',            'Completed 10 scans',                       '🔟', 'total_scans',       10),
  ('50 Scans',            'Completed 50 scans',                       '🚀', 'total_scans',       50),
  ('100 Scans',           'Completed 100 scans',                      '💯', 'total_scans',       100),
  ('Phish Hunter',        'Detected 10 phishing URLs',                '🎣', 'phishing_detected', 10),
  ('Phish Expert',        'Detected 50 phishing URLs',                '🦅', 'phishing_detected', 50),
  ('Quiz Master',         'Got a perfect score on the Phish-or-Legit game', '🧠', 'perfect_quiz', 1),
  ('Bulk Scanner',        'Used the bulk scan feature',               '📦', 'bulk_scan',         1),
  ('Security Conscious',  'Enabled 2FA on your account',              '🔐', 'totp_enabled',      1),
  ('Veteran',             'Member for 30 days',                       '🎖️', 'days_member',       30);

-- Feature 11: Phishing simulations (admin)
CREATE TABLE IF NOT EXISTS phishing_simulations (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  admin_id    INT UNSIGNED NOT NULL,
  name        VARCHAR(255) NOT NULL,
  subject     VARCHAR(255) NOT NULL,
  body        TEXT NOT NULL,
  target_type ENUM('all','specific') NOT NULL DEFAULT 'all',
  token       VARCHAR(64) NOT NULL UNIQUE,
  status      ENUM('draft','sent','completed') NOT NULL DEFAULT 'draft',
  sent_count  INT UNSIGNED NOT NULL DEFAULT 0,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_ps_admin_id (admin_id),
  FOREIGN KEY (admin_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS simulation_targets (
  simulation_id INT UNSIGNED NOT NULL,
  user_id       INT UNSIGNED NOT NULL,
  PRIMARY KEY (simulation_id, user_id),
  FOREIGN KEY (simulation_id) REFERENCES phishing_simulations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS simulation_clicks (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  simulation_id INT UNSIGNED NOT NULL,
  user_id       INT UNSIGNED NULL,
  clicked_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ip_address    VARCHAR(45) NULL,
  INDEX idx_sc_simulation_id (simulation_id),
  FOREIGN KEY (simulation_id) REFERENCES phishing_simulations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Seed game challenges (50 challenges)
INSERT IGNORE INTO game_challenges (content, type, is_phishing, explanation) VALUES
  -- URL challenges (phishing)
  ('http://paypa1.com/login/confirm-account', 'url', 1, 'Typosquat de paypal.com — le "1" remplace le "l". Caractéristique d''une attaque typosquatting.'),
  ('https://192.168.1.1/admin/login', 'url', 1, 'Une adresse IP brute à la place d''un domaine est très suspect — les vrais sites utilisent des noms de domaine.'),
  ('https://secure-paypal.accountverify.net/confirm', 'url', 1, 'Le mot "paypal" apparaît en sous-domaine, mais le domaine réel est accountverify.net, pas paypal.com.'),
  ('http://login.microsoft-secure.tk/update', 'url', 1, 'TLD .tk gratuit souvent utilisé pour le phishing + impersonation de Microsoft.'),
  ('https://amazon-support.prize-winner.com/claim', 'url', 1, 'URL très longue avec des mots comme "prize-winner" — signe classique d''arnaque.'),
  ('http://xn--pple-43d.com/id/signin', 'url', 1, 'Encodage Punycode de "аpple.com" (apple avec un "а" cyrillique) — attaque homographe.'),
  ('https://netflix.account-suspended.info/reactivate', 'url', 1, 'Netflix en sous-domaine d''un domaine suspect avec "account-suspended" — pression psychologique.'),
  ('https://google.com@evil.phisher.ru/', 'url', 1, 'Le "@" dans une URL signifie que tout avant est ignoré — ce lien va vers evil.phisher.ru.'),
  ('http://www.paypal.com.secure-login.malicious.xyz/webapps', 'url', 1, 'Le domaine réel est malicious.xyz, pas paypal.com. paypal.com apparaît en sous-domaine trompeur.'),
  ('https://dropbox.file-share.bid/download/invoice.exe', 'url', 1, 'TLD .bid suspect + "file-share" générique + exécutable (.exe) déguisé en fichier partagé.'),
  ('https://wellsfarg0.com/online/login', 'url', 1, 'Typosquat de wellsfargo.com — le "o" est remplacé par un "0" (zéro).'),
  ('http://bit.ly/3xYzABc', 'url', 1, 'URL raccourcie via bit.ly — masque la destination réelle, souvent utilisé pour dissimuler des liens malveillants.'),
  ('https://chase-bank.secure-verify.loan/signin', 'url', 1, 'TLD .loan souvent associé au phishing + "chase-bank" avec trait d''union suspect.'),
  ('https://1nstagram.com/login/checkpoint', 'url', 1, 'Le "1" remplace le "i" dans "instagram" — typosquatting difficile à détecter visuellement.'),
  ('http://update-your-apple-id.com/itunes/billing', 'url', 1, 'Domaine entier conçu pour tromper, aucun rapport avec apple.com — usurpation d''identité Apple.'),
  -- URL challenges (légitimes)
  ('https://google.com/search?q=cybersecurity+tips', 'url', 0, 'URL Google standard — domaine officiel, HTTPS, paramètres de recherche normaux.'),
  ('https://amazon.com/dp/B08N5KWB9H?ref=ppx_yo', 'url', 0, 'URL Amazon standard — domaine officiel avec paramètres de tracking normaux.'),
  ('https://github.com/phishhunter/phisheye', 'url', 0, 'GitHub officiel — domaine de confiance, HTTPS, structure URL claire.'),
  ('https://wikipedia.org/wiki/Phishing', 'url', 0, 'Wikipedia officiel — domaine de confiance, contenu éducatif.'),
  ('https://accounts.google.com/signin', 'url', 0, 'accounts.google.com est le sous-domaine officiel Google pour la connexion — tout à fait légitime.'),
  ('https://www.microsoft.com/en-us/security', 'url', 0, 'Site officiel Microsoft — HTTPS, domaine microsoft.com authentique.'),
  ('https://support.apple.com/en-us/HT204974', 'url', 0, 'support.apple.com est un sous-domaine officiel Apple — légitime.'),
  ('https://paypal.com/signin', 'url', 0, 'paypal.com avec HTTPS — domaine officiel PayPal, aucun sous-domaine suspect.'),
  ('https://linkedin.com/feed/', 'url', 0, 'LinkedIn officiel — HTTPS, domaine de confiance.'),
  ('https://www.amazon.co.uk/orders', 'url', 0, 'Amazon UK officiel — HTTPS, domaine amazon.co.uk légitime.'),
  -- Email challenges (phishing)
  ('De: support@paypa1.com\nObjet: URGENT - Votre compte sera fermé dans 24h!\n\nCher client,\nNous avons détecté une activité inhabituelle. Veuillez vérifier votre identité immédiatement en cliquant sur: http://bit.ly/verify-now\nSinon votre compte sera définitivement suspendu.', 'email', 1, 'Multiples signes: adresse expéditeur avec typosquat (paypa1), urgence extrême, salutation générique, lien raccourci vers destination inconnue.'),
  ('Objet: Vous avez gagné un iPhone 14!\n\nFélicitations! Vous avez été sélectionné comme gagnant. Réclamez votre prix maintenant en fournissant vos informations de carte bancaire à: http://192.168.1.254/prize', 'email', 1, 'Offre trop belle pour être vraie, demande de carte bancaire, lien vers IP brute — arnaque classique.'),
  ('De: no-reply@microsoft-security.com\nObjet: Action requise: Votre compte Microsoft est compromis\n\nVeuillez confirmer votre mot de passe et numéro de sécurité sociale immédiatement.', 'email', 1, 'Domaine microsoft-security.com n''est pas microsoft.com. Demande de SSN = signale phishing. Fausse urgence.'),
  ('De: delivery@dh1.com\nObjet: Votre colis est en attente - frais de douane requis\n\nVotre colis #FR847291 nécessite un paiement de 2,99€. Payez ici: http://dhl-customs.tk/pay', 'email', 1, 'Domaine dh1.com n''est pas dhl.com. TLD .tk suspect. Petite somme pour baisser la garde — arnaque courante.'),
  ('Cher utilisateur Apple,\nVotre identifiant Apple a été utilisé pour acheter "App malveillante" pour 299€.\nSi vous n''êtes pas à l''origine de cet achat, cliquez ici immédiatement: http://apple-refund.info', 'email', 1, 'Panique financière + salutation générique + domaine apple-refund.info (pas apple.com) = phishing classique.'),
  ('De: payroll@votre-entreprise.com.hacker.ru\nObjet: RIB à mettre à jour d''urgence\n\nBonjour, merci de mettre à jour votre RIB pour le prochain virement salaire.', 'email', 1, 'BEC (Business Email Compromise): domaine réel de l''entreprise en sous-domaine d''un domaine étranger. Très dangereux.'),
  ('ATTENTION: Votre abonnement Netflix expire AUJOURD''HUI!\nMettez à jour vos informations de paiement maintenant: http://netflix-billing.win/update\nEntrez votre numéro de carte complet, CVV et date d''expiration.', 'email', 1, 'Urgence artificielle, demande directe de données bancaires complètes, domaine .win suspect.'),
  ('De: irs-refund@tax-gov.com\nObjet: Vous avez droit à un remboursement fiscal de 847€\n\nCliquez ici pour réclamer votre remboursement: http://irs-refund.cf/claim\nVotre numéro de sécurité sociale est requis.', 'email', 1, 'Les organismes gouvernementaux ne contactent jamais par email pour des remboursements. Domaine .cf suspect + demande SSN.'),
  -- Email challenges (légitimes)
  ('De: noreply@github.com\nObjet: [GitHub] Vérifiez votre adresse e-mail\n\nBonjour,\nVeuillez confirmer que vous contrôlez cette adresse en cliquant sur le lien ci-dessous dans les 24 heures suivant la réception de cet e-mail:\nhttps://github.com/users/confirm', 'email', 0, 'Email de vérification légitime: domaine officiel github.com, lien vers github.com uniquement, pas de demande d''information sensible.'),
  ('De: no-reply@accounts.google.com\nObjet: Nouvelle connexion à votre compte Google\n\nBonjour Jean,\nUne nouvelle connexion depuis Chrome sur Windows 10 à Paris, France.\nSi c''est vous, ignorez cet email.\nhttps://myaccount.google.com/notifications', 'email', 0, 'Alerte de sécurité légitime Google: domaine accounts.google.com officiel, nom personnalisé, pas de demande d''action urgente.'),
  ('De: support@amazon.fr\nObjet: Votre commande #405-1234567-8901234 a été expédiée\n\nBonjour Marie,\nVotre commande est en route. Livraison estimée: demain avant 20h.\nSuivez votre commande: https://www.amazon.fr/gp/css/order-history', 'email', 0, 'Email transactionnel légitime: domaine amazon.fr officiel, prénom personnalisé, lien vers amazon.fr.'),
  ('De: hello@slack.com\nObjet: Jean vous a invité à rejoindre l''espace de travail PhishTeam\n\nBonjour,\nJean Dupont vous invite à rejoindre PhishTeam sur Slack.\nhttps://slack.com/intl/fr-fr/workspace-signin', 'email', 0, 'Invitation Slack légitime: domaine slack.com officiel, contexte clair, lien vers slack.com.'),
  ('De: billing@stripe.com\nObjet: Votre facture de mars 2024 est disponible\n\nBonjour,\nVotre facture #INV-2024-03 de 49,00€ est disponible dans votre tableau de bord Stripe.\nhttps://dashboard.stripe.com/invoices', 'email', 0, 'Email facturation légitime: domaine stripe.com officiel, montant spécifique, lien vers dashboard.stripe.com.');
