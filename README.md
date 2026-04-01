# 🛡️ PhishEye
# Identifiants admin
Email: admin@phisheye.com
Mot de passe: admin123

**PhishEye** is a full-stack cybersecurity platform for phishing detection, security awareness, and threat monitoring. Built with Node.js, Express, MySQL, and vanilla JavaScript.

---

## Features

| Feature | Description |
|---|---|
| 🔍 URL Scanner | Analyzes URLs for phishing indicators using heuristics + VirusTotal + Google Safe Browsing |
| 📧 Email Scanner | Detects phishing emails via content analysis, DNS/SPF checks, and sender spoofing detection |
| 📁 File Upload | Scan `.eml` and `.txt` email files directly |
| 📊 Scan History | Full history of all scans with CSV, JSON, and PDF export |
| 🌐 Domain Monitor | Watch domains for suspicious changes and get email alerts |
| 🗓️ Scheduled Scans | Automate recurring URL scans with cron-based scheduling |
| 🏆 Leaderboard | Compete with other users based on scans, phishing found, and quiz score |
| 🧠 CyberPersona | Cybersecurity personality quiz with persona profiles |
| 🎮 Security Game | Interactive phishing awareness quiz game |
| 📚 Education | Learning resources on phishing and cybersecurity |
| 🔑 Password Checker | Real-time password strength analysis |
| ⭐ Premium | Paid Pro plan via Stripe: WHOIS, SSL, advanced domain analysis, PDF reports |
| 🔔 Alerts | Real-time security alerts via WebSocket |
| 🏅 Badges | Achievements and badges for user milestones |
| 🌍 Multilanguage | English, French, Chinese (中文) |
| 🔐 2FA | TOTP two-factor authentication |
| 👤 Admin Panel | User management, audit logs, simulations |

---

## Tech Stack

- **Backend:** Node.js, Express.js
- **Database:** MySQL (mysql2)
- **Authentication:** JWT + httpOnly cookies, bcrypt, TOTP (2FA)
- **Payments:** Stripe (subscriptions)
- **Email:** Nodemailer (Gmail SMTP)
- **Realtime:** WebSocket (ws)
- **PDF:** PDFKit
- **Security:** Helmet.js, express-rate-limit, Joi validation
- **Scheduled Jobs:** node-cron
- **Frontend:** Vanilla HTML/CSS/JavaScript

---

## Requirements

- Node.js v18+
- MySQL 8.0+
- A Stripe account (for payments)
- A Gmail account with App Password (for emails)

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/your-username/phisheye.git
cd phisheye
```

### 2. Install dependencies

```bash
npm install
```

### 3. Configure environment variables

Create a `.env` file at the root:

```env
# Server
PORT=3001
NODE_ENV=development

# Database
DB_HOST=localhost
DB_PORT=3306
DB_USER=root
DB_PASSWORD=your_mysql_password
DB_NAME=phisheye

# JWT
JWT_SECRET=your_super_secret_key
JWT_EXPIRES_IN=7d

# Email (Gmail — use an App Password)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your@gmail.com
SMTP_PASS=xxxx xxxx xxxx xxxx
FROM_EMAIL=noreply@phisheye.com

# Stripe (real payments)
STRIPE_SECRET_KEY=sk_live_...
STRIPE_PUBLISHABLE_KEY=pk_live_...
STRIPE_WEBHOOK_SECRET=whsec_...

# App URL
APP_URL=http://localhost:3001

# Optional API keys
VIRUSTOTAL_API_KEY=
GOOGLE_SAFE_BROWSING_KEY=
```

### 4. Set up the database

```bash
mysql -u root -p -e "CREATE DATABASE phisheye;"
mysql -u root -p phisheye < database/schema.sql
```

### 5. Start the server

```bash
node server.js
```

The app will be available at [http://localhost:3001](http://localhost:3001).

---

## Stripe Webhook Setup

For premium subscriptions to activate automatically after payment:

1. Go to **Stripe Dashboard → Developers → Webhooks → Add endpoint**
2. Set the URL to: `https://yourdomain.com/api/premium/webhook`
3. Select these events:
   - `checkout.session.completed`
   - `invoice.paid`
   - `customer.subscription.deleted`
   - `customer.subscription.updated`
4. Copy the **Signing secret** (`whsec_...`) and add it to `.env` as `STRIPE_WEBHOOK_SECRET`

**Local testing with Stripe CLI:**

```bash
stripe listen --forward-to localhost:3001/api/premium/webhook
```

---

## Project Structure

```
phisheye/
├── config/
│   └── db.js                 # MySQL connection pool
├── middleware/
│   └── auth.js               # JWT authentication middleware
├── routes/
│   ├── auth.js               # Register, login, 2FA, email verification
│   ├── scan.js               # URL & email scanning, file upload, bulk scan
│   ├── premium.js            # Stripe checkout, webhook, domain analysis
│   ├── dashboard.js          # User stats and overview
│   ├── monitor.js            # Domain monitoring
│   ├── leaderboard.js        # Rankings
│   ├── export.js             # CSV, JSON, PDF export
│   ├── admin.js              # Admin panel
│   └── ...
├── utils/
│   ├── phishingAnalyzer.js   # URL phishing detection engine
│   ├── emailAnalyzer.js      # Email phishing detection engine
│   ├── cron.js               # Scheduled jobs
│   ├── mailer.js             # Email sending
│   └── ...
├── validators/               # Joi request validators
├── public/
│   ├── pages/                # HTML pages
│   ├── js/                   # Frontend JavaScript
│   └── css/                  # Stylesheets
├── server.js                 # Main Express app
└── .env                      # Environment variables (not committed)
```

---

## API Documentation

Swagger UI is available at:

```
http://localhost:3001/api/docs
```

---

## Premium Plan

| | Free | Pro ($9.99/mo) |
|---|---|---|
| URL Scanner | ✅ | ✅ |
| Email Scanner | ✅ | ✅ |
| Scan History | ✅ | ✅ |
| Password Checker | ✅ | ✅ |
| Advanced Domain Analysis | ❌ | ✅ |
| WHOIS & SSL Inspection | ❌ | ✅ |
| PDF Reports | ❌ | ✅ |
| Priority Support | ❌ | ✅ |

Payments are processed securely by **Stripe**. Cancel anytime.

---

## Environment Variables Reference

| Variable | Required | Description |
|---|---|---|
| `PORT` | No | Server port (default: 3001) |
| `NODE_ENV` | No | `development` or `production` |
| `DB_HOST` | Yes | MySQL host |
| `DB_USER` | Yes | MySQL user |
| `DB_PASSWORD` | Yes | MySQL password |
| `DB_NAME` | Yes | MySQL database name |
| `JWT_SECRET` | Yes | Secret key for JWT tokens |
| `SMTP_USER` | Yes | Gmail address for sending emails |
| `SMTP_PASS` | Yes | Gmail App Password |
| `APP_URL` | Yes | Full URL of the app (e.g. `https://phisheye.com`) |
| `STRIPE_SECRET_KEY` | Yes* | Stripe secret key (*if using premium) |
| `STRIPE_PUBLISHABLE_KEY` | Yes* | Stripe publishable key |
| `STRIPE_WEBHOOK_SECRET` | Yes* | Stripe webhook signing secret |
| `VIRUSTOTAL_API_KEY` | No | VirusTotal API key for enhanced URL scanning |
| `GOOGLE_SAFE_BROWSING_KEY` | No | Google Safe Browsing API key |

---

## License

MIT — free to use and modify.
