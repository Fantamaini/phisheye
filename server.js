require('dotenv').config();
const http = require('http');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const path = require('path');
const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const swaggerUi = require('swagger-ui-express');
const swaggerJsdoc = require('swagger-jsdoc');

const { auditMiddleware } = require('./utils/auditLogger');
const { startCronJobs } = require('./utils/cron');

const app = express();
const server = http.createServer(app);

// ── Security Middleware ───────────────────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'", "ws:", "wss:"],
      scriptSrcAttr: ["'unsafe-inline'"],
      frameSrc: ["'none'"],
      objectSrc: ["'none'"]
    }
  }
}));
app.use(cors({ origin: process.env.APP_URL, credentials: true }));
app.use(cookieParser());

// ── Stripe webhook needs raw body — mount BEFORE express.json() ───────────────
app.use('/api/premium/webhook', express.raw({ type: 'application/json' }));

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(auditMiddleware);

// ── Rate Limiting ─────────────────────────────────────────────────────────────
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests, please try again later.' }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: process.env.NODE_ENV === 'production' ? 5 : 100,
  message: { error: 'Too many login attempts, please try again later.' },
  keyGenerator: (req) => req.ip
});

const urlScanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: { error: 'Too many URL scans, please wait 1 minute.' },
  keyGenerator: (req) => req.user ? String(req.user.id) : req.ip
});

const bulkScanLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 2,
  message: { error: 'Bulk scan limit reached (2 per hour).' },
  keyGenerator: (req) => req.user ? String(req.user.id) : req.ip
});

app.use('/api/', globalLimiter);
app.use('/api/auth/login', loginLimiter);

// Make limiters available for route files
app.set('urlScanLimiter', urlScanLimiter);
app.set('bulkScanLimiter', bulkScanLimiter);

// ── Swagger ───────────────────────────────────────────────────────────────────
const swaggerSpec = swaggerJsdoc({
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'PhishEye API',
      version: '2.0.0',
      description: 'Phishing detection & cybersecurity awareness platform API'
    },
    servers: [{ url: process.env.APP_URL || 'http://localhost:3000' }],
    components: {
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
        apiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' }
      }
    },
    security: [{ bearerAuth: [] }]
  },
  apis: ['./routes/*.js']
});

app.use('/api/docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec, { explorer: true }));

// ── Static Files ──────────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));

// ── API Routes ────────────────────────────────────────────────────────────────
app.use('/api/auth', require('./routes/auth'));
app.use('/api/scan', require('./routes/scan'));
app.use('/api/dashboard', require('./routes/dashboard'));
app.use('/api/persona', require('./routes/persona'));
app.use('/api/admin', require('./routes/admin'));
app.use('/api/premium', require('./routes/premium'));
app.use('/api/password-checker', require('./routes/password-checker'));
app.use('/api/alerts', require('./routes/alerts'));
app.use('/review', require('./routes/review'));
app.use('/api/user/api-keys', require('./routes/apiKeys'));
app.use('/api/webhooks', require('./routes/webhooks'));
app.use('/api/reputation', require('./routes/reputation'));
app.use('/api/monitor', require('./routes/monitor'));
app.use('/api/export', require('./routes/export'));
app.use('/api/scheduled-scans', require('./routes/scheduledScans'));
app.use('/api/game', require('./routes/game'));
app.use('/api/badges', require('./routes/badges'));
app.use('/api/admin/simulations', require('./routes/simulations'));
app.use('/api/track', require('./routes/track'));
app.use('/api/leaderboard', require('./routes/leaderboard'));

// ── HTML Pages ────────────────────────────────────────────────────────────────
const pages = ['/', 'login', 'register', 'forgot-password', 'reset-password',
  'dashboard', 'scan', 'persona', 'history', 'education', 'premium',
  'password-checker', 'admin', 'settings', 'monitor', 'scheduled', 'game', 'leaderboard'];

pages.forEach(page => {
  const route = page === '/' ? '/' : `/${page}`;
  const file = page === '/' ? 'index' : page;
  app.get(route, (req, res) => res.sendFile(path.join(__dirname, `public/pages/${file}.html`)));
});

// ── 404 & Error Handlers ──────────────────────────────────────────────────────
app.use((req, res) => res.status(404).json({ error: 'Route not found' }));
app.use((err, req, res, next) => {
  console.error('Server Error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ── WebSocket Server ──────────────────────────────────────────────────────────
const wss = new WebSocket.Server({ server });

// Map userId → WebSocket connection
const wsClients = new Map();

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const token = url.searchParams.get('token');

  if (!token) { ws.close(1008, 'Token required'); return; }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    ws.userId = decoded.id;
    wsClients.set(decoded.id, ws);

    ws.on('close', () => wsClients.delete(decoded.id));
    ws.on('error', () => wsClients.delete(decoded.id));

    ws.send(JSON.stringify({ type: 'connected', message: 'WebSocket connected' }));
  } catch {
    ws.close(1008, 'Invalid token');
  }
});

// Expose wsClients so routes can push progress events
app.set('wsClients', wsClients);

// ── Start Server ──────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`\n🛡️  PhishEye server running on http://localhost:${PORT}`);
  console.log(`📚  API docs: http://localhost:${PORT}/api/docs\n`);
  startCronJobs();
});
