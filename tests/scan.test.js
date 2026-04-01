const request = require('supertest');
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || 'test_secret_key';

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use(cookieParser());
  app.use(require('../utils/auditLogger').auditMiddleware);
  app.set('wsClients', new Map());
  app.use('/api/scan', require('../routes/scan'));
  return app;
}

const app = buildApp();

// Generate a test JWT token
const testUser = { id: 9999, username: 'testuser', email: 'test@test.com', role: 'user', is_premium: false };
const testToken = jwt.sign(testUser, process.env.JWT_SECRET, { expiresIn: '1h' });

describe('POST /api/scan/url', () => {
  test('requires authentication', async () => {
    const res = await request(app).post('/api/scan/url').send({ url: 'https://example.com' });
    expect(res.status).toBe(401);
  });

  test('rejects missing URL', async () => {
    const res = await request(app)
      .post('/api/scan/url')
      .set('Authorization', `Bearer ${testToken}`)
      .send({});
    expect(res.status).toBe(400);
  });

  test('rejects invalid URL format', async () => {
    const res = await request(app)
      .post('/api/scan/url')
      .set('Authorization', `Bearer ${testToken}`)
      .send({ url: 'not-a-url' });
    expect(res.status).toBe(400);
  });
});

describe('POST /api/scan/email', () => {
  test('requires authentication', async () => {
    const res = await request(app).post('/api/scan/email').send({ content: 'test' });
    expect(res.status).toBe(401);
  });

  test('rejects empty content', async () => {
    const res = await request(app)
      .post('/api/scan/email')
      .set('Authorization', `Bearer ${testToken}`)
      .send({ content: 'hi' }); // too short (< 5 chars)
    expect(res.status).toBe(400);
  });
});
