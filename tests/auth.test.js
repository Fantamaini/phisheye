const request = require('supertest');
const express = require('express');
const cookieParser = require('cookie-parser');

// Minimal test app (no WebSocket, no crons)
function buildApp() {
  const app = express();
  app.use(express.json());
  app.use(cookieParser());
  app.use(require('../utils/auditLogger').auditMiddleware);
  app.use('/api/auth', require('../routes/auth'));
  return app;
}

const app = buildApp();

const TEST_EMAIL = `test_${Date.now()}@example.com`;
const TEST_PASS = 'TestPassword123!';
let testUserId;

describe('POST /api/auth/register', () => {
  test('rejects missing fields', async () => {
    const res = await request(app).post('/api/auth/register').send({ email: TEST_EMAIL });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Validation failed');
  });

  test('rejects short password', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: 'testuser', email: TEST_EMAIL, password: 'short'
    });
    expect(res.status).toBe(400);
  });

  test('creates user successfully', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: `user_${Date.now()}`,
      email: TEST_EMAIL,
      password: TEST_PASS
    });
    expect(res.status).toBe(201);
    expect(res.body.userId).toBeDefined();
    testUserId = res.body.userId;
  });

  test('rejects duplicate email', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: `other_${Date.now()}`,
      email: TEST_EMAIL,
      password: TEST_PASS
    });
    expect(res.status).toBe(409);
  });
});

describe('POST /api/auth/login', () => {
  test('rejects invalid email format', async () => {
    const res = await request(app).post('/api/auth/login').send({
      email: 'not-an-email', password: TEST_PASS
    });
    expect(res.status).toBe(400);
  });

  test('rejects wrong credentials', async () => {
    const res = await request(app).post('/api/auth/login').send({
      email: TEST_EMAIL, password: 'WrongPassword!'
    });
    expect([401, 403]).toContain(res.status);
  });
});

describe('POST /api/auth/forgot-password', () => {
  test('returns same message whether email exists or not', async () => {
    const r1 = await request(app).post('/api/auth/forgot-password').send({ email: TEST_EMAIL });
    const r2 = await request(app).post('/api/auth/forgot-password').send({ email: 'noemail@x.com' });
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r1.body.message).toBe(r2.body.message);
  });
});

describe('POST /api/auth/reset-password', () => {
  test('rejects invalid token format', async () => {
    const res = await request(app).post('/api/auth/reset-password').send({
      token: 'invalid',
      password: TEST_PASS
    });
    expect(res.status).toBe(400);
  });
});
