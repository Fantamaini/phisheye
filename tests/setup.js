const db = require('../config/db');

beforeAll(async () => {
  // Verify DB connection
  await db.query('SELECT 1');
});

afterAll(async () => {
  await db.end();
});
