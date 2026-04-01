import express from 'express';
import authRoutes from './routes/auth';
import analyticsRoutes from './routes/analytics';

const app = express();

app.use(express.json());

// Register routes
app.use('/api/auth', authRoutes);
app.use('/api/analytics', analyticsRoutes);

// Add logout endpoint
app.post('/api/auth/logout', (req, res) => {
  // Si vous utilisez des cookies pour le token :
  // res.clearCookie('token');
  // Sinon, côté frontend, il suffit de supprimer le token local
  res.json({ message: 'Logged out successfully' });
});

// Add monitor domains endpoint
app.get('/api/monitor/domains', (req, res) => {
  // Replace this with your actual domain fetching logic
  res.json([
    { id: 1, domain: 'example.com' },
    { id: 2, domain: 'test.com' }
  ]);
});

app.get('/', (req, res) => {
  res.send('Hello, World!');
});

// Error handling middleware (add this before app.listen)
app.use((err, req, res, next) => {
  console.error('Internal server error:', err);
  res.status(500).json({ error: 'Internal Server Error', details: err.message });
});

// Add this to start the server
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});