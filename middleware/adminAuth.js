const authenticate = require('./auth');

const adminAuth = (req, res, next) => {
  authenticate(req, res, (err) => {
    if (err) return next(err);
    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Access denied. Admin only.' });
    }
    next();
  });
};

module.exports = adminAuth;
