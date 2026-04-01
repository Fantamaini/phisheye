/**
 * Middleware: Ensure user has admin role (must be used after auth middleware)
 */
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Access denied. Admin privileges required.' });
  }
  next();
}

module.exports = requireAdmin;
