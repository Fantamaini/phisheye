const db = require('../config/db');

/**
 * Log a sensitive action to the audit_logs table.
 *
 * @param {number|null} userId     - User performing the action (null for anonymous)
 * @param {string}      action     - Action identifier (e.g. 'login', 'user_block')
 * @param {string|null} targetType - Type of the target entity ('user', 'scan', etc.)
 * @param {number|null} targetId   - ID of the target entity
 * @param {Object|null} metadata   - Extra context (JSON-serialisable)
 * @param {string|null} ip         - IP address of the requester
 */
async function logAction(userId, action, targetType = null, targetId = null, metadata = null, ip = null) {
  try {
    await db.query(
      'INSERT INTO audit_logs (user_id, action, target_type, target_id, metadata, ip_address) VALUES (?, ?, ?, ?, ?, ?)',
      [userId || null, action, targetType, targetId, metadata ? JSON.stringify(metadata) : null, ip]
    );
  } catch (err) {
    // Audit log failures must never crash the main request
    console.error('[AuditLogger] Failed to write log:', err.message);
  }
}

/**
 * Express middleware helper — extracts IP and attaches logAction to req.
 * Usage: app.use(auditMiddleware)  (optional, or call logAction directly)
 */
function auditMiddleware(req, res, next) {
  req.logAction = (action, targetType, targetId, metadata) => {
    const userId = req.user ? req.user.id : null;
    const ip = req.ip || req.connection.remoteAddress;
    return logAction(userId, action, targetType, targetId, metadata, ip);
  };
  next();
}

module.exports = { logAction, auditMiddleware };
