const NodeCache = require('node-cache');

// TTL: 1 hour, check expired keys every 2 minutes
const cache = new NodeCache({ stdTTL: 3600, checkperiod: 120 });

/**
 * Get a cached scan result for a URL.
 * @param {string} url
 * @returns {Object|undefined}
 */
function getCachedScan(url) {
  return cache.get(`url:${url}`);
}

/**
 * Store a scan result in cache.
 * @param {string} url
 * @param {Object} result
 */
function setCachedScan(url, result) {
  cache.set(`url:${url}`, { ...result, cachedAt: new Date().toISOString() });
}

/**
 * Invalidate a cached scan result.
 * @param {string} url
 */
function invalidateScan(url) {
  cache.del(`url:${url}`);
}

module.exports = { getCachedScan, setCachedScan, invalidateScan };
