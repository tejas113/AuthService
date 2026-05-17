const jwt    = require('jsonwebtoken');
const crypto = require('crypto');

function generateAccessToken(user) {
  const payload = { userId: user.id, email: user.email };
  return jwt.sign(payload, process.env.ACCESS_TOKEN_SECRET, {
    expiresIn: process.env.ACCESS_TOKEN_EXPIRY,
  });
}

function generateRefreshToken() {
  return crypto.randomBytes(64).toString('hex');
}

function hashRefreshToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function verifyAccessToken(token) {
  try {
    const payload = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
    return { valid: true, payload };
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return { valid: false, error: 'expired' };
    }
    return { valid: false, error: 'invalid' };
  }
}

module.exports = { generateAccessToken, generateRefreshToken, hashRefreshToken, verifyAccessToken };
