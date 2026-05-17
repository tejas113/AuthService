const bcrypt = require('bcrypt');
const pool   = require('../db/index');
const { generateAccessToken, generateRefreshToken, hashRefreshToken } = require('../utils/tokens');
const { validateEmail, validatePassword } = require('../utils/validate');

const SALT_ROUNDS = 12;
const DUMMY_HASH  = '$2b$12$K8GpYzxQwQJzQ1Qz1Qz1QeK8GpYzxQwQJzQ1Qz1Qz1QeK8GpYzxQw';

async function register(req, res, next) {
  try {
    const { email, password } = req.body;

    const emailCheck = validateEmail(email);
    if (!emailCheck.valid) return res.status(400).json({ error: emailCheck.error });

    const passwordCheck = validatePassword(password);
    if (!passwordCheck.valid) return res.status(400).json({ error: passwordCheck.error });

    const existing = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    const result = await pool.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, created_at',
      [email, passwordHash]
    );

    const user = result.rows[0];
    return res.status(201).json({
      user: { id: user.id, email: user.email, createdAt: user.created_at },
    });
  } catch (err) {
    next(err);
  }
}


async function login(req, res, next) {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const result = await pool.query(
      'SELECT id, email, password_hash FROM users WHERE email = $1',
      [email]
    );
    const user = result.rows[0];

    if (!user) {
      await bcrypt.compare(password, DUMMY_HASH);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const accessToken  = generateAccessToken(user);
    const refreshToken = generateRefreshToken();
    const tokenHash    = hashRefreshToken(refreshToken);

    await pool.query(
      'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL \'7 days\')',
      [user.id, tokenHash]
    );

    return res.status(200).json({
      accessToken,
      refreshToken,
      user: { id: user.id, email: user.email },
    });
  } catch (err) {
    next(err);
  }
}


async function refresh(req, res, next) {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(401).json({ error: 'Refresh token required' });
    }

    const tokenHash = hashRefreshToken(refreshToken);

    const result = await pool.query(
      `SELECT rt.*, u.email
       FROM refresh_tokens rt
       JOIN users u ON rt.user_id = u.id
       WHERE rt.token_hash = $1`,
      [tokenHash]
    );
    const tokenRecord = result.rows[0];

    if (!tokenRecord) {
      return res.status(401).json({ error: 'Invalid refresh token' });
    }

    if (tokenRecord.revoked) {
      await pool.query(
        'UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE user_id = $1 AND revoked = FALSE',
        [tokenRecord.user_id]
      );
      return res.status(401).json({ error: 'Invalid refresh token' });
    }

    if (new Date(tokenRecord.expires_at) < new Date()) {
      return res.status(401).json({ error: 'Invalid refresh token' });
    }

    await pool.query(
      'UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE id = $1',
      [tokenRecord.id]
    );

    const newAccessToken  = generateAccessToken({ id: tokenRecord.user_id, email: tokenRecord.email });
    const newRefreshToken = generateRefreshToken();
    const newTokenHash    = hashRefreshToken(newRefreshToken);

    await pool.query(
      'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL \'7 days\')',
      [tokenRecord.user_id, newTokenHash]
    );

    return res.status(200).json({ accessToken: newAccessToken, refreshToken: newRefreshToken });
  } catch (err) {
    next(err);
  }
}


async function logout(req, res, next) {
  try {
    const { refreshToken } = req.body;

    if (refreshToken) {
      const tokenHash = hashRefreshToken(refreshToken);
      await pool.query(
        'UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE token_hash = $1',
        [tokenHash]
      );
    }

    return res.status(200).json({ message: 'Logged out successfully' });
  } catch (err) {
    next(err);
  }
}

async function logoutAll(req, res, next) {
  try {
    await pool.query(
      'UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE user_id = $1 AND revoked = FALSE',
      [req.user.userId]
    );

    return res.status(200).json({ message: 'Logged out from all devices' });
  } catch (err) {
    next(err);
  }
}

async function getMe(req, res, next) {
  try {
    const result = await pool.query(
      'SELECT id, email, created_at FROM users WHERE id = $1',
      [req.user.userId]
    );

    return res.status(200).json({ user: result.rows[0] });
  } catch (err) {
    next(err);
  }
}

module.exports = { register, login, refresh, logout, logoutAll, getMe };

