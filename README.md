# Auth Service

A production-grade authentication service built from scratch using Node.js, Express, and PostgreSQL. This service handles user registration, login, JWT-based authentication, refresh token rotation, and logout. It is designed to be modular and reusable across future projects.

---

## Table of Contents

1. [Why This Exists](#why-this-exists)
2. [Core Concepts](#core-concepts)
   - [Why We Hash Passwords](#why-we-hash-passwords)
   - [Why JWT](#why-jwt)
   - [Why Two Tokens](#why-two-tokens)
   - [Why We Hash Refresh Tokens in the DB](#why-we-hash-refresh-tokens-in-the-db)
3. [Tech Stack](#tech-stack)
4. [Project Structure](#project-structure)
5. [Setup](#setup)
6. [Environment Variables](#environment-variables)
7. [Database Schema](#database-schema)
8. [API Endpoints](#api-endpoints)
9. [How Each File Works](#how-each-file-works)
10. [Security Decisions](#security-decisions)
11. [The Complete Auth Flow](#the-complete-auth-flow)
12. [What Is Missing for Production](#what-is-missing-for-production)

---

## Why This Exists

Authentication is the foundation of almost every web application. Instead of using a third-party auth service every time, this project builds auth from scratch so you understand exactly what is happening under the hood. Every decision in this codebase is intentional and explained.

---

## Core Concepts

### Why We Hash Passwords

When a database is breached (stolen by an attacker), the attacker gets every row in your users table. If passwords are stored in plain text, every user's password is immediately exposed — and because people reuse passwords across sites, the attacker can now log into their Gmail, bank, and Amazon accounts.

**Hashing vs Encryption:**

- **Encryption** is reversible. You lock data with a key and can unlock it with a key. Examples: AES, RSA. If the key is stolen, everything decrypts.
- **Hashing** is one-way. You put data in and get a fixed-length fingerprint out. There is no "unhash" operation — it is mathematically impossible to reverse.

We hash passwords so that even if the database is stolen, the attacker only sees hashes — useless without the original input.

**Why not SHA-256?**

SHA-256 is a valid hashing algorithm but it was designed for speed. A modern GPU can compute 10 billion SHA-256 hashes per second. This makes two attacks practical:

- **Brute force:** Try every possible password until the hash matches. At 10 billion per second, an 8-character password cracks in seconds.
- **Rainbow tables:** Precomputed lookup tables of `hash → password` for millions of common passwords.

**Why bcrypt:**

bcrypt is designed to be slow. It has a cost factor (rounds) that controls how long each hash takes. At cost 12, a single hash takes approximately 250-400ms. An attacker with your stolen database can only try 2-4 passwords per second instead of billions.

bcrypt also automatically generates and embeds a random salt in every hash. The same password hashed twice produces different outputs, making rainbow tables completely useless.

**Cost factor timing:**
- 10 rounds: ~100ms per hash
- 12 rounds: ~400ms per hash (what we use)
- 14 rounds: ~1500ms per hash

12 is the right balance — secure enough, and not so slow that users notice a delay when registering.

---

### Why JWT

**The old way — sessions:**

When you log in, the server creates a session record in memory or Redis: `{ sessionId: "abc123", userId: 42 }`. It sends you a cookie with the session ID. On every future request, you send the cookie, the server looks up the session, and finds who you are.

Problem: The server must remember every logged-in user. With 1 million active users, that is 1 million session records. Scaling to multiple servers means they all need to share a session store.

**The JWT way — stateless:**

JWT stands for JSON Web Token. When you log in, the server creates a token containing your user info, signs it cryptographically, and sends it to you. The server stores nothing.

On every future request, you send the token. The server verifies the signature and reads your info directly from the token. No database lookup needed. Each server can independently verify any token.

**What is inside a JWT:**

A JWT looks like this:
```
eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOjQyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
```

It is three base64-encoded parts separated by dots: `HEADER.PAYLOAD.SIGNATURE`

- **Header:** `{ "alg": "HS256", "typ": "JWT" }` — which algorithm was used
- **Payload:** `{ "userId": 42, "email": "alice@example.com", "exp": 1234567890 }` — the data
- **Signature:** cryptographic proof that the server issued this token

The payload is base64-encoded, NOT encrypted. Anyone can decode it and read it. Never put sensitive data (passwords, SSNs, credit card numbers) in a JWT payload.

**How verification works without storing anything:**

When you send a JWT, the server re-computes `HMAC_SHA256(header + "." + payload, secret_key)` and compares it to the signature in the token. If they match, the token was issued by this server and has not been tampered with. If they do not match, the token is rejected.

**The fundamental problem with JWTs:**

You cannot invalidate a JWT before it expires. If a token is stolen, it is valid until its `exp` time. This is why access tokens must be short-lived — 15 minutes.

---

### Why Two Tokens

Here is the dilemma:
- Short-lived tokens are safe but annoying (user must re-login every 15 minutes)
- Long-lived tokens are convenient but dangerous (stolen token = attacker has access for days)

The solution is two tokens with different jobs:

| | Access Token | Refresh Token |
|---|---|---|
| Lifetime | 15 minutes | 7 days |
| Stored where | Client memory | httpOnly cookie |
| Sent where | Every API request | Only to /auth/refresh |
| Stored in DB | No | Yes (as a hash) |
| Can be revoked | No | Yes |

The access token is used to authenticate every request. When it expires, the client silently sends the refresh token to get a new access token. The user never sees a login screen.

If the access token is stolen, the attacker has 15 minutes. After that, it is useless.

If the refresh token is stolen, the attacker can get new access tokens indefinitely — unless the token is revoked. This is why refresh tokens are stored in the database and can be explicitly revoked on logout.

**Refresh token rotation:**

Every time a refresh token is used, it is immediately invalidated and a new one is issued. This is called rotation.

If an attacker steals your refresh token and uses it, the server issues a new token to the attacker and revokes the old one. When the real user next tries to refresh, their token is already revoked. The server detects this and revokes ALL tokens for that user, forcing a re-login. The real user detects the compromise.

---

### Why We Hash Refresh Tokens in the DB

If the database is stolen, the attacker sees hashed refresh tokens — not the actual tokens. They cannot use a hash to authenticate.

We use SHA-256 here instead of bcrypt because:
- The refresh token is already 64 random bytes = 512 bits of entropy. It is practically impossible to brute-force.
- bcrypt's slowness is specifically designed for human-chosen passwords which have low entropy.
- Since we are hashing a random token, fast SHA-256 is perfectly safe.

---

## Tech Stack

| Package | Purpose |
|---|---|
| `express` | HTTP server framework — handles routing and middleware |
| `pg` | PostgreSQL client — connection pooling and queries |
| `dotenv` | Loads `.env` file into `process.env` |
| `cors` | Allows cross-origin requests from the frontend |
| `bcrypt` | Password hashing — native C++ binding, faster than bcryptjs |
| `jsonwebtoken` | JWT creation and verification |
| `crypto` | Built into Node.js — used for refresh token generation and hashing |

**Why `bcrypt` and not `bcryptjs`:**

`bcrypt` uses a native C++ binding. `bcryptjs` is pure JavaScript. The C++ version is significantly faster. Since bcrypt is intentionally slow, you want every bit of performance you can get — use the native binding.

---

## Project Structure

```
auth-service/
  src/
    db/
      index.js          — PostgreSQL connection pool (shared across the app)
      schema.sql        — SQL to create the users and refresh_tokens tables
    routes/
      auth.js           — URL definitions only (POST /login, GET /me, etc.)
    controllers/
      authController.js — Business logic for every auth operation
    middleware/
      authenticate.js   — JWT verification middleware, reusable in every future project
      errorHandler.js   — Global error handler, catches all unhandled errors
    utils/
      tokens.js         — Helper functions: generate and verify JWTs, hash refresh tokens
      validate.js       — Input validation helpers for email and password
  .env                  — Secret configuration (never commit this)
  .gitignore            — Tells git to ignore node_modules and .env
  index.js              — Entry point: starts the server and wires everything together
```

**Why routes are separate from controllers:**

Routes define what URLs exist. Controllers define what happens when those URLs are hit. Mixing them makes files large and hard to navigate. Keeping routes thin and controllers focused makes both easy to read and maintain.

**Why a utils folder:**

Small helper functions that are not tied to any specific route. Token generation and input validation are used in multiple controllers, so they live in one reusable place.

**Why a middleware folder:**

Middleware runs between the request arriving and the controller handling it. Authentication is the perfect middleware — check the token, attach the user, continue if valid, stop if not. Isolating it means every future project can import and use it unchanged.

---

## Setup

**Prerequisites:** Node.js, PostgreSQL

**1. Install dependencies:**
```bash
npm install
```

**2. Create the database:**
```bash
psql -U postgres -c "CREATE DATABASE authservice;"
```

**3. Run the schema:**
```bash
psql -U postgres -d authservice -f src/db/schema.sql
```

**4. Create your `.env` file** (see Environment Variables below)

**5. Start the server:**
```bash
npm start
```

You should see:
```
Database connection successful
Server running on port 3000
```

---

## Environment Variables

Create a `.env` file in the root of the project:

```
PORT=3000
DATABASE_URL=postgresql://postgres:yourpassword@localhost:5432/authservice
ACCESS_TOKEN_SECRET=your_64_byte_random_hex_string
REFRESH_TOKEN_SECRET=your_other_64_byte_random_hex_string
ACCESS_TOKEN_EXPIRY=15m
REFRESH_TOKEN_EXPIRY=7d
```

**Generate the secrets:**
```bash
node -e "const c = require('crypto'); console.log('ACCESS:', c.randomBytes(64).toString('hex')); console.log('REFRESH:', c.randomBytes(64).toString('hex'));"
```

**Why two separate secrets:**

If you use one secret for both token types and it is compromised, an attacker can forge both access and refresh tokens. Two separate secrets mean a compromise of one does not affect the other.

**Why long random strings and not words:**

The JWT signature is `HMAC(header + payload, secret)`. A short or dictionary-word secret can be brute-forced. A 64-byte random string has 512 bits of entropy — impossible to brute-force.

**Why `.env` must never be committed:**

Even if you delete a committed `.env` in the next commit, it remains in git history forever. Anyone who clones the repo and checks the history can find it. The `.gitignore` entry prevents this.

---

## Database Schema

### users table

```sql
CREATE TABLE users (
  id            SERIAL PRIMARY KEY,
  email         VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
```

- `SERIAL PRIMARY KEY` — auto-incrementing integer, unique identifier for each user
- `VARCHAR(255)` — maximum email length per RFC 5321 is 254 characters, 255 is the safe ceiling
- `UNIQUE` on email — the database enforces this even if application code has a bug and misses the check
- `password_hash NOT NULL` — there is no code path that results in a user with no password
- `TIMESTAMPTZ` — timestamp with timezone, always stored as UTC

### refresh_tokens table

```sql
CREATE TABLE refresh_tokens (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash VARCHAR(255) NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ  NOT NULL,
  revoked    BOOLEAN      NOT NULL DEFAULT FALSE,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
```

- `REFERENCES users(id) ON DELETE CASCADE` — foreign key: user_id must exist in users table. If the user is deleted, all their tokens are deleted automatically.
- `token_hash` — we store the SHA-256 hash of the refresh token, never the raw token
- `revoked` — tokens are marked revoked instead of deleted to maintain an audit trail
- `revoked_at` — records exactly when a token was revoked, useful for detecting token theft

**Why store revoked tokens instead of deleting them:**

If you delete a revoked token, you lose the audit trail. Keeping it means you can answer: was this token revoked? When? Was it used after revocation? This is critical for detecting token theft — if a revoked token is used, you know an attacker has it.

### Indexes

```sql
CREATE INDEX idx_refresh_tokens_token_hash ON refresh_tokens (token_hash);
CREATE INDEX idx_refresh_tokens_user_id    ON refresh_tokens (user_id);
```

- `token_hash` index — every refresh request looks up a token by its hash. Without an index, the database scans every row. With it, lookup is instant regardless of table size.
- `user_id` index — used by logout-all to find every token belonging to a user.

---

## API Endpoints

### POST /api/auth/register

Registers a new user. No authentication required.

**Request body:**
```json
{ "email": "user@example.com", "password": "password123" }
```

**Responses:**
- `201` — User created successfully
- `400` — Invalid email or password too short
- `409` — Email already registered

**What happens internally:**
1. Validates email format and password length
2. Checks if email already exists (returns 409 if so)
3. Hashes the password with bcrypt at cost 12
4. Inserts the new user into the database
5. Returns the user object (never the password hash)

---

### POST /api/auth/login

Logs in an existing user and issues both tokens. No authentication required.

**Request body:**
```json
{ "email": "user@example.com", "password": "password123" }
```

**Responses:**
- `200` — Login successful, returns accessToken, refreshToken, user
- `400` — Missing email or password
- `401` — Invalid credentials

**What happens internally:**
1. Looks up user by email
2. If user not found: runs `bcrypt.compare` against a dummy hash anyway (timing attack mitigation), returns 401
3. Runs `bcrypt.compare(password, user.password_hash)`
4. If password does not match: returns 401
5. Generates a JWT access token (15 min expiry)
6. Generates a 128-character random refresh token
7. Stores the SHA-256 hash of the refresh token in the database
8. Returns the raw access token and raw refresh token to the client

---

### POST /api/auth/refresh

Exchanges a valid refresh token for a new access token and a new refresh token. No authentication required.

**Request body:**
```json
{ "refreshToken": "the_raw_refresh_token" }
```

**Responses:**
- `200` — Returns new accessToken and refreshToken
- `401` — Missing, invalid, expired, or revoked refresh token

**What happens internally:**
1. Hashes the incoming refresh token with SHA-256
2. Looks it up in the database (joined with the users table to get email)
3. If not found: returns 401
4. If revoked: revokes ALL tokens for this user (reuse detection), returns 401
5. If expired: returns 401
6. Revokes the current token (rotation)
7. Issues a new access token and a new refresh token
8. Stores the new refresh token hash in the database
9. Returns both new tokens

**Reuse detection explained:**

If a revoked token is presented, it means either a client bug (rare) or an attacker used the token first, triggering rotation which revoked it, and now the real user is trying to use it. Because we cannot tell which it is, we assume the worst and revoke all tokens for that user. The real user must re-login. The attacker's tokens are all dead.

---

### POST /api/auth/logout

Revokes a specific refresh token. No authentication required.

**Request body:**
```json
{ "refreshToken": "the_raw_refresh_token" }
```

**Response:**
- `200` — Logged out successfully (always, even if token was already invalid)

**Why logout does not require authentication:**

If the access token is expired, the user should still be able to logout using their refresh token. Requiring a valid access token on logout would mean users with expired access tokens cannot logout — bad UX and a security issue.

---

### POST /api/auth/logout-all

Revokes all refresh tokens for the current user. Requires authentication.

**Headers:**
```
Authorization: Bearer <accessToken>
```

**Response:**
- `200` — Logged out from all devices
- `401` — No token or invalid token

**What happens internally:**

Marks every non-revoked refresh token for this user as revoked. Every device the user is logged into will fail on their next refresh attempt and have to re-login.

---

### GET /api/auth/me

Returns the current user's profile. Requires authentication.

**Headers:**
```
Authorization: Bearer <accessToken>
```

**Responses:**
- `200` — Returns user object with id, email, created_at
- `401` — No token, invalid token, or token expired

---

## How Each File Works

### `index.js` — Entry Point

The first line is always `require('dotenv').config()`. It must be first because every other module that gets loaded after it reads from `process.env`. If dotenv has not run yet, those values are undefined.

Sets up Express with two global middleware:
- `cors` — allows requests from the frontend origin
- `express.json({ limit: '10kb' })` — parses request bodies as JSON, with a size cap to prevent large payload attacks

Mounts the auth router at `/api/auth`. Every route defined in `src/routes/auth.js` automatically gets this prefix.

Registers the error handler last — Express only treats a 4-parameter function as an error handler, and it must be registered after all routes.

On startup, runs `SELECT 1` to verify the database connection is alive.

---

### `src/db/index.js` — Database Connection Pool

Creates a single PostgreSQL connection pool shared across the entire application. A pool keeps multiple connections open and ready. Opening a new database connection takes ~50ms. A pool eliminates this cost by reusing existing connections.

All controllers import this pool and use `pool.query()` to run SQL.

---

### `src/utils/tokens.js` — Token Helpers

**`generateAccessToken(user)`** — signs a JWT with the user's id and email as the payload, using the ACCESS_TOKEN_SECRET. The token expires in 15 minutes.

**`generateRefreshToken()`** — generates 64 cryptographically random bytes and returns them as a 128-character hex string. 64 bytes = 512 bits of entropy. Cannot be guessed.

**`hashRefreshToken(token)`** — creates a SHA-256 hash of the raw refresh token. This hash is what gets stored in the database.

**`verifyAccessToken(token)`** — wraps `jwt.verify()` in a try/catch and returns a plain object instead of throwing. Returns `{ valid: true, payload }` on success. Returns `{ valid: false, error: 'expired' }` for expired tokens and `{ valid: false, error: 'invalid' }` for everything else. The distinction between expired and invalid is critical — the frontend uses it to decide whether to silently refresh or show a login screen.

---

### `src/utils/validate.js` — Input Validation

**`validateEmail(email)`** — checks that the value is a non-empty string matching a basic email shape. Uses a simple regex that catches obvious typos, not a complex RFC-compliant regex. The only true email validation is sending a verification email.

**`validatePassword(password)`** — checks that the password is a string of at least 8 characters. Follows NIST SP 800-63B guidelines: enforce minimum length, not complexity rules.

Both functions return `{ valid: true }` or `{ valid: false, error: 'message' }`. This consistent shape makes calling code simple.

---

### `src/middleware/authenticate.js` — JWT Middleware

This is the most reusable file in the project. Copy it into any future project and it works without modification.

Reads the `Authorization` header. Expects the format `Bearer <token>`. Extracts the token, calls `verifyAccessToken`, and handles three outcomes:

- Token expired: returns `401` with `{ error: 'Token expired', code: 'TOKEN_EXPIRED' }`. The `code` field tells the frontend to silently refresh, not show a login screen.
- Token invalid: returns `401` with `{ error: 'Invalid token' }`. Frontend should show a login screen.
- Token valid: attaches the payload to `req.user` and calls `next()` to pass control to the controller.

**How to use it on a route:**
```js
router.get('/me', authenticate, getMe);
```

Express runs `authenticate` first. If it calls `next()`, Express runs `getMe`. If it returns a 401, `getMe` never runs.

---

### `src/middleware/errorHandler.js` — Global Error Handler

Any controller that catches an error calls `next(err)`. Express detects the error (because `next` was called with an argument) and skips all normal middleware, jumping directly to this function.

Logs the full error to the terminal for debugging, and sends a generic `500 Internal server error` response to the client. Never sends the real error message to the client — it can reveal internal details that help attackers.

Must be registered last in `index.js` or it will not catch errors from routes registered after it.

---

### `src/routes/auth.js` — Route Definitions

Maps HTTP method + path to controller functions. Nothing else lives here. No logic.

```
POST   /register     → register
POST   /login        → login
POST   /refresh      → refresh
POST   /logout       → logout
POST   /logout-all   → authenticate → logoutAll
GET    /me           → authenticate → getMe
```

The `authenticate` middleware sits between the route and the controller on protected routes, acting as a gatekeeper.

---

### `src/controllers/authController.js` — Business Logic

Contains all six request handlers. Each one follows the same pattern: validate input → hit the database → return a response → catch all errors and pass to `next(err)`.

Key decisions:
- `register` uses parameterized queries (`$1`, `$2`) for all user input — prevents SQL injection
- `login` always says "Invalid credentials" regardless of whether the email exists — prevents user enumeration
- `login` runs `bcrypt.compare` against a dummy hash even when the user is not found — prevents timing attacks
- `refresh` revokes all user tokens when a revoked token is detected — prevents token theft from going unnoticed

---

## Security Decisions

### Parameterized Queries

Every SQL query that uses user input uses parameterized queries (`$1`, `$2`):
```js
pool.query('SELECT id FROM users WHERE email = $1', [email])
```

Never concatenate user input into SQL strings. That is SQL injection.

### Timing Attack Mitigation in Login

If a user does not exist, the server returns immediately (~1ms). If they do exist, bcrypt runs (~400ms). An attacker can measure response time and determine which emails are registered even without reading the error message.

Fix: always run `bcrypt.compare` even when the user is not found, using a pre-computed dummy hash. All responses take approximately the same time.

### User Enumeration Prevention

The login endpoint always returns "Invalid credentials" regardless of whether the email exists or the password is wrong. If it returned "Email not found", an attacker could script thousands of email attempts to learn which ones are registered on your platform.

### Refresh Token Reuse Detection

When a revoked refresh token is used, the server does not just return 401. It revokes ALL tokens for that user. This handles the scenario where an attacker stole a refresh token, used it (triggering rotation), and the real user then tries to use their now-revoked token. By revoking everything, the real user is forced to re-login and can detect the compromise.

### Bearer Token Scheme

The `Authorization: Bearer <token>` header format is defined in RFC 6750. Using a standard format means any HTTP client, proxy, or debugging tool understands how to handle it.

### JWT Payload Contents

The JWT payload contains only `userId` and `email`. Never include the password hash, personal information, or anything sensitive. The payload is base64-encoded, not encrypted — anyone can decode and read it.

### Size Limit on Request Bodies

`express.json({ limit: '10kb' })` prevents attackers from sending enormous JSON bodies to exhaust server memory or cause denial of service. A login request needs at most a few hundred bytes.

---

## The Complete Auth Flow

```
User registers
  → password hashed with bcrypt (cost 12, ~400ms, unique salt)
  → user row inserted into users table
  → password hash stored, raw password discarded immediately

User logs in
  → password compared with bcrypt (~400ms)
  → access token generated (JWT, 15 min, signed with ACCESS_TOKEN_SECRET)
  → refresh token generated (64 random bytes = 128 hex chars)
  → refresh token hashed with SHA-256
  → hash stored in refresh_tokens table
  → raw access token + raw refresh token sent to client
  → client stores access token in memory, refresh token in httpOnly cookie

Client makes API request
  → sends access token in Authorization: Bearer header
  → server verifies JWT signature (no DB lookup needed)
  → server reads userId from token payload
  → controller runs with req.user.userId available

Access token expires (after 15 minutes)
  → server returns 401 with code: TOKEN_EXPIRED
  → client silently calls POST /auth/refresh with refresh token
  → server hashes incoming token, looks up in DB, checks not revoked or expired
  → server revokes old token, issues new access token + new refresh token
  → client replaces stored refresh token, retries original request
  → user notices nothing

User logs out
  → client sends refresh token to POST /auth/logout
  → server marks token as revoked in DB
  → access token expires naturally within 15 minutes

User logs out of all devices
  → server marks ALL refresh tokens for this user as revoked
  → every device fails on next token refresh and must re-login
```

---

## What Is Missing for Production

This implementation covers the core auth flow completely. A production system would also add:

- **Email verification** — user must verify their email address after registering before they can login
- **Rate limiting** — maximum login attempts per IP per minute using `express-rate-limit`
- **Account lockout** — lock an account after N consecutive failed login attempts, unlock after a time period or via email
- **Password reset** — forgot password flow: generate a one-time token, email a reset link, let user set a new password
- **Two-factor authentication** — TOTP codes using an authenticator app (Google Authenticator, Authy)
- **Refresh token cleanup** — a scheduled job that deletes expired and old revoked tokens from the database to prevent the table from growing indefinitely
- **Device tracking** — store user-agent and IP address with each refresh token so users can see "logged in from Chrome on Windows" and revoke specific sessions
- **Audit logging** — store every login attempt (success and failure) with timestamp and IP for security monitoring
- **IP-based anomaly detection** — flag logins from new countries or unusual locations
