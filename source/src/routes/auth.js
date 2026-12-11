'use strict';

const crypto = require('crypto');
const express = require('express');
const security = require('../lib/security');
const { logEvent } = require('../lib/audit');

const router = express.Router();

const GENERIC_ERROR = 'Invalid username or password.';
const PRELOGIN_MAX_AGE_MS = 15 * 60 * 1000;

function issuePreloginCsrf(req, res) {
  const token = crypto.randomBytes(32).toString('hex');
  res.cookie(
    security.PRELOGIN_COOKIE,
    token,
    security.cookieOptions(req.app.locals.cfg, PRELOGIN_MAX_AGE_MS),
  );
  return token;
}

function renderLoginFailure(req, res) {
  const csrfToken = issuePreloginCsrf(req, res);
  return res.status(401).render('login', {
    csrfToken,
    error: GENERIC_ERROR,
  });
}

router.get('/login', (req, res) => {
  if (req.user) {
    return res.redirect('/');
  }
  const csrfToken = issuePreloginCsrf(req, res);
  return res.render('login', { csrfToken, error: null });
});

router.post('/login', async (req, res) => {
  const rawUsername = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';

  const user = rawUsername
    ? await req.db.one(
      `SELECT id, username, full_name, password_hash, is_active, failed_logins,
              (locked_until IS NOT NULL AND locked_until > now()) AS is_locked
         FROM users
        WHERE username = $1`,
      [rawUsername],
    )
    : null;

  if (!user) {
    await security.verifyPassword(null, password);
    const target = rawUsername ? `user:${rawUsername.slice(0, 64)}` : null;
    await logEvent(req, 'LOGIN_FAILURE', 'FAILURE', target, { reason: 'unknown_user' }, null);
    await req.db.commit();
    return renderLoginFailure(req, res);
  }

  if (!user.is_active) {
    await security.verifyPassword(null, password);
    await logEvent(req, 'LOGIN_FAILURE', 'FAILURE', `user:${user.username}`, { reason: 'account_disabled' }, user);
    await req.db.commit();
    return renderLoginFailure(req, res);
  }

  if (user.is_locked) {
    await security.verifyPassword(null, password);
    await logEvent(req, 'LOGIN_FAILURE', 'FAILURE', `user:${user.username}`, { reason: 'account_locked' }, user);
    await req.db.commit();
    return renderLoginFailure(req, res);
  }

  const validPassword = await security.verifyPassword(user.password_hash, password);
  if (!validPassword) {
    const nextFailures = Number(user.failed_logins || 0) + 1;
    const shouldLock = nextFailures >= security.MAX_FAILED_LOGINS;

    if (shouldLock) {
      await req.db.query(
        `UPDATE users
            SET failed_logins = $1,
                locked_until = now() + $2::interval
          WHERE id = $3`,
        [nextFailures, security.LOCKOUT, user.id],
      );
    } else {
      await req.db.query(
        'UPDATE users SET failed_logins = $1 WHERE id = $2',
        [nextFailures, user.id],
      );
    }

    await logEvent(
      req,
      'LOGIN_FAILURE',
      'FAILURE',
      `user:${user.username}`,
      { reason: shouldLock ? 'account_locked' : 'invalid_password', failed_logins: nextFailures },
      user,
    );
    await req.db.commit();
    return renderLoginFailure(req, res);
  }

  await req.db.query(
    'UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1',
    [user.id],
  );
  const token = await security.createSession(req.db, user.id);
  await logEvent(req, 'LOGIN_SUCCESS', 'SUCCESS', `user:${user.username}`, {}, user);
  await req.db.commit();

  const cfg = req.app.locals.cfg;
  security.setSessionCookie(res, cfg, token);
  res.clearCookie(security.PRELOGIN_COOKIE, security.cookieOptions(cfg));

  return res.redirect('/');
});

router.post('/logout', async (req, res) => {
  if (!req.user || !req.session) {
    return res.redirect('/login');
  }

  await security.revokeSession(req.db, req.session.tokenHash);
  await logEvent(req, 'LOGOUT', 'SUCCESS', `user:${req.user.username}`, {});
  await req.db.commit();

  security.clearSessionCookie(res, req.app.locals.cfg);
  return res.redirect('/login');
});

module.exports = router;
