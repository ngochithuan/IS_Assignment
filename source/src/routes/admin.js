'use strict';

const express = require('express');
const v = require('../lib/validation');
const security = require('../lib/security');
const { logEvent } = require('../lib/audit');
const { HttpError, deny, requirePerm } = require('../lib/authz');

const router = express.Router();

function idParam(req, name) {
  const raw = req.params[name];
  if (!/^\d{1,9}$/.test(raw) || Number(raw) === 0) throw new HttpError(404);
  return Number(raw);
}

function validated(fn) {
  try {
    return fn();
  } catch (e) {
    if (e instanceof v.ValidationError) throw new HttpError(400, e.message);
    throw e;
  }
}

function validatePassword(body) {
  if (typeof v.password === 'function') {
    return v.password(body);
  }
  const raw = typeof body.password === 'string' ? body.password : '';
  if (raw.length < 10 || raw.length > 128) {
    throw new HttpError(400, 'Password must be between 10 and 128 characters');
  }
  return raw;
}

const isUniqueViolation = (e) => e && e.code === '23505';

router.get('/users', requirePerm(['user:manage', 'role:assign']), async (req, res) => {
  const users = await req.db.query(
    `SELECT u.id, u.username, u.full_name, u.is_active, u.failed_logins, u.locked_until, u.created_at,
            COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
       FROM users u
       LEFT JOIN user_roles ur ON ur.user_id = u.id
       LEFT JOIN roles r ON r.id = ur.role_id
      GROUP BY u.id
      ORDER BY u.id`,
  );
  const roles = await req.db.query('SELECT id, name, description FROM roles ORDER BY id');
  const conflicts = await req.db.query(
    `SELECT ra.name AS role_a, rb.name AS role_b, rc.reason
       FROM role_conflicts rc
       JOIN roles ra ON ra.id = rc.role_a
       JOIN roles rb ON rb.id = rc.role_b
      ORDER BY ra.name, rb.name`,
  );
  return res.render('admin_users', { users, roles, conflicts });
});

router.post('/users/new', requirePerm('user:manage', 'USER_MANAGE_DENIED'), async (req, res) => {
  const body = req.body || {};
  const { username, fullName, password } = validated(() => ({
    username: v.username(body),
    fullName: v.text(body, 'full_name', 100),
    password: validatePassword(body),
  }));

  const passwordHash = await security.hashPassword(password);

  let row;
  try {
    row = await req.db.one(
      `INSERT INTO users (username, password_hash, full_name, created_by)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username`,
      [username, passwordHash, fullName, req.user.id],
    );
  } catch (e) {
    if (isUniqueViolation(e)) throw new HttpError(400, 'Username already exists');
    throw e;
  }

  await logEvent(req, 'USER_CREATE', 'SUCCESS', `user:${row.username}`, { user_id: row.id });
  await req.db.commit();

  res.flash('User account created.');
  return res.redirect('/admin/users');
});

router.post('/users/:id/status', requirePerm('user:manage', 'USER_MANAGE_DENIED'), async (req, res) => {
  const userId = idParam(req, 'id');
  const body = req.body || {};
  const action = typeof body.action === 'string' ? body.action.trim() : '';

  if (action !== 'disable' && action !== 'enable') {
    throw new HttpError(400, 'Invalid status action');
  }

  const target = await req.db.one('SELECT id, username, is_active FROM users WHERE id = $1', [userId]);
  if (!target) throw new HttpError(404);

  if (action === 'disable' && userId === req.user.id) {
    await deny(req, 'USER_DISABLE_DENIED', `user:${target.username}`, {
      reason: 'cannot_disable_own_account',
    });
  }

  if (action === 'disable') {
    await req.db.query('UPDATE users SET is_active = FALSE WHERE id = $1', [userId]);
    await security.revokeAllSessions(req.db, userId);
    await logEvent(req, 'USER_DISABLE', 'SUCCESS', `user:${target.username}`, { user_id: userId });
    await req.db.commit();
    res.flash('User account disabled and active sessions revoked.');
  } else {
    await req.db.query(
      'UPDATE users SET is_active = TRUE, failed_logins = 0, locked_until = NULL WHERE id = $1',
      [userId],
    );
    await logEvent(req, 'USER_ENABLE', 'SUCCESS', `user:${target.username}`, { user_id: userId });
    await req.db.commit();
    res.flash('User account enabled.');
  }

  return res.redirect('/admin/users');
});

router.post('/users/:id/roles', requirePerm('role:assign', 'ROLE_ASSIGN_DENIED'), async (req, res) => {
  const userId = idParam(req, 'id');
  const body = req.body || {};
  const action = typeof body.action === 'string' ? body.action.trim() : '';
  const roleName = typeof body.role === 'string' ? body.role.trim().toUpperCase() : '';

  if (action !== 'assign' && action !== 'remove') {
    throw new HttpError(400, 'Invalid role action');
  }
  if (!roleName || roleName.length > 32) {
    throw new HttpError(400, 'Invalid role');
  }

  const target = await req.db.one('SELECT id, username FROM users WHERE id = $1', [userId]);
  if (!target) throw new HttpError(404);

  const roleRow = await req.db.one('SELECT id, name FROM roles WHERE name = $1', [roleName]);
  if (!roleRow) throw new HttpError(400, 'Unknown role');

  const auditTarget = `user:${target.username}/role:${roleRow.name}`;

  if (userId === req.user.id) {
    await deny(
      req,
      action === 'assign' ? 'ROLE_ASSIGN_DENIED' : 'ROLE_REMOVE_DENIED',
      auditTarget,
      { reason: 'cannot_change_own_roles' },
    );
  }

  if (action === 'assign') {
    const conflict = await req.db.one(
      `SELECT r.name AS existing_role, rc.reason
         FROM user_roles ur
         JOIN roles r ON r.id = ur.role_id
         JOIN role_conflicts rc
           ON rc.role_a = LEAST(ur.role_id, $2::smallint)
          AND rc.role_b = GREATEST(ur.role_id, $2::smallint)
        WHERE ur.user_id = $1
        LIMIT 1`,
      [userId, roleRow.id],
    );
    if (conflict) {
      await deny(req, 'ROLE_ASSIGN_DENIED', auditTarget, {
        reason: 'separation_of_duties',
        conflicts_with: conflict.existing_role,
      });
    }

    await req.db.query(
      `INSERT INTO user_roles (user_id, role_id, assigned_by)
       VALUES ($1, $2, $3)
       ON CONFLICT (user_id, role_id) DO NOTHING`,
      [userId, roleRow.id, req.user.id],
    );
    await logEvent(req, 'ROLE_ASSIGN', 'SUCCESS', auditTarget, {
      user_id: userId,
      role: roleRow.name,
    });
    await req.db.commit();
    res.flash(`Role ${roleRow.name} assigned to ${target.username}.`);
  } else {
    await req.db.query(
      'DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2',
      [userId, roleRow.id],
    );
    await logEvent(req, 'ROLE_REMOVE', 'SUCCESS', auditTarget, {
      user_id: userId,
      role: roleRow.name,
    });
    await req.db.commit();
    res.flash(`Role ${roleRow.name} removed from ${target.username}.`);
  }

  return res.redirect('/admin/users');
});

module.exports = router;
