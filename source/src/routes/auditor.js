'use strict';

const express = require('express');
const { verifyChain } = require('../lib/audit');
const { requirePerm } = require('../lib/authz');

const router = express.Router();

const ALLOWED_RESULTS = new Set(['SUCCESS', 'FAILURE', 'DENIED']);
const MAX_LIMIT = 200;

router.get('/audit', requirePerm('audit:read'), async (req, res) => {
  const rawResult = typeof req.query.result === 'string' ? req.query.result.trim().toUpperCase() : '';
  const rawEvent = typeof req.query.event_type === 'string' ? req.query.event_type.trim().toUpperCase() : '';
  const rawActor = typeof req.query.actor === 'string' ? req.query.actor.trim() : '';

  const resultFilter = ALLOWED_RESULTS.has(rawResult) ? rawResult : '';
  const eventFilter = /^[A-Z0-9_]{1,48}$/.test(rawEvent) ? rawEvent : '';
  const actorFilter = rawActor.length > 0 && rawActor.length <= 32 ? rawActor : '';

  const clauses = [];
  const params = [];

  if (resultFilter) {
    params.push(resultFilter);
    clauses.push(`result = $${params.length}`);
  }
  if (eventFilter) {
    params.push(eventFilter);
    clauses.push(`event_type = $${params.length}`);
  }
  if (actorFilter) {
    params.push(actorFilter);
    clauses.push(`actor_username = $${params.length}`);
  }

  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  params.push(MAX_LIMIT);

  const rawRows = await req.db.query(
    `SELECT id, ts, actor_user_id, actor_username, event_type, target, result,
            details, source_ip, prev_hash, entry_hash
       FROM audit_log
       ${whereSql}
      ORDER BY id DESC
      LIMIT $${params.length}`,
    params,
  );

  const rows = rawRows.map((r) => ({
    ...r,
    details_text: JSON.stringify(r.details || {}),
  }));

  const eventTypeRows = await req.db.query(
    'SELECT DISTINCT event_type FROM audit_log ORDER BY event_type',
  );
  const eventTypes = eventTypeRows.map((r) => r.event_type);

  let verification = null;
  if (req.query.verify === '1') {
    verification = await verifyChain(req.db);
  }

  return res.render('audit', {
    rows,
    eventTypes,
    filters: {
      result: resultFilter,
      event_type: eventFilter,
      actor: actorFilter,
    },
    verification,
  });
});

router.get('/acl', requirePerm('acl:read'), async (req, res) => {
  const roles = await req.db.query(
    'SELECT id, name, description FROM roles ORDER BY id',
  );
  const permissions = await req.db.query(
    `SELECT r.name AS role_name, p.code AS perm_code, p.description AS perm_description, rp.scope
       FROM role_permissions rp
       JOIN roles r ON r.id = rp.role_id
       JOIN permissions p ON p.id = rp.permission_id
      ORDER BY r.id, p.code`,
  );
  const conflicts = await req.db.query(
    `SELECT ra.name AS role_a, rb.name AS role_b, rc.reason
       FROM role_conflicts rc
       JOIN roles ra ON ra.id = rc.role_a
       JOIN roles rb ON rb.id = rc.role_b
      ORDER BY ra.name, rb.name`,
  );
  const userRoles = await req.db.query(
    `SELECT u.username, u.full_name, u.is_active,
            COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
       FROM users u
       LEFT JOIN user_roles ur ON ur.user_id = u.id
       LEFT JOIN roles r ON r.id = ur.role_id
      GROUP BY u.id
      ORDER BY u.id`,
  );

  return res.render('acl', { roles, permissions, conflicts, userRoles });
});

module.exports = router;
