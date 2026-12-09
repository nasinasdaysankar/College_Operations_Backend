import { config } from '../config.js';
import { db, getDbConnection } from './index.js';

export const DEFAULT_SECURITY_POLICY = {
  passwordMinLength: 8,
  passwordMaxLength: 128,
  requireUppercase: true,
  requireLowercase: true,
  requireNumbers: true,
  requireSpecialChars: false,
  accessTokenTtlMinutes: 15,
  refreshTokenTtlDays: config.refreshTokenTtlDays || 7,
  maxFailedLoginAttempts: 5,
  lockoutDurationMinutes: 15,
  loginRateLimitPerMinute: 10,
  passwordResetRateLimitPerMinute: 5,
  allowedAuthMethods: ['password'],
  enforceGenericLoginErrors: true,
  refreshTokenRotationEnabled: true,
};

export const SECURITY_EVENT_ACTIONS = [
  'LOGIN_SUCCESS',
  'LOGIN_FAILED',
  'LOGOUT',
  'LOGOUT_ALL',
  'PASSWORD_CHANGED',
  'PASSWORD_RESET_REQUESTED',
  'USER_PASSWORD_RESET_REQUESTED',
  'REFRESH_TOKEN_REUSE_DETECTED',
  'USER_SESSIONS_REVOKED',
  'SECURITY_SESSION_REVOKED',
  'SECURITY_USER_SESSIONS_REVOKED',
  'SECURITY_EXPIRED_SESSIONS_CLEANED',
  'SECURITY_POLICY_UPDATED',
  'SECURITY_CONFIGURATION_CHANGED',
  'USER_ACTIVATED',
  'USER_DEACTIVATED',
  'USER_ROLE_CHANGED',
  'ROLE_CREATED',
  'ROLE_UPDATED',
  'ROLE_PERMISSION_GRANTED',
  'ROLE_PERMISSION_REVOKED',
  'ROLE_PERMISSION_BULK_UPDATED',
  'INTEGRATION_CREATED',
  'INTEGRATION_UPDATED',
  'INTEGRATION_ENABLED',
  'INTEGRATION_DISABLED',
];

let cachedPolicy = { ...DEFAULT_SECURITY_POLICY };

export function getCachedSecurityPolicy() {
  return cachedPolicy;
}

export function validatePasswordAgainstPolicy(password, policy = cachedPolicy) {
  const errors = [];
  if (typeof password !== 'string') {
    return { valid: false, errors: ['Password must be a string'] };
  }
  if (password.length < policy.passwordMinLength) {
    errors.push(`Password must be at least ${policy.passwordMinLength} characters`);
  }
  if (password.length > policy.passwordMaxLength) {
    errors.push(`Password must not exceed ${policy.passwordMaxLength} characters`);
  }
  if (policy.requireUppercase && !/[A-Z]/.test(password)) {
    errors.push('Password must contain at least one uppercase letter');
  }
  if (policy.requireLowercase && !/[a-z]/.test(password)) {
    errors.push('Password must contain at least one lowercase letter');
  }
  if (policy.requireNumbers && !/[0-9]/.test(password)) {
    errors.push('Password must contain at least one number');
  }
  if (policy.requireSpecialChars && !/[^A-Za-z0-9]/.test(password)) {
    errors.push('Password must contain at least one special character');
  }
  return { valid: errors.length === 0, errors };
}

function validateIntRange(val, name, min, max) {
  if (!Number.isInteger(val) || val < min || val > max) {
    const err = new Error(`${name} must be an integer between ${min} and ${max}`);
    err.statusCode = 400;
    throw err;
  }
}

export function validatePolicyUpdate(input, current = cachedPolicy) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    const err = new Error('Policy payload must be an object');
    err.statusCode = 400;
    throw err;
  }

  if (input.enforceGenericLoginErrors === false) {
    const err = new Error('Cannot disable generic login error messages (essential security protection)');
    err.statusCode = 400;
    throw err;
  }
  if (input.refreshTokenRotationEnabled === false) {
    const err = new Error('Cannot disable refresh token rotation (essential security protection)');
    err.statusCode = 400;
    throw err;
  }

  const next = {
    ...current,
    ...(input.passwordMinLength !== undefined ? { passwordMinLength: Number(input.passwordMinLength) } : {}),
    ...(input.passwordMaxLength !== undefined ? { passwordMaxLength: Number(input.passwordMaxLength) } : {}),
    ...(input.requireUppercase !== undefined ? { requireUppercase: Boolean(input.requireUppercase) } : {}),
    ...(input.requireLowercase !== undefined ? { requireLowercase: Boolean(input.requireLowercase) } : {}),
    ...(input.requireNumbers !== undefined ? { requireNumbers: Boolean(input.requireNumbers) } : {}),
    ...(input.requireSpecialChars !== undefined ? { requireSpecialChars: Boolean(input.requireSpecialChars) } : {}),
    ...(input.accessTokenTtlMinutes !== undefined ? { accessTokenTtlMinutes: Number(input.accessTokenTtlMinutes) } : {}),
    ...(input.refreshTokenTtlDays !== undefined ? { refreshTokenTtlDays: Number(input.refreshTokenTtlDays) } : {}),
    ...(input.maxFailedLoginAttempts !== undefined ? { maxFailedLoginAttempts: Number(input.maxFailedLoginAttempts) } : {}),
    ...(input.lockoutDurationMinutes !== undefined ? { lockoutDurationMinutes: Number(input.lockoutDurationMinutes) } : {}),
    ...(input.loginRateLimitPerMinute !== undefined ? { loginRateLimitPerMinute: Number(input.loginRateLimitPerMinute) } : {}),
    ...(input.passwordResetRateLimitPerMinute !== undefined ? { passwordResetRateLimitPerMinute: Number(input.passwordResetRateLimitPerMinute) } : {}),
    ...(input.allowedAuthMethods !== undefined ? { allowedAuthMethods: input.allowedAuthMethods } : {}),
    enforceGenericLoginErrors: true,
    refreshTokenRotationEnabled: true,
  };

  validateIntRange(next.passwordMinLength, 'passwordMinLength', 8, 64);
  validateIntRange(next.passwordMaxLength, 'passwordMaxLength', 16, 256);
  if (next.passwordMaxLength < next.passwordMinLength) {
    const err = new Error('passwordMaxLength must be greater than or equal to passwordMinLength');
    err.statusCode = 400;
    throw err;
  }
  validateIntRange(next.accessTokenTtlMinutes, 'accessTokenTtlMinutes', 5, 120);
  validateIntRange(next.refreshTokenTtlDays, 'refreshTokenTtlDays', 1, 90);
  validateIntRange(next.maxFailedLoginAttempts, 'maxFailedLoginAttempts', 3, 20);
  validateIntRange(next.lockoutDurationMinutes, 'lockoutDurationMinutes', 5, 120);
  validateIntRange(next.loginRateLimitPerMinute, 'loginRateLimitPerMinute', 3, 60);
  validateIntRange(next.passwordResetRateLimitPerMinute, 'passwordResetRateLimitPerMinute', 2, 30);

  if (!Array.isArray(next.allowedAuthMethods) || next.allowedAuthMethods.length === 0) {
    const err = new Error('allowedAuthMethods must contain at least one authentication method');
    err.statusCode = 400;
    throw err;
  }
  const supported = new Set(['password']);
  for (const m of next.allowedAuthMethods) {
    if (!supported.has(m)) {
      const err = new Error(`Unsupported authentication method: ${m}`);
      err.statusCode = 400;
      throw err;
    }
  }
  next.allowedAuthMethods = [...new Set(next.allowedAuthMethods)];
  return next;
}

export const securityRepo = {
  async ensurePolicySeeded() {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const row = isPg
      ? (await pgPool.query(`SELECT * FROM security_policies WHERE id = 'default'`)).rows[0]
      : sqliteDb.prepare(`SELECT * FROM security_policies WHERE id = 'default'`).get();

    if (!row) {
      const json = JSON.stringify(DEFAULT_SECURITY_POLICY);
      if (isPg) {
        await pgPool.query(
          `INSERT INTO security_policies (id, policy_json, updated_by) VALUES ('default', $1, 'system') ON CONFLICT (id) DO NOTHING`,
          [json]
        );
      } else {
        sqliteDb.prepare(`INSERT OR IGNORE INTO security_policies (id, policy_json, updated_by) VALUES ('default', ?, 'system')`).run(json);
      }
      cachedPolicy = { ...DEFAULT_SECURITY_POLICY };
      return { policy: cachedPolicy, updatedBy: 'system', updatedAt: new Date().toISOString() };
    }

    try {
      const parsed = JSON.parse(row.policy_json || '{}');
      cachedPolicy = { ...DEFAULT_SECURITY_POLICY, ...parsed, enforceGenericLoginErrors: true, refreshTokenRotationEnabled: true };
    } catch {
      cachedPolicy = { ...DEFAULT_SECURITY_POLICY };
    }
    return { policy: cachedPolicy, updatedBy: row.updated_by || 'system', updatedAt: row.updated_at };
  },

  async getPolicy() {
    return this.ensurePolicySeeded();
  },

  async updatePolicy(updates, actorId) {
    const { policy: current } = await this.ensurePolicySeeded();
    const next = validatePolicyUpdate(updates, current);
    const json = JSON.stringify(next);
    const now = new Date().toISOString();
    const { mode, pgPool, sqliteDb } = getDbConnection();

    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO security_policies (id, policy_json, updated_by, updated_at)
         VALUES ('default', $1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET policy_json = EXCLUDED.policy_json, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
        [json, actorId, now]
      );
    } else {
      sqliteDb
        .prepare(
          `INSERT INTO security_policies (id, policy_json, updated_by, updated_at)
           VALUES ('default', ?, ?, ?)
           ON CONFLICT (id) DO UPDATE SET policy_json = excluded.policy_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at`
        )
        .run(json, actorId, now);
    }

    cachedPolicy = next;
    return { policy: cachedPolicy, updatedBy: actorId, updatedAt: now };
  },

  async getOverview(tenant) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const qOne = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows[0] : sqliteDb.prepare(sql).get(...p));
    const qAll = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));

    const nowIso = new Date().toISOString();
    const dayAgoIso = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const weekAgoIso = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();

    const isPlatform = tenant.scope === 'platform';
    const collegeId = tenant.collegeId;

    const p1 = isPg ? '$1' : '?';
    const p2 = isPg ? '$2' : '?';

    const sessCollegeJoin = isPlatform ? '' : `JOIN users u ON u.id = s.user_id`;
    const sessCollegeWhere = isPlatform ? '' : ` AND u.college_id = ${p2}`;
    const sessParams = isPlatform ? [nowIso] : [nowIso, collegeId];

    const userCollegeWhere = isPlatform ? '' : ` AND college_id = ${p2}`;
    const userParams = isPlatform ? [nowIso] : [nowIso, collegeId];

    const auditCollegeWhere = isPlatform ? '' : ` AND college_id = ${p2}`;
    const auditParams24h = isPlatform ? [dayAgoIso] : [dayAgoIso, collegeId];
    const auditParams7d = isPlatform ? [weekAgoIso] : [weekAgoIso, collegeId];

    const [
      activeRow,
      expiredRow,
      revokedRow,
      failedRow,
      lockedRow,
      suspendedRow,
      resetRow,
      reuseRow,
      suspiciousIpRows,
      recentEvents,
      policyMeta,
    ] = await Promise.all([
      qOne(`SELECT COUNT(*) AS c FROM sessions s ${sessCollegeJoin} WHERE s.revoked_at IS NULL AND s.expires_at > ${p1}${sessCollegeWhere}`, sessParams),
      qOne(`SELECT COUNT(*) AS c FROM sessions s ${sessCollegeJoin} WHERE s.revoked_at IS NULL AND s.expires_at <= ${p1}${sessCollegeWhere}`, sessParams),
      qOne(`SELECT COUNT(*) AS c FROM sessions s ${sessCollegeJoin} WHERE s.revoked_at IS NOT NULL${isPlatform ? '' : ` AND u.college_id = ${p1}`}`, isPlatform ? [] : [collegeId]),
      qOne(`SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'LOGIN_FAILED' AND created_at >= ${p1}${auditCollegeWhere}`, auditParams24h),
      qOne(`SELECT COUNT(*) AS c FROM users WHERE locked_until IS NOT NULL AND locked_until > ${p1}${userCollegeWhere}`, userParams),
      qOne(`SELECT COUNT(*) AS c FROM users WHERE status = 'SUSPENDED'${isPlatform ? '' : ` AND college_id = ${p1}`}`, isPlatform ? [] : [collegeId]),
      qOne(`SELECT COUNT(*) AS c FROM audit_logs WHERE action IN ('PASSWORD_RESET_REQUESTED','USER_PASSWORD_RESET_REQUESTED','PASSWORD_CHANGED') AND created_at >= ${p1}${auditCollegeWhere}`, auditParams24h),
      qOne(`SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'REFRESH_TOKEN_REUSE_DETECTED' AND created_at >= ${p1}${auditCollegeWhere}`, auditParams7d),
      qAll(
        `SELECT ip_address, COUNT(*) AS attempts FROM audit_logs WHERE action = 'LOGIN_FAILED' AND created_at >= ${p1}${auditCollegeWhere} AND ip_address IS NOT NULL GROUP BY ip_address HAVING COUNT(*) >= 3 ORDER BY attempts DESC LIMIT 5`,
        auditParams24h
      ),
      qAll(
        `SELECT id, actor_id, user_name, user_role, college_id, action, entity_type, entity_id, ip_address, result, details_json, created_at
         FROM audit_logs
         WHERE action IN (${SECURITY_EVENT_ACTIONS.map((a) => `'${a}'`).join(',')})${isPlatform ? '' : ` AND college_id = ${p1}`}
         ORDER BY created_at DESC LIMIT 10`,
        isPlatform ? [] : [collegeId]
      ),
      this.ensurePolicySeeded(),
    ]);

    return {
      stats: {
        activeSessions: Number(activeRow?.c || 0),
        expiredSessions: Number(expiredRow?.c || 0),
        revokedSessions: Number(revokedRow?.c || 0),
        failedLogins24h: Number(failedRow?.c || 0),
        lockedAccounts: Number(lockedRow?.c || 0),
        suspendedAccounts: Number(suspendedRow?.c || 0),
        passwordResets24h: Number(resetRow?.c || 0),
        refreshTokenReuseDetections7d: Number(reuseRow?.c || 0),
        suspiciousIpClusters24h: suspiciousIpRows.map((r) => ({
          ipAddress: r.ip_address,
          failedAttempts: Number(r.attempts || 0),
        })),
      },
      capabilities: {
        passwordHistorySupported: false,
        passwordExpirySupported: false,
        sessionLastActivityTracked: true,
        failedLoginTrackingEnabled: true,
        accountLockoutSupported: true,
        refreshTokenRotationSupported: true,
      },
      policy: policyMeta.policy,
      policyUpdatedBy: policyMeta.updatedBy,
      policyUpdatedAt: policyMeta.updatedAt,
      recentEvents: recentEvents.map(formatAuditEvent),
      scope: tenant.scope,
    };
  },

  async listSessions({ tenant, status = 'active', userId = '', collegeId = '', page = 1, limit = 25 }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const ph = () => (isPg ? `$${params.length + 1}` : '?');
    const nowIso = new Date().toISOString();

    if (tenant.scope !== 'platform') {
      where.push(`u.college_id = ${ph()}`);
      params.push(tenant.collegeId);
    } else if (collegeId) {
      where.push(`u.college_id = ${ph()}`);
      params.push(collegeId);
    }

    if (userId) {
      where.push(`s.user_id = ${ph()}`);
      params.push(userId);
    }

    if (status === 'active') {
      where.push(`s.revoked_at IS NULL AND s.expires_at > ${ph()}`);
      params.push(nowIso);
    } else if (status === 'expired') {
      where.push(`s.revoked_at IS NULL AND s.expires_at <= ${ph()}`);
      params.push(nowIso);
    } else if (status === 'revoked') {
      where.push(`s.revoked_at IS NOT NULL`);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const offset = (page - 1) * limit;

    const baseFrom = `
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      JOIN roles r ON r.id = u.role_id
      LEFT JOIN colleges c ON c.id = u.college_id
    `;

    const countSql = `SELECT COUNT(*) AS c ${baseFrom} ${whereSql}`;
    const listSql = `
      SELECT s.id, s.user_id, s.user_agent, s.ip_address, s.expires_at, s.revoked_at, s.created_at, s.last_used_at,
             u.full_name, u.email, u.college_id, u.status AS user_status,
             r.name AS role_name, c.name AS college_name, c.code AS college_code
      ${baseFrom}
      ${whereSql}
      ORDER BY s.created_at DESC
      LIMIT ${ph()} OFFSET ${ph()}
    `;

    const countParams = [...params];
    params.push(limit, offset);

    let total = 0;
    let rows = [];
    if (isPg) {
      const [cRes, lRes] = await Promise.all([pgPool.query(countSql, countParams), pgPool.query(listSql, params)]);
      total = Number(cRes.rows[0]?.c || 0);
      rows = lRes.rows;
    } else {
      total = Number(sqliteDb.prepare(countSql).get(...countParams)?.c || 0);
      rows = sqliteDb.prepare(listSql).all(...params);
    }

    const nowMs = Date.now();
    const items = rows.map((row) => {
      let sessionStatus = 'active';
      if (row.revoked_at) sessionStatus = 'revoked';
      else if (new Date(row.expires_at).getTime() <= nowMs) sessionStatus = 'expired';
      return {
        id: row.id,
        userId: row.user_id,
        userName: row.full_name,
        userEmail: row.email,
        userStatus: row.user_status,
        role: row.role_name,
        collegeId: row.college_id || null,
        collegeName: row.college_name || 'Platform',
        collegeCode: row.college_code || null,
        userAgent: row.user_agent || null,
        ipAddress: row.ip_address || null,
        createdAt: row.created_at,
        lastUsedAt: row.last_used_at || null,
        expiresAt: row.expires_at,
        revokedAt: row.revoked_at || null,
        status: sessionStatus,
      };
    });

    return { items, total, page, limit };
  },

  async getSessionWithUser(sessionId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `
      SELECT s.id, s.user_id, s.expires_at, s.revoked_at, u.college_id, u.full_name, u.email
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.id = ${mode === 'postgres' ? '$1' : '?'}
    `;
    return mode === 'postgres'
      ? (await pgPool.query(sql, [sessionId])).rows[0] || null
      : sqliteDb.prepare(sql).get(sessionId) || null;
  },

  async revokeSessionById(sessionId) {
    return db.revokeSession(sessionId);
  },

  async cleanupExpiredSessions(tenant) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    if (tenant.scope === 'platform') {
      if (mode === 'postgres') {
        const res = await pgPool.query(
          `UPDATE sessions SET revoked_at = $1 WHERE revoked_at IS NULL AND expires_at <= $1`,
          [nowIso]
        );
        return res.rowCount || 0;
      }
      const res = sqliteDb
        .prepare(`UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL AND expires_at <= ?`)
        .run(nowIso, nowIso);
      return res.changes || 0;
    }

    if (mode === 'postgres') {
      const res = await pgPool.query(
        `UPDATE sessions SET revoked_at = $1
         WHERE revoked_at IS NULL AND expires_at <= $1
           AND user_id IN (SELECT id FROM users WHERE college_id = $2)`,
        [nowIso, tenant.collegeId]
      );
      return res.rowCount || 0;
    }
    const res = sqliteDb
      .prepare(
        `UPDATE sessions SET revoked_at = ?
         WHERE revoked_at IS NULL AND expires_at <= ?
           AND user_id IN (SELECT id FROM users WHERE college_id = ?)`
      )
      .run(nowIso, nowIso, tenant.collegeId);
    return res.changes || 0;
  },

  async listSecurityEvents({ tenant, action = '', userId = '', collegeId = '', from = '', to = '', result = '', page = 1, limit = 30 }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [`action IN (${SECURITY_EVENT_ACTIONS.map((a) => `'${a}'`).join(',')})`];
    const params = [];
    const ph = () => (isPg ? `$${params.length + 1}` : '?');

    if (tenant.scope !== 'platform') {
      where.push(`college_id = ${ph()}`);
      params.push(tenant.collegeId);
    } else if (collegeId) {
      where.push(`college_id = ${ph()}`);
      params.push(collegeId);
    }

    if (action) {
      where.push(`action = ${ph()}`);
      params.push(action);
    }
    if (userId) {
      where.push(`(actor_id = ${ph()} OR entity_id = ${ph()})`);
      params.push(userId, userId);
    }
    if (result) {
      where.push(`result = ${ph()}`);
      params.push(result.toUpperCase());
    }
    if (from) {
      where.push(`created_at >= ${ph()}`);
      params.push(from);
    }
    if (to) {
      where.push(`created_at <= ${ph()}`);
      params.push(to);
    }

    const whereSql = `WHERE ${where.join(' AND ')}`;
    const offset = (page - 1) * limit;

    const countSql = `SELECT COUNT(*) AS c FROM audit_logs ${whereSql}`;
    const listSql = `
      SELECT id, actor_id, user_name, user_role, college_id, department_id, action, entity_type, entity_id, ip_address, result, details_json, created_at
      FROM audit_logs
      ${whereSql}
      ORDER BY created_at DESC
      LIMIT ${ph()} OFFSET ${ph()}
    `;

    const countParams = [...params];
    params.push(limit, offset);

    let total = 0;
    let rows = [];
    if (isPg) {
      const [cRes, lRes] = await Promise.all([pgPool.query(countSql, countParams), pgPool.query(listSql, params)]);
      total = Number(cRes.rows[0]?.c || 0);
      rows = lRes.rows;
    } else {
      total = Number(sqliteDb.prepare(countSql).get(...countParams)?.c || 0);
      rows = sqliteDb.prepare(listSql).all(...params);
    }

    return {
      items: rows.map(formatAuditEvent),
      total,
      page,
      limit,
    };
  },
};

function formatAuditEvent(row) {
  let details = {};
  try {
    details = JSON.parse(row.details_json || '{}');
  } catch {
    details = {};
  }
  return {
    id: row.id,
    actorId: row.actor_id || null,
    userName: row.user_name,
    userRole: row.user_role,
    collegeId: row.college_id || null,
    departmentId: row.department_id || null,
    action: row.action,
    entityType: row.entity_type,
    entityId: row.entity_id,
    ipAddress: row.ip_address || null,
    result: row.result || 'SUCCESS',
    details,
    createdAt: row.created_at,
  };
}
