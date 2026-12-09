import { getDbConnection } from './index.js';

export const MAX_EXPORT_ROWS = 5000;

const SENSITIVE_KEY_PATTERN = /password|secret|token|apikey|api_key|encrypted|credential|authorization|cookie|private_key|passphrase/i;

export const SECURITY_ACTIONS = [
  'LOGIN_SUCCESS',
  'LOGIN_FAILED',
  'LOGOUT',
  'LOGOUT_ALL',
  'PASSWORD_CHANGED',
  'PASSWORD_RESET_REQUESTED',
  'PASSWORD_RESET_COMPLETED',
  'USER_PASSWORD_RESET_REQUESTED',
  'REFRESH_TOKEN_REUSE_DETECTED',
  'USER_SESSIONS_REVOKED',
  'SECURITY_SESSION_REVOKED',
  'SECURITY_USER_SESSIONS_REVOKED',
  'SECURITY_EXPIRED_SESSIONS_CLEANED',
  'SECURITY_POLICY_UPDATED',
  'SECURITY_CONFIGURATION_CHANGED',
  'ROLE_CREATED',
  'ROLE_UPDATED',
  'ROLE_PERMISSION_GRANTED',
  'ROLE_PERMISSION_REVOKED',
  'ROLE_PERMISSION_BULK_UPDATED',
];

const SORT_COLUMNS = {
  created_at: 'a.created_at',
  action: 'a.action',
  entity_type: 'a.entity_type',
  result: 'a.result',
  user_name: 'a.user_name',
};

export function sanitizeMetadata(value, depth = 0) {
  if (depth > 6) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMetadata(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '••••••••';
      } else {
        out[k] = sanitizeMetadata(v, depth + 1);
      }
    }
    return out;
  }
  if (typeof value === 'string') {
    return value
      .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer ••••••••')
      .replace(/key=[^&\s]+/gi, 'key=••••••••');
  }
  return value;
}

export function escapeCsvCell(val) {
  if (val === null || val === undefined) return '""';
  let str = typeof val === 'object' ? JSON.stringify(val) : String(val);
  // Prevent spreadsheet formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

export function validateDateRange(dateFrom, dateTo) {
  let normFrom = '';
  let normTo = '';
  if (dateFrom) {
    const d = new Date(dateFrom);
    if (Number.isNaN(d.getTime())) {
      const err = new Error('Invalid dateFrom parameter');
      err.statusCode = 400;
      throw err;
    }
    normFrom = d.toISOString();
  }
  if (dateTo) {
    // If YYYY-MM-DD is supplied, include the full end of day
    const raw = /^\d{4}-\d{2}-\d{2}$/.test(String(dateTo).trim())
      ? `${String(dateTo).trim()}T23:59:59.999Z`
      : dateTo;
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) {
      const err = new Error('Invalid dateTo parameter');
      err.statusCode = 400;
      throw err;
    }
    normTo = d.toISOString();
  }
  if (normFrom && normTo && normFrom > normTo) {
    const err = new Error('dateFrom must not be later than dateTo');
    err.statusCode = 400;
    throw err;
  }
  return { normFrom, normTo };
}

function parseDetails(raw) {
  if (!raw) return {};
  if (typeof raw === 'object') return sanitizeMetadata(raw);
  try {
    return sanitizeMetadata(JSON.parse(raw));
  } catch {
    return {};
  }
}

function sanitizeAuditRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    actorId: row.actor_id || null,
    userName: row.user_name,
    userRole: row.user_role,
    collegeId: row.college_id || null,
    collegeName: row.college_name || (row.college_id ? row.college_id : 'Platform'),
    departmentId: row.department_id || null,
    departmentName: row.department_name || null,
    action: row.action,
    entityType: row.entity_type || 'document',
    entityId: row.entity_id,
    ipAddress: row.ip_address || null,
    result: row.result || 'SUCCESS',
    details: parseDetails(row.details_json),
    createdAt: row.created_at,
  };
}

function buildWhereClause(auth, filters, isPg) {
  const where = [];
  const params = [];
  const ph = () => (isPg ? `$${params.length + 1}` : '?');

  const isPlatform = auth.user.scope === 'platform' && (auth.permissions.includes('*') || auth.permissions.includes('audit_logs.platform.view'));

  if (!isPlatform) {
    if (filters.collegeId && filters.collegeId !== auth.user.collegeId) {
      const err = new Error('Forbidden: cannot query audit logs for another college');
      err.statusCode = 403;
      throw err;
    }
    where.push(`a.college_id = ${ph()}`);
    params.push(auth.user.collegeId);

    if (auth.user.scope === 'department') {
      if (filters.departmentId && filters.departmentId !== auth.user.departmentId) {
        const err = new Error('Forbidden: cannot query audit logs for another department');
        err.statusCode = 403;
        throw err;
      }
      where.push(`a.department_id = ${ph()}`);
      params.push(auth.user.departmentId);
    } else if (filters.departmentId) {
      where.push(`a.department_id = ${ph()}`);
      params.push(filters.departmentId);
    }
  } else {
    if (filters.collegeId) {
      where.push(`a.college_id = ${ph()}`);
      params.push(filters.collegeId);
    }
    if (filters.departmentId) {
      where.push(`a.department_id = ${ph()}`);
      params.push(filters.departmentId);
    }
  }

  const { normFrom, normTo } = validateDateRange(filters.dateFrom, filters.dateTo);
  if (normFrom) {
    where.push(`a.created_at >= ${ph()}`);
    params.push(normFrom);
  }
  if (normTo) {
    where.push(`a.created_at <= ${ph()}`);
    params.push(normTo);
  }
  if (filters.actorId) {
    where.push(`a.actor_id = ${ph()}`);
    params.push(filters.actorId);
  }
  if (filters.action) {
    where.push(`a.action = ${ph()}`);
    params.push(filters.action);
  }
  if (filters.entityType) {
    where.push(`a.entity_type = ${ph()}`);
    params.push(filters.entityType);
  }
  if (filters.result) {
    where.push(`a.result = ${ph()}`);
    params.push(String(filters.result).toUpperCase());
  }
  if (filters.ipAddress) {
    where.push(`a.ip_address = ${ph()}`);
    params.push(filters.ipAddress.trim());
  }
  if (filters.search && String(filters.search).trim()) {
    const term = `%${String(filters.search).trim().toLowerCase()}%`;
    const p1 = ph();
    params.push(term);
    const p2 = ph();
    params.push(term);
    const p3 = ph();
    params.push(term);
    const p4 = ph();
    params.push(term);
    where.push(`(LOWER(a.user_name) LIKE ${p1} OR LOWER(a.action) LIKE ${p2} OR LOWER(a.entity_id) LIKE ${p3} OR LOWER(COALESCE(a.ip_address, '')) LIKE ${p4})`);
  }

  return {
    whereSql: where.length ? `WHERE ${where.join(' AND ')}` : '',
    params,
  };
}

export const auditLogsRepo = {
  async getOverview(auth, filters = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const qOne = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows[0] : sqliteDb.prepare(sql).get(...p));
    const qAll = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));

    const { whereSql, params } = buildWhereClause(auth, filters, isPg);
    const andPrefix = whereSql ? `${whereSql} AND ` : 'WHERE ';
    const phNext = (offset = 1) => (isPg ? `$${params.length + offset}` : '?');

    const startOfToday = new Date();
    startOfToday.setUTCHours(0, 0, 0, 0);
    const todayIso = startOfToday.toISOString();
    const secActionsSql = SECURITY_ACTIONS.map((a) => `'${a}'`).join(',');

    const dayExpr = isPg ? `TO_CHAR(DATE_TRUNC('day', a.created_at), 'YYYY-MM-DD')` : `SUBSTR(a.created_at, 1, 10)`;

    const [
      summaryRow,
      todayRow,
      byCategory,
      byResult,
      overTime,
      topUsers,
      recentActivity,
      recentSecurity,
    ] = await Promise.all([
      qOne(
        `SELECT
           COUNT(*) AS total_events,
           SUM(CASE WHEN a.result = 'SUCCESS' THEN 1 ELSE 0 END) AS success_count,
           SUM(CASE WHEN a.result = 'FAILURE' THEN 1 ELSE 0 END) AS failure_count,
           SUM(CASE WHEN a.action IN (${secActionsSql}) THEN 1 ELSE 0 END) AS security_count,
           COUNT(DISTINCT COALESCE(a.actor_id, a.user_name)) AS active_users
         FROM audit_logs a ${whereSql}`,
        params
      ),
      qOne(
        `SELECT COUNT(*) AS today_count FROM audit_logs a ${andPrefix}a.created_at >= ${phNext(1)}`,
        [...params, todayIso]
      ),
      qAll(
        `SELECT COALESCE(a.entity_type, 'other') AS category, COUNT(*) AS count
         FROM audit_logs a ${whereSql}
         GROUP BY COALESCE(a.entity_type, 'other')
         ORDER BY count DESC LIMIT 10`,
        params
      ),
      qAll(
        `SELECT COALESCE(a.result, 'SUCCESS') AS result, COUNT(*) AS count
         FROM audit_logs a ${whereSql}
         GROUP BY COALESCE(a.result, 'SUCCESS')`,
        params
      ),
      qAll(
        `SELECT ${dayExpr} AS day, COUNT(*) AS count
         FROM audit_logs a ${whereSql}
         GROUP BY ${dayExpr}
         ORDER BY day DESC LIMIT 14`,
        params
      ),
      qAll(
        `SELECT a.user_name, a.user_role, COUNT(*) AS count
         FROM audit_logs a ${whereSql}
         GROUP BY a.user_name, a.user_role
         ORDER BY count DESC LIMIT 6`,
        params
      ),
      qAll(
        `SELECT a.*, c.name AS college_name, d.name AS department_name
         FROM audit_logs a
         LEFT JOIN colleges c ON c.id = a.college_id
         LEFT JOIN departments d ON d.id = a.department_id
         ${whereSql}
         ORDER BY a.created_at DESC LIMIT 10`,
        params
      ),
      qAll(
        `SELECT a.*, c.name AS college_name, d.name AS department_name
         FROM audit_logs a
         LEFT JOIN colleges c ON c.id = a.college_id
         LEFT JOIN departments d ON d.id = a.department_id
         ${andPrefix}a.action IN (${secActionsSql})
         ORDER BY a.created_at DESC LIMIT 6`,
        params
      ),
    ]);

    return {
      cards: {
        totalEvents: Number(summaryRow?.total_events || 0),
        todayEvents: Number(todayRow?.today_count || 0),
        successfulActions: Number(summaryRow?.success_count || 0),
        failedActions: Number(summaryRow?.failure_count || 0),
        securityEvents: Number(summaryRow?.security_count || 0),
        activeUsers: Number(summaryRow?.active_users || 0),
      },
      byCategory: byCategory.map((r) => ({ category: r.category, count: Number(r.count || 0) })),
      byResult: byResult.map((r) => ({ result: r.result, count: Number(r.count || 0) })),
      activityOverTime: overTime.map((r) => ({ day: r.day, count: Number(r.count || 0) })).reverse(),
      topUsers: topUsers.map((r) => ({ userName: r.user_name, userRole: r.user_role, count: Number(r.count || 0) })),
      recentActivity: recentActivity.map(sanitizeAuditRow),
      recentSecurityEvents: recentSecurity.map(sanitizeAuditRow),
    };
  },

  async listAuditLogs(auth, filters = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const { whereSql, params } = buildWhereClause(auth, filters, isPg);

    const sortCol = SORT_COLUMNS[filters.sortBy] || 'a.created_at';
    const sortDir = String(filters.sortDir || 'desc').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    const page = Math.max(1, parseInt(filters.page, 10) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(filters.limit, 10) || 25));
    const offset = (page - 1) * limit;

    const ph1 = isPg ? `$${params.length + 1}` : '?';
    const ph2 = isPg ? `$${params.length + 2}` : '?';

    const countSql = `SELECT COUNT(*) AS c FROM audit_logs a ${whereSql}`;
    const listSql = `
      SELECT a.*, c.name AS college_name, d.name AS department_name
      FROM audit_logs a
      LEFT JOIN colleges c ON c.id = a.college_id
      LEFT JOIN departments d ON d.id = a.department_id
      ${whereSql}
      ORDER BY ${sortCol} ${sortDir}
      LIMIT ${ph1} OFFSET ${ph2}
    `;

    let total = 0;
    let rows = [];
    if (isPg) {
      const [cRes, lRes] = await Promise.all([
        pgPool.query(countSql, params),
        pgPool.query(listSql, [...params, limit, offset]),
      ]);
      total = Number(cRes.rows[0]?.c || 0);
      rows = lRes.rows;
    } else {
      total = Number(sqliteDb.prepare(countSql).get(...params)?.c || 0);
      rows = sqliteDb.prepare(listSql).all(...params, limit, offset);
    }

    return {
      items: rows.map(sanitizeAuditRow),
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    };
  },

  async getAuditLogById(auth, id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const sql = `
      SELECT a.*, c.name AS college_name, d.name AS department_name
      FROM audit_logs a
      LEFT JOIN colleges c ON c.id = a.college_id
      LEFT JOIN departments d ON d.id = a.department_id
      WHERE a.id = ${isPg ? '$1' : '?'}
    `;
    const row = isPg ? (await pgPool.query(sql, [id])).rows[0] : sqliteDb.prepare(sql).get(id);
    if (!row) return null;

    const isPlatform = auth.user.scope === 'platform' && (auth.permissions.includes('*') || auth.permissions.includes('audit_logs.platform.view'));
    if (!isPlatform) {
      if (row.college_id !== auth.user.collegeId) {
        const err = new Error('Forbidden: audit log belongs to another college');
        err.statusCode = 403;
        throw err;
      }
      if (auth.user.scope === 'department' && row.department_id !== auth.user.departmentId) {
        const err = new Error('Forbidden: audit log belongs to another department');
        err.statusCode = 403;
        throw err;
      }
    }

    return sanitizeAuditRow(row);
  },

  async getFilterOptions(auth) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const qAll = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));
    const { whereSql, params } = buildWhereClause(auth, {}, isPg);

    const [actions, entityTypes, actors] = await Promise.all([
      qAll(`SELECT DISTINCT a.action FROM audit_logs a ${whereSql} ORDER BY a.action ASC`, params),
      qAll(`SELECT DISTINCT a.entity_type FROM audit_logs a ${whereSql} ORDER BY a.entity_type ASC`, params),
      qAll(`SELECT DISTINCT a.actor_id, a.user_name FROM audit_logs a ${whereSql} ORDER BY a.user_name ASC LIMIT 100`, params),
    ]);

    return {
      actions: actions.map((r) => r.action).filter(Boolean),
      entityTypes: entityTypes.map((r) => r.entity_type).filter(Boolean),
      actors: actors.map((r) => ({ actorId: r.actor_id, userName: r.user_name })),
      results: ['SUCCESS', 'FAILURE'],
    };
  },

  async *streamExportBatches(auth, filters = {}, { batchSize = 500, maxRows = MAX_EXPORT_ROWS } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const { whereSql, params } = buildWhereClause(auth, filters, isPg);

    let exported = 0;
    let offset = 0;

    while (exported < maxRows) {
      const take = Math.min(batchSize, maxRows - exported);
      const ph1 = isPg ? `$${params.length + 1}` : '?';
      const ph2 = isPg ? `$${params.length + 2}` : '?';
      const sql = `
        SELECT a.*, c.name AS college_name, d.name AS department_name
        FROM audit_logs a
        LEFT JOIN colleges c ON c.id = a.college_id
        LEFT JOIN departments d ON d.id = a.department_id
        ${whereSql}
        ORDER BY a.created_at DESC
        LIMIT ${ph1} OFFSET ${ph2}
      `;
      const rows = isPg
        ? (await pgPool.query(sql, [...params, take, offset])).rows
        : sqliteDb.prepare(sql).all(...params, take, offset);

      if (!rows.length) break;
      yield rows.map(sanitizeAuditRow);
      exported += rows.length;
      offset += rows.length;
      if (rows.length < take) break;
    }
  },
};
