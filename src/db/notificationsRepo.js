import crypto from 'node:crypto';
import { getDbConnection } from './index.js';

export const SUPPORTED_CHANNELS = new Set(['in_app', 'email', 'sms']);
export const SUPPORTED_CATEGORIES = new Set(['announcement', 'academic', 'security', 'system', 'document']);
export const SUPPORTED_PRIORITIES = new Set(['low', 'normal', 'high', 'critical']);
export const SUPPORTED_TARGET_TYPES = new Set(['platform', 'college', 'departments', 'roles', 'users']);
export const DEFAULT_TEMPLATE_VARIABLES = [
  'student_name',
  'college_name',
  'department_name',
  'academic_year',
  'notification_date',
];

function escapeHtmlText(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function extractTemplateVariables(text) {
  const matches = String(text || '').matchAll(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g);
  return [...new Set([...matches].map((m) => m[1]))];
}

export function renderTemplateString(templateText, variables = {}, { escapeValues = false } = {}) {
  return String(templateText || '').replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_, key) => {
    const raw = variables[key] !== undefined && variables[key] !== null ? String(variables[key]) : '';
    return escapeValues ? escapeHtmlText(raw) : raw;
  });
}

function parseJsonSafe(raw, fallback) {
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function sanitizeNotificationRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    collegeId: row.college_id || null,
    collegeName: row.college_name || (row.college_id ? row.college_id : 'Platform-Wide'),
    title: row.title,
    message: row.message,
    notificationType: row.notification_type,
    priority: row.priority,
    channels: parseJsonSafe(row.channels_json, ['in_app']),
    targetType: row.target_type,
    targetMetadata: parseJsonSafe(row.target_metadata_json, {}),
    templateId: row.template_id || null,
    idempotencyKey: row.idempotency_key || null,
    createdBy: row.created_by || null,
    createdByName: row.created_by_name || null,
    scheduledAt: row.scheduled_at || null,
    dispatchedAt: row.dispatched_at || null,
    status: row.status,
    recipientCount: row.recipient_count !== undefined ? Number(row.recipient_count) : undefined,
    deliveredCount: row.delivered_count !== undefined ? Number(row.delivered_count) : undefined,
    failedCount: row.failed_count !== undefined ? Number(row.failed_count) : undefined,
    readCount: row.read_count !== undefined ? Number(row.read_count) : undefined,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function sanitizeTemplateRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    collegeId: row.college_id || null,
    isPlatformTemplate: !row.college_id,
    name: row.name,
    code: row.code,
    channel: row.channel,
    subject: row.subject || '',
    body: row.body,
    variables: parseJsonSafe(row.variables_json, []),
    isActive: Boolean(row.is_active),
    createdBy: row.created_by || null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export const notificationsRepo = {
  async getOverview(tenant, { dateFrom = '', dateTo = '', collegeId = '' } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const qOne = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows[0] : sqliteDb.prepare(sql).get(...p));
    const qAll = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));

    const where = [];
    const params = [];
    const ph = () => (isPg ? `$${params.length + 1}` : '?');

    if (tenant.scope !== 'platform') {
      where.push(`n.college_id = ${ph()}`);
      params.push(tenant.collegeId);
    } else if (collegeId) {
      where.push(`n.college_id = ${ph()}`);
      params.push(collegeId);
    }

    if (dateFrom) {
      where.push(`n.created_at >= ${ph()}`);
      params.push(dateFrom);
    }
    if (dateTo) {
      where.push(`n.created_at <= ${ph()}`);
      params.push(dateTo);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const recipWhereSql = where.length ? `WHERE ${where.map((w) => w.replace(/\bn\./g, 'nr.')).join(' AND ')}` : '';

    const [
      totals,
      recipStats,
      channelBreakdown,
      recentNotifications,
      scheduledNotifications,
      failedSummary,
    ] = await Promise.all([
      qOne(
        `SELECT
           COUNT(*) AS total_notifications,
           SUM(CASE WHEN n.status = 'scheduled' THEN 1 ELSE 0 END) AS scheduled_count,
           SUM(CASE WHEN n.status = 'dispatched' THEN 1 ELSE 0 END) AS dispatched_count,
           SUM(CASE WHEN n.status IN ('failed','partially_failed') THEN 1 ELSE 0 END) AS failed_notifications
         FROM notifications n ${whereSql}`,
        params
      ),
      qOne(
        `SELECT
           COUNT(*) AS total_recipients,
           SUM(CASE WHEN nr.delivery_status IN ('delivered','submitted') THEN 1 ELSE 0 END) AS delivered_count,
           SUM(CASE WHEN nr.delivery_status IN ('pending','queued') THEN 1 ELSE 0 END) AS pending_count,
           SUM(CASE WHEN nr.delivery_status = 'failed' THEN 1 ELSE 0 END) AS failed_count,
           SUM(CASE WHEN nr.read_at IS NOT NULL THEN 1 ELSE 0 END) AS read_count
         FROM notification_recipients nr
         JOIN notifications n ON n.id = nr.notification_id
         ${whereSql}`,
        params
      ),
      qAll(
        `SELECT nda.channel,
                COUNT(*) AS total,
                SUM(CASE WHEN nda.status IN ('delivered','submitted') THEN 1 ELSE 0 END) AS succeeded,
                SUM(CASE WHEN nda.status IN ('failed','unavailable') THEN 1 ELSE 0 END) AS failed
         FROM notification_delivery_attempts nda
         JOIN notifications n ON n.id = nda.notification_id
         ${whereSql}
         GROUP BY nda.channel`,
        params
      ),
      qAll(
        `SELECT n.*, c.name AS college_name, u.full_name AS created_by_name,
                (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id) AS recipient_count
         FROM notifications n
         LEFT JOIN colleges c ON c.id = n.college_id
         LEFT JOIN users u ON u.id = n.created_by
         ${whereSql}
         ORDER BY n.created_at DESC LIMIT 8`,
        params
      ),
      qAll(
        `SELECT n.*, c.name AS college_name
         FROM notifications n
         LEFT JOIN colleges c ON c.id = n.college_id
         ${whereSql ? `${whereSql} AND n.status = 'scheduled'` : `WHERE n.status = 'scheduled'`}
         ORDER BY n.scheduled_at ASC LIMIT 6`,
        params
      ),
      qAll(
        `SELECT nda.channel, nda.error_code, COUNT(*) AS count
         FROM notification_delivery_attempts nda
         JOIN notifications n ON n.id = nda.notification_id
         ${whereSql ? `${whereSql} AND nda.status IN ('failed','unavailable')` : `WHERE nda.status IN ('failed','unavailable')`}
         GROUP BY nda.channel, nda.error_code
         ORDER BY count DESC LIMIT 6`,
        params
      ),
    ]);

    const totalRecipients = Number(recipStats?.total_recipients || 0);
    const readCount = Number(recipStats?.read_count || 0);
    const readRate = totalRecipients > 0 ? Math.round((readCount / totalRecipients) * 100) : 0;

    return {
      cards: {
        totalNotifications: Number(totals?.total_notifications || 0),
        deliveredRecipients: Number(recipStats?.delivered_count || 0),
        pendingRecipients: Number(recipStats?.pending_count || 0),
        failedRecipients: Number(recipStats?.failed_count || 0),
        scheduledNotifications: Number(totals?.scheduled_count || 0),
        readRatePercent: readRate,
        totalRecipients,
      },
      channelBreakdown: channelBreakdown.map((r) => ({
        channel: r.channel,
        total: Number(r.total || 0),
        succeeded: Number(r.succeeded || 0),
        failed: Number(r.failed || 0),
      })),
      failedSummary: failedSummary.map((r) => ({
        channel: r.channel,
        errorCode: r.error_code || 'UNKNOWN',
        count: Number(r.count || 0),
      })),
      recentNotifications: recentNotifications.map(sanitizeNotificationRow),
      scheduledNotifications: scheduledNotifications.map(sanitizeNotificationRow),
      _recipScopeCheck: recipWhereSql ? true : false,
    };
  },

  async resolveTargetRecipients({ targetType, targetMetadata = {}, collegeId = null, actorAuth }) {
    if (!SUPPORTED_TARGET_TYPES.has(targetType)) {
      const err = new Error(`Unsupported targetType: ${targetType}`);
      err.statusCode = 400;
      throw err;
    }

    const isPlatformActor = actorAuth.user.scope === 'platform';
    if (targetType === 'platform' && !isPlatformActor) {
      const err = new Error('Forbidden: only Super Admin can send platform-wide notifications');
      err.statusCode = 403;
      throw err;
    }

    let effectiveCollegeId = null;
    if (targetType !== 'platform') {
      effectiveCollegeId = isPlatformActor ? (collegeId || null) : actorAuth.user.collegeId;
      if (!effectiveCollegeId) {
        const err = new Error('collegeId is required for college-scoped notifications');
        err.statusCode = 400;
        throw err;
      }
      if (!isPlatformActor && collegeId && collegeId !== actorAuth.user.collegeId) {
        const err = new Error('Forbidden: cannot target another college');
        err.statusCode = 403;
        throw err;
      }
    }

    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const qAll = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));
    const ph = (idx) => (isPg ? `$${idx}` : '?');

    let users = [];

    if (targetType === 'platform') {
      users = await qAll(
        `SELECT u.id, u.full_name, u.email, u.phone, u.college_id, u.department_id,
                c.name AS college_name, d.name AS department_name
         FROM users u
         LEFT JOIN colleges c ON c.id = u.college_id
         LEFT JOIN departments d ON d.id = u.department_id
         WHERE u.status = 'ACTIVE'`
      );
    } else if (targetType === 'college') {
      if (actorAuth.user.scope === 'department') {
        users = await qAll(
          `SELECT u.id, u.full_name, u.email, u.phone, u.college_id, u.department_id,
                  c.name AS college_name, d.name AS department_name
           FROM users u
           LEFT JOIN colleges c ON c.id = u.college_id
           LEFT JOIN departments d ON d.id = u.department_id
           WHERE u.status = 'ACTIVE' AND u.college_id = ${ph(1)} AND u.department_id = ${ph(2)}`,
          [effectiveCollegeId, actorAuth.user.departmentId]
        );
      } else {
        users = await qAll(
          `SELECT u.id, u.full_name, u.email, u.phone, u.college_id, u.department_id,
                  c.name AS college_name, d.name AS department_name
           FROM users u
           LEFT JOIN colleges c ON c.id = u.college_id
           LEFT JOIN departments d ON d.id = u.department_id
           WHERE u.status = 'ACTIVE' AND u.college_id = ${ph(1)}`,
          [effectiveCollegeId]
        );
      }
    } else if (targetType === 'departments') {
      const deptIds = Array.isArray(targetMetadata.departmentIds) ? [...new Set(targetMetadata.departmentIds.filter(Boolean))] : [];
      if (!deptIds.length) {
        const err = new Error('departmentIds array is required for department targeting');
        err.statusCode = 400;
        throw err;
      }
      if (actorAuth.user.scope === 'department' && deptIds.some((id) => id !== actorAuth.user.departmentId)) {
        const err = new Error('Forbidden: cannot target another department');
        err.statusCode = 403;
        throw err;
      }
      const placeholders = deptIds.map((_, i) => ph(i + 1)).join(',');
      const validDepts = await qAll(
        `SELECT id, college_id FROM departments WHERE id IN (${placeholders})`,
        deptIds
      );
      if (validDepts.length !== deptIds.length || validDepts.some((d) => d.college_id !== effectiveCollegeId)) {
        const err = new Error('Forbidden or invalid department: all departments must belong to the target college');
        err.statusCode = 403;
        throw err;
      }
      users = await qAll(
        `SELECT u.id, u.full_name, u.email, u.phone, u.college_id, u.department_id,
                c.name AS college_name, d.name AS department_name
         FROM users u
         LEFT JOIN colleges c ON c.id = u.college_id
         LEFT JOIN departments d ON d.id = u.department_id
         WHERE u.status = 'ACTIVE' AND u.college_id = ${ph(1)} AND u.department_id IN (${deptIds.map((_, i) => ph(i + 2)).join(',')})`,
        [effectiveCollegeId, ...deptIds]
      );
    } else if (targetType === 'roles') {
      const roleNames = Array.isArray(targetMetadata.roles) ? [...new Set(targetMetadata.roles.filter(Boolean))] : [];
      if (!roleNames.length) {
        const err = new Error('roles array is required for role targeting');
        err.statusCode = 400;
        throw err;
      }
      const rolePh = roleNames.map((_, i) => ph(i + 2)).join(',');
      const deptClause = actorAuth.user.scope === 'department' ? ` AND u.department_id = ${ph(roleNames.length + 2)}` : '';
      const params = [effectiveCollegeId, ...roleNames];
      if (actorAuth.user.scope === 'department') params.push(actorAuth.user.departmentId);

      users = await qAll(
        `SELECT u.id, u.full_name, u.email, u.phone, u.college_id, u.department_id,
                c.name AS college_name, d.name AS department_name
         FROM users u
         JOIN roles r ON r.id = u.role_id
         LEFT JOIN colleges c ON c.id = u.college_id
         LEFT JOIN departments d ON d.id = u.department_id
         WHERE u.status = 'ACTIVE' AND u.college_id = ${ph(1)} AND r.name IN (${rolePh})${deptClause}`,
        params
      );
    } else if (targetType === 'users') {
      const userIds = Array.isArray(targetMetadata.userIds) ? [...new Set(targetMetadata.userIds.filter(Boolean))] : [];
      if (!userIds.length) {
        const err = new Error('userIds array is required for user targeting');
        err.statusCode = 400;
        throw err;
      }
      const uPh = userIds.map((_, i) => ph(i + 1)).join(',');
      const foundUsers = await qAll(
        `SELECT u.id, u.full_name, u.email, u.phone, u.college_id, u.department_id,
                c.name AS college_name, d.name AS department_name
         FROM users u
         LEFT JOIN colleges c ON c.id = u.college_id
         LEFT JOIN departments d ON d.id = u.department_id
         WHERE u.status = 'ACTIVE' AND u.id IN (${uPh})`,
        userIds
      );
      if (foundUsers.length !== userIds.length) {
        const err = new Error('One or more target users were not found or are inactive');
        err.statusCode = 400;
        throw err;
      }
      if (foundUsers.some((u) => u.college_id !== effectiveCollegeId)) {
        const err = new Error('Forbidden: cannot target users from another college');
        err.statusCode = 403;
        throw err;
      }
      if (actorAuth.user.scope === 'department' && foundUsers.some((u) => u.department_id !== actorAuth.user.departmentId)) {
        const err = new Error('Forbidden: cannot target users from another department');
        err.statusCode = 403;
        throw err;
      }
      users = foundUsers;
    }

    return { effectiveCollegeId, users };
  },

  async createNotification({
    id = crypto.randomUUID(),
    collegeId = null,
    title,
    message,
    notificationType = 'announcement',
    priority = 'normal',
    channels = ['in_app'],
    targetType = 'college',
    targetMetadata = {},
    templateId = null,
    idempotencyKey = null,
    createdBy,
    scheduledAt = null,
    recipients = [],
  }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';

    if (idempotencyKey) {
      const existing = isPg
        ? (await pgPool.query(`SELECT id FROM notifications WHERE idempotency_key = $1`, [idempotencyKey])).rows[0]
        : sqliteDb.prepare(`SELECT id FROM notifications WHERE idempotency_key = ?`).get(idempotencyKey);
      if (existing) {
        return { notification: await this.getNotificationById(existing.id), deduplicated: true };
      }
    }

    const status = scheduledAt ? 'scheduled' : 'queued';
    const nowIso = new Date().toISOString();
    const channelsJson = JSON.stringify(channels);
    const targetJson = JSON.stringify(targetMetadata || {});

    if (isPg) {
      await pgPool.query(
        `INSERT INTO notifications (id, college_id, title, message, notification_type, priority, channels_json, target_type, target_metadata_json, template_id, idempotency_key, created_by, scheduled_at, status, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15)`,
        [id, collegeId, title, message, notificationType, priority, channelsJson, targetType, targetJson, templateId, idempotencyKey, createdBy, scheduledAt, status, nowIso]
      );
      for (const u of recipients) {
        await pgPool.query(
          `INSERT INTO notification_recipients (id, notification_id, user_id, college_id, delivery_status, created_at)
           VALUES ($1,$2,$3,$4,'pending',$5) ON CONFLICT (notification_id, user_id) DO NOTHING`,
          [crypto.randomUUID(), id, u.id, u.college_id || collegeId || null, nowIso]
        );
      }
    } else {
      sqliteDb
        .prepare(
          `INSERT INTO notifications (id, college_id, title, message, notification_type, priority, channels_json, target_type, target_metadata_json, template_id, idempotency_key, created_by, scheduled_at, status, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
        )
        .run(id, collegeId, title, message, notificationType, priority, channelsJson, targetType, targetJson, templateId, idempotencyKey, createdBy, scheduledAt, status, nowIso, nowIso);

      const insertRecip = sqliteDb.prepare(
        `INSERT OR IGNORE INTO notification_recipients (id, notification_id, user_id, college_id, delivery_status, created_at)
         VALUES (?,?,?,?,'pending',?)`
      );
      for (const u of recipients) {
        insertRecip.run(crypto.randomUUID(), id, u.id, u.college_id || collegeId || null, nowIso);
      }
    }

    return { notification: await this.getNotificationById(id), deduplicated: false };
  },

  async getNotificationById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const sql = `
      SELECT n.*, c.name AS college_name, u.full_name AS created_by_name,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id) AS recipient_count,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id AND nr.delivery_status IN ('delivered','submitted')) AS delivered_count,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id AND nr.delivery_status = 'failed') AS failed_count,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id AND nr.read_at IS NOT NULL) AS read_count
      FROM notifications n
      LEFT JOIN colleges c ON c.id = n.college_id
      LEFT JOIN users u ON u.id = n.created_by
      WHERE n.id = ${isPg ? '$1' : '?'}
    `;
    const row = isPg ? (await pgPool.query(sql, [id])).rows[0] : sqliteDb.prepare(sql).get(id);
    return sanitizeNotificationRow(row);
  },

  async listNotifications(tenant, { status = '', channel = '', category = '', collegeId = '', dateFrom = '', dateTo = '', search = '', page = 1, limit = 20 } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const ph = () => (isPg ? `$${params.length + 1}` : '?');

    if (tenant.scope !== 'platform') {
      where.push(`n.college_id = ${ph()}`);
      params.push(tenant.collegeId);
    } else if (collegeId) {
      where.push(`n.college_id = ${ph()}`);
      params.push(collegeId);
    }

    if (status) {
      where.push(`n.status = ${ph()}`);
      params.push(status);
    }
    if (category) {
      where.push(`n.notification_type = ${ph()}`);
      params.push(category);
    }
    if (channel) {
      where.push(`n.channels_json LIKE ${ph()}`);
      params.push(`%"${channel}"%`);
    }
    if (dateFrom) {
      where.push(`n.created_at >= ${ph()}`);
      params.push(dateFrom);
    }
    if (dateTo) {
      where.push(`n.created_at <= ${ph()}`);
      params.push(dateTo);
    }
    if (search) {
      const p = ph();
      where.push(`(LOWER(n.title) LIKE ${p} OR LOWER(n.message) LIKE ${p})`);
      params.push(`%${search.toLowerCase()}%`);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const offset = (page - 1) * limit;
    const countSql = `SELECT COUNT(*) AS c FROM notifications n ${whereSql}`;
    const listSql = `
      SELECT n.*, c.name AS college_name, u.full_name AS created_by_name,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id) AS recipient_count,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id AND nr.delivery_status IN ('delivered','submitted')) AS delivered_count,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id AND nr.delivery_status = 'failed') AS failed_count,
             (SELECT COUNT(*) FROM notification_recipients nr WHERE nr.notification_id = n.id AND nr.read_at IS NOT NULL) AS read_count
      FROM notifications n
      LEFT JOIN colleges c ON c.id = n.college_id
      LEFT JOIN users u ON u.id = n.created_by
      ${whereSql}
      ORDER BY n.created_at DESC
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

    return { items: rows.map(sanitizeNotificationRow), total, page, limit };
  },

  async updateNotificationStatus(id, status, { dispatchedAt = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE notifications SET status=$1, dispatched_at=COALESCE($2, dispatched_at), updated_at=$3 WHERE id=$4`,
        [status, dispatchedAt, nowIso, id]
      );
    } else {
      sqliteDb
        .prepare(`UPDATE notifications SET status=?, dispatched_at=COALESCE(?, dispatched_at), updated_at=? WHERE id=?`)
        .run(status, dispatchedAt, nowIso, id);
    }
  },

  async getNotificationRecipientsWithUsers(notificationId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `
      SELECT nr.id AS recipient_id, nr.user_id, nr.college_id, nr.delivery_status, nr.read_at, nr.delivered_at,
             u.full_name, u.email, u.phone, c.name AS college_name, d.name AS department_name
      FROM notification_recipients nr
      JOIN users u ON u.id = nr.user_id
      LEFT JOIN colleges c ON c.id = u.college_id
      LEFT JOIN departments d ON d.id = u.department_id
      WHERE nr.notification_id = ${mode === 'postgres' ? '$1' : '?'}
    `;
    return mode === 'postgres'
      ? (await pgPool.query(sql, [notificationId])).rows
      : sqliteDb.prepare(sql).all(notificationId);
  },

  async listRecipients(notificationId, { page = 1, limit = 50 } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const offset = (page - 1) * limit;
    const p1 = isPg ? '$1' : '?';
    const p2 = isPg ? '$2' : '?';
    const p3 = isPg ? '$3' : '?';

    const countSql = `SELECT COUNT(*) AS c FROM notification_recipients WHERE notification_id = ${p1}`;
    const listSql = `
      SELECT nr.*, u.full_name, u.email, u.phone, d.name AS department_name
      FROM notification_recipients nr
      JOIN users u ON u.id = nr.user_id
      LEFT JOIN departments d ON d.id = u.department_id
      WHERE nr.notification_id = ${p1}
      ORDER BY nr.created_at ASC
      LIMIT ${p2} OFFSET ${p3}
    `;
    const total = isPg
      ? Number((await pgPool.query(countSql, [notificationId])).rows[0]?.c || 0)
      : Number(sqliteDb.prepare(countSql).get(notificationId)?.c || 0);
    const rows = isPg
      ? (await pgPool.query(listSql, [notificationId, limit, offset])).rows
      : sqliteDb.prepare(listSql).all(notificationId, limit, offset);

    return {
      items: rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        fullName: r.full_name,
        email: r.email,
        phone: r.phone || null,
        departmentName: r.department_name || null,
        deliveryStatus: r.delivery_status,
        readAt: r.read_at || null,
        deliveredAt: r.delivered_at || null,
      })),
      total,
      page,
      limit,
    };
  },

  async hasSucceededAttempt(notificationId, recipientId, channel) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `
      SELECT id FROM notification_delivery_attempts
      WHERE notification_id = ${mode === 'postgres' ? '$1' : '?'}
        AND recipient_id = ${mode === 'postgres' ? '$2' : '?'}
        AND channel = ${mode === 'postgres' ? '$3' : '?'}
        AND status IN ('delivered','submitted')
      LIMIT 1
    `;
    const row = mode === 'postgres'
      ? (await pgPool.query(sql, [notificationId, recipientId, channel])).rows[0]
      : sqliteDb.prepare(sql).get(notificationId, recipientId, channel);
    return Boolean(row);
  },

  async getNextAttemptNumber(notificationId, recipientId, channel) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `
      SELECT COALESCE(MAX(attempt_number), 0) AS max_att FROM notification_delivery_attempts
      WHERE notification_id = ${mode === 'postgres' ? '$1' : '?'}
        AND recipient_id = ${mode === 'postgres' ? '$2' : '?'}
        AND channel = ${mode === 'postgres' ? '$3' : '?'}
    `;
    const row = mode === 'postgres'
      ? (await pgPool.query(sql, [notificationId, recipientId, channel])).rows[0]
      : sqliteDb.prepare(sql).get(notificationId, recipientId, channel);
    return Number(row?.max_att || 0) + 1;
  },

  async recordDeliveryAttempt({
    notificationId,
    recipientId,
    channel,
    provider,
    status,
    attemptNumber,
    idempotencyKey,
    providerMessageId = null,
    errorCode = null,
    errorMessage = null,
  }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    const deliveredAt = status === 'delivered' || status === 'submitted' ? nowIso : null;
    const id = crypto.randomUUID();

    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO notification_delivery_attempts
           (id, notification_id, recipient_id, channel, provider, status, attempt_number, idempotency_key, provider_message_id, error_code, error_message, attempted_at, delivered_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
         ON CONFLICT (idempotency_key) DO NOTHING`,
        [id, notificationId, recipientId, channel, provider, status, attemptNumber, idempotencyKey, providerMessageId, errorCode, errorMessage, nowIso, deliveredAt]
      );
    } else {
      sqliteDb
        .prepare(
          `INSERT OR IGNORE INTO notification_delivery_attempts
             (id, notification_id, recipient_id, channel, provider, status, attempt_number, idempotency_key, provider_message_id, error_code, error_message, attempted_at, delivered_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`
        )
        .run(id, notificationId, recipientId, channel, provider, status, attemptNumber, idempotencyKey, providerMessageId, errorCode, errorMessage, nowIso, deliveredAt);
    }
  },

  async updateRecipientDeliveryStatus(recipientId, deliveryStatus) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    const deliveredAt = deliveryStatus === 'delivered' || deliveryStatus === 'submitted' ? nowIso : null;
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE notification_recipients SET delivery_status=$1, delivered_at=COALESCE($2, delivered_at) WHERE id=$3`,
        [deliveryStatus, deliveredAt, recipientId]
      );
    } else {
      sqliteDb
        .prepare(`UPDATE notification_recipients SET delivery_status=?, delivered_at=COALESCE(?, delivered_at) WHERE id=?`)
        .run(deliveryStatus, deliveredAt, recipientId);
    }
  },

  async listAttempts(notificationId, { page = 1, limit = 50 } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const offset = (page - 1) * limit;
    const p1 = isPg ? '$1' : '?';
    const p2 = isPg ? '$2' : '?';
    const p3 = isPg ? '$3' : '?';

    const countSql = `SELECT COUNT(*) AS c FROM notification_delivery_attempts WHERE notification_id = ${p1}`;
    const listSql = `
      SELECT nda.*, u.full_name, u.email
      FROM notification_delivery_attempts nda
      JOIN notification_recipients nr ON nr.id = nda.recipient_id
      JOIN users u ON u.id = nr.user_id
      WHERE nda.notification_id = ${p1}
      ORDER BY nda.attempted_at DESC
      LIMIT ${p2} OFFSET ${p3}
    `;
    const total = isPg
      ? Number((await pgPool.query(countSql, [notificationId])).rows[0]?.c || 0)
      : Number(sqliteDb.prepare(countSql).get(notificationId)?.c || 0);
    const rows = isPg
      ? (await pgPool.query(listSql, [notificationId, limit, offset])).rows
      : sqliteDb.prepare(listSql).all(notificationId, limit, offset);

    return {
      items: rows.map((r) => ({
        id: r.id,
        recipientId: r.recipient_id,
        recipientName: r.full_name,
        recipientEmail: r.email,
        channel: r.channel,
        provider: r.provider,
        status: r.status,
        attemptNumber: Number(r.attempt_number),
        providerMessageId: r.provider_message_id || null,
        errorCode: r.error_code || null,
        errorMessage: r.error_message || null,
        attemptedAt: r.attempted_at,
        deliveredAt: r.delivered_at || null,
      })),
      total,
      page,
      limit,
    };
  },

  // Templates
  async listTemplates(tenant) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const sql = tenant.scope === 'platform'
      ? `SELECT * FROM notification_templates ORDER BY college_id IS NULL DESC, created_at DESC`
      : `SELECT * FROM notification_templates WHERE college_id IS NULL OR college_id = ${isPg ? '$1' : '?'} ORDER BY college_id IS NULL DESC, created_at DESC`;
    const rows = tenant.scope === 'platform'
      ? (isPg ? (await pgPool.query(sql)).rows : sqliteDb.prepare(sql).all())
      : (isPg ? (await pgPool.query(sql, [tenant.collegeId])).rows : sqliteDb.prepare(sql).all(tenant.collegeId));
    return rows.map(sanitizeTemplateRow);
  },

  async getTemplateById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `SELECT * FROM notification_templates WHERE id = ${mode === 'postgres' ? '$1' : '?'}`;
    const row = mode === 'postgres' ? (await pgPool.query(sql, [id])).rows[0] : sqliteDb.prepare(sql).get(id);
    return sanitizeTemplateRow(row);
  },

  async createTemplate({ id = crypto.randomUUID(), collegeId = null, name, code, channel, subject = '', body, variables = [], isActive = true, createdBy }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    const vars = variables.length ? variables : extractTemplateVariables(`${subject} ${body}`);
    const varsJson = JSON.stringify(vars);

    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO notification_templates (id, college_id, name, code, channel, subject, body, variables_json, is_active, created_by, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`,
        [id, collegeId, name, code, channel, subject, body, varsJson, Boolean(isActive), createdBy, nowIso]
      );
    } else {
      sqliteDb
        .prepare(
          `INSERT INTO notification_templates (id, college_id, name, code, channel, subject, body, variables_json, is_active, created_by, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`
        )
        .run(id, collegeId, name, code, channel, subject, body, varsJson, isActive ? 1 : 0, createdBy, nowIso, nowIso);
    }
    return this.getTemplateById(id);
  },

  async updateTemplate(id, { name, channel, subject, body, variables, isActive }) {
    const cur = await this.getTemplateById(id);
    if (!cur) return null;
    const nextName = name !== undefined ? name : cur.name;
    const nextChannel = channel !== undefined ? channel : cur.channel;
    const nextSubject = subject !== undefined ? subject : cur.subject;
    const nextBody = body !== undefined ? body : cur.body;
    const nextVars = variables !== undefined ? variables : extractTemplateVariables(`${nextSubject} ${nextBody}`);
    const nextActive = isActive !== undefined ? Boolean(isActive) : cur.isActive;
    const nowIso = new Date().toISOString();

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE notification_templates SET name=$1, channel=$2, subject=$3, body=$4, variables_json=$5, is_active=$6, updated_at=$7 WHERE id=$8`,
        [nextName, nextChannel, nextSubject, nextBody, JSON.stringify(nextVars), nextActive, nowIso, id]
      );
    } else {
      sqliteDb
        .prepare(
          `UPDATE notification_templates SET name=?, channel=?, subject=?, body=?, variables_json=?, is_active=?, updated_at=? WHERE id=?`
        )
        .run(nextName, nextChannel, nextSubject, nextBody, JSON.stringify(nextVars), nextActive ? 1 : 0, nowIso, id);
    }
    return this.getTemplateById(id);
  },

  async deleteTemplate(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const usedSql = `SELECT COUNT(*) AS c FROM notifications WHERE template_id = ${mode === 'postgres' ? '$1' : '?'}`;
    const usedCount = mode === 'postgres'
      ? Number((await pgPool.query(usedSql, [id])).rows[0]?.c || 0)
      : Number(sqliteDb.prepare(usedSql).get(id)?.c || 0);
    if (usedCount > 0) {
      const err = new Error('Template is referenced by existing notifications; deactivate it instead');
      err.statusCode = 409;
      throw err;
    }
    if (mode === 'postgres') {
      await pgPool.query(`DELETE FROM notification_templates WHERE id = $1`, [id]);
    } else {
      sqliteDb.prepare(`DELETE FROM notification_templates WHERE id = ?`).run(id);
    }
    return true;
  },

  // User-facing notification center & preferences
  async listUserNotifications(userId, { category = '', unreadOnly = false, page = 1, limit = 20 } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [`nr.user_id = ${isPg ? '$1' : '?'}`];
    const params = [userId];
    const ph = () => (isPg ? `$${params.length + 1}` : '?');

    if (category) {
      where.push(`n.notification_type = ${ph()}`);
      params.push(category);
    }
    if (unreadOnly) {
      where.push(`nr.read_at IS NULL`);
    }

    const whereSql = `WHERE ${where.join(' AND ')}`;
    const offset = (page - 1) * limit;

    const countSql = `
      SELECT COUNT(*) AS c
      FROM notification_recipients nr
      JOIN notifications n ON n.id = nr.notification_id
      ${whereSql}
    `;
    const listSql = `
      SELECT nr.id AS recipient_id, nr.read_at, nr.delivery_status, nr.delivered_at, nr.created_at AS received_at,
             n.id AS notification_id, n.title, n.message, n.notification_type, n.priority, n.dispatched_at
      FROM notification_recipients nr
      JOIN notifications n ON n.id = nr.notification_id
      ${whereSql}
      ORDER BY nr.created_at DESC
      LIMIT ${ph()} OFFSET ${ph()}
    `;

    const countParams = [...params];
    params.push(limit, offset);

    const total = isPg
      ? Number((await pgPool.query(countSql, countParams)).rows[0]?.c || 0)
      : Number(sqliteDb.prepare(countSql).get(...countParams)?.c || 0);
    const rows = isPg
      ? (await pgPool.query(listSql, params)).rows
      : sqliteDb.prepare(listSql).all(...params);

    return {
      items: rows.map((r) => ({
        id: r.recipient_id,
        notificationId: r.notification_id,
        title: r.title,
        message: r.message,
        category: r.notification_type,
        priority: r.priority,
        deliveryStatus: r.delivery_status,
        isRead: Boolean(r.read_at),
        readAt: r.read_at || null,
        receivedAt: r.dispatched_at || r.received_at,
      })),
      total,
      page,
      limit,
    };
  },

  async getUnreadCount(userId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `SELECT COUNT(*) AS c FROM notification_recipients WHERE user_id = ${mode === 'postgres' ? '$1' : '?'} AND read_at IS NULL`;
    const row = mode === 'postgres' ? (await pgPool.query(sql, [userId])).rows[0] : sqliteDb.prepare(sql).get(userId);
    return Number(row?.c || 0);
  },

  async markAsRead(idOrNotifId, userId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    if (mode === 'postgres') {
      const res = await pgPool.query(
        `UPDATE notification_recipients SET read_at = COALESCE(read_at, $1) WHERE user_id = $2 AND (id = $3 OR notification_id = $3)`,
        [nowIso, userId, idOrNotifId]
      );
      return (res.rowCount || 0) > 0;
    }
    const res = sqliteDb
      .prepare(`UPDATE notification_recipients SET read_at = COALESCE(read_at, ?) WHERE user_id = ? AND (id = ? OR notification_id = ?)`)
      .run(nowIso, userId, idOrNotifId, idOrNotifId);
    return (res.changes || 0) > 0;
  },

  async markAllAsRead(userId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    if (mode === 'postgres') {
      const res = await pgPool.query(
        `UPDATE notification_recipients SET read_at = $1 WHERE user_id = $2 AND read_at IS NULL`,
        [nowIso, userId]
      );
      return res.rowCount || 0;
    }
    const res = sqliteDb
      .prepare(`UPDATE notification_recipients SET read_at = ? WHERE user_id = ? AND read_at IS NULL`)
      .run(nowIso, userId);
    return res.changes || 0;
  },

  async getPreferences(userId, collegeId = null) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const sql = `SELECT * FROM notification_preferences WHERE user_id = ${isPg ? '$1' : '?'}`;
    const row = isPg ? (await pgPool.query(sql, [userId])).rows[0] : sqliteDb.prepare(sql).get(userId);

    if (!row) {
      return {
        userId,
        collegeId,
        inAppEnabled: true,
        emailEnabled: true,
        smsEnabled: false,
        categoryPreferences: {
          announcement: true,
          academic: true,
          document: true,
          security: true,
          system: true,
        },
        lockedCategories: ['security', 'system'],
      };
    }

    const cats = parseJsonSafe(row.category_preferences_json, {});
    return {
      userId,
      collegeId: row.college_id || collegeId,
      inAppEnabled: Boolean(row.in_app_enabled),
      emailEnabled: Boolean(row.email_enabled),
      smsEnabled: Boolean(row.sms_enabled),
      categoryPreferences: {
        announcement: cats.announcement !== false,
        academic: cats.academic !== false,
        document: cats.document !== false,
        security: true, // critical/security cannot be disabled
        system: true,
      },
      lockedCategories: ['security', 'system'],
      updatedAt: row.updated_at,
    };
  },

  async updatePreferences(userId, collegeId = null, updates = {}) {
    const cur = await this.getPreferences(userId, collegeId);
    const inAppEnabled = updates.inAppEnabled !== undefined ? Boolean(updates.inAppEnabled) : cur.inAppEnabled;
    const emailEnabled = updates.emailEnabled !== undefined ? Boolean(updates.emailEnabled) : cur.emailEnabled;
    const smsEnabled = updates.smsEnabled !== undefined ? Boolean(updates.smsEnabled) : cur.smsEnabled;

    const incomingCats = updates.categoryPreferences && typeof updates.categoryPreferences === 'object' ? updates.categoryPreferences : {};
    const nextCats = {
      announcement: incomingCats.announcement !== undefined ? Boolean(incomingCats.announcement) : cur.categoryPreferences.announcement,
      academic: incomingCats.academic !== undefined ? Boolean(incomingCats.academic) : cur.categoryPreferences.academic,
      document: incomingCats.document !== undefined ? Boolean(incomingCats.document) : cur.categoryPreferences.document,
      security: true,
      system: true,
    };

    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    const id = crypto.randomUUID();
    const catsJson = JSON.stringify(nextCats);

    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO notification_preferences (id, user_id, college_id, in_app_enabled, email_enabled, sms_enabled, category_preferences_json, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (user_id) DO UPDATE SET
           in_app_enabled = EXCLUDED.in_app_enabled,
           email_enabled = EXCLUDED.email_enabled,
           sms_enabled = EXCLUDED.sms_enabled,
           category_preferences_json = EXCLUDED.category_preferences_json,
           updated_at = EXCLUDED.updated_at`,
        [id, userId, collegeId, inAppEnabled, emailEnabled, smsEnabled, catsJson, nowIso]
      );
    } else {
      sqliteDb
        .prepare(
          `INSERT INTO notification_preferences (id, user_id, college_id, in_app_enabled, email_enabled, sms_enabled, category_preferences_json, updated_at)
           VALUES (?,?,?,?,?,?,?,?)
           ON CONFLICT (user_id) DO UPDATE SET
             in_app_enabled = excluded.in_app_enabled,
             email_enabled = excluded.email_enabled,
             sms_enabled = excluded.sms_enabled,
             category_preferences_json = excluded.category_preferences_json,
             updated_at = excluded.updated_at`
        )
        .run(id, userId, collegeId, inAppEnabled ? 1 : 0, emailEnabled ? 1 : 0, smsEnabled ? 1 : 0, catsJson, nowIso);
    }

    return this.getPreferences(userId, collegeId);
  },
};
