import { getDbConnection } from './index.js';

export const SYSTEM_ROLE_NAMES = new Set([
  'SUPER_ADMIN',
  'COLLEGE_ADMIN',
  'PRINCIPAL',
  'HOD',
  'FACULTY',
  'STAFF',
  'STUDENT',
]);

export const accessControlRepo = {
  async getOverview() {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const q = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));

    const [roles, perms, rpCount, unassignedUsers, recentChanges] = await Promise.all([
      q(`SELECT name FROM roles`),
      q(`SELECT COUNT(*) AS c FROM permissions`),
      q(`SELECT COUNT(*) AS c FROM role_permissions`),
      q(`SELECT COUNT(*) AS c FROM users WHERE status = 'ACTIVE' AND (role_id IS NULL OR role_id NOT IN (SELECT id FROM roles))`),
      q(`SELECT id, user_name, user_role, action, entity_id, details_json, created_at FROM audit_logs WHERE action IN ('ROLE_CREATED','ROLE_UPDATED','ROLE_PERMISSION_GRANTED','ROLE_PERMISSION_REVOKED','ROLE_PERMISSION_BULK_UPDATED') ORDER BY created_at DESC LIMIT 15`),
    ]);

    const customRoles = roles.filter((r) => !SYSTEM_ROLE_NAMES.has(r.name)).length;
    return {
      totalRoles: roles.length,
      customRoles,
      totalPermissions: Number(perms[0]?.c || 0),
      activeRoleAssignments: Number(rpCount[0]?.c || 0),
      usersWithoutRole: Number(unassignedUsers[0]?.c || 0),
      recentChanges,
    };
  },

  async listRoles() {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `
      SELECT r.*,
             (SELECT COUNT(*) FROM role_permissions rp WHERE rp.role_id = r.id) AS permission_count,
             (SELECT COUNT(*) FROM users u WHERE u.role_id = r.id) AS user_count
      FROM roles r
      ORDER BY CASE WHEN r.name = 'SUPER_ADMIN' THEN 0 ELSE 1 END, r.name ASC
    `;
    const rows = mode === 'postgres' ? (await pgPool.query(sql)).rows : sqliteDb.prepare(sql).all();
    return rows.map((r) => ({
      ...r,
      permission_count: Number(r.permission_count || 0),
      user_count: Number(r.user_count || 0),
      is_system: SYSTEM_ROLE_NAMES.has(r.name),
    }));
  },

  async getRoleDetails(roleId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const role = isPg
      ? (await pgPool.query(`SELECT * FROM roles WHERE id = $1`, [roleId])).rows[0]
      : sqliteDb.prepare(`SELECT * FROM roles WHERE id = ?`).get(roleId);
    if (!role) return null;

    const perms = isPg
      ? (await pgPool.query(`SELECT p.* FROM permissions p JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = $1 ORDER BY p.module, p.name`, [roleId])).rows
      : sqliteDb.prepare(`SELECT p.* FROM permissions p JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ? ORDER BY p.module, p.name`).all(roleId);

    const userCountRow = isPg
      ? (await pgPool.query(`SELECT COUNT(*)::int AS c FROM users WHERE role_id = $1`, [roleId])).rows[0]
      : sqliteDb.prepare(`SELECT COUNT(*) AS c FROM users WHERE role_id = ?`).get(roleId);

    return {
      ...role,
      is_system: SYSTEM_ROLE_NAMES.has(role.name),
      user_count: Number(userCountRow?.c || 0),
      permissions: perms,
      permissionIds: perms.map((p) => p.id),
    };
  },

  async listPermissions() {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const sql = `SELECT * FROM permissions ORDER BY module ASC, name ASC`;
    return mode === 'postgres' ? (await pgPool.query(sql)).rows : sqliteDb.prepare(sql).all();
  },

  async createRole({ id, name, description = null, scope = 'department' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanName = name.trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO roles (id, name, description, scope) VALUES ($1,$2,$3,$4)`,
        [id, cleanName, description, scope]
      );
    } else {
      sqliteDb.prepare(`INSERT INTO roles (id, name, description, scope) VALUES (?, ?, ?, ?)`).run(id, cleanName, description, scope);
    }
    return this.getRoleDetails(id);
  },

  async setRolePermissions(roleId, permissionIds) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';

    if (isPg) {
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        await client.query(`DELETE FROM role_permissions WHERE role_id = $1`, [roleId]);
        for (const pid of permissionIds) {
          await client.query(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [roleId, pid]);
        }
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
      return this.getRoleDetails(roleId);
    }

    sqliteDb.exec('BEGIN');
    try {
      sqliteDb.prepare(`DELETE FROM role_permissions WHERE role_id = ?`).run(roleId);
      const ins = sqliteDb.prepare(`INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)`);
      for (const pid of permissionIds) ins.run(roleId, pid);
      sqliteDb.exec('COMMIT');
    } catch (err) {
      sqliteDb.exec('ROLLBACK');
      throw err;
    }
    return this.getRoleDetails(roleId);
  },
};
