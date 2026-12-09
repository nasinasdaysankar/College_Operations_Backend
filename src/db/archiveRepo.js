import { getDbConnection } from './index.js';

function scopeSql(tenant, alias, params, isPg) {
  if (!tenant || tenant.scope === 'platform') return '';
  const parts = [];
  params.push(tenant.collegeId);
  parts.push(`${alias}.college_id = ${isPg ? `$${params.length}` : '?'}`);
  if (tenant.scope === 'department') {
    params.push(tenant.departmentId);
    parts.push(`(${alias}.department_id IS NULL OR ${alias}.department_id = ${isPg ? `$${params.length}` : '?'})`);
  }
  return parts.join(' AND ');
}

export const archiveRepo = {
  async getOverview(tenant = null) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const now = new Date();
    const todayStr = now.toISOString().slice(0, 10);
    const monthStr = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}-01`;

    const params = [];
    const sc = scopeSql(tenant, 'd', params, isPg);
    const tenantWhere = sc ? `AND ${sc}` : '';
    const delFlag = isPg ? 'TRUE' : '1';

    const q = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));

    const summaryRows = await q(
      `SELECT COUNT(*) AS total_archived,
              COALESCE(SUM(d.file_size_bytes), 0) AS archived_bytes
       FROM documents d WHERE d.is_deleted = ${delFlag} ${tenantWhere}`,
      params
    );

    const pToday = [...params, todayStr];
    const todayRows = await q(
      `SELECT COUNT(*) AS c FROM documents d WHERE d.is_deleted = ${delFlag} ${tenantWhere} AND COALESCE(d.archived_at, d.updated_at) >= ${isPg ? `$${pToday.length}` : '?'}`,
      pToday
    );

    const pMonth = [...params, monthStr];
    const monthRows = await q(
      `SELECT COUNT(*) AS c FROM documents d WHERE d.is_deleted = ${delFlag} ${tenantWhere} AND COALESCE(d.archived_at, d.updated_at) >= ${isPg ? `$${pMonth.length}` : '?'}`,
      pMonth
    );

    const byCollege = await q(
      `SELECT COALESCE(c.name, 'Platform / Legacy') AS label, COUNT(*) AS count
       FROM documents d LEFT JOIN colleges c ON d.college_id = c.id
       WHERE d.is_deleted = ${delFlag} ${tenantWhere}
       GROUP BY c.name ORDER BY count DESC`,
      params
    );

    const byDepartment = await q(
      `SELECT COALESCE(dept.name, d.department, 'Unassigned') AS label, COUNT(*) AS count
       FROM documents d LEFT JOIN departments dept ON d.department_id = dept.id
       WHERE d.is_deleted = ${delFlag} ${tenantWhere}
       GROUP BY label ORDER BY count DESC`,
      params
    );

    const byCategory = await q(
      `SELECT d.category AS label, COUNT(*) AS count
       FROM documents d WHERE d.is_deleted = ${delFlag} ${tenantWhere}
       GROUP BY d.category ORDER BY count DESC`,
      params
    );

    const recentEvents = await q(
      `SELECT id, user_name, user_role, action, entity_id, result, created_at
       FROM audit_logs
       WHERE action IN ('DOCUMENT_ARCHIVED', 'DOCUMENT_RESTORED', 'DOCUMENT_PERMANENTLY_DELETED')
       ${tenant?.scope !== 'platform' && tenant?.collegeId ? `AND college_id = ${isPg ? '$1' : '?'}` : ''}
       ORDER BY created_at DESC LIMIT 10`,
      tenant?.scope !== 'platform' && tenant?.collegeId ? [tenant.collegeId] : []
    );

    return {
      totalArchived: Number(summaryRows[0]?.total_archived || 0),
      archivedStorageBytes: Number(summaryRows[0]?.archived_bytes || 0),
      archivedToday: Number(todayRows[0]?.c || 0),
      archivedThisMonth: Number(monthRows[0]?.c || 0),
      byCollege,
      byDepartment,
      byCategory,
      recentEvents,
    };
  },

  async listArchived({
    collegeId = '',
    departmentId = '',
    category = '',
    academicYear = '',
    archivedBy = '',
    fileType = '',
    dateFrom = '',
    dateTo = '',
    search = '',
    sortBy = 'archived_at',
    sortDir = 'desc',
    page = 1,
    limit = 20,
    tenant = null,
  } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const offset = (page - 1) * limit;

    const SORT_COLS = {
      title: 'd.title',
      archived_at: 'COALESCE(d.archived_at, d.updated_at)',
      created_at: 'd.created_at',
      file_size_bytes: 'd.file_size_bytes',
      category: 'd.category',
    };
    const orderCol = SORT_COLS[sortBy] || 'COALESCE(d.archived_at, d.updated_at)';
    const orderDir = sortDir?.toLowerCase() === 'asc' ? 'ASC' : 'DESC';

    const where = [`d.is_deleted = ${isPg ? 'TRUE' : '1'}`];
    const params = [];
    const sc = scopeSql(tenant, 'd', params, isPg);
    if (sc) where.push(sc);
    else if (collegeId) {
      params.push(collegeId);
      where.push(`d.college_id = ${isPg ? `$${params.length}` : '?'}`);
    }

    if (departmentId) { params.push(departmentId); where.push(`d.department_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (category) { params.push(category); where.push(`d.category = ${isPg ? `$${params.length}` : '?'}`); }
    if (academicYear) { params.push(academicYear); where.push(`d.academic_year = ${isPg ? `$${params.length}` : '?'}`); }
    if (fileType) { params.push(`%${fileType.toLowerCase()}%`); where.push(`LOWER(d.mime_type) LIKE ${isPg ? `$${params.length}` : '?'}`); }
    if (archivedBy.trim()) { params.push(`%${archivedBy.trim().toLowerCase()}%`); where.push(`LOWER(COALESCE(d.archived_by,'')) LIKE ${isPg ? `$${params.length}` : '?'}`); }
    if (dateFrom) { params.push(dateFrom); where.push(`COALESCE(d.archived_at, d.updated_at) >= ${isPg ? `$${params.length}` : '?'}`); }
    if (dateTo) { params.push(`${dateTo} 23:59:59`); where.push(`COALESCE(d.archived_at, d.updated_at) <= ${isPg ? `$${params.length}` : '?'}`); }
    if (search.trim()) {
      const t = `%${search.trim().toLowerCase()}%`;
      if (isPg) {
        params.push(t);
        where.push(`(LOWER(d.title) LIKE $${params.length} OR LOWER(d.original_filename) LIKE $${params.length} OR LOWER(d.id) LIKE $${params.length})`);
      } else {
        params.push(t, t, t);
        where.push(`(LOWER(d.title) LIKE ? OR LOWER(d.original_filename) LIKE ? OR LOWER(d.id) LIKE ?)`);
      }
    }

    const whereSql = `WHERE ${where.join(' AND ')}`;
    const countSql = `SELECT COUNT(*) AS total FROM documents d ${whereSql}`;
    const listSql = `
      SELECT d.id, d.title, d.original_filename, d.mime_type, d.file_size_bytes,
             d.folder_id, d.college_id, d.department_id, d.category, d.document_type,
             d.department, d.academic_year, d.uploaded_by, d.naac_criterion,
             d.status, d.is_deleted, d.archived_at, d.archived_by, d.restored_at, d.restored_by,
             d.created_at, d.updated_at,
             c.name AS college_name, dept.name AS department_name, f.name AS folder_name
      FROM documents d
      LEFT JOIN colleges c ON d.college_id = c.id
      LEFT JOIN departments dept ON d.department_id = dept.id
      LEFT JOIN folders f ON d.folder_id = f.id
      ${whereSql}
      ORDER BY ${orderCol} ${orderDir}
      LIMIT ${isPg ? `$${params.length + 1}` : '?'} OFFSET ${isPg ? `$${params.length + 2}` : '?'}
    `;

    if (isPg) {
      const total = Number((await pgPool.query(countSql, params)).rows[0].total);
      const rows = (await pgPool.query(listSql, [...params, limit, offset])).rows;
      return { items: rows, total, page, limit };
    }
    const total = Number(sqliteDb.prepare(countSql).get(...params).total);
    const rows = sqliteDb.prepare(listSql).all(...params, limit, offset);
    return { items: rows, total, page, limit };
  },

  async getClassificationHistory(documentId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM document_classifications WHERE document_id = $1`, [documentId])).rows[0] || null
      : sqliteDb.prepare(`SELECT * FROM document_classifications WHERE document_id = ?`).get(documentId) || null;
  },

  async getDocumentAuditHistory(documentId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM audit_logs WHERE entity_id = $1 ORDER BY created_at DESC LIMIT 30`, [documentId])).rows
      : sqliteDb.prepare(`SELECT * FROM audit_logs WHERE entity_id = ? ORDER BY created_at DESC LIMIT 30`).all(documentId);
  },

  async getFolderById(folderId) {
    if (!folderId) return null;
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM folders WHERE id = $1`, [folderId])).rows[0] || null
      : sqliteDb.prepare(`SELECT * FROM folders WHERE id = ?`).get(folderId) || null;
  },

  async countStorageKeyRefs(storageKey, excludeDocId) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT COUNT(*)::int AS c FROM documents WHERE storage_key = $1 AND id <> $2`,
        [storageKey, excludeDocId]
      );
      return rows[0].c;
    }
    return sqliteDb.prepare(`SELECT COUNT(*) AS c FROM documents WHERE storage_key = ? AND id <> ?`).get(storageKey, excludeDocId).c;
  },

  async hardDeleteDocumentRow(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(`DELETE FROM documents WHERE id = $1`, [id]);
      return;
    }
    sqliteDb.prepare(`DELETE FROM documents WHERE id = ?`).run(id);
  },
};
