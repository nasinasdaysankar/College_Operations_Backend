import crypto from 'node:crypto';
import { getDbConnection } from './index.js';

function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

export function canManageFolder(auth, folder) {
  if (!auth || !folder) return false;
  if (folder.id === 'all') return false;
  if (auth.user.scope === 'platform') return true;
  if (!folder.college_id || folder.college_id !== auth.user.collegeId) {
    return false;
  }
  if (auth.user.scope === 'college') return true;
  return !folder.department_id || folder.department_id === auth.user.departmentId;
}

export const foldersRepo = {
  async getById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const sql = `
      SELECT f.*, c.name AS college_name, d.name AS department_name,
             (SELECT COUNT(*) FROM folders sf WHERE sf.parent_id = f.id) AS subfolder_count,
             (SELECT COUNT(*) FROM documents doc WHERE doc.folder_id = f.id AND doc.is_deleted = ${isPg ? 'FALSE' : '0'}) AS doc_count
      FROM folders f
      LEFT JOIN colleges c ON c.id = f.college_id
      LEFT JOIN departments d ON d.id = f.department_id
      WHERE f.id = ${isPg ? '$1' : '?'}
    `;
    const row = isPg ? (await pgPool.query(sql, [id])).rows[0] : sqliteDb.prepare(sql).get(id);
    if (!row) return null;
    return {
      ...row,
      subfolder_count: Number(row.subfolder_count || 0),
      doc_count: Number(row.doc_count || 0),
    };
  },

  async checkDuplicateName({ name, parentId = null, collegeId = null, excludeId = null }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [`LOWER(name) = ${isPg ? '$1' : '?'}`];
    const params = [name.trim().toLowerCase()];
    const ph = () => (isPg ? `$${params.length + 1}` : '?');

    if (parentId) {
      where.push(`parent_id = ${ph()}`);
      params.push(parentId);
    } else {
      where.push(`parent_id IS NULL`);
    }

    if (collegeId) {
      where.push(`college_id = ${ph()}`);
      params.push(collegeId);
    } else {
      where.push(`college_id IS NULL`);
    }

    if (excludeId) {
      where.push(`id != ${ph()}`);
      params.push(excludeId);
    }

    const sql = `SELECT id FROM folders WHERE ${where.join(' AND ')} LIMIT 1`;
    const row = isPg ? (await pgPool.query(sql, params)).rows[0] : sqliteDb.prepare(sql).get(...params);
    return Boolean(row);
  },

  async isCircularParent(folderId, candidateParentId) {
    if (!candidateParentId) return false;
    if (candidateParentId === folderId) return true;
    const visited = new Set([folderId]);
    let curId = candidateParentId;
    while (curId) {
      if (visited.has(curId)) return true;
      visited.add(curId);
      const parent = await this.getById(curId);
      if (!parent) break;
      curId = parent.parent_id || null;
    }
    return false;
  },

  async createFolder({
    name,
    description = null,
    parentId = null,
    collegeId = null,
    departmentId = null,
    department = 'GLOBAL',
    accessLevel = 'All Faculty',
  }) {
    const normalizedParent = parentId && parentId !== 'all' ? parentId : null;
    if (normalizedParent) {
      const parent = await this.getById(normalizedParent);
      if (!parent) throw httpError(404, 'Parent folder not found');
      if (parent.college_id && collegeId && parent.college_id !== collegeId) {
        throw httpError(403, 'Forbidden: cannot create a subfolder under another college');
      }
      if (!collegeId && parent.college_id) {
        throw httpError(400, 'Global folder cannot be nested inside a college-specific folder');
      }
    }

    const dup = await this.checkDuplicateName({ name, parentId: normalizedParent, collegeId });
    if (dup) {
      throw httpError(409, 'A folder with this name already exists in the selected parent location');
    }

    const slugBase = name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'folder';
    const uniqueSuffix = `${Date.now().toString(36)}-${crypto.randomBytes(2).toString('hex')}`;
    const id = `${slugBase}-${uniqueSuffix}`;
    const slug = `${slugBase}-${collegeId || 'global'}-${uniqueSuffix}`;
    const nowIso = new Date().toISOString();

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO folders (id, name, slug, description, parent_id, college_id, department_id, department, access_level, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)`,
        [id, name.trim(), slug, description, normalizedParent, collegeId, departmentId, department, accessLevel, nowIso]
      );
    } else {
      sqliteDb
        .prepare(
          `INSERT INTO folders (id, name, slug, description, parent_id, college_id, department_id, department, access_level, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)`
        )
        .run(id, name.trim(), slug, description, normalizedParent, collegeId, departmentId, department, accessLevel, nowIso, nowIso);
    }

    return this.getById(id);
  },

  async updateFolder(id, { name, description, parentId, accessLevel, departmentId, department }, auth) {
    const existing = await this.getById(id);
    if (!existing) throw httpError(404, 'Folder not found');
    if (!canManageFolder(auth, existing)) {
      throw httpError(403, 'Forbidden: you do not have permission to modify this folder');
    }

    const nextName = name !== undefined ? name.trim() : existing.name;
    if (!nextName) throw httpError(400, 'Folder name cannot be empty');

    const nextParentId = parentId !== undefined
      ? (parentId && parentId !== 'all' ? parentId : null)
      : existing.parent_id;

    if (nextParentId) {
      const circular = await this.isCircularParent(id, nextParentId);
      if (circular) {
        throw httpError(400, 'Circular folder move detected: cannot move a folder into itself or its descendant');
      }
      const parent = await this.getById(nextParentId);
      if (!parent) throw httpError(404, 'Target parent folder not found');
      if (parent.college_id !== existing.college_id) {
        if (!(existing.college_id && !parent.college_id && auth.user.scope === 'platform')) {
          throw httpError(403, 'Forbidden: cannot move folder across college boundaries');
        }
      }
    }

    const dup = await this.checkDuplicateName({
      name: nextName,
      parentId: nextParentId,
      collegeId: existing.college_id,
      excludeId: id,
    });
    if (dup) {
      throw httpError(409, 'A folder with this name already exists in the destination');
    }

    const nextDesc = description !== undefined ? description : existing.description;
    const nextAccess = accessLevel !== undefined ? accessLevel : existing.access_level;
    const nextDeptId = departmentId !== undefined ? departmentId : existing.department_id;
    const nextDept = department !== undefined ? department : existing.department;
    const nowIso = new Date().toISOString();

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE folders SET name=$1, description=$2, parent_id=$3, access_level=$4, department_id=$5, department=$6, updated_at=$7 WHERE id=$8`,
        [nextName, nextDesc, nextParentId, nextAccess, nextDeptId, nextDept, nowIso, id]
      );
    } else {
      sqliteDb
        .prepare(
          `UPDATE folders SET name=?, description=?, parent_id=?, access_level=?, department_id=?, department=?, updated_at=? WHERE id=?`
        )
        .run(nextName, nextDesc, nextParentId, nextAccess, nextDeptId, nextDept, nowIso, id);
    }

    return this.getById(id);
  },

  async deleteFolderSafely(id, { reassignTo = null, unfileDocuments = false } = {}, auth) {
    const existing = await this.getById(id);
    if (!existing) throw httpError(404, 'Folder not found');
    if (!canManageFolder(auth, existing)) {
      throw httpError(403, 'Forbidden: you do not have permission to delete this folder');
    }
    if (existing.subfolder_count > 0) {
      throw httpError(409, `Folder contains ${existing.subfolder_count} subfolder(s). Move or delete subfolders first.`);
    }

    let targetFolder = null;
    if (reassignTo && reassignTo !== 'all') {
      if (reassignTo === id) {
        throw httpError(400, 'Cannot reassign documents to the folder being deleted');
      }
      targetFolder = await this.getById(reassignTo);
      if (!targetFolder) throw httpError(404, 'Reassignment target folder not found');
      if (existing.college_id && targetFolder.college_id && targetFolder.college_id !== existing.college_id) {
        throw httpError(403, 'Forbidden: cannot reassign documents across colleges');
      }
    }

    if (existing.doc_count > 0 && !targetFolder && !unfileDocuments) {
      throw httpError(
        409,
        `Folder contains ${existing.doc_count} document(s). Select a destination folder or confirm unfiling before deleting.`
      );
    }

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        if (targetFolder) {
          await client.query(`UPDATE documents SET folder_id = $1, category = $2 WHERE folder_id = $3`, [
            targetFolder.id,
            targetFolder.name,
            id,
          ]);
        } else if (unfileDocuments) {
          await client.query(`UPDATE documents SET folder_id = NULL WHERE folder_id = $1`, [id]);
        }
        await client.query(`DELETE FROM folders WHERE id = $1`, [id]);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    } else {
      sqliteDb.exec('BEGIN');
      try {
        if (targetFolder) {
          sqliteDb
            .prepare(`UPDATE documents SET folder_id = ?, category = ? WHERE folder_id = ?`)
            .run(targetFolder.id, targetFolder.name, id);
        } else if (unfileDocuments) {
          sqliteDb.prepare(`UPDATE documents SET folder_id = NULL WHERE folder_id = ?`).run(id);
        }
        sqliteDb.prepare(`DELETE FROM folders WHERE id = ?`).run(id);
        sqliteDb.exec('COMMIT');
      } catch (err) {
        sqliteDb.exec('ROLLBACK');
        throw err;
      }
    }

    return {
      deleted: true,
      id,
      reassignedTo: targetFolder?.id || null,
      unfiledDocuments: Boolean(unfileDocuments && !targetFolder),
      preservedDocCount: existing.doc_count,
    };
  },
};
