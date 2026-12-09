import crypto from 'node:crypto';
import { getDbConnection } from './index.js';

const activeTaxonomyCache = new Map(); // key: `${collegeId||'global'}:${version}` -> array

function parseCategory(row) {
  if (!row) return null;
  return {
    ...row,
    is_active: Boolean(row.is_active),
    keywords: (() => {
      try { return JSON.parse(row.keywords_json || '[]'); } catch { return []; }
    })(),
  };
}

export const taxonomyRepo = {
  // --- Versioning & Cache ---
  async getTaxonomyVersion(collegeId = null) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const getVer = async (key) => {
      const row = isPg
        ? (await pgPool.query(`SELECT version FROM taxonomy_versions WHERE scope_key = $1`, [key])).rows[0]
        : sqliteDb.prepare(`SELECT version FROM taxonomy_versions WHERE scope_key = ?`).get(key);
      return row ? Number(row.version) : 1;
    };
    const globalVer = await getVer('global');
    if (!collegeId) return `g${globalVer}`;
    const colVer = await getVer(`college:${collegeId}`);
    return `g${globalVer}:c${colVer}`;
  },

  async bumpTaxonomyVersion(collegeId = null) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const key = collegeId ? `college:${collegeId}` : 'global';
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO taxonomy_versions (scope_key, version, updated_at) VALUES ($1, 2, NOW())
         ON CONFLICT (scope_key) DO UPDATE SET version = taxonomy_versions.version + 1, updated_at = NOW()`,
        [key]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO taxonomy_versions (scope_key, version, updated_at) VALUES (?, 2, datetime('now'))
         ON CONFLICT (scope_key) DO UPDATE SET version = version + 1, updated_at = datetime('now')`
      ).run(key);
    }
    // Invalidate only affected scope cache entries
    for (const cacheKey of activeTaxonomyCache.keys()) {
      if (!collegeId || cacheKey.startsWith(`${collegeId}:`)) {
        activeTaxonomyCache.delete(cacheKey);
      }
    }
    return this.getTaxonomyVersion(collegeId);
  },

  // --- Categories ---
  async listCategories({ collegeId = null, includeInactive = false, search = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];

    if (tenant && tenant.scope !== 'platform') {
      params.push(tenant.collegeId);
      where.push(`(dc.college_id IS NULL OR dc.college_id = ${isPg ? `$${params.length}` : '?'})`);
    } else if (collegeId) {
      params.push(collegeId);
      where.push(`(dc.college_id IS NULL OR dc.college_id = ${isPg ? `$${params.length}` : '?'})`);
    }

    if (!includeInactive) {
      where.push(isPg ? `dc.is_active = TRUE` : `dc.is_active = 1`);
    }

    if (search.trim()) {
      const t = `%${search.trim().toLowerCase()}%`;
      if (isPg) {
        params.push(t);
        where.push(`(LOWER(dc.name) LIKE $${params.length} OR LOWER(dc.code) LIKE $${params.length})`);
      } else {
        params.push(t, t);
        where.push(`(LOWER(dc.name) LIKE ? OR LOWER(dc.code) LIKE ?)`);
      }
    }

    const sql = `
      SELECT dc.*, c.name AS college_name, f.name AS folder_name
      FROM document_categories dc
      LEFT JOIN colleges c ON dc.college_id = c.id
      LEFT JOIN folders f ON dc.folder_id = f.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY dc.sort_order ASC, dc.name ASC
    `;
    const rows = isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
    return rows.map(parseCategory);
  },

  async getActiveTaxonomyForClassification(collegeId = null) {
    const version = await this.getTaxonomyVersion(collegeId);
    const cacheKey = `${collegeId || 'global'}:${version}`;
    if (activeTaxonomyCache.has(cacheKey)) {
      return { version, categories: activeTaxonomyCache.get(cacheKey) };
    }
    const categories = await this.listCategories({ collegeId, includeInactive: false });
    activeTaxonomyCache.set(cacheKey, categories);
    return { version, categories };
  },

  async getCategoryById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const row = mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM document_categories WHERE id = $1`, [id])).rows[0]
      : sqliteDb.prepare(`SELECT * FROM document_categories WHERE id = ?`).get(id);
    return parseCategory(row);
  },

  async findCategoryByCodeInScope(collegeId, code) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const clean = code.trim().toUpperCase();
    const row = mode === 'postgres'
      ? (collegeId
        ? (await pgPool.query(`SELECT * FROM document_categories WHERE college_id = $1 AND UPPER(code) = $2`, [collegeId, clean])).rows[0]
        : (await pgPool.query(`SELECT * FROM document_categories WHERE college_id IS NULL AND UPPER(code) = $1`, [clean])).rows[0])
      : (collegeId
        ? sqliteDb.prepare(`SELECT * FROM document_categories WHERE college_id = ? AND UPPER(code) = ?`).get(collegeId, clean)
        : sqliteDb.prepare(`SELECT * FROM document_categories WHERE college_id IS NULL AND UPPER(code) = ?`).get(clean));
    return parseCategory(row);
  },

  async wouldCreateCycle(categoryId, candidateParentId) {
    if (!candidateParentId) return false;
    if (categoryId === candidateParentId) return true;
    let cur = await this.getCategoryById(candidateParentId);
    const visited = new Set([categoryId]);
    while (cur) {
      if (visited.has(cur.id)) return true;
      visited.add(cur.id);
      if (!cur.parent_id) break;
      cur = await this.getCategoryById(cur.parent_id);
    }
    return false;
  },

  async resolveOrCreateFolderForCategory({ name, code, collegeId = null, parentFolderId = null }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanSlug = `${collegeId || 'global'}-${code.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    const existing = mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM folders WHERE slug = $1 OR (LOWER(name) = LOWER($2) AND (college_id = $3 OR (college_id IS NULL AND $3 IS NULL))) LIMIT 1`, [cleanSlug, name.trim(), collegeId])).rows[0]
      : sqliteDb.prepare(`SELECT * FROM folders WHERE slug = ? OR (LOWER(name) = LOWER(?) AND (college_id = ? OR (college_id IS NULL AND ? IS NULL))) LIMIT 1`).get(cleanSlug, name.trim(), collegeId, collegeId);

    if (existing) return existing;

    const folderId = `fld_${crypto.randomUUID().slice(0, 12)}`;
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO folders (id, name, slug, parent_id, college_id, access_level) VALUES ($1,$2,$3,$4,$5,'All Faculty') RETURNING *`,
        [folderId, name.trim(), cleanSlug, parentFolderId, collegeId]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO folders (id, name, slug, parent_id, college_id, access_level) VALUES (?, ?, ?, ?, ?, 'All Faculty')`
    ).run(folderId, name.trim(), cleanSlug, parentFolderId, collegeId);
    return sqliteDb.prepare(`SELECT * FROM folders WHERE id = ?`).get(folderId);
  },

  async createCategory(data) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanCode = data.code.trim().toUpperCase();
    const keywordsJson = JSON.stringify(Array.isArray(data.keywords) ? data.keywords : []);

    let folderId = data.folderId || null;
    if (!folderId) {
      const parentCat = data.parentId ? await this.getCategoryById(data.parentId) : null;
      const folder = await this.resolveOrCreateFolderForCategory({
        name: data.name,
        code: cleanCode,
        collegeId: data.collegeId || null,
        parentFolderId: parentCat?.folder_id || null,
      });
      folderId = folder.id;
    }

    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO document_categories (id, college_id, parent_id, name, code, description, category_type, module, folder_id, keywords_json, is_active, sort_order, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [
          data.id, data.collegeId || null, data.parentId || null, data.name.trim(), cleanCode,
          data.description || null, data.categoryType || 'GENERAL', data.module || 'documents',
          folderId, keywordsJson, data.isActive !== false, Number(data.sortOrder || 0), data.createdBy || null,
        ]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO document_categories (id, college_id, parent_id, name, code, description, category_type, module, folder_id, keywords_json, is_active, sort_order, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        data.id, data.collegeId || null, data.parentId || null, data.name.trim(), cleanCode,
        data.description || null, data.categoryType || 'GENERAL', data.module || 'documents',
        folderId, keywordsJson, data.isActive !== false ? 1 : 0, Number(data.sortOrder || 0), data.createdBy || null
      );
    }
    await this.bumpTaxonomyVersion(data.collegeId || null);
    return this.getCategoryById(data.id);
  },

  async updateCategory(id, patch) {
    const cur = await this.getCategoryById(id);
    if (!cur) return null;
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const f = {
      parent_id: patch.parentId !== undefined ? (patch.parentId || null) : cur.parent_id,
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      code: patch.code !== undefined ? patch.code.trim().toUpperCase() : cur.code,
      description: patch.description !== undefined ? patch.description : cur.description,
      category_type: patch.categoryType ?? cur.category_type,
      keywords_json: patch.keywords !== undefined ? JSON.stringify(patch.keywords) : cur.keywords_json,
      is_active: patch.isActive !== undefined ? Boolean(patch.isActive) : cur.is_active,
      sort_order: patch.sortOrder !== undefined ? Number(patch.sortOrder) : cur.sort_order,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE document_categories SET parent_id=$1, name=$2, code=$3, description=$4, category_type=$5, keywords_json=$6, is_active=$7, sort_order=$8, updated_at=NOW() WHERE id=$9`,
        [f.parent_id, f.name, f.code, f.description, f.category_type, f.keywords_json, f.is_active, f.sort_order, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE document_categories SET parent_id=?, name=?, code=?, description=?, category_type=?, keywords_json=?, is_active=?, sort_order=?, updated_at=datetime('now') WHERE id=?`
      ).run(f.parent_id, f.name, f.code, f.description, f.category_type, f.keywords_json, f.is_active ? 1 : 0, f.sort_order, id);
    }
    await this.bumpTaxonomyVersion(cur.college_id || null);
    return this.getCategoryById(id);
  },

  // --- NAAC Hierarchy ---
  async getNaacHierarchy({ collegeId = null, tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const scopeId = tenant && tenant.scope !== 'platform' ? tenant.collegeId : collegeId;
    const filterSql = scopeId ? `WHERE (college_id IS NULL OR college_id = ${isPg ? '$1' : '?'})` : '';
    const params = scopeId ? [scopeId] : [];

    const q = async (sql, p = []) => (isPg ? (await pgPool.query(sql, p)).rows : sqliteDb.prepare(sql).all(...p));
    const [criteria, subcriteria, indicators] = await Promise.all([
      q(`SELECT * FROM naac_criteria ${filterSql} ORDER BY sort_order ASC, code ASC`, params),
      q(`SELECT * FROM naac_subcriteria ${filterSql} ORDER BY sort_order ASC, code ASC`, params),
      q(`SELECT * FROM naac_indicators ${filterSql} ORDER BY sort_order ASC, code ASC`, params),
    ]);

    return criteria.map((c) => ({
      ...c,
      is_active: Boolean(c.is_active),
      subcriteria: subcriteria
        .filter((s) => s.criterion_id === c.id)
        .map((s) => ({
          ...s,
          is_active: Boolean(s.is_active),
          indicators: indicators.filter((ind) => ind.subcriterion_id === s.id).map((ind) => ({ ...ind, is_active: Boolean(ind.is_active) })),
        })),
    }));
  },

  async createNaacCriterion({ id, collegeId = null, code, title, description = null, sortOrder = 0 }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO naac_criteria (id, college_id, code, title, description, sort_order) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
        [id, collegeId, code.trim(), title.trim(), description, Number(sortOrder)]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO naac_criteria (id, college_id, code, title, description, sort_order) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, code.trim(), title.trim(), description, Number(sortOrder));
    return sqliteDb.prepare(`SELECT * FROM naac_criteria WHERE id = ?`).get(id);
  },

  async createNaacSubcriterion({ id, collegeId = null, criterionId, code, title, description = null, sortOrder = 0 }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO naac_subcriteria (id, college_id, criterion_id, code, title, description, sort_order) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [id, collegeId, criterionId, code.trim(), title.trim(), description, Number(sortOrder)]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO naac_subcriteria (id, college_id, criterion_id, code, title, description, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, criterionId, code.trim(), title.trim(), description, Number(sortOrder));
    return sqliteDb.prepare(`SELECT * FROM naac_subcriteria WHERE id = ?`).get(id);
  },

  async createNaacIndicator({ id, collegeId = null, subcriterionId, code, title, description = null, sortOrder = 0 }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO naac_indicators (id, college_id, subcriterion_id, code, title, description, sort_order) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [id, collegeId, subcriterionId, code.trim(), title.trim(), description, Number(sortOrder)]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO naac_indicators (id, college_id, subcriterion_id, code, title, description, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, subcriterionId, code.trim(), title.trim(), description, Number(sortOrder));
    return sqliteDb.prepare(`SELECT * FROM naac_indicators WHERE id = ?`).get(id);
  },

  // --- Mappings ---
  async listMappings({ collegeId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    if (tenant && tenant.scope !== 'platform') {
      params.push(tenant.collegeId);
      where.push(`m.college_id = ${isPg ? `$${params.length}` : '?'}`);
    } else if (collegeId) {
      params.push(collegeId);
      where.push(`m.college_id = ${isPg ? `$${params.length}` : '?'}`);
    }
    const sql = `
      SELECT m.*, dc.name AS category_name, dc.code AS category_code,
             d.name AS department_name, d.code AS department_code,
             ay.name AS academic_year_name, nc.code AS criterion_code, nc.title AS criterion_title
      FROM document_category_mappings m
      JOIN document_categories dc ON m.category_id = dc.id
      LEFT JOIN departments d ON m.department_id = d.id
      LEFT JOIN academic_years ay ON m.academic_year_id = ay.id
      LEFT JOIN naac_criteria nc ON m.naac_criterion_id = nc.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY m.created_at DESC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async createMapping(data) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO document_category_mappings (id, college_id, category_id, department_id, academic_year_id, programme_id, semester_id, naac_criterion_id, naac_subcriterion_id, naac_indicator_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
        [data.id, data.collegeId, data.categoryId, data.departmentId || null, data.academicYearId || null, data.programmeId || null, data.semesterId || null, data.naacCriterionId || null, data.naacSubcriterionId || null, data.naacIndicatorId || null]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO document_category_mappings (id, college_id, category_id, department_id, academic_year_id, programme_id, semester_id, naac_criterion_id, naac_subcriterion_id, naac_indicator_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(data.id, data.collegeId, data.categoryId, data.departmentId || null, data.academicYearId || null, data.programmeId || null, data.semesterId || null, data.naacCriterionId || null, data.naacSubcriterionId || null, data.naacIndicatorId || null);
    return sqliteDb.prepare(`SELECT * FROM document_category_mappings WHERE id = ?`).get(data.id);
  },

  // --- Classification Audit Persistence (preserves original AI suggestion) ---
  async saveAiClassification(entry) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const alts = JSON.stringify(entry.alternatives || []);
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO document_classifications (id, document_id, taxonomy_version, ai_suggested_category_id, ai_suggested_category_name, ai_suggested_folder_id, ai_confidence, ai_reasoning, alternatives_json, provider)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (document_id) DO UPDATE SET taxonomy_version=EXCLUDED.taxonomy_version, ai_suggested_category_id=EXCLUDED.ai_suggested_category_id, ai_suggested_category_name=EXCLUDED.ai_suggested_category_name, ai_suggested_folder_id=EXCLUDED.ai_suggested_folder_id, ai_confidence=EXCLUDED.ai_confidence, ai_reasoning=EXCLUDED.ai_reasoning, alternatives_json=EXCLUDED.alternatives_json, provider=EXCLUDED.provider`,
        [entry.id, entry.documentId, entry.taxonomyVersion, entry.categoryId, entry.categoryName, entry.folderId, entry.confidence, entry.reasoning, alts, entry.provider]
      );
      return;
    }
    sqliteDb.prepare(
      `INSERT INTO document_classifications (id, document_id, taxonomy_version, ai_suggested_category_id, ai_suggested_category_name, ai_suggested_folder_id, ai_confidence, ai_reasoning, alternatives_json, provider)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (document_id) DO UPDATE SET taxonomy_version=excluded.taxonomy_version, ai_suggested_category_id=excluded.ai_suggested_category_id, ai_suggested_category_name=excluded.ai_suggested_category_name, ai_suggested_folder_id=excluded.ai_suggested_folder_id, ai_confidence=excluded.ai_confidence, ai_reasoning=excluded.ai_reasoning, alternatives_json=excluded.alternatives_json, provider=excluded.provider`
    ).run(entry.id, entry.documentId, entry.taxonomyVersion, entry.categoryId, entry.categoryName, entry.folderId, entry.confidence, entry.reasoning, alts, entry.provider);
  },

  async confirmClassification(documentId, { finalCategoryId, finalCategoryName, confirmedBy }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE document_classifications SET final_category_id=$1, final_category_name=$2, confirmed_by=$3, confirmed_at=NOW() WHERE document_id=$4`,
        [finalCategoryId, finalCategoryName, confirmedBy, documentId]
      );
      return;
    }
    sqliteDb.prepare(
      `UPDATE document_classifications SET final_category_id=?, final_category_name=?, confirmed_by=?, confirmed_at=datetime('now') WHERE document_id=?`
    ).run(finalCategoryId, finalCategoryName, confirmedBy, documentId);
  },
};
