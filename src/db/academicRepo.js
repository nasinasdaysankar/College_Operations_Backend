import { getDbConnection } from './index.js';

function scopeClause(tenant, alias, params, isPg) {
  if (!tenant || tenant.scope === 'platform') return '';
  params.push(tenant.collegeId);
  return `${alias}.college_id = ${isPg ? `$${params.length}` : '?'}`;
}

export const academicRepo = {
  // --- Academic Years ---
  async listYears({ collegeId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'ay', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) {
      params.push(collegeId);
      where.push(`ay.college_id = ${isPg ? `$${params.length}` : '?'}`);
    }
    const sql = `
      SELECT ay.*, c.name AS college_name, c.code AS college_code
      FROM academic_years ay JOIN colleges c ON ay.college_id = c.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY ay.start_date DESC
    `;
    const rows = isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
    return rows.map((r) => ({ ...r, is_current: Boolean(r.is_current) }));
  },

  async getYearById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const row = mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM academic_years WHERE id = $1`, [id])).rows[0]
      : sqliteDb.prepare(`SELECT * FROM academic_years WHERE id = ?`).get(id);
    return row ? { ...row, is_current: Boolean(row.is_current) } : null;
  },

  async findYearByNameOrOverlap({ collegeId, name, startDate, endDate, excludeId = null }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const rows = isPg
      ? (await pgPool.query(`SELECT * FROM academic_years WHERE college_id = $1`, [collegeId])).rows
      : sqliteDb.prepare(`SELECT * FROM academic_years WHERE college_id = ?`).all(collegeId);

    for (const r of rows) {
      if (excludeId && r.id === excludeId) continue;
      if (r.name.toLowerCase() === name.trim().toLowerCase()) {
        return { conflict: 'duplicate_name', existing: r };
      }
      // Overlap check: startA <= endB && startB <= endA
      if (startDate <= r.end_date && r.start_date <= endDate) {
        return { conflict: 'overlap', existing: r };
      }
    }
    return null;
  },

  async createYear({ id, collegeId, name, startDate, endDate, isCurrent = false, description = null, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (isCurrent) {
      if (mode === 'postgres') {
        await pgPool.query(`UPDATE academic_years SET is_current = FALSE WHERE college_id = $1`, [collegeId]);
      } else {
        sqliteDb.prepare(`UPDATE academic_years SET is_current = 0 WHERE college_id = ?`).run(collegeId);
      }
    }
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO academic_years (id, college_id, name, start_date, end_date, is_current, description, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [id, collegeId, name.trim(), startDate, endDate, Boolean(isCurrent), description, status]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO academic_years (id, college_id, name, start_date, end_date, is_current, description, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(id, collegeId, name.trim(), startDate, endDate, isCurrent ? 1 : 0, description, status);
    }
    return this.getYearById(id);
  },

  async updateYear(id, patch) {
    const cur = await this.getYearById(id);
    if (!cur) return null;
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nextIsCurrent = patch.isCurrent !== undefined ? Boolean(patch.isCurrent) : cur.is_current;
    if (nextIsCurrent) {
      if (mode === 'postgres') {
        await pgPool.query(`UPDATE academic_years SET is_current = FALSE WHERE college_id = $1 AND id <> $2`, [cur.college_id, id]);
      } else {
        sqliteDb.prepare(`UPDATE academic_years SET is_current = 0 WHERE college_id = ? AND id <> ?`).run(cur.college_id, id);
      }
    }
    const f = {
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      start_date: patch.startDate ?? cur.start_date,
      end_date: patch.endDate ?? cur.end_date,
      is_current: nextIsCurrent,
      description: patch.description !== undefined ? patch.description : cur.description,
      status: patch.status ?? cur.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE academic_years SET name=$1, start_date=$2, end_date=$3, is_current=$4, description=$5, status=$6 WHERE id=$7`,
        [f.name, f.start_date, f.end_date, f.is_current, f.description, f.status, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE academic_years SET name=?, start_date=?, end_date=?, is_current=?, description=?, status=? WHERE id=?`
      ).run(f.name, f.start_date, f.end_date, f.is_current ? 1 : 0, f.description, f.status, id);
    }
    return this.getYearById(id);
  },

  // --- Semesters ---
  async listSemesters({ collegeId = '', academicYearId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 's', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`s.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (academicYearId) { params.push(academicYearId); where.push(`s.academic_year_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT s.*, ay.name AS academic_year_name, c.name AS college_name
      FROM semesters s
      JOIN academic_years ay ON s.academic_year_id = ay.id
      JOIN colleges c ON s.college_id = c.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY ay.start_date DESC, s.semester_number ASC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async getSemesterById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM semesters WHERE id = $1`, [id])).rows[0] || null
      : sqliteDb.prepare(`SELECT * FROM semesters WHERE id = ?`).get(id) || null;
  },

  async createSemester({ id, collegeId, academicYearId, name, semesterNumber, startDate, endDate, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO semesters (id, college_id, academic_year_id, name, semester_number, start_date, end_date, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [id, collegeId, academicYearId, name.trim(), Number(semesterNumber), startDate, endDate, status]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO semesters (id, college_id, academic_year_id, name, semester_number, start_date, end_date, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(id, collegeId, academicYearId, name.trim(), Number(semesterNumber), startDate, endDate, status);
    }
    return this.getSemesterById(id);
  },

  async updateSemester(id, patch) {
    const cur = await this.getSemesterById(id);
    if (!cur) return null;
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const f = {
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      semester_number: patch.semesterNumber !== undefined ? Number(patch.semesterNumber) : cur.semester_number,
      start_date: patch.startDate ?? cur.start_date,
      end_date: patch.endDate ?? cur.end_date,
      status: patch.status ?? cur.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE semesters SET name=$1, semester_number=$2, start_date=$3, end_date=$4, status=$5 WHERE id=$6`,
        [f.name, f.semester_number, f.start_date, f.end_date, f.status, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE semesters SET name=?, semester_number=?, start_date=?, end_date=?, status=? WHERE id=?`
      ).run(f.name, f.semester_number, f.start_date, f.end_date, f.status, id);
    }
    return this.getSemesterById(id);
  },

  // --- Programmes ---
  async listProgrammes({ collegeId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'p', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`p.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT p.*, c.name AS college_name
      FROM programmes p JOIN colleges c ON p.college_id = c.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY p.name ASC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async getProgrammeById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM programmes WHERE id = $1`, [id])).rows[0] || null
      : sqliteDb.prepare(`SELECT * FROM programmes WHERE id = ?`).get(id) || null;
  },

  async createProgramme({ id, collegeId, name, code, programmeType = 'UG', durationYears = 4, totalSemesters = 8, description = null, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanCode = code.trim().toUpperCase();
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO programmes (id, college_id, name, code, programme_type, duration_years, total_semesters, description, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [id, collegeId, name.trim(), cleanCode, programmeType, Number(durationYears), Number(totalSemesters), description, status]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO programmes (id, college_id, name, code, programme_type, duration_years, total_semesters, description, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(id, collegeId, name.trim(), cleanCode, programmeType, Number(durationYears), Number(totalSemesters), description, status);
    }
    return this.getProgrammeById(id);
  },

  async updateProgramme(id, patch) {
    const cur = await this.getProgrammeById(id);
    if (!cur) return null;
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const f = {
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      code: patch.code !== undefined ? patch.code.trim().toUpperCase() : cur.code,
      programme_type: patch.programmeType ?? cur.programme_type,
      duration_years: patch.durationYears !== undefined ? Number(patch.durationYears) : cur.duration_years,
      total_semesters: patch.totalSemesters !== undefined ? Number(patch.totalSemesters) : cur.total_semesters,
      description: patch.description !== undefined ? patch.description : cur.description,
      status: patch.status ?? cur.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE programmes SET name=$1, code=$2, programme_type=$3, duration_years=$4, total_semesters=$5, description=$6, status=$7 WHERE id=$8`,
        [f.name, f.code, f.programme_type, f.duration_years, f.total_semesters, f.description, f.status, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE programmes SET name=?, code=?, programme_type=?, duration_years=?, total_semesters=?, description=?, status=? WHERE id=?`
      ).run(f.name, f.code, f.programme_type, f.duration_years, f.total_semesters, f.description, f.status, id);
    }
    return this.getProgrammeById(id);
  },

  // --- Specializations ---
  async listSpecializations({ collegeId = '', programmeId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'sp', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`sp.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (programmeId) { params.push(programmeId); where.push(`sp.programme_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT sp.*, p.name AS programme_name, p.code AS programme_code, c.name AS college_name
      FROM specializations sp
      JOIN programmes p ON sp.programme_id = p.id
      JOIN colleges c ON sp.college_id = c.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY sp.name ASC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async createSpecialization({ id, collegeId, programmeId, name, code, description = null, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanCode = code.trim().toUpperCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO specializations (id, college_id, programme_id, name, code, description, status) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [id, collegeId, programmeId, name.trim(), cleanCode, description, status]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO specializations (id, college_id, programme_id, name, code, description, status) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, programmeId, name.trim(), cleanCode, description, status);
    return sqliteDb.prepare(`SELECT * FROM specializations WHERE id = ?`).get(id);
  },

  // --- Regulations ---
  async listRegulations({ collegeId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'r', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`r.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT r.*, ay.name AS effective_year_name, c.name AS college_name
      FROM academic_regulations r
      JOIN colleges c ON r.college_id = c.id
      LEFT JOIN academic_years ay ON r.effective_academic_year_id = ay.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY r.code DESC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async createRegulation({ id, collegeId, name, code, effectiveAcademicYearId = null, description = null, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanCode = code.trim().toUpperCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO academic_regulations (id, college_id, name, code, effective_academic_year_id, description, status) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [id, collegeId, name.trim(), cleanCode, effectiveAcademicYearId, description, status]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO academic_regulations (id, college_id, name, code, effective_academic_year_id, description, status) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, name.trim(), cleanCode, effectiveAcademicYearId, description, status);
    return sqliteDb.prepare(`SELECT * FROM academic_regulations WHERE id = ?`).get(id);
  },

  // --- Subjects & Curriculum Mapping ---
  async listSubjects({ collegeId = '', search = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'sub', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`sub.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (search.trim()) {
      const t = `%${search.trim().toLowerCase()}%`;
      if (isPg) {
        params.push(t);
        where.push(`(LOWER(sub.name) LIKE $${params.length} OR LOWER(sub.code) LIKE $${params.length})`);
      } else {
        params.push(t, t);
        where.push(`(LOWER(sub.name) LIKE ? OR LOWER(sub.code) LIKE ?)`);
      }
    }
    const sql = `
      SELECT sub.*, c.name AS college_name
      FROM subjects sub JOIN colleges c ON sub.college_id = c.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY sub.code ASC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async getSubjectById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM subjects WHERE id = $1`, [id])).rows[0] || null
      : sqliteDb.prepare(`SELECT * FROM subjects WHERE id = ?`).get(id) || null;
  },

  async createSubject({ id, collegeId, code, name, subjectType = 'THEORY', credits = 3, theoryHours = 3, practicalHours = 0, tutorialHours = 0, description = null, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const cleanCode = code.trim().toUpperCase();
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO subjects (id, college_id, code, name, subject_type, credits, theory_hours, practical_hours, tutorial_hours, description, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [id, collegeId, cleanCode, name.trim(), subjectType, Number(credits), Number(theoryHours), Number(practicalHours), Number(tutorialHours), description, status]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO subjects (id, college_id, code, name, subject_type, credits, theory_hours, practical_hours, tutorial_hours, description, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(id, collegeId, cleanCode, name.trim(), subjectType, Number(credits), Number(theoryHours), Number(practicalHours), Number(tutorialHours), description, status);
    }
    return this.getSubjectById(id);
  },

  async updateSubject(id, patch) {
    const cur = await this.getSubjectById(id);
    if (!cur) return null;
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const f = {
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      code: patch.code !== undefined ? patch.code.trim().toUpperCase() : cur.code,
      subject_type: patch.subjectType ?? cur.subject_type,
      credits: patch.credits !== undefined ? Number(patch.credits) : cur.credits,
      theory_hours: patch.theoryHours !== undefined ? Number(patch.theoryHours) : cur.theory_hours,
      practical_hours: patch.practicalHours !== undefined ? Number(patch.practicalHours) : cur.practical_hours,
      tutorial_hours: patch.tutorialHours !== undefined ? Number(patch.tutorialHours) : cur.tutorial_hours,
      description: patch.description !== undefined ? patch.description : cur.description,
      status: patch.status ?? cur.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE subjects SET name=$1, code=$2, subject_type=$3, credits=$4, theory_hours=$5, practical_hours=$6, tutorial_hours=$7, description=$8, status=$9 WHERE id=$10`,
        [f.name, f.code, f.subject_type, f.credits, f.theory_hours, f.practical_hours, f.tutorial_hours, f.description, f.status, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE subjects SET name=?, code=?, subject_type=?, credits=?, theory_hours=?, practical_hours=?, tutorial_hours=?, description=?, status=? WHERE id=?`
      ).run(f.name, f.code, f.subject_type, f.credits, f.theory_hours, f.practical_hours, f.tutorial_hours, f.description, f.status, id);
    }
    return this.getSubjectById(id);
  },

  async mapSubjectToCurriculum({ id, collegeId, subjectId, programmeId, specializationId = null, regulationId, semesterNumber }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO curriculum_subjects (id, college_id, subject_id, programme_id, specialization_id, regulation_id, semester_number) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [id, collegeId, subjectId, programmeId, specializationId, regulationId, Number(semesterNumber)]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO curriculum_subjects (id, college_id, subject_id, programme_id, specialization_id, regulation_id, semester_number) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, subjectId, programmeId, specializationId, regulationId, Number(semesterNumber));
    return sqliteDb.prepare(`SELECT * FROM curriculum_subjects WHERE id = ?`).get(id);
  },

  // --- Academic Calendar ---
  async listCalendarEvents({ collegeId = '', academicYearId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'ev', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`ev.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (academicYearId) { params.push(academicYearId); where.push(`ev.academic_year_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT ev.*, ay.name AS academic_year_name, s.name AS semester_name, c.name AS college_name
      FROM academic_calendar_events ev
      JOIN academic_years ay ON ev.academic_year_id = ay.id
      JOIN colleges c ON ev.college_id = c.id
      LEFT JOIN semesters s ON ev.semester_id = s.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY ev.start_date ASC
    `;
    return isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
  },

  async createCalendarEvent({ id, collegeId, academicYearId, semesterId = null, title, eventType = 'EVENT', startDate, endDate, description = null }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO academic_calendar_events (id, college_id, academic_year_id, semester_id, title, event_type, start_date, end_date, description) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
        [id, collegeId, academicYearId, semesterId, title.trim(), eventType, startDate, endDate, description]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO academic_calendar_events (id, college_id, academic_year_id, semester_id, title, event_type, start_date, end_date, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, academicYearId, semesterId, title.trim(), eventType, startDate, endDate, description);
    return sqliteDb.prepare(`SELECT * FROM academic_calendar_events WHERE id = ?`).get(id);
  },

  // --- Academic Batches ---
  async listBatches({ collegeId = '', programmeId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 'b', params, isPg);
    if (sc) where.push(sc);
    if (collegeId) { params.push(collegeId); where.push(`b.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (programmeId) { params.push(programmeId); where.push(`b.programme_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT b.*, c.name AS college_name, c.code AS college_code,
             p.name AS programme_name, p.code AS programme_code,
             (SELECT COUNT(*) FROM academic_sections s WHERE s.batch_id = b.id) AS section_count,
             (SELECT COUNT(*) FROM student_profiles sp WHERE sp.batch_id = b.id) AS student_count
      FROM academic_batches b
      JOIN colleges c ON b.college_id = c.id
      JOIN programmes p ON b.programme_id = p.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY b.start_year DESC, b.name ASC
    `;
    const rows = isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
    return rows.map((r) => ({ ...r, section_count: Number(r.section_count || 0), student_count: Number(r.student_count || 0) }));
  },

  async getBatchById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const row = mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM academic_batches WHERE id = $1`, [id])).rows[0]
      : sqliteDb.prepare(`SELECT * FROM academic_batches WHERE id = ?`).get(id);
    return row || null;
  },

  async createBatch({ id, collegeId, programmeId, name, startYear, endYear, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO academic_batches (id, college_id, programme_id, name, start_year, end_year, status, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8) RETURNING *`,
        [id, collegeId, programmeId, name.trim(), Number(startYear), Number(endYear), status, nowIso]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO academic_batches (id, college_id, programme_id, name, start_year, end_year, status, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?)`
    ).run(id, collegeId, programmeId, name.trim(), Number(startYear), Number(endYear), status, nowIso, nowIso);
    return this.getBatchById(id);
  },

  async updateBatch(id, { name, startYear, endYear, status }) {
    const cur = await this.getBatchById(id);
    if (!cur) return null;
    const nextName = name !== undefined ? name.trim() : cur.name;
    const nextStart = startYear !== undefined ? Number(startYear) : cur.start_year;
    const nextEnd = endYear !== undefined ? Number(endYear) : cur.end_year;
    const nextStatus = status !== undefined ? status : cur.status;
    const nowIso = new Date().toISOString();
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `UPDATE academic_batches SET name=$1, start_year=$2, end_year=$3, status=$4, updated_at=$5 WHERE id=$6 RETURNING *`,
        [nextName, nextStart, nextEnd, nextStatus, nowIso, id]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `UPDATE academic_batches SET name=?, start_year=?, end_year=?, status=?, updated_at=? WHERE id=?`
    ).run(nextName, nextStart, nextEnd, nextStatus, nowIso, id);
    return this.getBatchById(id);
  },

  // --- Academic Sections ---
  async listSections({ collegeId = '', departmentId = '', programmeId = '', batchId = '', tenant = null } = {}) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];
    const sc = scopeClause(tenant, 's', params, isPg);
    if (sc) where.push(sc);
    if (tenant?.scope === 'department' && tenant.departmentId) {
      params.push(tenant.departmentId);
      where.push(`s.department_id = ${isPg ? `$${params.length}` : '?'}`);
    } else if (departmentId) {
      params.push(departmentId);
      where.push(`s.department_id = ${isPg ? `$${params.length}` : '?'}`);
    }
    if (collegeId) { params.push(collegeId); where.push(`s.college_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (programmeId) { params.push(programmeId); where.push(`s.programme_id = ${isPg ? `$${params.length}` : '?'}`); }
    if (batchId) { params.push(batchId); where.push(`s.batch_id = ${isPg ? `$${params.length}` : '?'}`); }
    const sql = `
      SELECT s.*, c.name AS college_name, d.name AS department_name,
             p.name AS programme_name, p.code AS programme_code,
             b.name AS batch_name, sem.name AS semester_name,
             (SELECT COUNT(*) FROM student_profiles sp WHERE sp.section_id = s.id) AS student_count
      FROM academic_sections s
      JOIN colleges c ON s.college_id = c.id
      JOIN programmes p ON s.programme_id = p.id
      JOIN academic_batches b ON s.batch_id = b.id
      LEFT JOIN departments d ON s.department_id = d.id
      LEFT JOIN semesters sem ON s.semester_id = sem.id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY b.start_year DESC, s.name ASC
    `;
    const rows = isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
    return rows.map((r) => ({ ...r, capacity: Number(r.capacity || 0), student_count: Number(r.student_count || 0) }));
  },

  async getSectionById(id) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const row = mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM academic_sections WHERE id = $1`, [id])).rows[0]
      : sqliteDb.prepare(`SELECT * FROM academic_sections WHERE id = ?`).get(id);
    return row || null;
  },

  async createSection({ id, collegeId, departmentId = null, programmeId, batchId, semesterId = null, name, capacity = 60, status = 'ACTIVE' }) {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const nowIso = new Date().toISOString();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO academic_sections (id, college_id, department_id, programme_id, batch_id, semester_id, name, capacity, status, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10) RETURNING *`,
        [id, collegeId, departmentId, programmeId, batchId, semesterId, name.trim(), Number(capacity), status, nowIso]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO academic_sections (id, college_id, department_id, programme_id, batch_id, semester_id, name, capacity, status, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`
    ).run(id, collegeId, departmentId, programmeId, batchId, semesterId, name.trim(), Number(capacity), status, nowIso, nowIso);
    return this.getSectionById(id);
  },

  async updateSection(id, { departmentId, semesterId, name, capacity, status }) {
    const cur = await this.getSectionById(id);
    if (!cur) return null;
    const nextDept = departmentId !== undefined ? departmentId : cur.department_id;
    const nextSem = semesterId !== undefined ? semesterId : cur.semester_id;
    const nextName = name !== undefined ? name.trim() : cur.name;
    const nextCap = capacity !== undefined ? Number(capacity) : cur.capacity;
    const nextStatus = status !== undefined ? status : cur.status;
    const nowIso = new Date().toISOString();
    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `UPDATE academic_sections SET department_id=$1, semester_id=$2, name=$3, capacity=$4, status=$5, updated_at=$6 WHERE id=$7 RETURNING *`,
        [nextDept, nextSem, nextName, nextCap, nextStatus, nowIso, id]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `UPDATE academic_sections SET department_id=?, semester_id=?, name=?, capacity=?, status=?, updated_at=? WHERE id=?`
    ).run(nextDept, nextSem, nextName, nextCap, nextStatus, nowIso, id);
    return this.getSectionById(id);
  },
};
