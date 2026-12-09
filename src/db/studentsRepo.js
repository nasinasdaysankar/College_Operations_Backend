import crypto from 'node:crypto';
import { getDbConnection } from './index.js';

function isPg() {
  return getDbConnection().mode === 'postgres';
}

async function execQuery(sqlPg, sqlSqlite, params = []) {
  const { mode, pgPool, sqliteDb } = getDbConnection();
  if (mode === 'postgres') {
    return (await pgPool.query(sqlPg, params)).rows;
  }
  return sqliteDb.prepare(sqlSqlite).all(...params);
}

async function execOne(sqlPg, sqlSqlite, params = []) {
  const rows = await execQuery(sqlPg, sqlSqlite, params);
  return rows[0] || null;
}

const STUDENT_SELECT_COLS = `
  sp.id,
  sp.user_id,
  sp.college_id,
  sp.department_id,
  sp.programme_id,
  sp.specialization_id,
  sp.batch_id,
  sp.section_id,
  sp.current_semester_id,
  sp.regulation_id,
  sp.usn_roll_number,
  sp.admission_year,
  sp.enrollment_status,
  sp.created_at,
  sp.updated_at,
  u.full_name,
  u.email,
  u.phone,
  u.status AS account_status,
  u.last_login_at,
  u.email_verified,
  c.name AS college_name,
  c.code AS college_code,
  d.name AS department_name,
  d.code AS department_code,
  p.name AS programme_name,
  p.code AS programme_code,
  spec.name AS specialization_name,
  spec.code AS specialization_code,
  b.name AS batch_name,
  b.start_year AS batch_start_year,
  b.end_year AS batch_end_year,
  sec.name AS section_name,
  sec.capacity AS section_capacity,
  sem.name AS semester_name,
  sem.semester_number,
  reg.name AS regulation_name,
  reg.code AS regulation_code
`;

const STUDENT_FROM_JOINS = `
  FROM student_profiles sp
  INNER JOIN users u ON u.id = sp.user_id
  LEFT JOIN colleges c ON c.id = sp.college_id
  LEFT JOIN departments d ON d.id = sp.department_id
  LEFT JOIN programmes p ON p.id = sp.programme_id
  LEFT JOIN specializations spec ON spec.id = sp.specialization_id
  LEFT JOIN academic_batches b ON b.id = sp.batch_id
  LEFT JOIN academic_sections sec ON sec.id = sp.section_id
  LEFT JOIN semesters sem ON sem.id = sp.current_semester_id
  LEFT JOIN academic_regulations reg ON reg.id = sp.regulation_id
`;

export const studentsRepo = {
  async listStudents({
    search,
    collegeId,
    departmentId,
    programmeId,
    batchId,
    sectionId,
    semesterId,
    enrollmentStatus,
    page = 1,
    limit = 20,
    tenant = null,
  } = {}) {
    const pg = isPg();
    const where = [];
    const params = [];
    let idx = 1;
    const p = (val) => {
      params.push(val);
      return pg ? `$${idx++}` : '?';
    };

    if (tenant && tenant.scope === 'college' && tenant.collegeId) {
      where.push(`sp.college_id = ${p(tenant.collegeId)}`);
    } else if (tenant && tenant.scope === 'department' && tenant.collegeId) {
      where.push(`sp.college_id = ${p(tenant.collegeId)}`);
      if (tenant.departmentId) {
        where.push(`sp.department_id = ${p(tenant.departmentId)}`);
      }
    }

    if (collegeId) where.push(`sp.college_id = ${p(collegeId)}`);
    if (departmentId) where.push(`sp.department_id = ${p(departmentId)}`);
    if (programmeId) where.push(`sp.programme_id = ${p(programmeId)}`);
    if (batchId) where.push(`sp.batch_id = ${p(batchId)}`);
    if (sectionId) where.push(`sp.section_id = ${p(sectionId)}`);
    if (semesterId) where.push(`sp.current_semester_id = ${p(semesterId)}`);
    if (enrollmentStatus) where.push(`sp.enrollment_status = ${p(enrollmentStatus)}`);

    if (search && search.trim()) {
      const term = `%${search.trim().toLowerCase()}%`;
      const p1 = p(term);
      const p2 = p(term);
      const p3 = p(term);
      where.push(`(LOWER(u.full_name) LIKE ${p1} OR LOWER(u.email) LIKE ${p2} OR LOWER(sp.usn_roll_number) LIKE ${p3})`);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const safeLimit = Math.min(100, Math.max(1, Number(limit) || 20));
    const safePage = Math.max(1, Number(page) || 1);
    const offset = (safePage - 1) * safeLimit;

    const countRow = await execOne(
      `SELECT COUNT(*)::int AS total ${STUDENT_FROM_JOINS} ${whereSql}`,
      `SELECT COUNT(*) AS total ${STUDENT_FROM_JOINS} ${whereSql}`,
      params
    );
    const total = Number(countRow?.total || 0);

    const limitParam = p(safeLimit);
    const offsetParam = p(offset);
    const items = await execQuery(
      `SELECT ${STUDENT_SELECT_COLS} ${STUDENT_FROM_JOINS} ${whereSql} ORDER BY sp.created_at DESC LIMIT ${limitParam} OFFSET ${offsetParam}`,
      `SELECT ${STUDENT_SELECT_COLS} ${STUDENT_FROM_JOINS} ${whereSql} ORDER BY sp.created_at DESC LIMIT ${limitParam} OFFSET ${offsetParam}`,
      params
    );

    return {
      items,
      total,
      page: safePage,
      limit: safeLimit,
      totalPages: Math.max(1, Math.ceil(total / safeLimit)),
    };
  },

  async getStudentById(id) {
    return execOne(
      `SELECT ${STUDENT_SELECT_COLS} ${STUDENT_FROM_JOINS} WHERE sp.id = $1 OR sp.user_id = $1 LIMIT 1`,
      `SELECT ${STUDENT_SELECT_COLS} ${STUDENT_FROM_JOINS} WHERE sp.id = ? OR sp.user_id = ? LIMIT 1`,
      isPg() ? [id] : [id, id]
    );
  },

  async getStudentByUserId(userId) {
    return execOne(
      `SELECT ${STUDENT_SELECT_COLS} ${STUDENT_FROM_JOINS} WHERE sp.user_id = $1 LIMIT 1`,
      `SELECT ${STUDENT_SELECT_COLS} ${STUDENT_FROM_JOINS} WHERE sp.user_id = ? LIMIT 1`,
      [userId]
    );
  },

  async findDuplicateStudent({ email, usnRollNumber, collegeId, excludeProfileId = null }) {
    if (email) {
      const normalizedEmail = String(email).trim().toLowerCase();
      const existingEmail = await execOne(
        excludeProfileId
          ? `SELECT u.id, u.email FROM users u LEFT JOIN student_profiles sp ON sp.user_id = u.id WHERE LOWER(u.email) = $1 AND (sp.id IS NULL OR sp.id != $2) LIMIT 1`
          : `SELECT id, email FROM users WHERE LOWER(email) = $1 LIMIT 1`,
        excludeProfileId
          ? `SELECT u.id, u.email FROM users u LEFT JOIN student_profiles sp ON sp.user_id = u.id WHERE LOWER(u.email) = ? AND (sp.id IS NULL OR sp.id != ?) LIMIT 1`
          : `SELECT id, email FROM users WHERE LOWER(email) = ? LIMIT 1`,
        excludeProfileId ? [normalizedEmail, excludeProfileId] : [normalizedEmail]
      );
      if (existingEmail) return { field: 'email', message: `Email '${email}' is already registered` };
    }

    if (usnRollNumber && collegeId) {
      const normalizedUsn = String(usnRollNumber).trim().toLowerCase();
      const existingUsn = await execOne(
        excludeProfileId
          ? `SELECT id, usn_roll_number FROM student_profiles WHERE college_id = $1 AND LOWER(usn_roll_number) = $2 AND id != $3 LIMIT 1`
          : `SELECT id, usn_roll_number FROM student_profiles WHERE college_id = $1 AND LOWER(usn_roll_number) = $2 LIMIT 1`,
        excludeProfileId
          ? `SELECT id, usn_roll_number FROM student_profiles WHERE college_id = ? AND LOWER(usn_roll_number) = ? AND id != ? LIMIT 1`
          : `SELECT id, usn_roll_number FROM student_profiles WHERE college_id = ? AND LOWER(usn_roll_number) = ? LIMIT 1`,
        excludeProfileId ? [collegeId, normalizedUsn, excludeProfileId] : [collegeId, normalizedUsn]
      );
      if (existingUsn) return { field: 'usnRollNumber', message: `USN/Roll Number '${usnRollNumber}' already exists in this college` };
    }
    return null;
  },

  async validateAcademicRefs({
    collegeId,
    departmentId,
    programmeId,
    specializationId,
    batchId,
    sectionId,
    currentSemesterId,
    regulationId,
  }) {
    if (!collegeId) return { valid: false, error: 'collegeId is required' };
    const college = await execOne(
      'SELECT id FROM colleges WHERE id = $1',
      'SELECT id FROM colleges WHERE id = ?',
      [collegeId]
    );
    if (!college) return { valid: false, error: 'Selected college does not exist' };

    if (departmentId) {
      const dept = await execOne(
        'SELECT id, college_id FROM departments WHERE id = $1',
        'SELECT id, college_id FROM departments WHERE id = ?',
        [departmentId]
      );
      if (!dept) return { valid: false, error: 'Selected department does not exist' };
      if (dept.college_id !== collegeId) {
        return { valid: false, error: 'Department does not belong to the selected college' };
      }
    }

    if (programmeId) {
      const prog = await execOne(
        'SELECT id, college_id FROM programmes WHERE id = $1',
        'SELECT id, college_id FROM programmes WHERE id = ?',
        [programmeId]
      );
      if (!prog) return { valid: false, error: 'Selected programme does not exist' };
      if (prog.college_id !== collegeId) {
        return { valid: false, error: 'Programme does not belong to the selected college' };
      }
    }

    if (specializationId) {
      const spec = await execOne(
        'SELECT id, college_id, programme_id FROM specializations WHERE id = $1',
        'SELECT id, college_id, programme_id FROM specializations WHERE id = ?',
        [specializationId]
      );
      if (!spec) return { valid: false, error: 'Selected specialization does not exist' };
      if (spec.college_id !== collegeId) {
        return { valid: false, error: 'Specialization does not belong to the selected college' };
      }
      if (programmeId && spec.programme_id !== programmeId) {
        return { valid: false, error: 'Specialization does not belong to the selected programme' };
      }
    }

    if (batchId) {
      const batch = await execOne(
        'SELECT id, college_id, programme_id FROM academic_batches WHERE id = $1',
        'SELECT id, college_id, programme_id FROM academic_batches WHERE id = ?',
        [batchId]
      );
      if (!batch) return { valid: false, error: 'Selected batch does not exist' };
      if (batch.college_id !== collegeId) {
        return { valid: false, error: 'Batch does not belong to the selected college' };
      }
      if (programmeId && batch.programme_id !== programmeId) {
        return { valid: false, error: 'Batch does not belong to the selected programme' };
      }
    }

    if (sectionId) {
      const sec = await execOne(
        'SELECT id, college_id, batch_id, department_id FROM academic_sections WHERE id = $1',
        'SELECT id, college_id, batch_id, department_id FROM academic_sections WHERE id = ?',
        [sectionId]
      );
      if (!sec) return { valid: false, error: 'Selected section does not exist' };
      if (sec.college_id !== collegeId) {
        return { valid: false, error: 'Section does not belong to the selected college' };
      }
      if (batchId && sec.batch_id !== batchId) {
        return { valid: false, error: 'Section does not belong to the selected batch' };
      }
    }

    if (currentSemesterId) {
      const sem = await execOne(
        'SELECT id, college_id FROM semesters WHERE id = $1',
        'SELECT id, college_id FROM semesters WHERE id = ?',
        [currentSemesterId]
      );
      if (!sem) return { valid: false, error: 'Selected semester does not exist' };
      if (sem.college_id !== collegeId) {
        return { valid: false, error: 'Semester does not belong to the selected college' };
      }
    }

    if (regulationId) {
      const reg = await execOne(
        'SELECT id, college_id FROM academic_regulations WHERE id = $1',
        'SELECT id, college_id FROM academic_regulations WHERE id = ?',
        [regulationId]
      );
      if (!reg) return { valid: false, error: 'Selected regulation does not exist' };
      if (reg.college_id !== collegeId) {
        return { valid: false, error: 'Regulation does not belong to the selected college' };
      }
    }

    return { valid: true };
  },

  async createStudentWithProfile({
    fullName,
    email,
    phone = null,
    passwordHash,
    collegeId,
    departmentId = null,
    programmeId = null,
    specializationId = null,
    batchId = null,
    sectionId = null,
    currentSemesterId = null,
    regulationId = null,
    usnRollNumber,
    admissionYear = null,
    enrollmentStatus = 'ACTIVE',
    status = 'ACTIVE',
  }) {
    const role = await execOne(
      `SELECT id FROM roles WHERE name = 'STUDENT' LIMIT 1`,
      `SELECT id FROM roles WHERE name = 'STUDENT' LIMIT 1`
    );
    if (!role) throw new Error('STUDENT role is not seeded in the database');

    const userId = crypto.randomUUID();
    const profileId = crypto.randomUUID();
    const cleanEmail = String(email).trim().toLowerCase();
    const cleanUsn = String(usnRollNumber).trim();
    const cleanName = String(fullName).trim();
    const { mode, pgPool, sqliteDb } = getDbConnection();

    if (mode === 'postgres') {
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          `INSERT INTO users (id, college_id, department_id, full_name, email, phone, employee_id, designation, password_hash, role_id, status, email_verified)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, false)`,
          [userId, collegeId, departmentId || null, cleanName, cleanEmail, phone || null, cleanUsn, 'Student', passwordHash, role.id, status]
        );
        await client.query(
          `INSERT INTO student_profiles (
            id, user_id, college_id, department_id, programme_id, specialization_id,
            batch_id, section_id, current_semester_id, regulation_id,
            usn_roll_number, admission_year, enrollment_status
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
          [
            profileId, userId, collegeId, departmentId || null, programmeId || null, specializationId || null,
            batchId || null, sectionId || null, currentSemesterId || null, regulationId || null,
            cleanUsn, admissionYear ? Number(admissionYear) : null, enrollmentStatus,
          ]
        );
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    } else {
      sqliteDb.exec('BEGIN IMMEDIATE');
      try {
        sqliteDb.prepare(
          `INSERT INTO users (id, college_id, department_id, full_name, email, phone, employee_id, designation, password_hash, role_id, status, email_verified)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`
        ).run(userId, collegeId, departmentId || null, cleanName, cleanEmail, phone || null, cleanUsn, 'Student', passwordHash, role.id, status);
        sqliteDb.prepare(
          `INSERT INTO student_profiles (
            id, user_id, college_id, department_id, programme_id, specialization_id,
            batch_id, section_id, current_semester_id, regulation_id,
            usn_roll_number, admission_year, enrollment_status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          profileId, userId, collegeId, departmentId || null, programmeId || null, specializationId || null,
          batchId || null, sectionId || null, currentSemesterId || null, regulationId || null,
          cleanUsn, admissionYear ? Number(admissionYear) : null, enrollmentStatus
        );
        sqliteDb.exec('COMMIT');
      } catch (err) {
        sqliteDb.exec('ROLLBACK');
        throw err;
      }
    }

    return this.getStudentById(profileId);
  },

  async updateStudentWithProfile(id, data) {
    const existing = await this.getStudentById(id);
    if (!existing) return null;

    const cleanName = data.fullName !== undefined ? String(data.fullName).trim() : existing.full_name;
    const cleanEmail = data.email !== undefined ? String(data.email).trim().toLowerCase() : existing.email;
    const phone = data.phone !== undefined ? (data.phone || null) : existing.phone;
    const collegeId = data.collegeId !== undefined ? data.collegeId : existing.college_id;
    const departmentId = data.departmentId !== undefined ? (data.departmentId || null) : existing.department_id;
    const programmeId = data.programmeId !== undefined ? (data.programmeId || null) : existing.programme_id;
    const specializationId = data.specializationId !== undefined ? (data.specializationId || null) : existing.specialization_id;
    const batchId = data.batchId !== undefined ? (data.batchId || null) : existing.batch_id;
    const sectionId = data.sectionId !== undefined ? (data.sectionId || null) : existing.section_id;
    const currentSemesterId = data.currentSemesterId !== undefined ? (data.currentSemesterId || null) : existing.current_semester_id;
    const regulationId = data.regulationId !== undefined ? (data.regulationId || null) : existing.regulation_id;
    const usnRollNumber = data.usnRollNumber !== undefined ? String(data.usnRollNumber).trim() : existing.usn_roll_number;
    const admissionYear = data.admissionYear !== undefined ? (data.admissionYear ? Number(data.admissionYear) : null) : existing.admission_year;
    const enrollmentStatus = data.enrollmentStatus !== undefined ? data.enrollmentStatus : existing.enrollment_status;

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          `UPDATE users
           SET full_name = $1, email = $2, phone = $3, college_id = $4, department_id = $5, employee_id = $6, updated_at = NOW()
           WHERE id = $7`,
          [cleanName, cleanEmail, phone, collegeId, departmentId, usnRollNumber, existing.user_id]
        );
        await client.query(
          `UPDATE student_profiles
           SET college_id = $1, department_id = $2, programme_id = $3, specialization_id = $4,
               batch_id = $5, section_id = $6, current_semester_id = $7, regulation_id = $8,
               usn_roll_number = $9, admission_year = $10, enrollment_status = $11, updated_at = NOW()
           WHERE id = $12`,
          [
            collegeId, departmentId, programmeId, specializationId,
            batchId, sectionId, currentSemesterId, regulationId,
            usnRollNumber, admissionYear, enrollmentStatus, existing.id,
          ]
        );
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    } else {
      sqliteDb.exec('BEGIN IMMEDIATE');
      try {
        sqliteDb.prepare(
          `UPDATE users
           SET full_name = ?, email = ?, phone = ?, college_id = ?, department_id = ?, employee_id = ?, updated_at = datetime('now')
           WHERE id = ?`
        ).run(cleanName, cleanEmail, phone, collegeId, departmentId, usnRollNumber, existing.user_id);
        sqliteDb.prepare(
          `UPDATE student_profiles
           SET college_id = ?, department_id = ?, programme_id = ?, specialization_id = ?,
               batch_id = ?, section_id = ?, current_semester_id = ?, regulation_id = ?,
               usn_roll_number = ?, admission_year = ?, enrollment_status = ?, updated_at = datetime('now')
           WHERE id = ?`
        ).run(
          collegeId, departmentId, programmeId, specializationId,
          batchId, sectionId, currentSemesterId, regulationId,
          usnRollNumber, admissionYear, enrollmentStatus, existing.id
        );
        sqliteDb.exec('COMMIT');
      } catch (err) {
        sqliteDb.exec('ROLLBACK');
        throw err;
      }
    }

    return this.getStudentById(existing.id);
  },

  async updateStudentStatus(id, { status, enrollmentStatus }) {
    const existing = await this.getStudentById(id);
    if (!existing) return null;

    const nextAccountStatus = status || existing.account_status;
    const nextEnrollmentStatus = enrollmentStatus || nextAccountStatus;
    const { mode, pgPool, sqliteDb } = getDbConnection();

    if (mode === 'postgres') {
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          `UPDATE users SET status = $1, updated_at = NOW() WHERE id = $2`,
          [nextAccountStatus, existing.user_id]
        );
        await client.query(
          `UPDATE student_profiles SET enrollment_status = $1, updated_at = NOW() WHERE id = $2`,
          [nextEnrollmentStatus, existing.id]
        );
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    } else {
      sqliteDb.exec('BEGIN IMMEDIATE');
      try {
        sqliteDb.prepare(`UPDATE users SET status = ?, updated_at = datetime('now') WHERE id = ?`).run(nextAccountStatus, existing.user_id);
        sqliteDb.prepare(`UPDATE student_profiles SET enrollment_status = ?, updated_at = datetime('now') WHERE id = ?`).run(nextEnrollmentStatus, existing.id);
        sqliteDb.exec('COMMIT');
      } catch (err) {
        sqliteDb.exec('ROLLBACK');
        throw err;
      }
    }

    return this.getStudentById(existing.id);
  },

  async loadImportReferenceData() {
    const [colleges, departments, programmes, specializations, batches, sections, semesters, regulations] = await Promise.all([
      execQuery('SELECT id, name, code FROM colleges', 'SELECT id, name, code FROM colleges'),
      execQuery('SELECT id, college_id, name, code FROM departments', 'SELECT id, college_id, name, code FROM departments'),
      execQuery('SELECT id, college_id, name, code FROM programmes', 'SELECT id, college_id, name, code FROM programmes'),
      execQuery('SELECT id, college_id, programme_id, name, code FROM specializations', 'SELECT id, college_id, programme_id, name, code FROM specializations'),
      execQuery('SELECT id, college_id, programme_id, name FROM academic_batches', 'SELECT id, college_id, programme_id, name FROM academic_batches'),
      execQuery('SELECT id, college_id, batch_id, department_id, name FROM academic_sections', 'SELECT id, college_id, batch_id, department_id, name FROM academic_sections'),
      execQuery('SELECT id, college_id, name, semester_number FROM semesters', 'SELECT id, college_id, name, semester_number FROM semesters'),
      execQuery('SELECT id, college_id, name, code FROM academic_regulations', 'SELECT id, college_id, name, code FROM academic_regulations'),
    ]);
    return { colleges, departments, programmes, specializations, batches, sections, semesters, regulations };
  },
};
