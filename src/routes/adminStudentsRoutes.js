import crypto from 'node:crypto';
import * as XLSX from 'xlsx';
import { hashPassword } from '../auth/password.js';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { validatePasswordAgainstPolicy } from '../db/securityRepo.js';
import { studentsRepo } from '../db/studentsRepo.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

const VALID_ENROLLMENT_STATUSES = new Set(['ACTIVE', 'INACTIVE', 'SUSPENDED', 'GRADUATED', 'DROPPED']);

function getTenantContext(auth) {
  return {
    scope: auth.user.scope,
    collegeId: auth.user.collegeId || null,
    departmentId: auth.user.departmentId || null,
  };
}

function resolveCollegeId(auth, bodyCollegeId) {
  if (auth.user.scope === 'platform') return bodyCollegeId || null;
  return auth.user.collegeId || null;
}

function canAccessStudent(auth, student) {
  if (!auth || !student) return false;
  if (auth.user.scope === 'platform') return true;
  if (!student.college_id || student.college_id !== auth.user.collegeId) return false;
  if (auth.user.scope === 'college') return true;
  return student.department_id === auth.user.departmentId;
}

function sanitizeStudent(s) {
  if (!s) return null;
  return {
    id: s.id,
    userId: s.user_id,
    fullName: s.full_name,
    email: s.email,
    phone: s.phone || null,
    usnRollNumber: s.usn_roll_number,
    admissionYear: s.admission_year || null,
    enrollmentStatus: s.enrollment_status,
    accountStatus: s.account_status,
    lastLoginAt: s.last_login_at || null,
    collegeId: s.college_id,
    collegeName: s.college_name || null,
    collegeCode: s.college_code || null,
    departmentId: s.department_id || null,
    departmentName: s.department_name || null,
    departmentCode: s.department_code || null,
    programmeId: s.programme_id || null,
    programmeName: s.programme_name || null,
    programmeCode: s.programme_code || null,
    specializationId: s.specialization_id || null,
    specializationName: s.specialization_name || null,
    batchId: s.batch_id || null,
    batchName: s.batch_name || null,
    sectionId: s.section_id || null,
    sectionName: s.section_name || null,
    currentSemesterId: s.current_semester_id || null,
    semesterName: s.semester_name || null,
    semesterNumber: s.semester_number || null,
    regulationId: s.regulation_id || null,
    regulationName: s.regulation_name || null,
    regulationCode: s.regulation_code || null,
    createdAt: s.created_at,
    updatedAt: s.updated_at,
  };
}

function normalizeHeaderKey(k) {
  return String(k || '').trim().toLowerCase().replace(/[^a-z0-9]/g, '');
}

function extractImportRowFields(rawRow) {
  const map = {};
  for (const [k, v] of Object.entries(rawRow || {})) {
    map[normalizeHeaderKey(k)] = v !== undefined && v !== null ? String(v).trim() : '';
  }
  return {
    fullName: map.studentname || map.fullname || map.name || '',
    email: map.email || map.emailaddress || '',
    phone: map.phone || map.phonenumber || map.mobile || '',
    usnRollNumber: map.usnrollnumber || map.usn || map.rollnumber || map.rollno || '',
    college: map.college || map.collegecode || map.collegename || '',
    department: map.department || map.departmentcode || map.departmentname || map.dept || '',
    programme: map.programme || map.program || map.course || map.programmecode || '',
    specialization: map.specialization || map.specializationcode || '',
    batch: map.batch || map.batchname || '',
    section: map.section || map.sectionname || '',
    semester: map.semester || map.semestername || '',
    admissionYear: map.admissionyear || map.year || '',
    regulation: map.regulation || map.regulationcode || '',
  };
}

function matchByCodeOrName(list, value, extraPredicate = () => true) {
  if (!value) return null;
  const target = String(value).trim().toLowerCase();
  return list.find(
    (item) =>
      extraPredicate(item) &&
      (String(item.id).toLowerCase() === target ||
        (item.code && String(item.code).trim().toLowerCase() === target) ||
        (item.name && String(item.name).trim().toLowerCase() === target))
  ) || null;
}

export function registerAdminStudentsRoutes(fastify) {
  // GET /api/v1/student/profile — authenticated student's own academic profile
  fastify.get('/api/v1/student/profile', { preHandler: [requireAuth] }, async (request, reply) => {
    const profile = await studentsRepo.getStudentByUserId(request.auth.user.id);
    if (!profile) {
      return reply.code(404).send({ error: 'Student academic profile not found' });
    }
    return { student: sanitizeStudent(profile) };
  });

  // GET /api/v1/admin/students
  fastify.get('/api/v1/admin/students', { preHandler: [requireAuth, requirePermission('students.view')] }, async (request) => {
    const q = request.query || {};
    const result = await studentsRepo.listStudents({
      search: q.search,
      collegeId: q.collegeId,
      departmentId: q.departmentId,
      programmeId: q.programmeId,
      batchId: q.batchId,
      sectionId: q.sectionId,
      semesterId: q.semesterId,
      enrollmentStatus: q.enrollmentStatus,
      page: q.page,
      limit: q.limit,
      tenant: getTenantContext(request.auth),
    });
    return {
      items: result.items.map(sanitizeStudent),
      total: result.total,
      page: result.page,
      limit: result.limit,
      totalPages: result.totalPages,
    };
  });

  // GET /api/v1/admin/students/import-template
  fastify.get('/api/v1/admin/students/import-template', { preHandler: [requireAuth, requirePermission('students.import')] }, async (_request, reply) => {
    const headers = [
      'Student Name',
      'Email',
      'Phone',
      'USN/Roll Number',
      'College',
      'Department',
      'Programme',
      'Specialization',
      'Batch',
      'Section',
      'Semester',
      'Admission Year',
      'Regulation',
    ].join(',');
    return reply
      .header('Content-Type', 'text/csv; charset=utf-8')
      .header('Content-Disposition', 'attachment; filename="student_import_template.csv"')
      .send(`${headers}\n`);
  });

  // GET /api/v1/admin/students/:id
  fastify.get('/api/v1/admin/students/:id', { preHandler: [requireAuth, requirePermission('students.view')] }, async (request, reply) => {
    const student = await studentsRepo.getStudentById(request.params.id);
    if (!student) return reply.code(404).send({ error: 'Student not found' });
    if (!canAccessStudent(request.auth, student)) {
      return reply.code(403).send({ error: 'Forbidden: cross-tenant access denied' });
    }
    return { student: sanitizeStudent(student) };
  });

  // POST /api/v1/admin/students
  fastify.post('/api/v1/admin/students', { preHandler: [requireAuth, requirePermission('students.manage')] }, async (request, reply) => {
    const body = request.body || {};
    const collegeId = resolveCollegeId(request.auth, body.collegeId);
    const fullName = String(body.fullName || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const usnRollNumber = String(body.usnRollNumber || '').trim();

    if (!fullName || !email || !usnRollNumber || !collegeId) {
      return reply.code(400).send({ error: 'fullName, email, usnRollNumber, and collegeId are required' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply.code(400).send({ error: 'Invalid email address format' });
    }
    if (request.auth.user.scope === 'department' && body.departmentId && body.departmentId !== request.auth.user.departmentId) {
      return reply.code(403).send({ error: 'Forbidden: cannot assign student to another department' });
    }

    const enrollmentStatus = body.enrollmentStatus || 'ACTIVE';
    if (!VALID_ENROLLMENT_STATUSES.has(enrollmentStatus)) {
      return reply.code(400).send({ error: 'Invalid enrollmentStatus' });
    }

    const refCheck = await studentsRepo.validateAcademicRefs({
      collegeId,
      departmentId: body.departmentId || null,
      programmeId: body.programmeId || null,
      specializationId: body.specializationId || null,
      batchId: body.batchId || null,
      sectionId: body.sectionId || null,
      currentSemesterId: body.currentSemesterId || null,
      regulationId: body.regulationId || null,
    });
    if (!refCheck.valid) {
      return reply.code(400).send({ error: refCheck.error });
    }

    const dup = await studentsRepo.findDuplicateStudent({ email, usnRollNumber, collegeId });
    if (dup) {
      return reply.code(409).send({ error: dup.message });
    }

    const rawPassword = body.password || `${crypto.randomBytes(12).toString('base64url')}A1!`;
    if (body.password) {
      const policyCheck = await validatePasswordAgainstPolicy(rawPassword);
      if (!policyCheck.valid) {
        return reply.code(400).send({ error: policyCheck.errors[0] });
      }
    }
    const passwordHash = await hashPassword(rawPassword);

    const created = await studentsRepo.createStudentWithProfile({
      fullName,
      email,
      phone: body.phone || null,
      passwordHash,
      collegeId,
      departmentId: body.departmentId || null,
      programmeId: body.programmeId || null,
      specializationId: body.specializationId || null,
      batchId: body.batchId || null,
      sectionId: body.sectionId || null,
      currentSemesterId: body.currentSemesterId || null,
      regulationId: body.regulationId || null,
      usnRollNumber,
      admissionYear: body.admissionYear || null,
      enrollmentStatus,
      status: enrollmentStatus === 'ACTIVE' ? 'ACTIVE' : 'DEACTIVATED',
    });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId,
      departmentId: created.department_id || null,
      action: 'STUDENT_CREATED',
      entityType: 'student_profile',
      entityId: created.id,
      ipAddress: request.ip,
      details: { email: created.email, usnRollNumber: created.usn_roll_number, collegeId },
    });
    invalidateDashboardCache();

    return reply.code(201).send({ student: sanitizeStudent(created) });
  });

  // PUT /api/v1/admin/students/:id
  fastify.put('/api/v1/admin/students/:id', { preHandler: [requireAuth, requirePermission('students.manage')] }, async (request, reply) => {
    const existing = await studentsRepo.getStudentById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Student not found' });
    if (!canAccessStudent(request.auth, existing)) {
      return reply.code(403).send({ error: 'Forbidden: cross-tenant access denied' });
    }

    const body = request.body || {};
    const collegeId = request.auth.user.scope === 'platform'
      ? (body.collegeId || existing.college_id)
      : existing.college_id;

    if (request.auth.user.scope !== 'platform' && body.collegeId && body.collegeId !== existing.college_id) {
      return reply.code(403).send({ error: 'Forbidden: cannot transfer student to another college' });
    }

    const nextEmail = body.email !== undefined ? String(body.email).trim().toLowerCase() : existing.email;
    const nextUsn = body.usnRollNumber !== undefined ? String(body.usnRollNumber).trim() : existing.usn_roll_number;
    if (!nextEmail || !nextUsn) {
      return reply.code(400).send({ error: 'email and usnRollNumber cannot be empty' });
    }

    const refCheck = await studentsRepo.validateAcademicRefs({
      collegeId,
      departmentId: body.departmentId !== undefined ? body.departmentId : existing.department_id,
      programmeId: body.programmeId !== undefined ? body.programmeId : existing.programme_id,
      specializationId: body.specializationId !== undefined ? body.specializationId : existing.specialization_id,
      batchId: body.batchId !== undefined ? body.batchId : existing.batch_id,
      sectionId: body.sectionId !== undefined ? body.sectionId : existing.section_id,
      currentSemesterId: body.currentSemesterId !== undefined ? body.currentSemesterId : existing.current_semester_id,
      regulationId: body.regulationId !== undefined ? body.regulationId : existing.regulation_id,
    });
    if (!refCheck.valid) {
      return reply.code(400).send({ error: refCheck.error });
    }

    const dup = await studentsRepo.findDuplicateStudent({
      email: nextEmail,
      usnRollNumber: nextUsn,
      collegeId,
      excludeProfileId: existing.id,
    });
    if (dup) {
      return reply.code(409).send({ error: dup.message });
    }

    const updated = await studentsRepo.updateStudentWithProfile(existing.id, {
      ...body,
      collegeId,
      email: nextEmail,
      usnRollNumber: nextUsn,
    });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId,
      departmentId: updated.department_id || null,
      action: 'STUDENT_UPDATED',
      entityType: 'student_profile',
      entityId: updated.id,
      ipAddress: request.ip,
      details: { email: updated.email, usnRollNumber: updated.usn_roll_number },
    });

    return { student: sanitizeStudent(updated) };
  });

  // PATCH /api/v1/admin/students/:id/status
  fastify.patch('/api/v1/admin/students/:id/status', { preHandler: [requireAuth, requirePermission('students.manage')] }, async (request, reply) => {
    const existing = await studentsRepo.getStudentById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Student not found' });
    if (!canAccessStudent(request.auth, existing)) {
      return reply.code(403).send({ error: 'Forbidden: cross-tenant access denied' });
    }

    const status = String(request.body?.status || '').toUpperCase();
    if (!VALID_ENROLLMENT_STATUSES.has(status)) {
      return reply.code(400).send({ error: 'Valid status is required (ACTIVE, INACTIVE, SUSPENDED, GRADUATED, DROPPED)' });
    }

    const accountStatus = status === 'ACTIVE' ? 'ACTIVE' : (status === 'SUSPENDED' ? 'SUSPENDED' : 'DEACTIVATED');
    const updated = await studentsRepo.updateStudentStatus(existing.id, {
      status: accountStatus,
      enrollmentStatus: status,
    });

    if (accountStatus !== 'ACTIVE') {
      await db.revokeAllUserSessions(existing.user_id);
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: existing.college_id,
      departmentId: existing.department_id || null,
      action: 'STUDENT_STATUS_CHANGED',
      entityType: 'student_profile',
      entityId: existing.id,
      ipAddress: request.ip,
      details: { previousStatus: existing.enrollment_status, newStatus: status },
    });

    return { student: sanitizeStudent(updated) };
  });

  // POST /api/v1/admin/students/import
  fastify.post('/api/v1/admin/students/import', { preHandler: [requireAuth, requirePermission('students.import')] }, async (request, reply) => {
    let rawRows = [];
    let dryRun = String(request.query?.dryRun || '').toLowerCase() === 'true';

    const contentType = String(request.headers['content-type'] || '').toLowerCase();
    if (contentType.includes('multipart/form-data')) {
      const part = await request.file();
      if (!part) {
        return reply.code(400).send({ error: 'Please upload a CSV or XLSX file' });
      }
      if (part.fields?.dryRun?.value === 'true') dryRun = true;
      const filename = String(part.filename || '').toLowerCase();
      if (!/\.(csv|xlsx|xls)$/.test(filename)) {
        return reply.code(400).send({ error: 'Unsupported file type. Upload a .csv or .xlsx file' });
      }
      const buffer = await part.toBuffer();
      if (!buffer || buffer.length === 0) {
        return reply.code(400).send({ error: 'Uploaded file is empty' });
      }
      try {
        const workbook = XLSX.read(buffer, { type: 'buffer' });
        const sheetName = workbook.SheetNames[0];
        if (!sheetName) {
          return reply.code(400).send({ error: 'Uploaded workbook contains no sheets' });
        }
        rawRows = XLSX.utils.sheet_to_json(workbook.Sheets[sheetName], { defval: '' });
      } catch {
        return reply.code(400).send({ error: 'Unable to parse CSV/XLSX file. Verify file formatting.' });
      }
    } else if (Array.isArray(request.body?.rows)) {
      rawRows = request.body.rows;
      if (request.body.dryRun === true) dryRun = true;
    } else {
      return reply.code(400).send({ error: 'Provide a multipart CSV/XLSX file or JSON { rows }' });
    }

    if (!rawRows.length) {
      return reply.code(400).send({ error: 'Import file contains no data rows' });
    }
    if (rawRows.length > 5000) {
      return reply.code(400).send({ error: 'Maximum 5000 rows per import batch' });
    }

    const firstKeys = Object.keys(rawRows[0] || {}).map(normalizeHeaderKey);
    const hasNameCol = firstKeys.some((k) => ['studentname', 'fullname', 'name'].includes(k));
    const hasEmailCol = firstKeys.some((k) => ['email', 'emailaddress'].includes(k));
    const hasUsnCol = firstKeys.some((k) => ['usnrollnumber', 'usn', 'rollnumber', 'rollno'].includes(k));
    if (!hasNameCol || !hasEmailCol || !hasUsnCol) {
      return reply.code(400).send({
        error: 'Missing required columns. Expected at least: Student Name, Email, USN/Roll Number',
      });
    }

    const refs = await studentsRepo.loadImportReferenceData();
    const seenEmails = new Set();
    const seenUsns = new Set();
    const previewRows = [];
    const errors = [];
    let successCount = 0;

    for (let i = 0; i < rawRows.length; i += 1) {
      const rowNumber = i + 2; // 1-based + header row
      const f = extractImportRowFields(rawRows[i]);
      const rowErrors = [];

      if (!f.fullName) rowErrors.push('Student Name is required');
      if (!f.email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.email)) rowErrors.push('Valid Email is required');
      if (!f.usnRollNumber) rowErrors.push('USN/Roll Number is required');

      let collegeObj = null;
      if (request.auth.user.scope !== 'platform') {
        collegeObj = refs.colleges.find((c) => c.id === request.auth.user.collegeId) || null;
        if (f.college) {
          const requestedCollege = matchByCodeOrName(refs.colleges, f.college);
          if (!requestedCollege || requestedCollege.id !== request.auth.user.collegeId) {
            rowErrors.push(`College '${f.college}' is outside your authorized college scope`);
          }
        }
      } else {
        if (!f.college) {
          rowErrors.push('College is required');
        } else {
          collegeObj = matchByCodeOrName(refs.colleges, f.college);
          if (!collegeObj) rowErrors.push(`College '${f.college}' not found`);
        }
      }

      const cid = collegeObj?.id || null;
      const deptObj = f.department ? matchByCodeOrName(refs.departments, f.department, (d) => d.college_id === cid) : null;
      if (f.department && !deptObj) rowErrors.push(`Department '${f.department}' not found in college`);

      const progObj = f.programme ? matchByCodeOrName(refs.programmes, f.programme, (p) => p.college_id === cid) : null;
      if (f.programme && !progObj) rowErrors.push(`Programme '${f.programme}' not found in college`);

      const specObj = f.specialization
        ? matchByCodeOrName(refs.specializations, f.specialization, (s) => s.college_id === cid && (!progObj || s.programme_id === progObj.id))
        : null;
      if (f.specialization && !specObj) rowErrors.push(`Specialization '${f.specialization}' not found for programme`);

      const batchObj = f.batch
        ? matchByCodeOrName(refs.batches, f.batch, (b) => b.college_id === cid && (!progObj || b.programme_id === progObj.id))
        : null;
      if (f.batch && !batchObj) rowErrors.push(`Batch '${f.batch}' not found for programme`);

      const secObj = f.section
        ? matchByCodeOrName(refs.sections, f.section, (s) => s.college_id === cid && (!batchObj || s.batch_id === batchObj.id))
        : null;
      if (f.section && !secObj) rowErrors.push(`Section '${f.section}' not found for batch`);

      const semObj = f.semester
        ? matchByCodeOrName(refs.semesters, f.semester, (s) => s.college_id === cid)
        : null;
      if (f.semester && !semObj) rowErrors.push(`Semester '${f.semester}' not found in college`);

      const regObj = f.regulation
        ? matchByCodeOrName(refs.regulations, f.regulation, (r) => r.college_id === cid)
        : null;
      if (f.regulation && !regObj) rowErrors.push(`Regulation '${f.regulation}' not found in college`);

      const emailKey = f.email.toLowerCase();
      if (emailKey && seenEmails.has(emailKey)) {
        rowErrors.push(`Duplicate email '${f.email}' in import file`);
      }
      const usnKey = cid && f.usnRollNumber ? `${cid}:${f.usnRollNumber.toLowerCase()}` : null;
      if (usnKey && seenUsns.has(usnKey)) {
        rowErrors.push(`Duplicate USN/Roll Number '${f.usnRollNumber}' in import file`);
      }

      if (rowErrors.length === 0) {
        const dbDup = await studentsRepo.findDuplicateStudent({
          email: f.email,
          usnRollNumber: f.usnRollNumber,
          collegeId: cid,
        });
        if (dbDup) rowErrors.push(dbDup.message);
      }

      if (emailKey) seenEmails.add(emailKey);
      if (usnKey) seenUsns.add(usnKey);

      if (rowErrors.length > 0) {
        errors.push({
          rowNumber,
          fullName: f.fullName,
          email: f.email,
          usnRollNumber: f.usnRollNumber,
          error: rowErrors.join('; '),
        });
        previewRows.push({ rowNumber, ...f, valid: false, error: rowErrors.join('; ') });
        continue;
      }

      if (dryRun) {
        successCount += 1;
        previewRows.push({ rowNumber, ...f, valid: true, error: null });
        continue;
      }

      try {
        const tempPassword = `${crypto.randomBytes(12).toString('base64url')}A1!`;
        const passwordHash = await hashPassword(tempPassword);
        await studentsRepo.createStudentWithProfile({
          fullName: f.fullName,
          email: f.email,
          phone: f.phone || null,
          passwordHash,
          collegeId: cid,
          departmentId: deptObj?.id || null,
          programmeId: progObj?.id || null,
          specializationId: specObj?.id || null,
          batchId: batchObj?.id || null,
          sectionId: secObj?.id || null,
          currentSemesterId: semObj?.id || null,
          regulationId: regObj?.id || null,
          usnRollNumber: f.usnRollNumber,
          admissionYear: f.admissionYear ? Number(f.admissionYear) : null,
          enrollmentStatus: 'ACTIVE',
          status: 'ACTIVE',
        });
        successCount += 1;
        previewRows.push({ rowNumber, ...f, valid: true, error: null });
      } catch (err) {
        const msg = err?.message || 'Failed to insert student record';
        errors.push({ rowNumber, fullName: f.fullName, email: f.email, usnRollNumber: f.usnRollNumber, error: msg });
        previewRows.push({ rowNumber, ...f, valid: false, error: msg });
      }
    }

    if (!dryRun) {
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: request.auth.user.collegeId || null,
        action: successCount > 0 ? 'STUDENT_BULK_IMPORT_COMPLETED' : 'STUDENT_IMPORT_FAILED',
        entityType: 'student_profile',
        entityId: request.auth.user.collegeId || 'bulk-import',
        ipAddress: request.ip,
        details: {
          totalRows: rawRows.length,
          successCount,
          failedCount: errors.length,
        },
      });
      if (successCount > 0) invalidateDashboardCache();
    }

    return {
      dryRun,
      totalRows: rawRows.length,
      successCount,
      failedCount: errors.length,
      errors,
      preview: previewRows.slice(0, 100),
    };
  });
}
