import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { academicRepo } from '../db/academicRepo.js';
import { db } from '../db/index.js';

function resolveCollegeId(auth, requestedCollegeId) {
  if (auth.user.scope === 'platform') return requestedCollegeId || null;
  return auth.user.collegeId;
}

function assertCollegeAccess(auth, collegeId) {
  if (auth.user.scope === 'platform') return true;
  return Boolean(collegeId && auth.user.collegeId === collegeId);
}

function isValidDateRange(start, end) {
  return Boolean(start && end && String(start) <= String(end));
}

export async function registerAdminAcademicRoutes(fastify) {
  const viewGuard = [requireAuth, requirePermission('academic.view')];
  const manageGuard = [requireAuth, requirePermission('academic.manage')];

  // --- Academic Years ---
  fastify.get('/api/v1/admin/academic/years', { preHandler: viewGuard }, async (request) => {
    const collegeId = request.query?.collegeId || '';
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) {
      return [];
    }
    return academicRepo.listYears({ collegeId, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/years', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, name, startDate, endDate, isCurrent = false, description = null, status = 'ACTIVE' } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !name || !isValidDateRange(startDate, endDate)) {
      return reply.code(400).send({ error: 'collegeId, name, and valid startDate <= endDate are required' });
    }
    const college = await db.getCollegeById(collegeId);
    if (!college) return reply.code(404).send({ error: 'College not found' });

    const conflict = await academicRepo.findYearByNameOrOverlap({ collegeId, name, startDate, endDate });
    if (conflict) {
      return reply.code(409).send({
        error: conflict.conflict === 'duplicate_name'
          ? `Academic year '${name}' already exists in this college`
          : `Date range overlaps with existing academic year '${conflict.existing.name}'`,
      });
    }

    const id = crypto.randomUUID();
    const created = await academicRepo.createYear({ id, collegeId, name, startDate, endDate, isCurrent, description, status });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId,
      action: 'ACADEMIC_YEAR_CREATED',
      entityType: 'academic_year',
      entityId: id,
      ipAddress: request.ip,
      details: { name, isCurrent },
    });
    return reply.code(201).send(created);
  });

  fastify.put('/api/v1/admin/academic/years/:id', { preHandler: manageGuard }, async (request, reply) => {
    const cur = await academicRepo.getYearById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Academic year not found' });
    if (!assertCollegeAccess(request.auth, cur.college_id)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college academic modification denied' });
    }

    const body = request.body || {};
    const nextStart = body.startDate ?? cur.start_date;
    const nextEnd = body.endDate ?? cur.end_date;
    const nextName = body.name ?? cur.name;
    if (!isValidDateRange(nextStart, nextEnd)) {
      return reply.code(400).send({ error: 'Invalid date range: startDate must be <= endDate' });
    }
    const conflict = await academicRepo.findYearByNameOrOverlap({
      collegeId: cur.college_id,
      name: nextName,
      startDate: nextStart,
      endDate: nextEnd,
      excludeId: cur.id,
    });
    if (conflict) {
      return reply.code(409).send({ error: `Conflicts with academic year '${conflict.existing.name}'` });
    }

    const updated = await academicRepo.updateYear(cur.id, body);
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: 'ACADEMIC_YEAR_UPDATED',
      entityType: 'academic_year',
      entityId: cur.id,
      ipAddress: request.ip,
      details: { updatedFields: Object.keys(body) },
    });
    return updated;
  });

  fastify.patch('/api/v1/admin/academic/years/:id/status', { preHandler: manageGuard }, async (request, reply) => {
    const cur = await academicRepo.getYearById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Academic year not found' });
    if (!assertCollegeAccess(request.auth, cur.college_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const { status, isCurrent } = request.body || {};
    const updated = await academicRepo.updateYear(cur.id, { status, isCurrent });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: 'ACADEMIC_YEAR_UPDATED',
      entityType: 'academic_year',
      entityId: cur.id,
      ipAddress: request.ip,
      details: { status, isCurrent },
    });
    return updated;
  });

  // --- Semesters ---
  fastify.get('/api/v1/admin/academic/semesters', { preHandler: viewGuard }, async (request) => {
    const { collegeId = '', academicYearId = '' } = request.query || {};
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) return [];
    return academicRepo.listSemesters({ collegeId, academicYearId, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/semesters', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, academicYearId, name, semesterNumber, startDate, endDate, status = 'ACTIVE' } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !academicYearId || !name || !semesterNumber || !isValidDateRange(startDate, endDate)) {
      return reply.code(400).send({ error: 'collegeId, academicYearId, name, semesterNumber, and valid dates are required' });
    }
    const year = await academicRepo.getYearById(academicYearId);
    if (!year || year.college_id !== collegeId) {
      return reply.code(400).send({ error: 'Academic year does not belong to the selected college' });
    }

    try {
      const id = crypto.randomUUID();
      const created = await academicRepo.createSemester({ id, collegeId, academicYearId, name, semesterNumber, startDate, endDate, status });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'SEMESTER_CREATED',
        entityType: 'semester',
        entityId: id,
        ipAddress: request.ip,
        details: { name, semesterNumber, academicYearId },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: `Semester ${semesterNumber} already exists in this academic year` });
    }
  });

  fastify.put('/api/v1/admin/academic/semesters/:id', { preHandler: manageGuard }, async (request, reply) => {
    const cur = await academicRepo.getSemesterById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Semester not found' });
    if (!assertCollegeAccess(request.auth, cur.college_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const updated = await academicRepo.updateSemester(cur.id, request.body || {});
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: 'SEMESTER_UPDATED',
      entityType: 'semester',
      entityId: cur.id,
      ipAddress: request.ip,
    });
    return updated;
  });

  // --- Programmes ---
  fastify.get('/api/v1/admin/academic/programmes', { preHandler: viewGuard }, async (request) => {
    const collegeId = request.query?.collegeId || '';
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) return [];
    return academicRepo.listProgrammes({ collegeId, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/programmes', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, name, code, programmeType = 'UG', durationYears = 4, totalSemesters = 8, description = null, status = 'ACTIVE' } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !name || !code) {
      return reply.code(400).send({ error: 'collegeId, name, and code are required' });
    }
    try {
      const id = crypto.randomUUID();
      const created = await academicRepo.createProgramme({ id, collegeId, name, code, programmeType, durationYears, totalSemesters, description, status });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'PROGRAMME_CREATED',
        entityType: 'programme',
        entityId: id,
        ipAddress: request.ip,
        details: { code: created.code, name: created.name },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: `Programme code '${code.toUpperCase()}' already exists in this college` });
    }
  });

  fastify.put('/api/v1/admin/academic/programmes/:id', { preHandler: manageGuard }, async (request, reply) => {
    const cur = await academicRepo.getProgrammeById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Programme not found' });
    if (!assertCollegeAccess(request.auth, cur.college_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const updated = await academicRepo.updateProgramme(cur.id, request.body || {});
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: 'PROGRAMME_UPDATED',
      entityType: 'programme',
      entityId: cur.id,
      ipAddress: request.ip,
    });
    return updated;
  });

  // --- Specializations ---
  fastify.get('/api/v1/admin/academic/specializations', { preHandler: viewGuard }, async (request) => {
    const { collegeId = '', programmeId = '' } = request.query || {};
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) return [];
    return academicRepo.listSpecializations({ collegeId, programmeId, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/specializations', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, programmeId, name, code, description = null, status = 'ACTIVE' } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !programmeId || !name || !code) {
      return reply.code(400).send({ error: 'collegeId, programmeId, name, and code are required' });
    }
    const prog = await academicRepo.getProgrammeById(programmeId);
    if (!prog || prog.college_id !== collegeId) {
      return reply.code(400).send({ error: 'Programme does not belong to the selected college' });
    }
    try {
      const id = crypto.randomUUID();
      const created = await academicRepo.createSpecialization({ id, collegeId, programmeId, name, code, description, status });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'SPECIALIZATION_CREATED',
        entityType: 'specialization',
        entityId: id,
        ipAddress: request.ip,
        details: { programmeId, code: created.code },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: 'Specialization code already exists for this programme' });
    }
  });

  // --- Regulations ---
  fastify.get('/api/v1/admin/academic/regulations', { preHandler: viewGuard }, async (request) => {
    const collegeId = request.query?.collegeId || '';
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) return [];
    return academicRepo.listRegulations({ collegeId, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/regulations', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, name, code, effectiveAcademicYearId = null, description = null, status = 'ACTIVE' } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !name || !code) {
      return reply.code(400).send({ error: 'collegeId, name, and code are required' });
    }
    try {
      const id = crypto.randomUUID();
      const created = await academicRepo.createRegulation({ id, collegeId, name, code, effectiveAcademicYearId, description, status });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'REGULATION_CREATED',
        entityType: 'regulation',
        entityId: id,
        ipAddress: request.ip,
        details: { code: created.code },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: `Regulation code '${code.toUpperCase()}' already exists in this college` });
    }
  });

  // --- Subjects & Curriculum Mapping ---
  fastify.get('/api/v1/admin/academic/subjects', { preHandler: viewGuard }, async (request) => {
    const { collegeId = '', search = '' } = request.query || {};
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) return [];
    return academicRepo.listSubjects({ collegeId, search, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/subjects', { preHandler: manageGuard }, async (request, reply) => {
    const body = request.body || {};
    const collegeId = resolveCollegeId(request.auth, body.collegeId);
    if (!collegeId || !body.code || !body.name) {
      return reply.code(400).send({ error: 'collegeId, code, and name are required' });
    }
    try {
      const id = crypto.randomUUID();
      const created = await academicRepo.createSubject({ id, ...body, collegeId });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'SUBJECT_CREATED',
        entityType: 'subject',
        entityId: id,
        ipAddress: request.ip,
        details: { code: created.code, name: created.name },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: `Subject code '${body.code.toUpperCase()}' already exists in this college` });
    }
  });

  fastify.put('/api/v1/admin/academic/subjects/:id', { preHandler: manageGuard }, async (request, reply) => {
    const cur = await academicRepo.getSubjectById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Subject not found' });
    if (!assertCollegeAccess(request.auth, cur.college_id)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const updated = await academicRepo.updateSubject(cur.id, request.body || {});
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: 'SUBJECT_UPDATED',
      entityType: 'subject',
      entityId: cur.id,
      ipAddress: request.ip,
    });
    return updated;
  });

  fastify.post('/api/v1/admin/academic/curriculum-map', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, subjectId, programmeId, specializationId = null, regulationId, semesterNumber } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !subjectId || !programmeId || !regulationId || !semesterNumber) {
      return reply.code(400).send({ error: 'collegeId, subjectId, programmeId, regulationId, and semesterNumber are required' });
    }
    const [subj, prog] = await Promise.all([
      academicRepo.getSubjectById(subjectId),
      academicRepo.getProgrammeById(programmeId),
    ]);
    if (!subj || subj.college_id !== collegeId || !prog || prog.college_id !== collegeId) {
      return reply.code(400).send({ error: 'Subject and programme must belong to the selected college' });
    }
    const mapped = await academicRepo.mapSubjectToCurriculum({
      id: crypto.randomUUID(),
      collegeId,
      subjectId,
      programmeId,
      specializationId,
      regulationId,
      semesterNumber,
    });
    return reply.code(201).send(mapped);
  });

  // --- Academic Calendar ---
  fastify.get('/api/v1/admin/academic/calendar', { preHandler: viewGuard }, async (request) => {
    const { collegeId = '', academicYearId = '' } = request.query || {};
    if (collegeId && !assertCollegeAccess(request.auth, collegeId)) return [];
    return academicRepo.listCalendarEvents({ collegeId, academicYearId, tenant: request.auth.tenant });
  });

  fastify.post('/api/v1/admin/academic/calendar', { preHandler: manageGuard }, async (request, reply) => {
    const { collegeId: reqCol, academicYearId, semesterId = null, title, eventType = 'EVENT', startDate, endDate, description = null } = request.body || {};
    const collegeId = resolveCollegeId(request.auth, reqCol);
    if (!collegeId || !academicYearId || !title || !isValidDateRange(startDate, endDate)) {
      return reply.code(400).send({ error: 'collegeId, academicYearId, title, and valid dates are required' });
    }
    const year = await academicRepo.getYearById(academicYearId);
    if (!year || year.college_id !== collegeId) {
      return reply.code(400).send({ error: 'Academic year does not belong to the selected college' });
    }
    const id = crypto.randomUUID();
    const created = await academicRepo.createCalendarEvent({ id, collegeId, academicYearId, semesterId, title, eventType, startDate, endDate, description });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId,
      action: 'ACADEMIC_CALENDAR_EVENT_CREATED',
      entityType: 'academic_calendar',
      entityId: id,
      ipAddress: request.ip,
      details: { title, eventType, startDate, endDate },
    });
    return reply.code(201).send(created);
  });
}
