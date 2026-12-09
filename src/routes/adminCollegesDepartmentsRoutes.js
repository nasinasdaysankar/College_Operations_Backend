import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

const VALID_ENTITY_STATUSES = new Set(['ACTIVE', 'INACTIVE']);

function canAccessCollege(auth, collegeId) {
  if (!auth || !collegeId) return false;
  if (auth.user.scope === 'platform') return true;
  return auth.user.collegeId === collegeId;
}

function canAccessDepartment(auth, dept) {
  if (!auth || !dept) return false;
  if (auth.user.scope === 'platform') return true;
  if (auth.user.collegeId !== dept.college_id) return false;
  if (auth.user.scope === 'college') return true;
  return auth.user.departmentId === dept.id;
}

export async function registerAdminCollegesDepartmentsRoutes(fastify) {
  // ===================== COLLEGES =====================
  fastify.get(
    '/api/v1/admin/colleges',
    { preHandler: [requireAuth, requirePermission('colleges.view')] },
    async (request) => {
      const { search = '', status = '', sortBy = 'created_at', sortDir = 'desc', page = '1', limit = '20' } = request.query || {};
      return db.listCollegesPaginated({
        search,
        status,
        sortBy,
        sortDir,
        page: Math.max(1, parseInt(page, 10) || 1),
        limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 20)),
        tenant: request.auth.tenant,
      });
    }
  );

  fastify.post(
    '/api/v1/admin/colleges',
    { preHandler: [requireAuth, requirePermission('colleges.manage')] },
    async (request, reply) => {
      const body = request.body || {};
      if (!body.name || !body.code) {
        return reply.code(400).send({ error: 'College name and code are required' });
      }
      const existing = await db.getCollegeByCode(body.code);
      if (existing) {
        return reply.code(409).send({ error: `College code '${body.code.toUpperCase()}' already exists` });
      }

      const id = crypto.randomUUID();
      const created = await db.createCollege({
        id,
        code: body.code,
        name: body.name,
        collegeType: body.collegeType,
        universityAffiliation: body.universityAffiliation,
        address: body.address,
        city: body.city,
        state: body.state,
        country: body.country,
        postalCode: body.postalCode,
        contactEmail: body.contactEmail,
        contactPhone: body.contactPhone,
        website: body.website,
        logoUrl: body.logoUrl,
        establishmentYear: body.establishmentYear,
        accreditationInfo: body.accreditationInfo,
        status: VALID_ENTITY_STATUSES.has(body.status) ? body.status : 'ACTIVE',
      });

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: created.id,
        action: 'COLLEGE_CREATED',
        entityType: 'college',
        entityId: created.id,
        ipAddress: request.ip,
        details: { code: created.code, name: created.name },
      });

      invalidateDashboardCache();
      return reply.code(201).send(created);
    }
  );

  fastify.get(
    '/api/v1/admin/colleges/:id',
    { preHandler: [requireAuth, requirePermission('colleges.view')] },
    async (request, reply) => {
      if (!canAccessCollege(request.auth, request.params.id)) {
        return reply.code(403).send({ error: 'Forbidden: cross-college access denied' });
      }
      const details = await db.getCollegeDetails(request.params.id);
      if (!details) return reply.code(404).send({ error: 'College not found' });
      return details;
    }
  );

  fastify.put(
    '/api/v1/admin/colleges/:id',
    { preHandler: [requireAuth, requirePermission('colleges.manage')] },
    async (request, reply) => {
      const existing = await db.getCollegeById(request.params.id);
      if (!existing) return reply.code(404).send({ error: 'College not found' });
      const body = request.body || {};

      if (body.code && body.code.trim().toUpperCase() !== existing.code) {
        const dup = await db.getCollegeByCode(body.code);
        if (dup) return reply.code(409).send({ error: 'College code already in use' });
      }

      const updated = await db.updateCollege(existing.id, body);
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: updated.id,
        action: 'COLLEGE_UPDATED',
        entityType: 'college',
        entityId: updated.id,
        ipAddress: request.ip,
        details: { updatedFields: Object.keys(body) },
      });

      invalidateDashboardCache();
      return updated;
    }
  );

  fastify.patch(
    '/api/v1/admin/colleges/:id/status',
    { preHandler: [requireAuth, requirePermission('colleges.manage')] },
    async (request, reply) => {
      const existing = await db.getCollegeById(request.params.id);
      if (!existing) return reply.code(404).send({ error: 'College not found' });
      const { status } = request.body || {};
      if (!VALID_ENTITY_STATUSES.has(status)) {
        return reply.code(400).send({ error: 'Status must be ACTIVE or INACTIVE' });
      }

      const updated = await db.updateCollege(existing.id, { status });
      if (status === 'INACTIVE') {
        // Preserve users/depts/docs, but revoke active sessions for this college
        await db.revokeSessionsForCollege(existing.id);
      }

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: existing.id,
        action: status === 'ACTIVE' ? 'COLLEGE_ACTIVATED' : 'COLLEGE_DEACTIVATED',
        entityType: 'college',
        entityId: existing.id,
        ipAddress: request.ip,
        details: { previousStatus: existing.status, newStatus: status },
      });

      invalidateDashboardCache();
      return updated;
    }
  );

  fastify.get(
    '/api/v1/admin/colleges/:id/departments',
    { preHandler: [requireAuth, requirePermission('departments.view')] },
    async (request, reply) => {
      if (!canAccessCollege(request.auth, request.params.id)) {
        return reply.code(403).send({ error: 'Forbidden: cross-college access denied' });
      }
      return db.listDepartmentsPaginated({
        collegeId: request.params.id,
        page: 1,
        limit: 100,
        tenant: request.auth.tenant,
      });
    }
  );

  // ===================== DEPARTMENTS =====================
  fastify.get(
    '/api/v1/admin/departments',
    { preHandler: [requireAuth, requirePermission('departments.view')] },
    async (request) => {
      const { search = '', collegeId = '', status = '', sortBy = 'created_at', sortDir = 'desc', page = '1', limit = '20' } = request.query || {};
      return db.listDepartmentsPaginated({
        search,
        collegeId,
        status,
        sortBy,
        sortDir,
        page: Math.max(1, parseInt(page, 10) || 1),
        limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 20)),
        tenant: request.auth.tenant,
      });
    }
  );

  fastify.post(
    '/api/v1/admin/departments',
    { preHandler: [requireAuth, requirePermission('departments.manage')] },
    async (request, reply) => {
      const { name, code, collegeId, description = null, hodUserId = null, status = 'ACTIVE' } = request.body || {};
      if (!name || !code) {
        return reply.code(400).send({ error: 'Department name and code are required' });
      }

      const effectiveCollegeId = request.auth.user.scope === 'platform' ? collegeId : request.auth.user.collegeId;
      if (!effectiveCollegeId) {
        return reply.code(400).send({ error: 'collegeId is required' });
      }

      const college = await db.getCollegeById(effectiveCollegeId);
      if (!college) {
        return reply.code(404).send({ error: 'Target college not found' });
      }

      const dup = await db.getDepartmentByCodeInCollege(effectiveCollegeId, code);
      if (dup) {
        return reply.code(409).send({ error: `Department code '${code.toUpperCase()}' already exists in this college` });
      }

      if (hodUserId) {
        const hodUser = await db.getUserById(hodUserId);
        if (!hodUser || hodUser.college_id !== effectiveCollegeId) {
          return reply.code(400).send({ error: 'Selected HOD must belong to the same college' });
        }
      }

      const id = crypto.randomUUID();
      const created = await db.createDepartment({
        id,
        collegeId: effectiveCollegeId,
        code,
        name,
        description,
        hodUserId: hodUserId || null,
        status: VALID_ENTITY_STATUSES.has(status) ? status : 'ACTIVE',
      });

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: effectiveCollegeId,
        departmentId: created.id,
        action: 'DEPARTMENT_CREATED',
        entityType: 'department',
        entityId: created.id,
        ipAddress: request.ip,
        details: { code: created.code, name: created.name },
      });

      invalidateDashboardCache();
      return reply.code(201).send(created);
    }
  );

  fastify.get(
    '/api/v1/admin/departments/:id',
    { preHandler: [requireAuth, requirePermission('departments.view')] },
    async (request, reply) => {
      const dept = await db.getDepartmentById(request.params.id);
      if (!dept) return reply.code(404).send({ error: 'Department not found' });
      if (!canAccessDepartment(request.auth, dept)) {
        return reply.code(403).send({ error: 'Forbidden: cross-tenant department access denied' });
      }
      return dept;
    }
  );

  fastify.put(
    '/api/v1/admin/departments/:id',
    { preHandler: [requireAuth, requirePermission('departments.manage')] },
    async (request, reply) => {
      const dept = await db.getDepartmentById(request.params.id);
      if (!dept) return reply.code(404).send({ error: 'Department not found' });
      if (!canAccessDepartment(request.auth, dept)) {
        return reply.code(403).send({ error: 'Forbidden: cross-tenant department modification denied' });
      }

      const body = request.body || {};
      if (body.collegeId && body.collegeId !== dept.college_id) {
        return reply.code(400).send({ error: 'Departments cannot be moved across colleges' });
      }
      if (body.code && body.code.trim().toUpperCase() !== dept.code) {
        const dup = await db.getDepartmentByCodeInCollege(dept.college_id, body.code);
        if (dup) return reply.code(409).send({ error: 'Department code already exists in this college' });
      }

      const updated = await db.updateDepartment(dept.id, {
        name: body.name,
        code: body.code,
        description: body.description,
        status: body.status,
      });

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: dept.college_id,
        departmentId: dept.id,
        action: 'DEPARTMENT_UPDATED',
        entityType: 'department',
        entityId: dept.id,
        ipAddress: request.ip,
        details: { updatedFields: Object.keys(body) },
      });

      invalidateDashboardCache();
      return updated;
    }
  );

  fastify.patch(
    '/api/v1/admin/departments/:id/status',
    { preHandler: [requireAuth, requirePermission('departments.manage')] },
    async (request, reply) => {
      const dept = await db.getDepartmentById(request.params.id);
      if (!dept) return reply.code(404).send({ error: 'Department not found' });
      if (!canAccessDepartment(request.auth, dept)) {
        return reply.code(403).send({ error: 'Forbidden' });
      }

      const { status } = request.body || {};
      if (!VALID_ENTITY_STATUSES.has(status)) {
        return reply.code(400).send({ error: 'Status must be ACTIVE or INACTIVE' });
      }

      const updated = await db.updateDepartment(dept.id, { status });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: dept.college_id,
        departmentId: dept.id,
        action: status === 'ACTIVE' ? 'DEPARTMENT_ACTIVATED' : 'DEPARTMENT_DEACTIVATED',
        entityType: 'department',
        entityId: dept.id,
        ipAddress: request.ip,
        details: { previousStatus: dept.status, newStatus: status },
      });

      invalidateDashboardCache();
      return updated;
    }
  );

  // HOD Assignment Workflow
  fastify.post(
    '/api/v1/admin/departments/:id/assign-hod',
    { preHandler: [requireAuth, requirePermission('departments.manage')] },
    async (request, reply) => {
      const dept = await db.getDepartmentById(request.params.id);
      if (!dept) return reply.code(404).send({ error: 'Department not found' });
      if (!canAccessDepartment(request.auth, dept)) {
        return reply.code(403).send({ error: 'Forbidden' });
      }

      const { hodUserId } = request.body || {};
      if (!hodUserId) {
        return reply.code(400).send({ error: 'hodUserId is required' });
      }

      const candidate = await db.getUserById(hodUserId);
      if (!candidate || candidate.status !== 'ACTIVE') {
        return reply.code(400).send({ error: 'Eligible active user not found' });
      }
      if (candidate.college_id !== dept.college_id) {
        return reply.code(400).send({ error: 'HOD candidate must belong to the same college' });
      }
      if (candidate.department_id && candidate.department_id !== dept.id) {
        return reply.code(400).send({ error: 'User belongs to an unrelated department' });
      }

      const previousHodId = dept.hod_user_id;
      const updated = await db.updateDepartment(dept.id, { hodUserId: candidate.id });

      // Ensure candidate's department_id is linked to this department (without elevating role silently)
      if (!candidate.department_id) {
        await db.updateUser(candidate.id, { departmentId: dept.id });
      }

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: dept.college_id,
        departmentId: dept.id,
        action: previousHodId ? 'HOD_REASSIGNED' : 'HOD_ASSIGNED',
        entityType: 'department',
        entityId: dept.id,
        ipAddress: request.ip,
        details: { previousHodId, newHodId: candidate.id, newHodEmail: candidate.email },
      });

      invalidateDashboardCache();
      return updated;
    }
  );
}
