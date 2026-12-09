import crypto from 'node:crypto';
import { generateOpaqueToken, hashOpaqueToken } from '../auth/jwt.js';
import { hashPassword } from '../auth/password.js';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { validatePasswordAgainstPolicy } from '../db/securityRepo.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

const VALID_STATUSES = new Set(['ACTIVE', 'SUSPENDED', 'DEACTIVATED']);
const ASSIGNABLE_NON_SUPER_ROLES = new Set(['COLLEGE_ADMIN', 'PRINCIPAL', 'HOD', 'FACULTY', 'STAFF', 'STUDENT']);

function canManageTargetUser(auth, targetUser) {
  if (!auth || !targetUser) return false;
  if (auth.user.scope === 'platform') return true;
  if (!targetUser.college_id || targetUser.college_id !== auth.user.collegeId) return false;
  if (auth.user.scope === 'college') return true;
  return targetUser.department_id === auth.user.departmentId;
}

function sanitizeUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    fullName: u.full_name,
    email: u.email,
    phone: u.phone || null,
    employeeId: u.employee_id || null,
    designation: u.designation || null,
    role: u.role_name,
    roleScope: u.role_scope,
    collegeId: u.college_id || null,
    collegeName: u.college_name || null,
    collegeCode: u.college_code || null,
    departmentId: u.department_id || null,
    departmentName: u.department_name || null,
    departmentCode: u.department_code || null,
    status: u.status,
    emailVerified: Boolean(u.email_verified),
    lastLoginAt: u.last_login_at || null,
    createdAt: u.created_at,
  };
}

export async function registerAdminUsersRoutes(fastify) {
  const viewGuard = [requireAuth, requirePermission('users.view')];
  const manageGuard = [requireAuth, requirePermission('users.manage')];

  // Metadata for dropdowns (roles, colleges, departments scoped to caller)
  fastify.get('/api/v1/admin/users/meta', { preHandler: viewGuard }, async (request) => {
    const [roles, colleges, departments] = await Promise.all([
      db.listRoles(),
      db.listColleges(request.auth.tenant),
      db.listDepartments(request.auth.tenant.scope === 'platform' ? null : request.auth.tenant.collegeId),
    ]);
    return {
      roles: roles.filter((r) => ASSIGNABLE_NON_SUPER_ROLES.has(r.name)),
      allRoles: roles,
      colleges,
      departments,
    };
  });

  // List users with server-side search, filtering, sorting & pagination
  fastify.get('/api/v1/admin/users', { preHandler: viewGuard }, async (request) => {
    const {
      search = '',
      role = '',
      collegeId = '',
      departmentId = '',
      status = '',
      sortBy = 'created_at',
      sortDir = 'desc',
      page = '1',
      limit = '20',
    } = request.query || {};

    const res = await db.listUsers({
      search,
      role,
      collegeId,
      departmentId,
      status,
      sortBy,
      sortDir,
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 20)),
      tenant: request.auth.tenant,
    });

    return {
      items: res.items.map(sanitizeUser),
      total: res.total,
      page: res.page,
      limit: res.limit,
    };
  });

  // Get single user details
  fastify.get('/api/v1/admin/users/:id', { preHandler: viewGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) return reply.code(404).send({ error: 'User not found' });
    if (!canManageTargetUser(request.auth, target)) {
      return reply.code(403).send({ error: 'Forbidden: user belongs to another college or department' });
    }
    return sanitizeUser(target);
  });

  // Create user
  fastify.post('/api/v1/admin/users', { preHandler: manageGuard }, async (request, reply) => {
    const {
      fullName,
      email,
      phone = null,
      employeeId = null,
      designation = null,
      collegeId = null,
      departmentId = null,
      role: roleName,
      status = 'ACTIVE',
      password = null,
    } = request.body || {};

    if (!fullName || !email || !roleName) {
      return reply.code(400).send({ error: 'fullName, email, and role are required' });
    }
    if (!VALID_STATUSES.has(status)) {
      return reply.code(400).send({ error: `Invalid status: ${status}` });
    }

    // Prevent creating SUPER_ADMIN through ordinary user creation
    if (roleName === 'SUPER_ADMIN' || !ASSIGNABLE_NON_SUPER_ROLES.has(roleName)) {
      return reply.code(403).send({ error: `Role '${roleName}' cannot be assigned via user creation` });
    }

    const roleObj = await db.getRoleByName(roleName);
    if (!roleObj) {
      return reply.code(400).send({ error: `Unknown role: ${roleName}` });
    }

    // Enforce college scope for non-platform admins
    const effectiveCollegeId = request.auth.user.scope === 'platform'
      ? collegeId
      : request.auth.user.collegeId;

    if (!effectiveCollegeId) {
      return reply.code(400).send({ error: 'collegeId is required for college/department roles' });
    }

    if (departmentId) {
      const dept = await db.getDepartmentById(departmentId);
      if (!dept || dept.college_id !== effectiveCollegeId) {
        return reply.code(400).send({ error: 'Department does not belong to the selected college' });
      }
    }

    const existing = await db.getUserByEmail(email);
    if (existing) {
      return reply.code(409).send({ error: 'A user with this email already exists' });
    }

    if (password) {
      if (typeof password !== 'string') {
        return reply.code(400).send({ error: 'Password must be a string' });
      }
      const policyCheck = validatePasswordAgainstPolicy(password);
      if (!policyCheck.valid) {
        return reply.code(400).send({ error: policyCheck.errors.join('; '), details: policyCheck.errors });
      }
    }

    // Hash provided password or generate an unusable random secret + setup token
    const rawSecret = password || generateOpaqueToken();
    const passwordHash = await hashPassword(rawSecret);
    const userId = crypto.randomUUID();

    const created = await db.createUser({
      id: userId,
      collegeId: effectiveCollegeId,
      departmentId: departmentId || null,
      fullName: fullName.trim(),
      email,
      phone,
      employeeId,
      designation,
      passwordHash,
      roleId: roleObj.id,
      status,
      emailVerified: Boolean(password),
    });

    if (!password) {
      const setupToken = generateOpaqueToken();
      await db.createPasswordResetToken({
        id: crypto.randomUUID(),
        userId,
        tokenHash: hashOpaqueToken(setupToken),
        expiresAtIso: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
      });
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: effectiveCollegeId,
      departmentId: departmentId || null,
      action: 'USER_CREATED',
      entityType: 'user',
      entityId: userId,
      ipAddress: request.ip,
      details: { role: roleName, status, inviteWorkflow: !password },
    });

    invalidateDashboardCache();
    return reply.code(201).send(sanitizeUser(created));
  });

  // Update user
  fastify.put('/api/v1/admin/users/:id', { preHandler: manageGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) return reply.code(404).send({ error: 'User not found' });
    if (!canManageTargetUser(request.auth, target)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college user modification denied' });
    }

    const {
      fullName,
      phone,
      employeeId,
      designation,
      collegeId,
      departmentId,
      role: roleName,
      status,
    } = request.body || {};

    // Prevent self-demotion or self-deactivation
    if (target.id === request.auth.user.id) {
      if ((roleName && roleName !== target.role_name) || (status && status !== 'ACTIVE')) {
        return reply.code(400).send({ error: 'Administrators cannot change their own role or deactivate themselves' });
      }
    }

    // Protect last active Super Admin from demotion/deactivation
    if (target.role_name === 'SUPER_ADMIN') {
      const activeSupers = await db.countActiveSuperAdmins();
      if (activeSupers <= 1 && ((roleName && roleName !== 'SUPER_ADMIN') || (status && status !== 'ACTIVE'))) {
        return reply.code(400).send({ error: 'Cannot demote or deactivate the last active SUPER_ADMIN' });
      }
    }

    let nextRoleId = target.role_id;
    let roleChanged = false;
    if (roleName && roleName !== target.role_name) {
      if (roleName === 'SUPER_ADMIN' || !ASSIGNABLE_NON_SUPER_ROLES.has(roleName)) {
        return reply.code(403).send({ error: `Role '${roleName}' cannot be assigned` });
      }
      const roleObj = await db.getRoleByName(roleName);
      if (!roleObj) return reply.code(400).send({ error: `Unknown role: ${roleName}` });
      nextRoleId = roleObj.id;
      roleChanged = true;
    }

    // College Admin cannot move a user to another college
    if (collegeId !== undefined && request.auth.user.scope !== 'platform' && collegeId !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden: cannot move user to another college' });
    }

    const nextCollegeId = collegeId !== undefined ? collegeId : target.college_id;
    const nextDeptId = departmentId !== undefined ? departmentId : target.department_id;
    if (nextDeptId) {
      const dept = await db.getDepartmentById(nextDeptId);
      if (!dept || dept.college_id !== nextCollegeId) {
        return reply.code(400).send({ error: 'Department does not belong to the user college' });
      }
    }

    if (status && !VALID_STATUSES.has(status)) {
      return reply.code(400).send({ error: `Invalid status: ${status}` });
    }

    const updated = await db.updateUser(target.id, {
      fullName: fullName?.trim(),
      phone,
      employeeId,
      designation,
      collegeId: nextCollegeId,
      departmentId: nextDeptId,
      roleId: nextRoleId,
      status,
    });

    if (status && status !== 'ACTIVE') {
      await db.revokeAllUserSessions(target.id);
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: nextCollegeId,
      departmentId: nextDeptId,
      action: roleChanged ? 'USER_ROLE_CHANGED' : 'USER_UPDATED',
      entityType: 'user',
      entityId: target.id,
      ipAddress: request.ip,
      details: roleChanged ? { fromRole: target.role_name, toRole: roleName } : { updatedFields: Object.keys(request.body || {}) },
    });

    invalidateDashboardCache();
    return sanitizeUser(updated);
  });

  // Activate / Deactivate / Suspend user
  fastify.patch('/api/v1/admin/users/:id/status', { preHandler: manageGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) return reply.code(404).send({ error: 'User not found' });
    if (!canManageTargetUser(request.auth, target)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college action denied' });
    }

    const { status } = request.body || {};
    if (!VALID_STATUSES.has(status)) {
      return reply.code(400).send({ error: `Invalid status: ${status}` });
    }
    if (target.id === request.auth.user.id && status !== 'ACTIVE') {
      return reply.code(400).send({ error: 'Cannot deactivate or suspend your own account' });
    }
    if (target.role_name === 'SUPER_ADMIN' && status !== 'ACTIVE') {
      const activeSupers = await db.countActiveSuperAdmins();
      if (activeSupers <= 1) {
        return reply.code(400).send({ error: 'Cannot deactivate or suspend the last active SUPER_ADMIN' });
      }
    }

    const updated = await db.updateUserStatus(target.id, status);
    if (status !== 'ACTIVE') {
      await db.revokeAllUserSessions(target.id);
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: target.college_id,
      action: status === 'ACTIVE' ? 'USER_ACTIVATED' : 'USER_DEACTIVATED',
      entityType: 'user',
      entityId: target.id,
      ipAddress: request.ip,
      details: { previousStatus: target.status, newStatus: status },
    });

    invalidateDashboardCache();
    return sanitizeUser(updated);
  });

  // Revoke all active sessions for a user
  fastify.post('/api/v1/admin/users/:id/revoke-sessions', { preHandler: manageGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) return reply.code(404).send({ error: 'User not found' });
    if (!canManageTargetUser(request.auth, target)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    await db.revokeAllUserSessions(target.id);
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: target.college_id,
      action: 'USER_SESSIONS_REVOKED',
      entityType: 'user',
      entityId: target.id,
      ipAddress: request.ip,
    });
    return { revoked: true, userId: target.id };
  });

  // Force password reset (issues secure reset token & revokes sessions)
  fastify.post('/api/v1/admin/users/:id/force-password-reset', { preHandler: manageGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) return reply.code(404).send({ error: 'User not found' });
    if (!canManageTargetUser(request.auth, target)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }

    const token = generateOpaqueToken();
    await db.createPasswordResetToken({
      id: crypto.randomUUID(),
      userId: target.id,
      tokenHash: hashOpaqueToken(token),
      expiresAtIso: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    });
    await db.revokeAllUserSessions(target.id);

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: target.college_id,
      action: 'USER_PASSWORD_RESET_REQUESTED',
      entityType: 'user',
      entityId: target.id,
      ipAddress: request.ip,
    });

    return { resetIssued: true, userId: target.id };
  });

  // User activity history
  fastify.get('/api/v1/admin/users/:id/activity', { preHandler: viewGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) return reply.code(404).send({ error: 'User not found' });
    if (!canManageTargetUser(request.auth, target)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const items = await db.getUserActivity(target.id, 30);
    return { items };
  });
}
