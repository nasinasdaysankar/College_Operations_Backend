import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { accessControlRepo, SYSTEM_ROLE_NAMES } from '../db/accessControlRepo.js';
import { db } from '../db/index.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

function requirePlatformScope(request, reply, done) {
  if (!request.auth || request.auth.user.scope !== 'platform') {
    reply.code(403).send({ error: 'Forbidden: only platform SUPER_ADMIN can modify global RBAC configuration' });
    return;
  }
  done();
}

export async function registerAdminAccessControlRoutes(fastify) {
  const rbacView = [requireAuth, requirePermission('rbac.view')];
  const rbacManage = [requireAuth, requirePermission('rbac.manage'), requirePlatformScope];

  fastify.get('/api/v1/admin/access-control/overview', { preHandler: rbacView }, async () => {
    return accessControlRepo.getOverview();
  });

  fastify.get('/api/v1/admin/access-control/roles', { preHandler: rbacView }, async () => {
    const roles = await accessControlRepo.listRoles();
    return { items: roles };
  });

  fastify.get('/api/v1/admin/access-control/roles/:id', { preHandler: rbacView }, async (request, reply) => {
    const role = await accessControlRepo.getRoleDetails(request.params.id);
    if (!role) return reply.code(404).send({ error: 'Role not found' });
    return role;
  });

  fastify.get('/api/v1/admin/access-control/permissions', { preHandler: rbacView }, async () => {
    const items = await accessControlRepo.listPermissions();
    return { items };
  });

  // Create custom college/department role (platform SUPER_ADMIN only)
  fastify.post('/api/v1/admin/access-control/roles', { preHandler: rbacManage }, async (request, reply) => {
    const { name, description = '', scope = 'department' } = request.body || {};
    if (!name || typeof name !== 'string' || !name.trim()) {
      return reply.code(400).send({ error: 'Role name is required' });
    }
    if (!['college', 'department'].includes(scope)) {
      return reply.code(400).send({ error: 'Custom roles must have college or department scope (platform scope disallowed)' });
    }
    const normalized = name.trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
    if (SYSTEM_ROLE_NAMES.has(normalized)) {
      return reply.code(409).send({ error: 'Cannot overwrite or duplicate a system role' });
    }

    const existing = await db.getRoleByName(normalized);
    if (existing) {
      return reply.code(409).send({ error: `Role '${normalized}' already exists` });
    }

    const id = `role_${crypto.randomUUID().slice(0, 10)}`;
    const created = await accessControlRepo.createRole({ id, name: normalized, description, scope });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      action: 'ROLE_CREATED',
      entityType: 'role',
      entityId: id,
      ipAddress: request.ip,
      details: { name: normalized, scope },
    });

    invalidateDashboardCache();
    return reply.code(201).send(created);
  });

  // Update role permissions (platform SUPER_ADMIN only)
  fastify.put('/api/v1/admin/access-control/roles/:id/permissions', { preHandler: rbacManage }, async (request, reply) => {
    const role = await accessControlRepo.getRoleDetails(request.params.id);
    if (!role) return reply.code(404).send({ error: 'Role not found' });

    if (role.name === 'SUPER_ADMIN') {
      return reply.code(403).send({ error: 'SUPER_ADMIN wildcard permissions are protected and cannot be modified' });
    }

    const { permissionIds } = request.body || {};
    if (!Array.isArray(permissionIds)) {
      return reply.code(400).send({ error: 'permissionIds array is required' });
    }

    const allPerms = await accessControlRepo.listPermissions();
    const validPermMap = new Map(allPerms.map((p) => [p.id, p]));
    const uniqueSubmitted = [...new Set(permissionIds)];

    for (const pid of uniqueSubmitted) {
      const perm = validPermMap.get(pid);
      if (!perm) {
        return reply.code(400).send({ error: `Unknown permission ID: ${pid}` });
      }
      if (perm.name === '*') {
        return reply.code(403).send({ error: 'Wildcard (*) permission cannot be assigned to non-SUPER_ADMIN roles' });
      }
    }

    const prevSet = new Set(role.permissionIds || []);
    const nextSet = new Set(uniqueSubmitted);
    const granted = uniqueSubmitted.filter((id) => !prevSet.has(id)).map((id) => validPermMap.get(id).name);
    const revoked = [...prevSet].filter((id) => !nextSet.has(id)).map((id) => validPermMap.get(id)?.name || id);

    const updated = await accessControlRepo.setRolePermissions(role.id, uniqueSubmitted);

    for (const pName of granted) {
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        action: 'ROLE_PERMISSION_GRANTED',
        entityType: 'role',
        entityId: role.id,
        ipAddress: request.ip,
        details: { role: role.name, permission: pName },
      });
    }
    for (const pName of revoked) {
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        action: 'ROLE_PERMISSION_REVOKED',
        entityType: 'role',
        entityId: role.id,
        ipAddress: request.ip,
        details: { role: role.name, permission: pName },
      });
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      action: 'ROLE_PERMISSION_BULK_UPDATED',
      entityType: 'role',
      entityId: role.id,
      ipAddress: request.ip,
      details: { role: role.name, grantedCount: granted.length, revokedCount: revoked.length },
    });

    invalidateDashboardCache();
    return updated;
  });
}
