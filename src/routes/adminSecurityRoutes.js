import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { SECURITY_EVENT_ACTIONS, securityRepo } from '../db/securityRepo.js';

export async function registerAdminSecurityRoutes(fastify) {
  const viewGuard = [requireAuth, requirePermission('security.view')];
  const manageGuard = [requireAuth, requirePermission('security.manage')];
  const sessionGuard = [requireAuth, requirePermission('security.sessions.manage')];
  const eventsGuard = [requireAuth, requirePermission('security.events.view')];

  fastify.get('/api/v1/admin/security/overview', { preHandler: viewGuard }, async (request) => {
    return securityRepo.getOverview(request.auth.tenant);
  });

  fastify.get('/api/v1/admin/security/policies', { preHandler: viewGuard }, async () => {
    return securityRepo.getPolicy();
  });

  fastify.put('/api/v1/admin/security/policies', { preHandler: manageGuard }, async (request, reply) => {
    if (request.auth.user.scope !== 'platform') {
      return reply.code(403).send({ error: 'Forbidden: only platform administrators may modify global security policies' });
    }

    try {
      const updated = await securityRepo.updatePolicy(request.body, request.auth.user.id);
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: request.auth.user.collegeId,
        action: 'SECURITY_POLICY_UPDATED',
        entityType: 'security_policy',
        entityId: 'default',
        ipAddress: request.ip,
        details: {
          updatedKeys: Object.keys(request.body || {}),
          policy: updated.policy,
        },
      });
      return updated;
    } catch (err) {
      if (err.statusCode === 400) {
        return reply.code(400).send({ error: err.message });
      }
      throw err;
    }
  });

  fastify.get('/api/v1/admin/security/sessions', { preHandler: sessionGuard }, async (request) => {
    const {
      status = 'active',
      userId = '',
      collegeId = '',
      page = '1',
      limit = '25',
    } = request.query || {};

    return securityRepo.listSessions({
      tenant: request.auth.tenant,
      status,
      userId,
      collegeId,
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 25)),
    });
  });

  fastify.post('/api/v1/admin/security/sessions/:id/revoke', { preHandler: sessionGuard }, async (request, reply) => {
    const session = await securityRepo.getSessionWithUser(request.params.id);
    if (!session) {
      return reply.code(404).send({ error: 'Session not found' });
    }
    if (request.auth.user.scope !== 'platform' && session.college_id !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden: cannot revoke session from another college' });
    }
    if (session.revoked_at) {
      return { revoked: true, alreadyRevoked: true, sessionId: session.id };
    }

    await securityRepo.revokeSessionById(session.id);

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: session.college_id || null,
      action: 'SECURITY_SESSION_REVOKED',
      entityType: 'session',
      entityId: session.id,
      ipAddress: request.ip,
      details: { targetUserId: session.user_id, targetUserEmail: session.email },
    });

    return { revoked: true, sessionId: session.id };
  });

  fastify.post('/api/v1/admin/security/users/:id/revoke-sessions', { preHandler: sessionGuard }, async (request, reply) => {
    const target = await db.getUserById(request.params.id);
    if (!target) {
      return reply.code(404).send({ error: 'User not found' });
    }
    if (request.auth.user.scope !== 'platform' && target.college_id !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden: cannot revoke sessions for a user in another college' });
    }

    await db.revokeAllUserSessions(target.id);

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: target.college_id || null,
      action: 'SECURITY_USER_SESSIONS_REVOKED',
      entityType: 'user',
      entityId: target.id,
      ipAddress: request.ip,
      details: { targetUserEmail: target.email },
    });

    return { revoked: true, userId: target.id };
  });

  fastify.post('/api/v1/admin/security/sessions/cleanup-expired', { preHandler: sessionGuard }, async (request) => {
    const cleanedCount = await securityRepo.cleanupExpiredSessions(request.auth.tenant);
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: request.auth.user.collegeId,
      action: 'SECURITY_EXPIRED_SESSIONS_CLEANED',
      entityType: 'session',
      entityId: request.auth.user.collegeId || 'platform',
      ipAddress: request.ip,
      details: { cleanedCount },
    });
    return { cleanedCount };
  });

  fastify.get('/api/v1/admin/security/events', { preHandler: eventsGuard }, async (request) => {
    const {
      action = '',
      userId = '',
      collegeId = '',
      from = '',
      to = '',
      result = '',
      page = '1',
      limit = '30',
    } = request.query || {};

    const res = await securityRepo.listSecurityEvents({
      tenant: request.auth.tenant,
      action,
      userId,
      collegeId,
      from,
      to,
      result,
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 30)),
    });

    return {
      ...res,
      availableActions: SECURITY_EVENT_ACTIONS,
    };
  });
}
