import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { integrationsRepo } from '../db/integrationsRepo.js';
import { isEncryptionKeyConfigured } from '../security/secretCrypto.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

function canAccessIntegration(auth, integ) {
  if (!auth || !integ) return false;
  if (auth.user.scope === 'platform') return true;
  return Boolean(integ.collegeId && integ.collegeId === auth.user.collegeId);
}

export async function registerAdminIntegrationsRoutes(fastify) {
  const integView = [requireAuth, requirePermission('integrations.view')];
  const integManage = [requireAuth, requirePermission('integrations.manage')];
  const integTest = [requireAuth, requirePermission('integrations.test')];

  fastify.get('/api/v1/admin/integrations', { preHandler: integView }, async (request) => {
    const { category = '', status = '' } = request.query || {};
    const items = await integrationsRepo.list({
      category,
      status,
      tenant: request.auth.tenant,
    });
    return {
      items,
      encryptionKeyConfigured: isEncryptionKeyConfigured(),
    };
  });

  fastify.get('/api/v1/admin/integrations/:id', { preHandler: integView }, async (request, reply) => {
    const integ = await integrationsRepo.getById(request.params.id);
    if (!integ) return reply.code(404).send({ error: 'Integration not found' });
    if (!canAccessIntegration(request.auth, integ)) {
      return reply.code(403).send({ error: 'Forbidden: cross-tenant integration access denied' });
    }
    return integ;
  });

  fastify.post('/api/v1/admin/integrations', { preHandler: integManage }, async (request, reply) => {
    const { name, provider, category, collegeId = null, isEnabled = true, config: configObj = {}, secrets: secretsObj = null } = request.body || {};
    if (!name || !provider || !category) {
      return reply.code(400).send({ error: 'name, provider, and category are required' });
    }
    const effectiveCollegeId = request.auth.user.scope === 'platform' ? (collegeId || null) : request.auth.user.collegeId;
    if (request.auth.user.scope !== 'platform' && !effectiveCollegeId) {
      return reply.code(403).send({ error: 'Only SUPER_ADMIN can create platform-wide integrations' });
    }

    try {
      const id = `integ_${crypto.randomUUID().slice(0, 10)}`;
      const created = await integrationsRepo.create({
        id,
        collegeId: effectiveCollegeId,
        name,
        provider,
        category,
        isEnabled,
        configObj,
        secretsObj,
      });

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: effectiveCollegeId,
        action: 'INTEGRATION_CREATED',
        entityType: 'integration',
        entityId: id,
        ipAddress: request.ip,
        details: { provider, category },
      });

      invalidateDashboardCache();
      return reply.code(201).send(created);
    } catch (err) {
      if (err.code === 'MISSING_ENCRYPTION_KEY') {
        return reply.code(503).send({ error: err.message });
      }
      if (String(err.message).includes('UNIQUE')) {
        return reply.code(409).send({ error: `Integration provider '${provider}' already exists in this scope` });
      }
      throw err;
    }
  });

  fastify.put('/api/v1/admin/integrations/:id', { preHandler: integManage }, async (request, reply) => {
    const existing = await integrationsRepo.getById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Integration not found' });
    if (!canAccessIntegration(request.auth, existing)) {
      return reply.code(403).send({ error: 'Forbidden: cannot modify platform or cross-college integration' });
    }

    const { name, config: configObj, secrets: secretsObj, isEnabled } = request.body || {};
    try {
      const updated = await integrationsRepo.update(existing.id, { name, configObj, secretsObj, isEnabled });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: existing.collegeId,
        action: 'INTEGRATION_UPDATED',
        entityType: 'integration',
        entityId: existing.id,
        ipAddress: request.ip,
        details: { provider: existing.provider, secretsUpdated: Boolean(secretsObj && Object.values(secretsObj).some(Boolean)) },
      });
      invalidateDashboardCache();
      return updated;
    } catch (err) {
      if (err.code === 'MISSING_ENCRYPTION_KEY') {
        return reply.code(503).send({ error: err.message });
      }
      throw err;
    }
  });

  fastify.patch('/api/v1/admin/integrations/:id/status', { preHandler: integManage }, async (request, reply) => {
    const existing = await integrationsRepo.getById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Integration not found' });
    if (!canAccessIntegration(request.auth, existing)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const { isEnabled } = request.body || {};
    if (typeof isEnabled !== 'boolean') {
      return reply.code(400).send({ error: 'isEnabled boolean is required' });
    }
    const updated = await integrationsRepo.update(existing.id, { isEnabled });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: existing.collegeId,
      action: isEnabled ? 'INTEGRATION_ENABLED' : 'INTEGRATION_DISABLED',
      entityType: 'integration',
      entityId: existing.id,
      ipAddress: request.ip,
      details: { provider: existing.provider },
    });
    return updated;
  });

  fastify.post(
    '/api/v1/admin/integrations/:id/test',
    {
      preHandler: integTest,
      config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
    },
    async (request, reply) => {
      const existing = await integrationsRepo.getById(request.params.id);
      if (!existing) return reply.code(404).send({ error: 'Integration not found' });
      if (!canAccessIntegration(request.auth, existing)) {
        return reply.code(403).send({ error: 'Forbidden' });
      }

      const tested = await integrationsRepo.runConnectionTest(existing.id);
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: existing.collegeId,
        action: tested.connectionStatus === 'Healthy' ? 'INTEGRATION_TESTED' : 'INTEGRATION_FAILED',
        entityType: 'integration',
        entityId: existing.id,
        ipAddress: request.ip,
        result: tested.connectionStatus === 'Healthy' ? 'SUCCESS' : 'FAILURE',
        details: { provider: existing.provider, status: tested.connectionStatus, responseMs: tested.lastResponseMs },
      });

      return tested;
    }
  );

  fastify.get('/api/v1/admin/integrations/:id/health', { preHandler: integView }, async (request, reply) => {
    const existing = await integrationsRepo.getById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Integration not found' });
    if (!canAccessIntegration(request.auth, existing)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    return {
      id: existing.id,
      provider: existing.provider,
      connectionStatus: existing.connectionStatus,
      lastCheckedAt: existing.lastCheckedAt,
      lastSuccessAt: existing.lastSuccessAt,
      lastFailureAt: existing.lastFailureAt,
      failureCount: existing.failureCount,
      lastResponseMs: existing.lastResponseMs,
      lastError: existing.lastError,
    };
  });
}
