import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { integrationsRepo } from '../db/integrationsRepo.js';
import {
  DEFAULT_TEMPLATE_VARIABLES,
  SUPPORTED_CATEGORIES,
  SUPPORTED_CHANNELS,
  SUPPORTED_PRIORITIES,
  extractTemplateVariables,
  notificationsRepo,
  renderTemplateString,
} from '../db/notificationsRepo.js';
import {
  enqueueNotificationDispatch,
  removeScheduledNotificationJob,
} from '../queue/notificationQueue.js';

function canAccessNotification(auth, notif) {
  if (!auth || !notif) return false;
  if (auth.user.scope === 'platform') return true;
  return notif.collegeId && notif.collegeId === auth.user.collegeId;
}

function validateVariablesAgainstSupported(text, allowedVars = DEFAULT_TEMPLATE_VARIABLES) {
  const used = extractTemplateVariables(text);
  const allowedSet = new Set([...DEFAULT_TEMPLATE_VARIABLES, ...allowedVars]);
  const unknown = used.filter((v) => !allowedSet.has(v));
  return { valid: unknown.length === 0, unknown, used };
}

export async function registerAdminNotificationsRoutes(fastify) {
  const viewAdminGuard = [requireAuth, requirePermission('notifications.history.view')];
  const manageGuard = [requireAuth, requirePermission('notifications.manage')];
  const sendGuard = [requireAuth, requirePermission('notifications.send')];
  const retryGuard = [requireAuth, requirePermission('notifications.retry')];
  const tplViewGuard = [requireAuth, requirePermission('notifications.templates.view')];
  const tplManageGuard = [requireAuth, requirePermission('notifications.templates.manage')];

  const userViewGuard = [requireAuth, requirePermission('notifications.view')];
  const userPrefGuard = [requireAuth, requirePermission('notifications.preferences.manage')];

  // Channel configuration status (derived from Phase 10 integrations, never exposes secrets)
  fastify.get('/api/v1/admin/notifications/channels-status', { preHandler: [requireAuth, requirePermission('notifications.view')] }, async () => {
    await integrationsRepo.ensureSeeded();
    const list = await integrationsRepo.list({});
    const smtp = list.find((i) => i.provider === 'smtp_email');
    const sms = list.find((i) => i.provider === 'sms_gateway');
    return {
      in_app: { available: true, configured: true, enabled: true, status: 'Healthy' },
      email: {
        available: Boolean(smtp?.isEnabled && smtp?.isConfigured && smtp?.config?.host),
        configured: Boolean(smtp?.isConfigured),
        enabled: Boolean(smtp?.isEnabled),
        status: smtp?.connectionStatus || 'Unknown',
      },
      sms: {
        available: Boolean(sms?.isEnabled && sms?.isConfigured && sms?.config?.endpointUrl),
        configured: Boolean(sms?.isConfigured),
        enabled: Boolean(sms?.isEnabled),
        status: sms?.connectionStatus || 'Unknown',
      },
    };
  });

  fastify.get('/api/v1/admin/notifications/overview', { preHandler: viewAdminGuard }, async (request) => {
    const { dateFrom = '', dateTo = '', collegeId = '' } = request.query || {};
    return notificationsRepo.getOverview(request.auth.tenant, { dateFrom, dateTo, collegeId });
  });

  fastify.post('/api/v1/admin/notifications/preview-recipients', { preHandler: sendGuard }, async (request, reply) => {
    const { targetType = 'college', targetMetadata = {}, collegeId = null } = request.body || {};
    try {
      const { effectiveCollegeId, users } = await notificationsRepo.resolveTargetRecipients({
        targetType,
        targetMetadata,
        collegeId,
        actorAuth: request.auth,
      });
      return { effectiveCollegeId, recipientCount: users.length };
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }
  });

  fastify.get('/api/v1/admin/notifications', { preHandler: viewAdminGuard }, async (request) => {
    const {
      status = '',
      channel = '',
      category = '',
      collegeId = '',
      dateFrom = '',
      dateTo = '',
      search = '',
      page = '1',
      limit = '20',
    } = request.query || {};

    return notificationsRepo.listNotifications(request.auth.tenant, {
      status,
      channel,
      category,
      collegeId,
      dateFrom,
      dateTo,
      search,
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 20)),
    });
  });

  fastify.post('/api/v1/admin/notifications', { preHandler: sendGuard }, async (request, reply) => {
    const {
      title,
      message,
      notificationType = 'announcement',
      priority = 'normal',
      channels = ['in_app'],
      targetType = 'college',
      targetMetadata = {},
      collegeId = null,
      templateId = null,
      scheduledAt = null,
      idempotencyKey = null,
    } = request.body || {};

    if (!title || !message || typeof title !== 'string' || typeof message !== 'string') {
      return reply.code(400).send({ error: 'title and message are required' });
    }
    if (!SUPPORTED_CATEGORIES.has(notificationType)) {
      return reply.code(400).send({ error: `Invalid notificationType: ${notificationType}` });
    }
    if (!SUPPORTED_PRIORITIES.has(priority)) {
      return reply.code(400).send({ error: `Invalid priority: ${priority}` });
    }
    if (!Array.isArray(channels) || channels.length === 0 || channels.some((c) => !SUPPORTED_CHANNELS.has(c))) {
      return reply.code(400).send({ error: 'channels must be a non-empty array of in_app, email, sms' });
    }

    const varCheck = validateVariablesAgainstSupported(`${title} ${message}`);
    if (!varCheck.valid) {
      return reply.code(400).send({ error: `Unsupported template variables: ${varCheck.unknown.join(', ')}` });
    }

    let delayMs = 0;
    let normalizedSchedule = null;
    if (scheduledAt) {
      const schedMs = new Date(scheduledAt).getTime();
      if (Number.isNaN(schedMs) || schedMs <= Date.now()) {
        return reply.code(400).send({ error: 'scheduledAt must be a valid future ISO timestamp' });
      }
      delayMs = schedMs - Date.now();
      normalizedSchedule = new Date(schedMs).toISOString();
    }

    let resolved;
    try {
      resolved = await notificationsRepo.resolveTargetRecipients({
        targetType,
        targetMetadata,
        collegeId,
        actorAuth: request.auth,
      });
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }

    if (resolved.users.length === 0) {
      return reply.code(400).send({ error: 'No active recipients matched the targeting criteria' });
    }

    const { notification, deduplicated } = await notificationsRepo.createNotification({
      collegeId: resolved.effectiveCollegeId,
      title: title.trim(),
      message: message.trim(),
      notificationType,
      priority,
      channels: [...new Set(channels)],
      targetType,
      targetMetadata,
      templateId,
      idempotencyKey: idempotencyKey || null,
      createdBy: request.auth.user.id,
      scheduledAt: normalizedSchedule,
      recipients: resolved.users,
    });

    if (deduplicated) {
      return { notification, deduplicated: true };
    }

    await enqueueNotificationDispatch(notification.id, { delayMs });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: resolved.effectiveCollegeId,
      action: normalizedSchedule ? 'NOTIFICATION_SCHEDULED' : 'NOTIFICATION_CREATED',
      entityType: 'notification',
      entityId: notification.id,
      ipAddress: request.ip,
      details: {
        channels: notification.channels,
        targetType,
        recipientCount: resolved.users.length,
        scheduledAt: normalizedSchedule,
      },
    });

    return reply.code(201).send({ notification, deduplicated: false });
  });

  fastify.get('/api/v1/admin/notifications/:id', { preHandler: viewAdminGuard }, async (request, reply) => {
    const notif = await notificationsRepo.getNotificationById(request.params.id);
    if (!notif) return reply.code(404).send({ error: 'Notification not found' });
    if (!canAccessNotification(request.auth, notif)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college access denied' });
    }
    return notif;
  });

  fastify.post('/api/v1/admin/notifications/:id/dispatch', { preHandler: sendGuard }, async (request, reply) => {
    const notif = await notificationsRepo.getNotificationById(request.params.id);
    if (!notif) return reply.code(404).send({ error: 'Notification not found' });
    if (!canAccessNotification(request.auth, notif)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (notif.status === 'dispatched' || notif.status === 'cancelled') {
      return reply.code(409).send({ error: `Cannot dispatch notification in '${notif.status}' state` });
    }

    await removeScheduledNotificationJob(notif.id);
    await notificationsRepo.updateNotificationStatus(notif.id, 'queued');
    await enqueueNotificationDispatch(notif.id, { delayMs: 0 });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: notif.collegeId,
      action: 'NOTIFICATION_DISPATCHED',
      entityType: 'notification',
      entityId: notif.id,
      ipAddress: request.ip,
    });

    return { queued: true, notificationId: notif.id };
  });

  fastify.post('/api/v1/admin/notifications/:id/cancel', { preHandler: manageGuard }, async (request, reply) => {
    const notif = await notificationsRepo.getNotificationById(request.params.id);
    if (!notif) return reply.code(404).send({ error: 'Notification not found' });
    if (!canAccessNotification(request.auth, notif)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (notif.status === 'dispatched' || notif.status === 'cancelled') {
      return reply.code(409).send({ error: `Cannot cancel notification in '${notif.status}' state` });
    }

    await removeScheduledNotificationJob(notif.id);
    await notificationsRepo.updateNotificationStatus(notif.id, 'cancelled');

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: notif.collegeId,
      action: 'NOTIFICATION_CANCELLED',
      entityType: 'notification',
      entityId: notif.id,
      ipAddress: request.ip,
    });

    return { cancelled: true, notificationId: notif.id };
  });

  fastify.post('/api/v1/admin/notifications/:id/retry', { preHandler: retryGuard }, async (request, reply) => {
    const notif = await notificationsRepo.getNotificationById(request.params.id);
    if (!notif) return reply.code(404).send({ error: 'Notification not found' });
    if (!canAccessNotification(request.auth, notif)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (notif.status !== 'failed' && notif.status !== 'partially_failed') {
      return reply.code(409).send({ error: 'Only failed or partially_failed notifications can be retried' });
    }

    await notificationsRepo.updateNotificationStatus(notif.id, 'queued');
    await enqueueNotificationDispatch(notif.id, { retryFailedOnly: true });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: notif.collegeId,
      action: 'NOTIFICATION_RETRY_REQUESTED',
      entityType: 'notification',
      entityId: notif.id,
      ipAddress: request.ip,
    });

    return { retryQueued: true, notificationId: notif.id };
  });

  fastify.get('/api/v1/admin/notifications/:id/recipients', { preHandler: viewAdminGuard }, async (request, reply) => {
    const notif = await notificationsRepo.getNotificationById(request.params.id);
    if (!notif) return reply.code(404).send({ error: 'Notification not found' });
    if (!canAccessNotification(request.auth, notif)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const { page = '1', limit = '50' } = request.query || {};
    return notificationsRepo.listRecipients(notif.id, {
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 50)),
    });
  });

  fastify.get('/api/v1/admin/notifications/:id/attempts', { preHandler: viewAdminGuard }, async (request, reply) => {
    const notif = await notificationsRepo.getNotificationById(request.params.id);
    if (!notif) return reply.code(404).send({ error: 'Notification not found' });
    if (!canAccessNotification(request.auth, notif)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const { page = '1', limit = '50' } = request.query || {};
    return notificationsRepo.listAttempts(notif.id, {
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 50)),
    });
  });

  // Templates
  fastify.get('/api/v1/admin/notification-templates', { preHandler: tplViewGuard }, async (request) => {
    const items = await notificationsRepo.listTemplates(request.auth.tenant);
    return { items, supportedVariables: DEFAULT_TEMPLATE_VARIABLES };
  });

  fastify.post('/api/v1/admin/notification-templates', { preHandler: tplManageGuard }, async (request, reply) => {
    const { name, code, channel = 'in_app', subject = '', body, isPlatformTemplate = false } = request.body || {};
    if (!name || !code || !body) {
      return reply.code(400).send({ error: 'name, code, and body are required' });
    }
    if (!SUPPORTED_CHANNELS.has(channel)) {
      return reply.code(400).send({ error: `Invalid channel: ${channel}` });
    }
    if (isPlatformTemplate && request.auth.user.scope !== 'platform') {
      return reply.code(403).send({ error: 'Forbidden: only Super Admin can create platform templates' });
    }

    const varCheck = validateVariablesAgainstSupported(`${subject} ${body}`);
    if (!varCheck.valid) {
      return reply.code(400).send({ error: `Unsupported template variables: ${varCheck.unknown.join(', ')}` });
    }

    const collegeId = request.auth.user.scope === 'platform' && isPlatformTemplate ? null : request.auth.user.collegeId;
    try {
      const tpl = await notificationsRepo.createTemplate({
        collegeId,
        name: name.trim(),
        code: code.trim().toUpperCase(),
        channel,
        subject: subject.trim(),
        body: body.trim(),
        variables: varCheck.used,
        createdBy: request.auth.user.id,
      });

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'NOTIFICATION_TEMPLATE_CREATED',
        entityType: 'notification_template',
        entityId: tpl.id,
        ipAddress: request.ip,
        details: { code: tpl.code, channel: tpl.channel },
      });

      return reply.code(201).send(tpl);
    } catch (err) {
      if (String(err.message).toLowerCase().includes('unique')) {
        return reply.code(409).send({ error: 'A template with this code already exists' });
      }
      throw err;
    }
  });

  fastify.put('/api/v1/admin/notification-templates/:id', { preHandler: tplManageGuard }, async (request, reply) => {
    const existing = await notificationsRepo.getTemplateById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Template not found' });

    if (existing.isPlatformTemplate && request.auth.user.scope !== 'platform') {
      return reply.code(403).send({ error: 'Forbidden: college administrators cannot edit platform-wide templates' });
    }
    if (!existing.isPlatformTemplate && request.auth.user.scope !== 'platform' && existing.collegeId !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden: cross-college template access denied' });
    }

    const { name, channel, subject, body, isActive } = request.body || {};
    if (channel && !SUPPORTED_CHANNELS.has(channel)) {
      return reply.code(400).send({ error: `Invalid channel: ${channel}` });
    }
    if (subject !== undefined || body !== undefined) {
      const varCheck = validateVariablesAgainstSupported(`${subject ?? existing.subject} ${body ?? existing.body}`);
      if (!varCheck.valid) {
        return reply.code(400).send({ error: `Unsupported template variables: ${varCheck.unknown.join(', ')}` });
      }
    }

    const updated = await notificationsRepo.updateTemplate(existing.id, { name, channel, subject, body, isActive });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: existing.collegeId,
      action: 'NOTIFICATION_TEMPLATE_UPDATED',
      entityType: 'notification_template',
      entityId: existing.id,
      ipAddress: request.ip,
    });
    return updated;
  });

  fastify.delete('/api/v1/admin/notification-templates/:id', { preHandler: tplManageGuard }, async (request, reply) => {
    const existing = await notificationsRepo.getTemplateById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Template not found' });
    if (existing.isPlatformTemplate && request.auth.user.scope !== 'platform') {
      return reply.code(403).send({ error: 'Forbidden: college administrators cannot delete platform-wide templates' });
    }
    if (!existing.isPlatformTemplate && request.auth.user.scope !== 'platform' && existing.collegeId !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden' });
    }

    try {
      await notificationsRepo.deleteTemplate(existing.id);
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: existing.collegeId,
        action: 'NOTIFICATION_TEMPLATE_DELETED',
        entityType: 'notification_template',
        entityId: existing.id,
        ipAddress: request.ip,
        details: { code: existing.code },
      });
      return { deleted: true, id: existing.id };
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }
  });

  fastify.post('/api/v1/admin/notification-templates/:id/preview', { preHandler: tplViewGuard }, async (request, reply) => {
    const existing = await notificationsRepo.getTemplateById(request.params.id);
    if (!existing) return reply.code(404).send({ error: 'Template not found' });
    if (!existing.isPlatformTemplate && request.auth.user.scope !== 'platform' && existing.collegeId !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden' });
    }

    const sampleVars = {
      student_name: 'Aarav Sharma',
      college_name: 'Demo Engineering College',
      department_name: 'Computer Science',
      academic_year: '2026-27',
      notification_date: new Date().toLocaleDateString('en-US'),
      ...(request.body?.variables || {}),
    };
    return {
      subject: renderTemplateString(existing.subject, sampleVars, { escapeValues: false }),
      body: renderTemplateString(existing.body, sampleVars, { escapeValues: false }),
    };
  });

  // User-facing notification center
  fastify.get('/api/v1/notifications', { preHandler: userViewGuard }, async (request) => {
    const { category = '', unreadOnly = 'false', page = '1', limit = '20' } = request.query || {};
    return notificationsRepo.listUserNotifications(request.auth.user.id, {
      category,
      unreadOnly: unreadOnly === 'true',
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(50, Math.max(1, parseInt(limit, 10) || 20)),
    });
  });

  fastify.get('/api/v1/notifications/unread-count', { preHandler: userViewGuard }, async (request) => {
    const unreadCount = await notificationsRepo.getUnreadCount(request.auth.user.id);
    return { unreadCount };
  });

  fastify.patch('/api/v1/notifications/:id/read', { preHandler: userViewGuard }, async (request, reply) => {
    const updated = await notificationsRepo.markAsRead(request.params.id, request.auth.user.id);
    if (!updated) {
      return reply.code(404).send({ error: 'Notification not found for current user' });
    }
    return { read: true };
  });

  fastify.post('/api/v1/notifications/read-all', { preHandler: userViewGuard }, async (request) => {
    const markedCount = await notificationsRepo.markAllAsRead(request.auth.user.id);
    return { markedCount };
  });

  fastify.get('/api/v1/notifications/preferences', { preHandler: userPrefGuard }, async (request) => {
    return notificationsRepo.getPreferences(request.auth.user.id, request.auth.user.collegeId);
  });

  fastify.put('/api/v1/notifications/preferences', { preHandler: userPrefGuard }, async (request) => {
    const updated = await notificationsRepo.updatePreferences(
      request.auth.user.id,
      request.auth.user.collegeId,
      request.body || {}
    );
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: request.auth.user.collegeId,
      action: 'NOTIFICATION_PREFERENCES_UPDATED',
      entityType: 'notification_preferences',
      entityId: request.auth.user.id,
      ipAddress: request.ip,
    });
    return updated;
  });
}
