import crypto from 'node:crypto';
import { canAccessDocument, requireAuth, requirePermission } from '../auth/rbac.js';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { enqueueDocumentProcessing, getDocumentQueue, getQueueMetrics, QUEUE_NAME } from '../queue/documentQueue.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

export async function registerAdminOcrRoutes(fastify, { worker = null } = {}) {
  const ocrView = [requireAuth, requirePermission('ocr.view')];
  const ocrRetry = [requireAuth, requirePermission('ocr.retry')];
  const ocrManage = [requireAuth, requirePermission('ocr.manage')];
  const queueManage = [requireAuth, requirePermission('ocr.queue.manage')];

  // Overview stats (BullMQ + DB aggregates)
  fastify.get('/api/v1/admin/ocr/overview', { preHandler: ocrView }, async (request) => {
    let queueCounts = null;
    let queuePaused = false;
    let redisAvailable = true;

    try {
      const q = getDocumentQueue();
      queueCounts = await getQueueMetrics();
      queuePaused = await q.isPaused();
    } catch {
      redisAvailable = false;
      queueCounts = { waiting: 0, active: 0, completed: 0, failed: 0, delayed: 0 };
    }

    const dbPage = await db.listOcrJobs({ page: 1, limit: 200, tenant: request.auth.tenant });
    const docs = dbPage.items || [];
    const total = dbPage.total || 0;
    const filedCount = docs.filter((d) => d.status === 'automatically_filed').length;
    const ocrSuccessCount = docs.filter((d) => d.has_extracted_text || d.status === 'automatically_filed' || d.status === 'awaiting_confirmation').length;
    const durations = docs.map((d) => Number(d.timings?.totalPipelineMs)).filter((n) => Number.isFinite(n) && n > 0);
    const avgProcessingMs = durations.length > 0 ? Math.round(durations.reduce((a, b) => a + b, 0) / durations.length) : 0;
    const retriedJobs = docs.filter((d) => Number(d.timings?.attemptsMade || 1) > 1).length;

    return {
      queueName: QUEUE_NAME,
      redisAvailable,
      queuePaused,
      queue: queueCounts,
      retriedJobs,
      totalDocuments: total,
      avgProcessingMs,
      ocrSuccessRate: docs.length > 0 ? Math.round((ocrSuccessCount / docs.length) * 100) : 0,
      classificationSuccessRate: docs.length > 0 ? Math.round((filedCount / docs.length) * 100) : 0,
      worker: {
        running: worker ? worker.isRunning() : false,
        paused: worker ? worker.isPaused() : false,
        concurrency: config.workerConcurrency,
      },
    };
  });

  // Paginated, searchable, tenant-scoped job list
  fastify.get('/api/v1/admin/ocr/jobs', { preHandler: ocrView }, async (request) => {
    const {
      collegeId = '',
      departmentId = '',
      status = '',
      search = '',
      dateFrom = '',
      dateTo = '',
      page = '1',
      limit = '20',
    } = request.query || {};

    return db.listOcrJobs({
      collegeId,
      departmentId,
      status,
      search,
      dateFrom,
      dateTo,
      page: Math.max(1, parseInt(page, 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 20)),
      tenant: request.auth.tenant,
    });
  });

  // Job details (enforces tenant isolation & document permission)
  fastify.get('/api/v1/admin/ocr/jobs/:id', { preHandler: ocrView }, async (request, reply) => {
    const doc = await db.getDocument(request.params.id);
    if (!doc) return reply.code(404).send({ error: 'OCR job / document not found' });
    if (!canAccessDocument(request.auth, doc)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college OCR job access denied' });
    }

    let bullJob = null;
    try {
      const q = getDocumentQueue();
      const jobId = doc.timings?.jobId || `doc-${doc.id}-${config.ocrVersion}`;
      const j = await q.getJob(jobId);
      if (j) {
        bullJob = {
          id: j.id,
          state: await j.getState(),
          attemptsMade: j.attemptsMade,
          failedReason: j.failedReason || null,
          timestamp: j.timestamp,
        };
      }
    } catch {
      bullJob = null;
    }

    const canViewText = request.auth.permissions.includes('*') || request.auth.permissions.includes('documents.view');

    return {
      id: doc.id,
      jobId: doc.timings?.jobId || `doc-${doc.id}-${config.ocrVersion}`,
      title: doc.title,
      originalFilename: doc.original_filename,
      mimeType: doc.mime_type,
      collegeId: doc.college_id,
      department: doc.department,
      category: doc.category,
      documentType: doc.document_type,
      status: doc.status,
      classificationConfidence: doc.classification_confidence,
      errorMessage: doc.error_message,
      hasExtractedText: Boolean(doc.extracted_text && doc.extracted_text.length > 0),
      extractedTextPreview: canViewText ? (doc.extracted_text || '').slice(0, 1200) : null,
      timings: doc.timings || {},
      bullJob,
      createdAt: doc.created_at,
      updatedAt: doc.updated_at,
    };
  });

  // Retry failed / eligible job (prevents duplicate processing on active/filed jobs)
  fastify.post('/api/v1/admin/ocr/jobs/:id/retry', { preHandler: ocrRetry }, async (request, reply) => {
    const doc = await db.getDocument(request.params.id);
    if (!doc) return reply.code(404).send({ error: 'Document job not found' });
    if (!canAccessDocument(request.auth, doc)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college retry denied' });
    }
    if (['ocr_processing', 'ai_classification', 'folder_matching'].includes(doc.status)) {
      return reply.code(409).send({ error: 'Job is currently processing and cannot be retried' });
    }
    if (doc.status === 'automatically_filed' && !request.body?.force) {
      return reply.code(409).send({ error: 'Document is already filed; duplicate retry rejected' });
    }

    const q = getDocumentQueue();
    const jobId = doc.timings?.jobId || `doc-${doc.id}-${config.ocrVersion}`;
    const existingJob = await q.getJob(jobId).catch(() => null);
    if (existingJob) {
      const state = await existingJob.getState().catch(() => null);
      if (state === 'active' || state === 'waiting') {
        return reply.code(409).send({ error: `Job is already ${state} in queue` });
      }
      await existingJob.remove().catch(() => {});
    }

    await db.updateDocument(doc.id, { status: 'uploaded', errorMessage: null });
    await enqueueDocumentProcessing(doc.id, {
      force: true,
      retriedBy: request.auth.user.id,
      collegeId: doc.college_id,
    });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: doc.college_id,
      departmentId: doc.department_id,
      action: 'OCR_JOB_RETRIED',
      entityType: 'ocr_job',
      entityId: doc.id,
      ipAddress: request.ip,
      details: { previousStatus: doc.status },
    });

    invalidateDashboardCache();
    return { retried: true, documentId: doc.id };
  });

  // Remove failed job from BullMQ queue (protects active/completed jobs & preserves document history)
  fastify.post('/api/v1/admin/ocr/jobs/:id/remove', { preHandler: ocrManage }, async (request, reply) => {
    const doc = await db.getDocument(request.params.id);
    if (!doc) return reply.code(404).send({ error: 'Document job not found' });
    if (!canAccessDocument(request.auth, doc)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (doc.status !== 'failed') {
      return reply.code(409).send({ error: 'Only failed jobs can be removed from the processing queue' });
    }

    const q = getDocumentQueue();
    const jobId = doc.timings?.jobId || `doc-${doc.id}-${config.ocrVersion}`;
    const existingJob = await q.getJob(jobId).catch(() => null);
    if (existingJob) {
      const state = await existingJob.getState().catch(() => null);
      if (state === 'active') {
        return reply.code(409).send({ error: 'Cannot remove an active job' });
      }
      await existingJob.remove();
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: doc.college_id,
      action: 'OCR_JOB_REMOVED',
      entityType: 'ocr_job',
      entityId: doc.id,
      ipAddress: request.ip,
    });

    return { removed: true, documentId: doc.id };
  });

  // Pause & Resume Queue (Platform-level Super Admin)
  fastify.post('/api/v1/admin/ocr/queues/:queueName/pause', { preHandler: queueManage }, async (request, reply) => {
    if (request.params.queueName !== QUEUE_NAME) {
      return reply.code(404).send({ error: `Unknown queue '${request.params.queueName}'` });
    }
    const q = getDocumentQueue();
    await q.pause();
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      action: 'OCR_QUEUE_PAUSED',
      entityType: 'queue',
      entityId: QUEUE_NAME,
      ipAddress: request.ip,
    });
    return { queueName: QUEUE_NAME, paused: true };
  });

  fastify.post('/api/v1/admin/ocr/queues/:queueName/resume', { preHandler: queueManage }, async (request, reply) => {
    if (request.params.queueName !== QUEUE_NAME) {
      return reply.code(404).send({ error: `Unknown queue '${request.params.queueName}'` });
    }
    const q = getDocumentQueue();
    await q.resume();
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      action: 'OCR_QUEUE_RESUMED',
      entityType: 'queue',
      entityId: QUEUE_NAME,
      ipAddress: request.ip,
    });
    return { queueName: QUEUE_NAME, paused: false };
  });

  // Worker status
  fastify.get('/api/v1/admin/ocr/workers', { preHandler: ocrView }, async () => {
    let queuePaused = false;
    try {
      queuePaused = await getDocumentQueue().isPaused();
    } catch {
      queuePaused = false;
    }
    return {
      workers: [
        {
          id: 'embedded-ocr-worker',
          queueName: QUEUE_NAME,
          running: worker ? worker.isRunning() : false,
          paused: worker ? worker.isPaused() : false,
          queuePaused,
          concurrency: config.workerConcurrency,
          ocrConcurrency: config.ocrConcurrency,
        },
      ],
    };
  });

  // Analytics
  fastify.get('/api/v1/admin/ocr/analytics', { preHandler: ocrView }, async (request) => {
    const dbPage = await db.listOcrJobs({ page: 1, limit: 200, tenant: request.auth.tenant });
    const docs = dbPage.items || [];
    const byStatus = {};
    const byMethod = {};
    for (const d of docs) {
      byStatus[d.status] = (byStatus[d.status] || 0) + 1;
      const m = d.timings?.ocrMethod || 'pending';
      byMethod[m] = (byMethod[m] || 0) + 1;
    }
    return { totalAnalyzed: docs.length, byStatus, byMethod };
  });
}
