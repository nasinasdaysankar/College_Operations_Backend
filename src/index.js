import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import multipart from '@fastify/multipart';
import rateLimit from '@fastify/rate-limit';
import Fastify from 'fastify';
import { canAccessDocument, requireAuth, requirePermission } from './auth/rbac.js';
import { ALLOWED_MIME_TYPES, config } from './config.js';
import { db, getDbMode, initDb } from './db/index.js';
import { securityRepo } from './db/securityRepo.js';
import { taxonomyRepo } from './db/taxonomyRepo.js';
import {
  closeQueue,
  enqueueDocumentProcessing,
  getQueueMetrics,
  initQueueEvents,
  statusBus,
} from './queue/documentQueue.js';
import { closeNotificationQueue, startNotificationWorker } from './queue/notificationQueue.js';
import { registerAdminAcademicRoutes } from './routes/adminAcademicRoutes.js';
import { registerAdminAccessControlRoutes } from './routes/adminAccessControlRoutes.js';
import { registerAdminArchivedDocumentsRoutes, restoreDocumentSafely } from './routes/adminArchivedDocumentsRoutes.js';
import { registerAdminAuditLogsRoutes } from './routes/adminAuditLogsRoutes.js';
import { registerAdminCollegesDepartmentsRoutes } from './routes/adminCollegesDepartmentsRoutes.js';
import { registerAdminDashboardRoutes, invalidateDashboardCache } from './routes/adminDashboardRoutes.js';
import { registerAdminIntegrationsRoutes } from './routes/adminIntegrationsRoutes.js';
import { registerAdminNotificationsRoutes } from './routes/adminNotificationsRoutes.js';
import { registerAdminSecurityRoutes } from './routes/adminSecurityRoutes.js';
import { registerAdminDocumentCategoriesRoutes } from './routes/adminDocumentCategoriesRoutes.js';
import { registerAdminOcrRoutes } from './routes/adminOcrRoutes.js';
import { registerAdminStudentsRoutes } from './routes/adminStudentsRoutes.js';
import { registerAdminUsersRoutes } from './routes/adminUsersRoutes.js';
import { registerAuthRoutes } from './routes/authRoutes.js';
import { registerFoldersRoutes } from './routes/foldersRoutes.js';
import {
  createReadStream,
  ensureStorageDirs,
  generatePresignedToken,
  getThumbnailPath,
  storeStreamWithChecksum,
  verifyPresignedToken,
} from './storage/localObjectStorage.js';
import { startWorker } from './worker.js';

export async function buildApp({ startEmbeddedWorker = true } = {}) {
  await initDb();
  await securityRepo.ensurePolicySeeded();
  ensureStorageDirs();
  initQueueEvents();

  const fastify = Fastify({ logger: false });

  await fastify.register(helmet, {
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    contentSecurityPolicy: false,
  });

  await fastify.register(cookie);

  await fastify.register(cors, {
    credentials: true,
    origin(origin, cb) {
      if (
        !origin ||
        config.corsAllowedOrigins.includes(origin) ||
        /^https:\/\/college-academic-operations(?:-[a-z0-9-]+)?\.vercel\.app$/i.test(origin)
      ) {
        cb(null, true);
      } else {
        cb(null, false);
      }
    },
  });

  await fastify.register(rateLimit, {
    global: true,
    max: 300,
    timeWindow: '1 minute',
  });

  await fastify.register(multipart, {
    limits: { fileSize: config.maxFileSizeBytes, files: 1 },
  });

  // Allow raw binary stream for presigned direct-upload
  fastify.addContentTypeParser('*', (request, payload, done) => {
    done(null, payload);
  });

  const worker = startEmbeddedWorker ? startWorker() : null;
  const notificationWorker = startEmbeddedWorker ? startNotificationWorker() : null;

  // Public health check (no sensitive data)
  fastify.get('/api/v1/health', async () => ({
    ok: true,
    dbMode: getDbMode(),
  }));

  // Authentication & Admin routes
  await registerAuthRoutes(fastify);
  await registerAdminDashboardRoutes(fastify, { worker });
  await registerAdminUsersRoutes(fastify);
  await registerAdminCollegesDepartmentsRoutes(fastify);
  await registerAdminAcademicRoutes(fastify);
  await registerAdminDocumentCategoriesRoutes(fastify);
  await registerAdminOcrRoutes(fastify, { worker });
  await registerAdminArchivedDocumentsRoutes(fastify);
  await registerAdminAccessControlRoutes(fastify);
  await registerAdminIntegrationsRoutes(fastify);
  await registerAdminSecurityRoutes(fastify);
  await registerAdminNotificationsRoutes(fastify);
  await registerAdminAuditLogsRoutes(fastify);
  await registerAdminStudentsRoutes(fastify);
  await registerFoldersRoutes(fastify);

  // Protected queue metrics
  fastify.get(
    '/api/v1/queue/metrics',
    { preHandler: [requireAuth, requirePermission('ocr.view')] },
    async () => getQueueMetrics()
  );

  // Protected SSE stream with tenant filtering
  fastify.get(
    '/api/v1/documents/events',
    { preHandler: [requireAuth, requirePermission('documents.view')] },
    (request, reply) => {
      reply.raw.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      reply.raw.write(`data: ${JSON.stringify({ type: 'connected', ts: Date.now() })}\n\n`);

      const auth = request.auth;
      const onStatus = async (payload) => {
        if (!payload?.documentId) return;
        if (auth.user.scope !== 'platform') {
          const doc = await db.getDocument(payload.documentId);
          if (!canAccessDocument(auth, doc)) return;
        }
        reply.raw.write(`data: ${JSON.stringify(payload)}\n\n`);
      };
      statusBus.on('status', onStatus);

      request.raw.on('close', () => {
        statusBus.off('status', onStatus);
      });
    }
  );

  // Step 1 of Presigned Direct Upload (requires documents.create + binds user/college/dept into token)
  fastify.post(
    '/api/v1/documents/presign',
    { preHandler: [requireAuth, requirePermission('documents.create')] },
    async (request, reply) => {
      const { filename, mimeType, fileSize } = request.body || {};
      if (!filename || !mimeType) {
        return reply.code(400).send({ error: 'filename and mimeType are required' });
      }
      if (!ALLOWED_MIME_TYPES.has(mimeType)) {
        return reply.code(415).send({ error: `Unsupported MIME type: ${mimeType}` });
      }
      if (fileSize && Number(fileSize) > config.maxFileSizeBytes) {
        return reply.code(413).send({ error: 'File exceeds maximum allowed size (50MB)' });
      }

      const token = generatePresignedToken(
        {
          filename,
          mimeType,
          userId: request.auth.user.id,
          collegeId: request.auth.user.collegeId,
          departmentId: request.auth.user.departmentId,
        },
        300
      );
      return {
        uploadUrl: `/api/v1/documents/direct-upload?token=${encodeURIComponent(token)}`,
        token,
        expiresInSeconds: 300,
      };
    }
  );

  // Step 2 of Presigned Direct Upload: verifies HMAC token bound to user/tenant
  fastify.put('/api/v1/documents/direct-upload', async (request, reply) => {
    const token = request.query?.token;
    const claims = verifyPresignedToken(token);
    if (!claims || !claims.userId) {
      return reply.code(401).send({ error: 'Invalid or expired presigned upload token' });
    }

    const stored = await storeStreamWithChecksum(request.body);
    return {
      storageKey: stored.storageKey,
      sha256: stored.sha256,
      byteCount: stored.byteCount,
      filename: claims.filename,
      mimeType: claims.mimeType,
    };
  });

  // Step 3: Finalize presigned upload with authenticated user/tenant context
  fastify.post(
    '/api/v1/documents/complete',
    { preHandler: [requireAuth, requirePermission('documents.create')] },
    async (request, reply) => {
      const start = performance.now();
      const {
        storageKey,
        sha256,
        byteCount,
        filename,
        mimeType,
        title,
        academicYear = '2026-27',
        clientChecksum,
      } = request.body || {};

      if (!storageKey || !sha256 || !filename) {
        return reply.code(400).send({ error: 'Missing required upload completion fields' });
      }
      if (clientChecksum && clientChecksum !== sha256) {
        return reply.code(400).send({ error: 'Checksum mismatch detected' });
      }

      const { user } = request.auth;
      const existing = await db.findDocumentByChecksum(sha256, user.collegeId);
      if (existing) {
        return reply.code(200).send({
          duplicate: true,
          message: 'Identical document already exists; returning cached record.',
          document: existing,
          ackMs: Math.round(performance.now() - start),
        });
      }

      const docId = crypto.randomUUID();
      const doc = await db.createDocument({
        id: docId,
        title: title || filename,
        originalFilename: path.basename(filename),
        mimeType: mimeType || 'application/pdf',
        fileSizeBytes: Number(byteCount || 0),
        sha256Hash: sha256,
        storageKey,
        collegeId: user.collegeId,
        departmentId: user.departmentId,
        ownerUserId: user.id,
        department: user.departmentCode || 'GLOBAL',
        academicYear,
        uploadedBy: user.fullName,
        status: 'uploaded',
        timings: { uploadAckMs: Math.round(performance.now() - start) },
      });

      await enqueueDocumentProcessing(docId, {
        actorId: user.id,
        collegeId: user.collegeId,
        departmentId: user.departmentId,
      });
      invalidateDashboardCache();
      statusBus.emit('status', { documentId: docId, status: 'uploaded', ts: Date.now() });

      return reply.code(201).send({
        duplicate: false,
        document: doc,
        ackMs: Math.round(performance.now() - start),
      });
    }
  );

  // Streaming multipart upload (trusted server-side user/college/department)
  fastify.post(
    '/api/v1/documents/upload',
    { preHandler: [requireAuth, requirePermission('documents.create')] },
    async (request, reply) => {
      const start = performance.now();
      const part = await request.file();
      if (!part) {
        return reply.code(400).send({ error: 'No file provided' });
      }
      if (!ALLOWED_MIME_TYPES.has(part.mimetype)) {
        part.file.resume();
        return reply.code(415).send({ error: `Unsupported MIME type: ${part.mimetype}` });
      }

      let stored;
      try {
        stored = await storeStreamWithChecksum(part.file);
      } catch (err) {
        return reply.code(413).send({ error: err.message });
      }

      const fields = part.fields || {};
      const fieldVal = (name, fallback) => (fields[name]?.value ? String(fields[name].value) : fallback);
      const { user } = request.auth;

      const existing = await db.findDocumentByChecksum(stored.sha256, user.collegeId);
      if (existing) {
        return reply.code(200).send({
          duplicate: true,
          message: 'Duplicate file detected via SHA-256 checksum.',
          document: existing,
          ackMs: Math.round(performance.now() - start),
        });
      }

      const docId = crypto.randomUUID();
      const safeFilename = path.basename(part.filename || 'document.pdf');
      const doc = await db.createDocument({
        id: docId,
        title: fieldVal('title', safeFilename),
        originalFilename: safeFilename,
        mimeType: part.mimetype,
        fileSizeBytes: stored.byteCount,
        sha256Hash: stored.sha256,
        storageKey: stored.storageKey,
        collegeId: user.collegeId,
        departmentId: user.departmentId,
        ownerUserId: user.id,
        department: user.departmentCode || 'GLOBAL',
        academicYear: fieldVal('academicYear', '2026-27'),
        uploadedBy: user.fullName,
        status: 'uploaded',
        timings: { uploadAckMs: Math.round(performance.now() - start) },
      });

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: user.id,
        userName: user.fullName,
        userRole: user.role,
        collegeId: user.collegeId,
        departmentId: user.departmentId,
        action: 'DOCUMENT_UPLOADED',
        entityType: 'document',
        entityId: docId,
        ipAddress: request.ip,
      });

      await enqueueDocumentProcessing(docId, {
        actorId: user.id,
        collegeId: user.collegeId,
        departmentId: user.departmentId,
      });
      invalidateDashboardCache();
      statusBus.emit('status', { documentId: docId, status: 'uploaded', ts: Date.now() });

      return reply.code(201).send({
        duplicate: false,
        document: doc,
        ackMs: Math.round(performance.now() - start),
      });
    }
  );

  // Tenant-filtered document listing
  fastify.get(
    '/api/v1/documents',
    { preHandler: [requireAuth, requirePermission('documents.view')] },
    async (request) => {
      const { folderId = 'all', search = '', page = '1', limit = '25', archived = 'false' } = request.query || {};
      return db.listDocuments({
        folderId,
        search,
        page: Math.max(1, parseInt(page, 10) || 1),
        limit: Math.min(100, Math.max(1, parseInt(limit, 10) || 25)),
        includeDeleted: archived === 'true',
        tenant: request.auth.tenant,
      });
    }
  );

  fastify.get(
    '/api/v1/documents/:id',
    { preHandler: [requireAuth, requirePermission('documents.view')] },
    async (request, reply) => {
      const doc = await db.getDocument(request.params.id);
      if (!doc) return reply.code(404).send({ error: 'Document not found' });
      if (!canAccessDocument(request.auth, doc)) {
        return reply.code(403).send({ error: 'Forbidden: document belongs to another college or department' });
      }
      return doc;
    }
  );

  fastify.get(
    '/api/v1/documents/:id/download',
    { preHandler: [requireAuth, requirePermission('documents.download')] },
    async (request, reply) => {
      const doc = await db.getDocument(request.params.id);
      if (!doc) return reply.code(404).send({ error: 'Document not found' });
      if (!canAccessDocument(request.auth, doc)) {
        return reply.code(403).send({ error: 'Forbidden: document belongs to another college or department' });
      }
      const stream = createReadStream(doc.storage_key);
      if (!stream) return reply.code(404).send({ error: 'Stored file missing' });

      const inline = request.query?.inline === '1';
      reply.header('Content-Type', doc.mime_type || 'application/octet-stream');
      reply.header(
        'Content-Disposition',
        `${inline ? 'inline' : 'attachment'}; filename="${doc.original_filename.replace(/"/g, '')}"`
      );
      return reply.send(stream);
    }
  );

  fastify.get(
    '/api/v1/documents/:id/thumbnail',
    { preHandler: [requireAuth, requirePermission('documents.view')] },
    async (request, reply) => {
      const doc = await db.getDocument(request.params.id);
      if (!doc || !doc.thumbnail_key) return reply.code(404).send({ error: 'Thumbnail not found' });
      if (!canAccessDocument(request.auth, doc)) {
        return reply.code(403).send({ error: 'Forbidden' });
      }
      const thumbPath = getThumbnailPath(doc.thumbnail_key);
      if (!fs.existsSync(thumbPath)) return reply.code(404).send({ error: 'Thumbnail file missing' });
      reply.header('Content-Type', 'image/webp');
      return reply.send(fs.createReadStream(thumbPath));
    }
  );

  fastify.put(
    '/api/v1/documents/:id/metadata',
    { preHandler: [requireAuth, requirePermission('documents.update')] },
    async (request, reply) => {
      const doc = await db.getDocument(request.params.id);
      if (!doc) return reply.code(404).send({ error: 'Document not found' });
      if (!canAccessDocument(request.auth, doc)) {
        return reply.code(403).send({ error: 'Forbidden: cross-tenant modification denied' });
      }
      const { title, folderId, category, academicYear, confirm = true } = request.body || {};

      const folders = await db.listFolders(request.auth.tenant);
      const matched = folders.find((f) => f.id === folderId || f.name === category);

      const updated = await db.updateDocument(doc.id, {
        title: title ?? doc.title,
        folderId: matched ? matched.id : doc.folder_id,
        category: matched ? matched.name : (category ?? doc.category),
        academicYear: academicYear ?? doc.academic_year,
        status: confirm ? 'automatically_filed' : doc.status,
      });
      if (confirm) {
        await taxonomyRepo.confirmClassification(doc.id, {
          finalCategoryId: matched ? matched.id : null,
          finalCategoryName: updated.category,
          confirmedBy: request.auth.user.id,
        });
      }
      statusBus.emit('status', {
        documentId: doc.id,
        status: updated.status,
        folderId: updated.folder_id,
        category: updated.category,
        ts: Date.now(),
      });
      return updated;
    }
  );

  fastify.delete(
    '/api/v1/documents/:id',
    { preHandler: [requireAuth, requirePermission('documents.delete')] },
    async (request, reply) => {
      const doc = await db.getDocument(request.params.id);
      if (!doc) return reply.code(404).send({ error: 'Document not found' });
      if (!canAccessDocument(request.auth, doc)) {
        return reply.code(403).send({ error: 'Forbidden: cross-tenant deletion denied' });
      }
      if (doc.is_deleted) {
        return reply.code(409).send({ error: 'Document is already archived' });
      }
      await db.updateDocument(request.params.id, {
        isDeleted: true,
        archivedAt: new Date().toISOString(),
        archivedBy: request.auth.user.fullName,
      });
      invalidateDashboardCache();
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: request.auth.user.collegeId,
        action: 'DOCUMENT_ARCHIVED',
        entityType: 'document',
        entityId: doc.id,
        ipAddress: request.ip,
      });
      return { deleted: true, id: request.params.id };
    }
  );

  fastify.post(
    '/api/v1/documents/:id/restore',
    { preHandler: [requireAuth, requirePermission('documents.restore')] },
    async (request, reply) => {
      const result = await restoreDocumentSafely({
        docId: request.params.id,
        auth: request.auth,
        targetFolderId: request.body?.targetFolderId || null,
        ipAddress: request.ip,
      });
      if (result.errorStatus) {
        return reply.code(result.errorStatus).send({
          error: result.error,
          requiresFolderSelection: Boolean(result.requiresFolderSelection),
        });
      }
      return result.document;
    }
  );

  fastify.addHook('onClose', async () => {
    if (worker) await worker.close();
    if (notificationWorker) await notificationWorker.close();
    await closeNotificationQueue();
    await closeQueue();
  });

  return fastify;
}

if (process.argv[1]?.endsWith('index.js')) {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: config.port, host: '0.0.0.0' });
  console.log(`[server] CollegeOps API listening on http://localhost:${config.port} (db=${getDbMode()})`);
}
