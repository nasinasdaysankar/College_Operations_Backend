import crypto from 'node:crypto';
import fs from 'node:fs';
import { canAccessDocument, requireAuth, requirePermission } from '../auth/rbac.js';
import { archiveRepo } from '../db/archiveRepo.js';
import { db } from '../db/index.js';
import { getObjectPath, getThumbnailPath } from '../storage/localObjectStorage.js';
import { invalidateDashboardCache } from './adminDashboardRoutes.js';

export async function restoreDocumentSafely({ docId, auth, targetFolderId = null, ipAddress = null }) {
  const doc = await db.getDocument(docId);
  if (!doc) return { errorStatus: 404, error: 'Document not found' };
  if (!canAccessDocument(auth, doc)) {
    return { errorStatus: 403, error: 'Forbidden: cross-college or cross-department restore denied' };
  }
  if (!doc.is_deleted) {
    return { errorStatus: 409, error: 'Document is already active (not archived)' };
  }

  // Verify original folder still exists & is accessible, or use explicit targetFolderId
  let resolvedFolderId = targetFolderId || doc.folder_id;
  if (resolvedFolderId) {
    const folder = await archiveRepo.getFolderById(resolvedFolderId);
    if (!folder) {
      return {
        errorStatus: 409,
        error: 'Original folder no longer exists. Please select a valid destination folder before restoring.',
        requiresFolderSelection: true,
      };
    }
    if (folder.college_id && auth.user.scope !== 'platform' && folder.college_id !== auth.user.collegeId) {
      return { errorStatus: 403, error: 'Destination folder belongs to another college' };
    }
  }

  const restoredAt = new Date().toISOString();
  const updated = await db.updateDocument(doc.id, {
    isDeleted: false,
    folderId: resolvedFolderId,
    restoredAt,
    restoredBy: auth.user.fullName,
  });

  await db.logAudit({
    id: crypto.randomUUID(),
    actorId: auth.user.id,
    userName: auth.user.fullName,
    userRole: auth.user.role,
    collegeId: doc.college_id,
    departmentId: doc.department_id,
    action: 'DOCUMENT_RESTORED',
    entityType: 'document',
    entityId: doc.id,
    ipAddress,
    details: { folderId: resolvedFolderId, title: doc.title },
  });

  invalidateDashboardCache();
  return { document: updated };
}

export async function registerAdminArchivedDocumentsRoutes(fastify) {
  const archView = [requireAuth, requirePermission('documents.archive.view')];
  const archRestore = [requireAuth, requirePermission('documents.archive.restore')];
  const archDelete = [requireAuth, requirePermission('documents.archive.delete')];

  fastify.get('/api/v1/admin/archived-documents/overview', { preHandler: archView }, async (request) => {
    return archiveRepo.getOverview(request.auth.tenant);
  });

  fastify.get('/api/v1/admin/archived-documents', { preHandler: archView }, async (request) => {
    const q = request.query || {};
    return archiveRepo.listArchived({
      collegeId: q.collegeId || '',
      departmentId: q.departmentId || '',
      category: q.category || '',
      academicYear: q.academicYear || '',
      archivedBy: q.archivedBy || '',
      fileType: q.fileType || '',
      dateFrom: q.dateFrom || '',
      dateTo: q.dateTo || '',
      search: q.search || '',
      sortBy: q.sortBy || 'archived_at',
      sortDir: q.sortDir || 'desc',
      page: Math.max(1, parseInt(q.page || '1', 10) || 1),
      limit: Math.min(100, Math.max(1, parseInt(q.limit || '20', 10) || 20)),
      tenant: request.auth.tenant,
    });
  });

  fastify.get('/api/v1/admin/archived-documents/:id', { preHandler: archView }, async (request, reply) => {
    const doc = await db.getDocument(request.params.id);
    if (!doc || !doc.is_deleted) return reply.code(404).send({ error: 'Archived document not found' });
    if (!canAccessDocument(request.auth, doc)) {
      return reply.code(403).send({ error: 'Forbidden: cross-college access denied' });
    }

    const [classification, folder] = await Promise.all([
      archiveRepo.getClassificationHistory(doc.id),
      archiveRepo.getFolderById(doc.folder_id),
    ]);

    return {
      document: {
        ...doc,
        extracted_text: undefined, // Never expose extracted text in details unless explicitly permitted
      },
      folderAvailable: Boolean(folder),
      folderName: folder?.name || null,
      classificationHistory: classification,
    };
  });

  fastify.get('/api/v1/admin/archived-documents/:id/history', { preHandler: archView }, async (request, reply) => {
    const doc = await db.getDocument(request.params.id);
    if (!doc) return reply.code(404).send({ error: 'Document not found' });
    if (!canAccessDocument(request.auth, doc)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const items = await archiveRepo.getDocumentAuditHistory(doc.id);
    return { items };
  });

  fastify.post('/api/v1/admin/archived-documents/:id/restore', { preHandler: archRestore }, async (request, reply) => {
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
  });

  // Safe reference-counted permanent deletion (SUPER_ADMIN / documents.archive.delete only)
  fastify.delete('/api/v1/admin/archived-documents/:id/permanent', { preHandler: archDelete }, async (request, reply) => {
    const doc = await db.getDocument(request.params.id);
    if (!doc) return reply.code(404).send({ error: 'Document not found' });
    if (!canAccessDocument(request.auth, doc)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    if (!doc.is_deleted) {
      return reply.code(409).send({ error: 'Active documents cannot be permanently deleted. Archive the document first.' });
    }

    const otherRefs = await archiveRepo.countStorageKeyRefs(doc.storage_key, doc.id);
    await archiveRepo.hardDeleteDocumentRow(doc.id);

    let blobDeleted = false;
    if (otherRefs === 0) {
      const objPath = getObjectPath(doc.storage_key);
      if (fs.existsSync(objPath)) {
        fs.rmSync(objPath, { force: true });
        blobDeleted = true;
      }
      if (doc.thumbnail_key) {
        fs.rmSync(getThumbnailPath(doc.thumbnail_key), { force: true });
      }
    }

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: doc.college_id,
      departmentId: doc.department_id,
      action: 'DOCUMENT_PERMANENTLY_DELETED',
      entityType: 'document',
      entityId: doc.id,
      ipAddress: request.ip,
      details: { title: doc.title, blobDeleted, sharedRefsPreserved: otherRefs },
    });

    invalidateDashboardCache();
    return { deleted: true, id: doc.id, blobDeleted };
  });
}
