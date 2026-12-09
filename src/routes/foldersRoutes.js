import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { foldersRepo } from '../db/foldersRepo.js';
import { db } from '../db/index.js';

export async function registerFoldersRoutes(fastify) {
  fastify.get(
    '/api/v1/folders',
    { preHandler: [requireAuth, requirePermission('folders.view')] },
    async (request) => db.listFolders(request.auth.tenant)
  );

  fastify.get(
    '/api/v1/folders/:id',
    { preHandler: [requireAuth, requirePermission('folders.view')] },
    async (request, reply) => {
      if (request.params.id === 'all') {
        const list = await db.listFolders(request.auth.tenant);
        const all = list.find((f) => f.id === 'all');
        return all || { id: 'all', name: 'All Documents', doc_count: 0, subfolder_count: 0 };
      }
      const folder = await foldersRepo.getById(request.params.id);
      if (!folder) return reply.code(404).send({ error: 'Folder not found' });
      if (
        request.auth.user.scope !== 'platform' &&
        folder.college_id &&
        folder.college_id !== request.auth.user.collegeId
      ) {
        return reply.code(403).send({ error: 'Forbidden: cross-college folder access denied' });
      }
      return folder;
    }
  );

  fastify.post(
    '/api/v1/folders',
    { preHandler: [requireAuth, requirePermission('folders.create')] },
    async (request, reply) => {
      const {
        name,
        description = null,
        parentId = null,
        collegeId = null,
        departmentId = null,
        accessLevel = 'All Faculty',
      } = request.body || {};

      if (!name || typeof name !== 'string' || !name.trim()) {
        return reply.code(400).send({ error: 'Folder name is required' });
      }

      const isPlatform = request.auth.user.scope === 'platform';
      if (!isPlatform && collegeId && collegeId !== request.auth.user.collegeId) {
        return reply.code(403).send({ error: 'Forbidden: cannot create folder in another college' });
      }
      const effectiveCollegeId = isPlatform ? (collegeId || null) : request.auth.user.collegeId;

      if (request.auth.user.scope === 'department' && departmentId && departmentId !== request.auth.user.departmentId) {
        return reply.code(403).send({ error: 'Forbidden: cannot create folder in another department' });
      }
      const effectiveDeptId = request.auth.user.scope === 'department'
        ? request.auth.user.departmentId
        : (departmentId || null);

      let deptCode = request.auth.user.departmentCode || 'GLOBAL';
      if (effectiveDeptId) {
        const dept = await db.getDepartmentById(effectiveDeptId);
        if (!dept || (effectiveCollegeId && dept.college_id !== effectiveCollegeId)) {
          return reply.code(400).send({ error: 'Department does not belong to the selected college' });
        }
        deptCode = dept.code;
      }

      try {
        const folder = await foldersRepo.createFolder({
          name,
          description: description ? String(description).trim() : null,
          parentId,
          collegeId: effectiveCollegeId,
          departmentId: effectiveDeptId,
          department: deptCode,
          accessLevel,
        });

        await db.logAudit({
          id: crypto.randomUUID(),
          actorId: request.auth.user.id,
          userName: request.auth.user.fullName,
          userRole: request.auth.user.role,
          collegeId: effectiveCollegeId,
          departmentId: effectiveDeptId,
          action: 'FOLDER_CREATED',
          entityType: 'folder',
          entityId: folder.id,
          ipAddress: request.ip,
          details: { name: folder.name, parentId: folder.parent_id },
        });

        return reply.code(201).send(folder);
      } catch (err) {
        if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
        throw err;
      }
    }
  );

  const handleUpdateFolder = async (request, reply) => {
    const { name, description, parentId, accessLevel, departmentId } = request.body || {};
    let deptCode;
    if (departmentId !== undefined) {
      if (request.auth.user.scope === 'department' && departmentId !== request.auth.user.departmentId) {
        return reply.code(403).send({ error: 'Forbidden: cannot move folder to another department' });
      }
      if (departmentId) {
        const dept = await db.getDepartmentById(departmentId);
        if (!dept) return reply.code(400).send({ error: 'Department not found' });
        deptCode = dept.code;
      } else {
        deptCode = 'GLOBAL';
      }
    }

    try {
      const updated = await foldersRepo.updateFolder(
        request.params.id,
        { name, description, parentId, accessLevel, departmentId, department: deptCode },
        request.auth
      );

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId: updated.college_id,
        departmentId: updated.department_id,
        action: parentId !== undefined ? 'FOLDER_MOVED' : 'FOLDER_UPDATED',
        entityType: 'folder',
        entityId: updated.id,
        ipAddress: request.ip,
        details: { name: updated.name, parentId: updated.parent_id },
      });

      return updated;
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }
  };

  fastify.put(
    '/api/v1/folders/:id',
    { preHandler: [requireAuth, requirePermission('folders.update')] },
    handleUpdateFolder
  );

  fastify.patch(
    '/api/v1/folders/:id',
    { preHandler: [requireAuth, requirePermission('folders.update')] },
    handleUpdateFolder
  );

  fastify.delete(
    '/api/v1/folders/:id',
    { preHandler: [requireAuth, requirePermission('folders.delete')] },
    async (request, reply) => {
      const reassignTo = request.query?.reassignTo || request.body?.reassignTo || null;
      const unfileDocuments =
        request.query?.unfileDocuments === 'true' || Boolean(request.body?.unfileDocuments);

      try {
        const result = await foldersRepo.deleteFolderSafely(
          request.params.id,
          { reassignTo, unfileDocuments },
          request.auth
        );

        await db.logAudit({
          id: crypto.randomUUID(),
          actorId: request.auth.user.id,
          userName: request.auth.user.fullName,
          userRole: request.auth.user.role,
          collegeId: request.auth.user.collegeId,
          departmentId: request.auth.user.departmentId,
          action: 'FOLDER_DELETED',
          entityType: 'folder',
          entityId: request.params.id,
          ipAddress: request.ip,
          details: { reassignTo, unfileDocuments, preservedDocCount: result.preservedDocCount },
        });

        return result;
      } catch (err) {
        if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
        throw err;
      }
    }
  );
}
