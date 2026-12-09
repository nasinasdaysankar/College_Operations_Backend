import crypto from 'node:crypto';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { db } from '../db/index.js';
import { taxonomyRepo } from '../db/taxonomyRepo.js';

function buildCategoryTree(flat) {
  const map = new Map();
  const roots = [];
  for (const c of flat) {
    map.set(c.id, { ...c, children: [] });
  }
  for (const node of map.values()) {
    if (node.parent_id && map.has(node.parent_id)) {
      map.get(node.parent_id).children.push(node);
    } else {
      roots.push(node);
    }
  }
  return roots;
}

export async function registerAdminDocumentCategoriesRoutes(fastify) {
  const catView = [requireAuth, requirePermission('documents.categories.view')];
  const catManage = [requireAuth, requirePermission('documents.categories.manage')];
  const taxView = [requireAuth, requirePermission('documents.taxonomy.view')];
  const taxManage = [requireAuth, requirePermission('documents.taxonomy.manage')];

  // Overview + List
  fastify.get('/api/v1/admin/document-categories', { preHandler: catView }, async (request) => {
    const { collegeId = null, includeInactive = 'true', search = '' } = request.query || {};
    const items = await taxonomyRepo.listCategories({
      collegeId,
      includeInactive: includeInactive === 'true',
      search,
      tenant: request.auth.tenant,
    });
    const version = await taxonomyRepo.getTaxonomyVersion(
      request.auth.user.scope === 'platform' ? collegeId : request.auth.user.collegeId
    );
    return { items, taxonomyVersion: version };
  });

  fastify.get('/api/v1/admin/document-categories/tree', { preHandler: catView }, async (request) => {
    const { collegeId = null, includeInactive = 'false' } = request.query || {};
    const items = await taxonomyRepo.listCategories({
      collegeId,
      includeInactive: includeInactive === 'true',
      tenant: request.auth.tenant,
    });
    return { tree: buildCategoryTree(items) };
  });

  fastify.get('/api/v1/admin/document-categories/:id', { preHandler: catView }, async (request, reply) => {
    const cat = await taxonomyRepo.getCategoryById(request.params.id);
    if (!cat) return reply.code(404).send({ error: 'Category not found' });
    if (request.auth.user.scope !== 'platform' && cat.college_id && cat.college_id !== request.auth.user.collegeId) {
      return reply.code(403).send({ error: 'Forbidden: cross-college category access denied' });
    }
    return cat;
  });

  fastify.post('/api/v1/admin/document-categories', { preHandler: catManage }, async (request, reply) => {
    const body = request.body || {};
    if (!body.name || !body.code) {
      return reply.code(400).send({ error: 'Category name and code are required' });
    }

    // College Admin cannot create platform-wide (null college_id) categories
    const effectiveCollegeId = request.auth.user.scope === 'platform'
      ? (body.collegeId || null)
      : request.auth.user.collegeId;

    if (request.auth.user.scope !== 'platform' && !effectiveCollegeId) {
      return reply.code(403).send({ error: 'Only SUPER_ADMIN can create platform-wide categories' });
    }

    const dup = await taxonomyRepo.findCategoryByCodeInScope(effectiveCollegeId, body.code);
    if (dup) {
      return reply.code(409).send({ error: `Category code '${body.code.toUpperCase()}' already exists in this scope` });
    }

    if (body.parentId) {
      const parent = await taxonomyRepo.getCategoryById(body.parentId);
      if (!parent) return reply.code(400).send({ error: 'Parent category not found' });
      if (parent.college_id && effectiveCollegeId && parent.college_id !== effectiveCollegeId) {
        return reply.code(400).send({ error: 'Parent category belongs to another college' });
      }
    }

    const id = `cat_${crypto.randomUUID().slice(0, 12)}`;
    const created = await taxonomyRepo.createCategory({
      id,
      collegeId: effectiveCollegeId,
      parentId: body.parentId || null,
      name: body.name,
      code: body.code,
      description: body.description,
      categoryType: body.categoryType || 'GENERAL',
      module: body.module || 'documents',
      keywords: Array.isArray(body.keywords) ? body.keywords : String(body.keywords || '').split(',').map((s) => s.trim()).filter(Boolean),
      sortOrder: body.sortOrder || 0,
      createdBy: request.auth.user.id,
    });

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: effectiveCollegeId,
      action: 'DOCUMENT_CATEGORY_CREATED',
      entityType: 'document_category',
      entityId: id,
      ipAddress: request.ip,
      details: { code: created.code, name: created.name },
    });

    return reply.code(201).send(created);
  });

  fastify.put('/api/v1/admin/document-categories/:id', { preHandler: catManage }, async (request, reply) => {
    const cur = await taxonomyRepo.getCategoryById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Category not found' });

    if (request.auth.user.scope !== 'platform') {
      if (!cur.college_id || cur.college_id !== request.auth.user.collegeId) {
        return reply.code(403).send({ error: 'Forbidden: cannot modify platform-wide or another college category' });
      }
    }

    const body = request.body || {};
    if (body.parentId !== undefined && (await taxonomyRepo.wouldCreateCycle(cur.id, body.parentId))) {
      return reply.code(400).send({ error: 'Circular parent category relationship is not allowed' });
    }

    if (body.code && body.code.trim().toUpperCase() !== cur.code) {
      const dup = await taxonomyRepo.findCategoryByCodeInScope(cur.college_id, body.code);
      if (dup) return reply.code(409).send({ error: 'Category code already exists in this scope' });
    }

    const keywords = body.keywords !== undefined
      ? (Array.isArray(body.keywords) ? body.keywords : String(body.keywords || '').split(',').map((s) => s.trim()).filter(Boolean))
      : undefined;

    const updated = await taxonomyRepo.updateCategory(cur.id, { ...body, keywords });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: 'DOCUMENT_CATEGORY_UPDATED',
      entityType: 'document_category',
      entityId: cur.id,
      ipAddress: request.ip,
      details: { updatedFields: Object.keys(body) },
    });
    return updated;
  });

  fastify.patch('/api/v1/admin/document-categories/:id/status', { preHandler: catManage }, async (request, reply) => {
    const cur = await taxonomyRepo.getCategoryById(request.params.id);
    if (!cur) return reply.code(404).send({ error: 'Category not found' });
    if (request.auth.user.scope !== 'platform' && (!cur.college_id || cur.college_id !== request.auth.user.collegeId)) {
      return reply.code(403).send({ error: 'Forbidden' });
    }
    const { isActive } = request.body || {};
    if (typeof isActive !== 'boolean') {
      return reply.code(400).send({ error: 'isActive boolean is required' });
    }
    const updated = await taxonomyRepo.updateCategory(cur.id, { isActive });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: cur.college_id,
      action: isActive ? 'DOCUMENT_TAXONOMY_CHANGED' : 'DOCUMENT_CATEGORY_DEACTIVATED',
      entityType: 'document_category',
      entityId: cur.id,
      ipAddress: request.ip,
      details: { isActive },
    });
    return updated;
  });

  // --- NAAC Hierarchy ---
  fastify.get('/api/v1/admin/document-categories/naac', { preHandler: taxView }, async (request) => {
    const hierarchy = await taxonomyRepo.getNaacHierarchy({
      collegeId: request.query?.collegeId || null,
      tenant: request.auth.tenant,
    });
    return { criteria: hierarchy };
  });

  fastify.post('/api/v1/admin/document-categories/naac/criteria', { preHandler: taxManage }, async (request, reply) => {
    const { collegeId: reqCol, code, title, description = null, sortOrder = 0 } = request.body || {};
    if (!code || !title) return reply.code(400).send({ error: 'code and title are required' });
    const collegeId = request.auth.user.scope === 'platform' ? (reqCol || null) : request.auth.user.collegeId;
    try {
      const id = `naac_c_${crypto.randomUUID().slice(0, 10)}`;
      const created = await taxonomyRepo.createNaacCriterion({ id, collegeId, code, title, description, sortOrder });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'NAAC_CRITERION_CREATED',
        entityType: 'naac_criterion',
        entityId: id,
        ipAddress: request.ip,
        details: { code, title },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: 'NAAC criterion code already exists in this scope' });
    }
  });

  fastify.post('/api/v1/admin/document-categories/naac/subcriteria', { preHandler: taxManage }, async (request, reply) => {
    const { collegeId: reqCol, criterionId, code, title, description = null, sortOrder = 0 } = request.body || {};
    if (!criterionId || !code || !title) return reply.code(400).send({ error: 'criterionId, code, and title are required' });
    const collegeId = request.auth.user.scope === 'platform' ? (reqCol || null) : request.auth.user.collegeId;
    try {
      const id = `naac_s_${crypto.randomUUID().slice(0, 10)}`;
      const created = await taxonomyRepo.createNaacSubcriterion({ id, collegeId, criterionId, code, title, description, sortOrder });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'NAAC_SUBCRITERION_CREATED',
        entityType: 'naac_subcriterion',
        entityId: id,
        ipAddress: request.ip,
        details: { criterionId, code, title },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: 'Subcriterion code already exists under this criterion' });
    }
  });

  fastify.post('/api/v1/admin/document-categories/naac/indicators', { preHandler: taxManage }, async (request, reply) => {
    const { collegeId: reqCol, subcriterionId, code, title, description = null, sortOrder = 0 } = request.body || {};
    if (!subcriterionId || !code || !title) return reply.code(400).send({ error: 'subcriterionId, code, and title are required' });
    const collegeId = request.auth.user.scope === 'platform' ? (reqCol || null) : request.auth.user.collegeId;
    try {
      const id = `naac_i_${crypto.randomUUID().slice(0, 10)}`;
      const created = await taxonomyRepo.createNaacIndicator({ id, collegeId, subcriterionId, code, title, description, sortOrder });
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: request.auth.user.id,
        userName: request.auth.user.fullName,
        userRole: request.auth.user.role,
        collegeId,
        action: 'NAAC_INDICATOR_CREATED',
        entityType: 'naac_indicator',
        entityId: id,
        ipAddress: request.ip,
        details: { subcriterionId, code, title },
      });
      return reply.code(201).send(created);
    } catch {
      return reply.code(409).send({ error: 'Indicator code already exists under this subcriterion' });
    }
  });

  // --- Mappings ---
  fastify.get('/api/v1/admin/document-categories/mappings', { preHandler: taxView }, async (request) => {
    const items = await taxonomyRepo.listMappings({
      collegeId: request.query?.collegeId || '',
      tenant: request.auth.tenant,
    });
    return { items };
  });

  fastify.post('/api/v1/admin/document-categories/mappings', { preHandler: taxManage }, async (request, reply) => {
    const body = request.body || {};
    const collegeId = request.auth.user.scope === 'platform' ? body.collegeId : request.auth.user.collegeId;
    if (!collegeId || !body.categoryId) {
      return reply.code(400).send({ error: 'collegeId and categoryId are required' });
    }
    const cat = await taxonomyRepo.getCategoryById(body.categoryId);
    if (!cat || (cat.college_id && cat.college_id !== collegeId)) {
      return reply.code(400).send({ error: 'Category does not belong to the selected college' });
    }
    if (body.departmentId) {
      const dept = await db.getDepartmentById(body.departmentId);
      if (!dept || dept.college_id !== collegeId) {
        return reply.code(400).send({ error: 'Department does not belong to the selected college' });
      }
    }

    const id = `map_${crypto.randomUUID().slice(0, 10)}`;
    const created = await taxonomyRepo.createMapping({ id, ...body, collegeId });
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId,
      departmentId: body.departmentId || null,
      action: 'DOCUMENT_CATEGORY_MAPPED',
      entityType: 'document_category_mapping',
      entityId: id,
      ipAddress: request.ip,
      details: { categoryId: body.categoryId, departmentId: body.departmentId || null },
    });
    return reply.code(201).send(created);
  });
}
