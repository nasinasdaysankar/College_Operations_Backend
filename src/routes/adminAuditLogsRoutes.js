import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import {
  MAX_EXPORT_ROWS,
  auditLogsRepo,
  escapeCsvCell,
  validateDateRange,
} from '../db/auditLogsRepo.js';
import { db } from '../db/index.js';

export async function registerAdminAuditLogsRoutes(fastify) {
  const viewGuard = [requireAuth, requirePermission('audit_logs.view')];
  const exportGuard = [requireAuth, requirePermission('audit_logs.export')];

  fastify.get('/api/v1/admin/audit-logs/overview', { preHandler: viewGuard }, async (request, reply) => {
    const { dateFrom = '', dateTo = '', collegeId = '', departmentId = '' } = request.query || {};
    try {
      return await auditLogsRepo.getOverview(request.auth, { dateFrom, dateTo, collegeId, departmentId });
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }
  });

  fastify.get('/api/v1/admin/audit-logs/filters', { preHandler: viewGuard }, async (request) => {
    const [options, colleges, departments] = await Promise.all([
      auditLogsRepo.getFilterOptions(request.auth),
      db.listColleges(request.auth.tenant),
      db.listDepartments(request.auth.tenant.scope === 'platform' ? null : request.auth.tenant.collegeId),
    ]);
    return {
      ...options,
      colleges,
      departments,
    };
  });

  fastify.get('/api/v1/admin/audit-logs/export', { preHandler: exportGuard }, async (request, reply) => {
    const {
      dateFrom = '',
      dateTo = '',
      collegeId = '',
      departmentId = '',
      actorId = '',
      action = '',
      entityType = '',
      result = '',
      ipAddress = '',
      search = '',
      maxRows = String(MAX_EXPORT_ROWS),
    } = request.query || {};

    const requestedMax = Math.min(MAX_EXPORT_ROWS, Math.max(1, parseInt(maxRows, 10) || MAX_EXPORT_ROWS));
    const filters = { dateFrom, dateTo, collegeId, departmentId, actorId, action, entityType, result, ipAddress, search };

    try {
      validateDateRange(dateFrom, dateTo);
      // Pre-validate tenant scope before streaming starts
      await auditLogsRepo.listAuditLogs(request.auth, { ...filters, page: 1, limit: 1 });
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }

    const exportedAt = new Date().toISOString();
    const actor = request.auth.user;

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: actor.id,
      userName: actor.fullName,
      userRole: actor.role,
      collegeId: actor.collegeId,
      departmentId: actor.departmentId,
      action: 'AUDIT_LOGS_EXPORTED',
      entityType: 'audit_log',
      entityId: actor.collegeId || 'platform',
      ipAddress: request.ip,
      details: {
        exportedAt,
        maxRows: requestedMax,
        filters: Object.fromEntries(Object.entries(filters).filter(([, v]) => Boolean(v))),
      },
    });

    const csvStream = Readable.from(
      (async function* generateCsv() {
        yield `# Exported At: ${exportedAt} | Scope: ${actor.scope} | Max Rows: ${requestedMax}\n`;
        yield [
          'ID',
          'Timestamp',
          'Actor ID',
          'User Name',
          'Role',
          'College',
          'Department',
          'Action',
          'Resource Type',
          'Resource ID',
          'Result',
          'IP Address',
          'Sanitized Details',
        ]
          .map(escapeCsvCell)
          .join(',') + '\n';

        for await (const batch of auditLogsRepo.streamExportBatches(request.auth, filters, { maxRows: requestedMax })) {
          for (const row of batch) {
            yield [
              row.id,
              row.createdAt,
              row.actorId || '',
              row.userName,
              row.userRole,
              row.collegeName,
              row.departmentName || '',
              row.action,
              row.entityType,
              row.entityId,
              row.result,
              row.ipAddress || '',
              row.details,
            ]
              .map(escapeCsvCell)
              .join(',') + '\n';
          }
        }
      })()
    );

    reply.header('Content-Type', 'text/csv; charset=utf-8');
    reply.header('Content-Disposition', `attachment; filename="audit-logs-${exportedAt.slice(0, 10)}.csv"`);
    return reply.send(csvStream);
  });

  fastify.get('/api/v1/admin/audit-logs', { preHandler: viewGuard }, async (request, reply) => {
    const {
      dateFrom = '',
      dateTo = '',
      collegeId = '',
      departmentId = '',
      actorId = '',
      action = '',
      entityType = '',
      result = '',
      ipAddress = '',
      search = '',
      sortBy = 'created_at',
      sortDir = 'desc',
      page = '1',
      limit = '25',
    } = request.query || {};

    try {
      return await auditLogsRepo.listAuditLogs(request.auth, {
        dateFrom,
        dateTo,
        collegeId,
        departmentId,
        actorId,
        action,
        entityType,
        result,
        ipAddress,
        search,
        sortBy,
        sortDir,
        page,
        limit,
      });
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }
  });

  fastify.get('/api/v1/admin/audit-logs/:id', { preHandler: viewGuard }, async (request, reply) => {
    try {
      const event = await auditLogsRepo.getAuditLogById(request.auth, request.params.id);
      if (!event) return reply.code(404).send({ error: 'Audit log event not found' });
      return event;
    } catch (err) {
      if (err.statusCode) return reply.code(err.statusCode).send({ error: err.message });
      throw err;
    }
  });
}
