import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { requireAuth, requirePermission } from '../auth/rbac.js';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { getQueueMetrics, getRedisConnection } from '../queue/documentQueue.js';

const execFileAsync = promisify(execFile);

const CACHE_TTL_MS = 15_000;
const cache = new Map();

function getCached(key) {
  const entry = cache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    cache.delete(key);
    return null;
  }
  return entry.data;
}

function setCached(key, data, ttlMs = CACHE_TTL_MS) {
  cache.set(key, { data, expiresAt: Date.now() + ttlMs });
}

export function invalidateDashboardCache() {
  cache.clear();
}

async function checkDirectoryBytes(dirPath) {
  let total = 0;
  if (!fs.existsSync(dirPath)) return 0;
  const entries = await fs.promises.readdir(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      total += await checkDirectoryBytes(full);
    } else if (entry.isFile()) {
      const st = await fs.promises.stat(full);
      total += st.size;
    }
  }
  return total;
}

export async function registerAdminDashboardRoutes(fastify, { worker = null } = {}) {
  const superAdminGuard = [requireAuth, requirePermission('*')];

  fastify.get('/api/v1/admin/dashboard/overview', { preHandler: superAdminGuard }, async () => {
    const cached = getCached('overview');
    if (cached) return cached;

    const [overview, queue] = await Promise.all([
      db.getDashboardOverview(),
      getQueueMetrics().catch(() => null),
    ]);

    const pendingOcrJobs = queue ? (queue.waiting || 0) + (queue.active || 0) + (queue.delayed || 0) : null;
    const payload = {
      ...overview,
      pendingOcrJobs,
      generatedAt: new Date().toISOString(),
    };
    setCached('overview', payload);
    return payload;
  });

  fastify.get('/api/v1/admin/dashboard/users', { preHandler: superAdminGuard }, async () => {
    const cached = getCached('users');
    if (cached) return cached;
    const data = await db.getUserAnalytics();
    setCached('users', data);
    return data;
  });

  fastify.get('/api/v1/admin/dashboard/documents', { preHandler: superAdminGuard }, async () => {
    const cached = getCached('documents');
    if (cached) return cached;
    const data = await db.getDocumentAnalytics();
    setCached('documents', data);
    return data;
  });

  fastify.get('/api/v1/admin/dashboard/ocr', { preHandler: superAdminGuard }, async () => {
    const cached = getCached('ocr');
    if (cached) return cached;
    const [ocrStats, queue] = await Promise.all([
      db.getOcrAnalytics(),
      getQueueMetrics().catch(() => null),
    ]);
    const payload = {
      queue: queue || { waiting: null, active: null, completed: null, failed: null, delayed: null },
      ...ocrStats,
    };
    setCached('ocr', payload, 5_000);
    return payload;
  });

  fastify.get('/api/v1/admin/dashboard/system-health', { preHandler: superAdminGuard }, async () => {
    const checks = [];

    // 1. Backend API
    checks.push({
      service: 'Backend API',
      status: 'Healthy',
      detail: `Uptime ${Math.round(process.uptime())}s`,
    });

    // 2. Database (PostgreSQL / SQLite)
    try {
      const dbRes = await db.ping();
      checks.push({
        service: 'Database',
        status: 'Healthy',
        detail: `Engine: ${dbRes.engine}`,
      });
    } catch {
      checks.push({ service: 'Database', status: 'Unavailable', detail: 'Database ping failed' });
    }

    // 3. Redis
    try {
      const pong = await getRedisConnection().ping();
      checks.push({
        service: 'Redis',
        status: pong === 'PONG' ? 'Healthy' : 'Degraded',
        detail: pong === 'PONG' ? 'Connected (PONG)' : 'Unexpected ping response',
      });
    } catch {
      checks.push({ service: 'Redis', status: 'Unavailable', detail: 'Redis unreachable' });
    }

    // 4. BullMQ Queue & OCR Worker
    try {
      const q = await getQueueMetrics();
      const workerRunning = worker ? worker.isRunning() : false;
      checks.push({
        service: 'BullMQ Queue',
        status: 'Healthy',
        detail: `${q.waiting || 0} waiting, ${q.active || 0} active, ${q.failed || 0} failed`,
      });
      checks.push({
        service: 'OCR Worker',
        status: workerRunning ? 'Healthy' : 'Degraded',
        detail: workerRunning ? `Running (concurrency ${config.workerConcurrency})` : 'Worker not embedded in API process',
      });
    } catch {
      checks.push({ service: 'BullMQ Queue', status: 'Unavailable', detail: 'Queue inspection failed' });
      checks.push({ service: 'OCR Worker', status: 'Unknown', detail: 'Unable to verify worker' });
    }

    // 5. Object Storage
    try {
      const objectsDir = path.join(config.storageDir, 'objects');
      await fs.promises.access(objectsDir, fs.constants.R_OK | fs.constants.W_OK);
      const diskBytes = await checkDirectoryBytes(objectsDir);
      checks.push({
        service: 'Object Storage',
        status: 'Healthy',
        detail: `Local S3-compatible store (${(diskBytes / (1024 * 1024)).toFixed(2)} MB on disk)`,
      });
    } catch {
      checks.push({ service: 'Object Storage', status: 'Unavailable', detail: 'Storage directory not writable' });
    }

    // 6. Native OCR Engine
    try {
      await execFileAsync('tesseract', ['--version']);
      checks.push({ service: 'OCR Engine', status: 'Healthy', detail: 'Native Tesseract + PDF.js' });
    } catch {
      checks.push({ service: 'OCR Engine', status: 'Degraded', detail: 'Tesseract.js WASM fallback + PDF.js' });
    }

    // 7. AI Classification Service (never mark Healthy merely because env var exists)
    if (!config.geminiApiKey) {
      checks.push({
        service: 'AI Classification',
        status: 'Degraded',
        detail: 'External LLM key not configured; using local semantic taxonomy matcher',
      });
    } else {
      checks.push({
        service: 'AI Classification',
        status: 'Unknown',
        detail: 'External provider configured (not probed to avoid quota usage)',
      });
    }

    return {
      checks,
      checkedAt: new Date().toISOString(),
    };
  });

  fastify.get('/api/v1/admin/dashboard/recent-activity', { preHandler: superAdminGuard }, async (request) => {
    const limit = Math.min(50, Math.max(1, parseInt(request.query?.limit || '20', 10) || 20));
    const logs = await db.listAuditLogs(limit);
    return {
      items: logs.map((l) => ({
        id: l.id,
        actor: l.user_name,
        role: l.user_role,
        action: l.action,
        entityType: l.entity_type || 'document',
        entityId: l.entity_id,
        result: l.result || 'SUCCESS',
        createdAt: l.created_at,
      })),
    };
  });
}
