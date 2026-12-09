import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { config } from '../config.js';
import { getQueueMetrics, getRedisConnection } from '../queue/documentQueue.js';
import { decryptSecrets, encryptSecrets, isEncryptionKeyConfigured, maskSecretFields } from '../security/secretCrypto.js';
import { db, getDbConnection } from './index.js';

const DEFAULT_INTEGRATIONS = [
  { id: 'integ_database', name: 'Primary Database', provider: 'database', category: 'Infrastructure', isConfigured: true, config: { engine: config.databaseUrl ? 'PostgreSQL' : 'SQLite Fallback' } },
  { id: 'integ_redis', name: 'Redis Cache & Broker', provider: 'redis', category: 'Infrastructure', isConfigured: Boolean(config.redisUrl), config: { mode: 'ioredis' } },
  { id: 'integ_bullmq', name: 'BullMQ OCR Queue', provider: 'bullmq', category: 'Infrastructure', isConfigured: true, config: { queueName: 'document-processing', concurrency: config.workerConcurrency } },
  { id: 'integ_storage', name: 'Document Object Storage', provider: 'object_storage', category: 'Infrastructure', isConfigured: true, config: { driver: 'local-s3-compatible' } },
  { id: 'integ_gemini', name: 'Gemini AI Classification', provider: 'gemini_ai', category: 'AI', isConfigured: Boolean(config.geminiApiKey), config: { model: 'gemini-2.5-flash', fallback: 'taxonomy-semantic' } },
  { id: 'integ_smtp', name: 'SMTP Email Service', provider: 'smtp_email', category: 'Communication', isConfigured: false, config: { host: '', port: 587, fromEmail: '' } },
  { id: 'integ_sms', name: 'SMS Gateway', provider: 'sms_gateway', category: 'Communication', isConfigured: false, config: { providerName: '', senderId: '', endpointUrl: '' } },
];

export function sanitizeIntegration(row) {
  if (!row) return null;
  let parsedConfig = {};
  try { parsedConfig = JSON.parse(row.config_json || '{}'); } catch { parsedConfig = {}; }
  const { hasSecrets, maskedFields } = maskSecretFields(row.encrypted_secrets_json);
  return {
    id: row.id,
    collegeId: row.college_id || null,
    name: row.name,
    provider: row.provider,
    category: row.category,
    isEnabled: Boolean(row.is_enabled),
    isConfigured: Boolean(row.is_configured),
    config: parsedConfig,
    hasSecrets,
    maskedSecrets: maskedFields,
    keyVersion: row.key_version || 'v1',
    connectionStatus: row.connection_status || 'Unknown',
    lastCheckedAt: row.last_checked_at || null,
    lastSuccessAt: row.last_success_at || null,
    lastFailureAt: row.last_failure_at || null,
    failureCount: Number(row.failure_count || 0),
    lastResponseMs: row.last_response_ms !== null ? Number(row.last_response_ms) : null,
    lastError: row.last_error || null,
    updatedAt: row.updated_at,
  };
}

export const integrationsRepo = {
  async ensureSeeded() {
    const { mode, pgPool, sqliteDb } = getDbConnection();
    for (const d of DEFAULT_INTEGRATIONS) {
      if (mode === 'postgres') {
        await pgPool.query(
          `INSERT INTO integrations (id, college_id, name, provider, category, is_enabled, is_configured, config_json)
           VALUES ($1, NULL, $2, $3, $4, TRUE, $5, $6) ON CONFLICT (id) DO NOTHING`,
          [d.id, d.name, d.provider, d.category, d.isConfigured, JSON.stringify(d.config)]
        );
      } else {
        sqliteDb.prepare(
          `INSERT OR IGNORE INTO integrations (id, college_id, name, provider, category, is_enabled, is_configured, config_json)
           VALUES (?, NULL, ?, ?, ?, 1, ?, ?)`
        ).run(d.id, d.name, d.provider, d.category, d.isConfigured ? 1 : 0, JSON.stringify(d.config));
      }
    }
  },

  async list({ category = '', status = '', tenant = null } = {}) {
    await this.ensureSeeded();
    const { mode, pgPool, sqliteDb } = getDbConnection();
    const isPg = mode === 'postgres';
    const where = [];
    const params = [];

    if (tenant && tenant.scope !== 'platform') {
      params.push(tenant.collegeId);
      where.push(`college_id = ${isPg ? `$${params.length}` : '?'}`);
    }
    if (category) {
      params.push(category);
      where.push(`category = ${isPg ? `$${params.length}` : '?'}`);
    }
    if (status) {
      params.push(status);
      where.push(`connection_status = ${isPg ? `$${params.length}` : '?'}`);
    }

    const sql = `SELECT * FROM integrations ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY category ASC, name ASC`;
    const rows = isPg ? (await pgPool.query(sql, params)).rows : sqliteDb.prepare(sql).all(...params);
    return rows.map(sanitizeIntegration);
  },

  async getRawById(id) {
    await this.ensureSeeded();
    const { mode, pgPool, sqliteDb } = getDbConnection();
    return mode === 'postgres'
      ? (await pgPool.query(`SELECT * FROM integrations WHERE id = $1`, [id])).rows[0] || null
      : sqliteDb.prepare(`SELECT * FROM integrations WHERE id = ?`).get(id) || null;
  },

  async getById(id) {
    return sanitizeIntegration(await this.getRawById(id));
  },

  async create({ id, collegeId = null, name, provider, category, isEnabled = true, configObj = {}, secretsObj = null }) {
    let encrypted = null;
    const hasNewSecrets = secretsObj && Object.values(secretsObj).some((v) => Boolean(v));
    if (hasNewSecrets) {
      encrypted = encryptSecrets(secretsObj); // throws MISSING_ENCRYPTION_KEY if unset (never plaintext!)
    }
    const isConfigured = Object.values(configObj || {}).some((v) => Boolean(v)) || hasNewSecrets;
    const { mode, pgPool, sqliteDb } = getDbConnection();

    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO integrations (id, college_id, name, provider, category, is_enabled, is_configured, config_json, encrypted_secrets_json)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [id, collegeId, name.trim(), provider.trim(), category.trim(), Boolean(isEnabled), isConfigured, JSON.stringify(configObj || {}), encrypted]
      );
    } else {
      sqliteDb.prepare(
        `INSERT INTO integrations (id, college_id, name, provider, category, is_enabled, is_configured, config_json, encrypted_secrets_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(id, collegeId, name.trim(), provider.trim(), category.trim(), isEnabled ? 1 : 0, isConfigured ? 1 : 0, JSON.stringify(configObj || {}), encrypted);
    }
    return this.getById(id);
  },

  async update(id, { name, configObj, secretsObj, isEnabled }) {
    const cur = await this.getRawById(id);
    if (!cur) return null;

    let mergedConfig = {};
    try { mergedConfig = JSON.parse(cur.config_json || '{}'); } catch { mergedConfig = {}; }
    if (configObj) mergedConfig = { ...mergedConfig, ...configObj };

    let nextEncrypted = cur.encrypted_secrets_json;
    const hasNewSecrets = secretsObj && Object.values(secretsObj).some((v) => Boolean(v));
    if (hasNewSecrets) {
      let existingSecrets = {};
      if (cur.encrypted_secrets_json && isEncryptionKeyConfigured()) {
        try { existingSecrets = decryptSecrets(cur.encrypted_secrets_json); } catch { existingSecrets = {}; }
      }
      const mergedSecrets = { ...existingSecrets };
      for (const [k, v] of Object.entries(secretsObj)) {
        if (v) mergedSecrets[k] = v;
      }
      nextEncrypted = encryptSecrets(mergedSecrets); // throws if key missing
    }

    const nextEnabled = isEnabled !== undefined ? Boolean(isEnabled) : Boolean(cur.is_enabled);
    const nextConfigured = Object.values(mergedConfig).some((v) => Boolean(v)) || Boolean(nextEncrypted) || Boolean(cur.is_configured);

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE integrations SET name=$1, config_json=$2, encrypted_secrets_json=$3, is_enabled=$4, is_configured=$5, updated_at=NOW() WHERE id=$6`,
        [name ? name.trim() : cur.name, JSON.stringify(mergedConfig), nextEncrypted, nextEnabled, nextConfigured, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE integrations SET name=?, config_json=?, encrypted_secrets_json=?, is_enabled=?, is_configured=?, updated_at=datetime('now') WHERE id=?`
      ).run(name ? name.trim() : cur.name, JSON.stringify(mergedConfig), nextEncrypted, nextEnabled ? 1 : 0, nextConfigured ? 1 : 0, id);
    }
    return this.getById(id);
  },

  async updateHealth(id, { status, responseMs = null, error = null }) {
    const cur = await this.getRawById(id);
    if (!cur) return null;
    const nowIso = new Date().toISOString();
    const isOk = status === 'Healthy';
    const nextSuccess = isOk ? nowIso : cur.last_success_at;
    const nextFailure = !isOk ? nowIso : cur.last_failure_at;
    const nextCount = isOk ? 0 : Number(cur.failure_count || 0) + 1;

    const { mode, pgPool, sqliteDb } = getDbConnection();
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE integrations SET connection_status=$1, last_checked_at=$2, last_success_at=$3, last_failure_at=$4, failure_count=$5, last_response_ms=$6, last_error=$7, updated_at=NOW() WHERE id=$8`,
        [status, nowIso, nextSuccess, nextFailure, nextCount, responseMs, error, id]
      );
    } else {
      sqliteDb.prepare(
        `UPDATE integrations SET connection_status=?, last_checked_at=?, last_success_at=?, last_failure_at=?, failure_count=?, last_response_ms=?, last_error=?, updated_at=datetime('now') WHERE id=?`
      ).run(status, nowIso, nextSuccess, nextFailure, nextCount, responseMs, error, id);
    }
    return this.getById(id);
  },

  async runConnectionTest(id, { fetchImpl = fetch } = {}) {
    const raw = await this.getRawById(id);
    if (!raw) return null;
    const start = performance.now();
    let parsedConfig = {};
    try { parsedConfig = JSON.parse(raw.config_json || '{}'); } catch { parsedConfig = {}; }

    let secrets = {};
    if (raw.encrypted_secrets_json) {
      secrets = decryptSecrets(raw.encrypted_secrets_json);
    }

    let status = 'Unavailable';
    let error = null;

    try {
      if (raw.provider === 'database') {
        await db.ping();
        status = 'Healthy';
      } else if (raw.provider === 'redis') {
        const pong = await getRedisConnection().ping();
        status = pong === 'PONG' ? 'Healthy' : 'Degraded';
      } else if (raw.provider === 'bullmq') {
        await getQueueMetrics();
        status = 'Healthy';
      } else if (raw.provider === 'object_storage') {
        const probeFile = path.join(config.storageDir, 'tmp', `probe-${Date.now()}.tmp`);
        fs.mkdirSync(path.dirname(probeFile), { recursive: true });
        await fs.promises.writeFile(probeFile, 'ok');
        await fs.promises.rm(probeFile, { force: true });
        status = 'Healthy';
      } else if (raw.provider === 'gemini_ai') {
        const apiKey = secrets.apiKey || config.geminiApiKey;
        if (!apiKey) {
          status = 'Degraded';
          error = 'No Gemini API key configured; using local semantic taxonomy fallback.';
        } else {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 5000);
          try {
            const res = await fetchImpl(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`, {
              signal: controller.signal,
            });
            if (!res.ok) throw new Error(`Provider returned HTTP ${res.status}`);
            status = 'Healthy';
          } finally {
            clearTimeout(timer);
          }
        }
      } else if (raw.provider === 'smtp_email') {
        if (!parsedConfig.host || !parsedConfig.port) {
          status = 'Unavailable';
          error = 'SMTP host and port are not configured.';
        } else {
          await new Promise((resolve, reject) => {
            const sock = net.createConnection({ host: parsedConfig.host, port: Number(parsedConfig.port) });
            sock.setTimeout(4000);
            sock.on('connect', () => { sock.destroy(); resolve(); });
            sock.on('timeout', () => { sock.destroy(); reject(new Error('SMTP connection timed out')); });
            sock.on('error', (err) => { sock.destroy(); reject(err); });
          });
          status = 'Healthy';
        }
      } else if (raw.provider === 'sms_gateway') {
        if (!parsedConfig.endpointUrl) {
          status = 'Unavailable';
          error = 'SMS gateway endpoint URL is not configured.';
        } else {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 4000);
          try {
            const res = await fetchImpl(parsedConfig.endpointUrl, { method: 'HEAD', signal: controller.signal });
            if (!res.ok && res.status >= 500) throw new Error(`Gateway returned HTTP ${res.status}`);
            status = 'Healthy';
          } finally {
            clearTimeout(timer);
          }
        }
      }
    } catch (err) {
      status = 'Unavailable';
      // Sanitize error message so no URL query keys or credentials leak
      error = String(err.message || 'Connection test failed').replace(/key=[^&\s]+/gi, 'key=***');
    }

    const responseMs = Math.round(performance.now() - start);
    return this.updateHealth(id, { status, responseMs, error });
  },
};
