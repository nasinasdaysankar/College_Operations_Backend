import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';
import { config, TAXONOMY } from '../config.js';
import { PERMISSIONS_SEED, ROLE_PERMISSION_MAP, ROLES_SEED } from './seedRbac.js';

const { Pool } = pg;

let pgPool = null;
let sqliteDb = null;
let mode = 'sqlite';

const DEFAULT_FOLDERS = [
  { id: 'all', name: 'All Documents', slug: 'all', parent_id: null, access_level: 'All Faculty' },
  ...TAXONOMY.map((t) => ({
    id: t.id,
    name: t.name,
    slug: t.id,
    parent_id: null,
    access_level: 'All Faculty',
  })),
];

function ensureSqliteColumn(table, column, defSql) {
  const cols = sqliteDb.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === column)) {
    sqliteDb.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${defSql}`);
  }
}

function initSqlite() {
  fs.mkdirSync(config.storageDir, { recursive: true });
  const dbPath = path.join(config.storageDir, 'college_ops.db');
  sqliteDb = new DatabaseSync(dbPath);
  sqliteDb.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS colleges (
      id TEXT PRIMARY KEY,
      code TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      college_type TEXT,
      university_affiliation TEXT,
      address TEXT,
      city TEXT,
      state TEXT,
      country TEXT,
      postal_code TEXT,
      contact_email TEXT,
      contact_phone TEXT,
      website TEXT,
      logo_url TEXT,
      establishment_year INTEGER,
      accreditation_info TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS departments (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      code TEXT NOT NULL,
      name TEXT NOT NULL,
      description TEXT,
      hod_user_id TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS roles (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      description TEXT,
      scope TEXT NOT NULL DEFAULT 'department',
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS permissions (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      description TEXT,
      module TEXT NOT NULL,
      action TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS role_permissions (
      role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
      permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
      PRIMARY KEY (role_id, permission_id)
    );
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE SET NULL,
      department_id TEXT REFERENCES departments(id) ON DELETE SET NULL,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT,
      employee_id TEXT,
      designation TEXT,
      password_hash TEXT NOT NULL,
      role_id TEXT NOT NULL REFERENCES roles(id),
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      email_verified INTEGER NOT NULL DEFAULT 0,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      last_login_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_users_college ON users(college_id);
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      refresh_token_hash TEXT NOT NULL UNIQUE,
      user_agent TEXT,
      ip_address TEXT,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      last_used_at TEXT DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS folders (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      parent_id TEXT,
      college_id TEXT,
      department TEXT DEFAULT 'GLOBAL',
      access_level TEXT DEFAULT 'All Faculty',
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      original_filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      file_size_bytes INTEGER NOT NULL,
      sha256_hash TEXT NOT NULL,
      storage_key TEXT NOT NULL,
      thumbnail_key TEXT,
      page_count INTEGER DEFAULT 1,
      folder_id TEXT,
      college_id TEXT,
      department_id TEXT,
      owner_user_id TEXT,
      category TEXT NOT NULL DEFAULT 'Uncategorized',
      document_type TEXT,
      department TEXT NOT NULL DEFAULT 'CSE',
      academic_year TEXT NOT NULL DEFAULT '2026-27',
      uploaded_by TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'uploaded',
      classification_confidence REAL,
      naac_criterion TEXT,
      extracted_text TEXT DEFAULT '',
      compact_summary TEXT DEFAULT '',
      timings_json TEXT DEFAULT '{}',
      error_message TEXT,
      is_deleted INTEGER DEFAULT 0,
      archived_at TEXT,
      archived_by TEXT,
      restored_at TEXT,
      restored_by TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS ocr_cache (
      cache_key TEXT PRIMARY KEY,
      sha256_hash TEXT NOT NULL,
      ocr_version TEXT NOT NULL,
      page_count INTEGER NOT NULL,
      extracted_text TEXT NOT NULL,
      pages_json TEXT NOT NULL,
      ocr_duration_ms INTEGER NOT NULL,
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS classification_cache (
      cache_key TEXT PRIMARY KEY,
      text_hash TEXT NOT NULL,
      taxonomy_version TEXT NOT NULL,
      category TEXT NOT NULL,
      document_type TEXT NOT NULL,
      confidence REAL NOT NULL,
      naac_criterion TEXT,
      provider TEXT NOT NULL,
      reasoning TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      user_name TEXT NOT NULL,
      user_role TEXT NOT NULL,
      college_id TEXT,
      department_id TEXT,
      action TEXT NOT NULL,
      entity_type TEXT DEFAULT 'document',
      entity_id TEXT NOT NULL,
      ip_address TEXT,
      result TEXT DEFAULT 'SUCCESS',
      details_json TEXT DEFAULT '{}',
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS academic_years (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      start_date TEXT NOT NULL,
      end_date TEXT NOT NULL,
      is_current INTEGER NOT NULL DEFAULT 0,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, name)
    );
    CREATE TABLE IF NOT EXISTS semesters (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      academic_year_id TEXT NOT NULL REFERENCES academic_years(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      semester_number INTEGER NOT NULL,
      start_date TEXT NOT NULL,
      end_date TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, academic_year_id, semester_number)
    );
    CREATE TABLE IF NOT EXISTS programmes (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      code TEXT NOT NULL,
      programme_type TEXT DEFAULT 'UG',
      duration_years INTEGER NOT NULL DEFAULT 4,
      total_semesters INTEGER NOT NULL DEFAULT 8,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS specializations (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      programme_id TEXT NOT NULL REFERENCES programmes(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      code TEXT NOT NULL,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, programme_id, code)
    );
    CREATE TABLE IF NOT EXISTS academic_regulations (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      code TEXT NOT NULL,
      effective_academic_year_id TEXT REFERENCES academic_years(id) ON DELETE SET NULL,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS subjects (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      code TEXT NOT NULL,
      name TEXT NOT NULL,
      subject_type TEXT NOT NULL DEFAULT 'THEORY',
      credits REAL NOT NULL DEFAULT 3,
      theory_hours INTEGER NOT NULL DEFAULT 3,
      practical_hours INTEGER NOT NULL DEFAULT 0,
      tutorial_hours INTEGER NOT NULL DEFAULT 0,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS curriculum_subjects (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      subject_id TEXT NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      programme_id TEXT NOT NULL REFERENCES programmes(id) ON DELETE CASCADE,
      specialization_id TEXT REFERENCES specializations(id) ON DELETE SET NULL,
      regulation_id TEXT NOT NULL REFERENCES academic_regulations(id) ON DELETE CASCADE,
      semester_number INTEGER NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, subject_id, programme_id, regulation_id, semester_number)
    );
    CREATE TABLE IF NOT EXISTS academic_calendar_events (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      academic_year_id TEXT NOT NULL REFERENCES academic_years(id) ON DELETE CASCADE,
      semester_id TEXT REFERENCES semesters(id) ON DELETE SET NULL,
      title TEXT NOT NULL,
      event_type TEXT NOT NULL DEFAULT 'EVENT',
      start_date TEXT NOT NULL,
      end_date TEXT NOT NULL,
      description TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS document_categories (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      parent_id TEXT,
      name TEXT NOT NULL,
      code TEXT NOT NULL,
      description TEXT,
      category_type TEXT NOT NULL DEFAULT 'GENERAL',
      module TEXT NOT NULL DEFAULT 'documents',
      folder_id TEXT,
      keywords_json TEXT NOT NULL DEFAULT '[]',
      is_active INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_by TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS naac_criteria (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      code TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS naac_subcriteria (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      criterion_id TEXT NOT NULL REFERENCES naac_criteria(id) ON DELETE CASCADE,
      code TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(criterion_id, code)
    );
    CREATE TABLE IF NOT EXISTS naac_indicators (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      subcriterion_id TEXT NOT NULL REFERENCES naac_subcriteria(id) ON DELETE CASCADE,
      code TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(subcriterion_id, code)
    );
    CREATE TABLE IF NOT EXISTS document_category_mappings (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      category_id TEXT NOT NULL REFERENCES document_categories(id) ON DELETE CASCADE,
      department_id TEXT REFERENCES departments(id) ON DELETE SET NULL,
      academic_year_id TEXT REFERENCES academic_years(id) ON DELETE SET NULL,
      programme_id TEXT REFERENCES programmes(id) ON DELETE SET NULL,
      semester_id TEXT REFERENCES semesters(id) ON DELETE SET NULL,
      naac_criterion_id TEXT REFERENCES naac_criteria(id) ON DELETE SET NULL,
      naac_subcriterion_id TEXT REFERENCES naac_subcriteria(id) ON DELETE SET NULL,
      naac_indicator_id TEXT REFERENCES naac_indicators(id) ON DELETE SET NULL,
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS taxonomy_versions (
      scope_key TEXT PRIMARY KEY,
      version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS document_classifications (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL UNIQUE REFERENCES documents(id) ON DELETE CASCADE,
      taxonomy_version TEXT NOT NULL,
      ai_suggested_category_id TEXT,
      ai_suggested_category_name TEXT,
      ai_suggested_folder_id TEXT,
      ai_confidence REAL,
      ai_reasoning TEXT,
      alternatives_json TEXT DEFAULT '[]',
      provider TEXT,
      final_category_id TEXT,
      final_category_name TEXT,
      confirmed_by TEXT,
      confirmed_at TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS integrations (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      category TEXT NOT NULL,
      is_enabled INTEGER NOT NULL DEFAULT 1,
      is_configured INTEGER NOT NULL DEFAULT 0,
      config_json TEXT NOT NULL DEFAULT '{}',
      encrypted_secrets_json TEXT,
      key_version TEXT DEFAULT 'v1',
      connection_status TEXT NOT NULL DEFAULT 'Unknown',
      last_checked_at TEXT,
      last_success_at TEXT,
      last_failure_at TEXT,
      failure_count INTEGER NOT NULL DEFAULT 0,
      last_response_ms INTEGER,
      last_error TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, provider)
    );
    CREATE TABLE IF NOT EXISTS security_policies (
      id TEXT PRIMARY KEY,
      policy_json TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS notification_templates (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      code TEXT NOT NULL,
      channel TEXT NOT NULL DEFAULT 'in_app',
      subject TEXT,
      body TEXT NOT NULL,
      variables_json TEXT NOT NULL DEFAULT '[]',
      is_active INTEGER NOT NULL DEFAULT 1,
      created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, code)
    );
    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      notification_type TEXT NOT NULL DEFAULT 'announcement',
      priority TEXT NOT NULL DEFAULT 'normal',
      channels_json TEXT NOT NULL DEFAULT '["in_app"]',
      target_type TEXT NOT NULL DEFAULT 'college',
      target_metadata_json TEXT NOT NULL DEFAULT '{}',
      template_id TEXT REFERENCES notification_templates(id) ON DELETE SET NULL,
      idempotency_key TEXT UNIQUE,
      created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      scheduled_at TEXT,
      dispatched_at TEXT,
      status TEXT NOT NULL DEFAULT 'draft',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS notification_recipients (
      id TEXT PRIMARY KEY,
      notification_id TEXT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      read_at TEXT,
      delivery_status TEXT NOT NULL DEFAULT 'pending',
      delivered_at TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(notification_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS notification_delivery_attempts (
      id TEXT PRIMARY KEY,
      notification_id TEXT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
      recipient_id TEXT NOT NULL REFERENCES notification_recipients(id) ON DELETE CASCADE,
      channel TEXT NOT NULL,
      provider TEXT NOT NULL,
      status TEXT NOT NULL,
      attempt_number INTEGER NOT NULL DEFAULT 1,
      idempotency_key TEXT UNIQUE,
      provider_message_id TEXT,
      error_code TEXT,
      error_message TEXT,
      attempted_at TEXT DEFAULT (datetime('now')),
      delivered_at TEXT
    );
    CREATE TABLE IF NOT EXISTS notification_preferences (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
      in_app_enabled INTEGER NOT NULL DEFAULT 1,
      email_enabled INTEGER NOT NULL DEFAULT 1,
      sms_enabled INTEGER NOT NULL DEFAULT 0,
      category_preferences_json TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_notifications_college ON notifications(college_id);
    CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status);
    CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at);
    CREATE INDEX IF NOT EXISTS idx_notifications_scheduled ON notifications(scheduled_at);
    CREATE INDEX IF NOT EXISTS idx_notif_recip_notif ON notification_recipients(notification_id);
    CREATE INDEX IF NOT EXISTS idx_notif_recip_user_unread ON notification_recipients(user_id, read_at);
    CREATE INDEX IF NOT EXISTS idx_notif_attempts_notif ON notification_delivery_attempts(notification_id);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
    CREATE INDEX IF NOT EXISTS idx_audit_college_created ON audit_logs(college_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_audit_dept_created ON audit_logs(department_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
    CREATE INDEX IF NOT EXISTS idx_audit_entity_type ON audit_logs(entity_type);
    CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_id);
    CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_logs(result);
    CREATE TABLE IF NOT EXISTS academic_batches (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      programme_id TEXT NOT NULL REFERENCES programmes(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      start_year INTEGER NOT NULL,
      end_year INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, programme_id, name)
    );
    CREATE TABLE IF NOT EXISTS academic_sections (
      id TEXT PRIMARY KEY,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      department_id TEXT REFERENCES departments(id) ON DELETE SET NULL,
      programme_id TEXT NOT NULL REFERENCES programmes(id) ON DELETE CASCADE,
      batch_id TEXT NOT NULL REFERENCES academic_batches(id) ON DELETE CASCADE,
      semester_id TEXT REFERENCES semesters(id) ON DELETE SET NULL,
      name TEXT NOT NULL,
      capacity INTEGER NOT NULL DEFAULT 60,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(batch_id, name)
    );
    CREATE TABLE IF NOT EXISTS student_profiles (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
      department_id TEXT REFERENCES departments(id) ON DELETE SET NULL,
      programme_id TEXT REFERENCES programmes(id) ON DELETE SET NULL,
      specialization_id TEXT REFERENCES specializations(id) ON DELETE SET NULL,
      batch_id TEXT REFERENCES academic_batches(id) ON DELETE SET NULL,
      section_id TEXT REFERENCES academic_sections(id) ON DELETE SET NULL,
      current_semester_id TEXT REFERENCES semesters(id) ON DELETE SET NULL,
      regulation_id TEXT REFERENCES academic_regulations(id) ON DELETE SET NULL,
      usn_roll_number TEXT NOT NULL,
      admission_year INTEGER,
      enrollment_status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(college_id, usn_roll_number)
    );
    CREATE INDEX IF NOT EXISTS idx_acad_batches_college ON academic_batches(college_id, programme_id);
    CREATE INDEX IF NOT EXISTS idx_acad_sections_batch ON academic_sections(batch_id);
    CREATE INDEX IF NOT EXISTS idx_student_profiles_college ON student_profiles(college_id, department_id);
    CREATE INDEX IF NOT EXISTS idx_student_profiles_batch_sec ON student_profiles(batch_id, section_id);
  `);

  // Safe non-destructive migrations for pre-existing tables (legacy rows stay NULL)
  ensureSqliteColumn('colleges', 'college_type', 'TEXT');
  ensureSqliteColumn('colleges', 'university_affiliation', 'TEXT');
  ensureSqliteColumn('colleges', 'address', 'TEXT');
  ensureSqliteColumn('colleges', 'city', 'TEXT');
  ensureSqliteColumn('colleges', 'state', 'TEXT');
  ensureSqliteColumn('colleges', 'country', 'TEXT');
  ensureSqliteColumn('colleges', 'postal_code', 'TEXT');
  ensureSqliteColumn('colleges', 'contact_email', 'TEXT');
  ensureSqliteColumn('colleges', 'contact_phone', 'TEXT');
  ensureSqliteColumn('colleges', 'website', 'TEXT');
  ensureSqliteColumn('colleges', 'logo_url', 'TEXT');
  ensureSqliteColumn('colleges', 'establishment_year', 'INTEGER');
  ensureSqliteColumn('colleges', 'accreditation_info', 'TEXT');
  ensureSqliteColumn('departments', 'description', 'TEXT');
  ensureSqliteColumn('departments', 'hod_user_id', 'TEXT');
  ensureSqliteColumn('users', 'phone', 'TEXT');
  ensureSqliteColumn('users', 'employee_id', 'TEXT');
  ensureSqliteColumn('users', 'designation', 'TEXT');
  ensureSqliteColumn('folders', 'college_id', 'TEXT');
  ensureSqliteColumn('folders', 'description', 'TEXT');
  ensureSqliteColumn('folders', 'department_id', 'TEXT');
  ensureSqliteColumn('folders', 'updated_at', 'TEXT');
  ensureSqliteColumn('documents', 'college_id', 'TEXT');
  ensureSqliteColumn('documents', 'department_id', 'TEXT');
  ensureSqliteColumn('documents', 'owner_user_id', 'TEXT');
  ensureSqliteColumn('documents', 'archived_at', 'TEXT');
  ensureSqliteColumn('documents', 'archived_by', 'TEXT');
  ensureSqliteColumn('documents', 'restored_at', 'TEXT');
  ensureSqliteColumn('documents', 'restored_by', 'TEXT');
  ensureSqliteColumn('audit_logs', 'actor_id', 'TEXT');
  ensureSqliteColumn('audit_logs', 'college_id', 'TEXT');
  ensureSqliteColumn('audit_logs', 'department_id', 'TEXT');
  ensureSqliteColumn('audit_logs', 'entity_type', "TEXT DEFAULT 'document'");
  ensureSqliteColumn('audit_logs', 'ip_address', 'TEXT');
  ensureSqliteColumn('audit_logs', 'result', "TEXT DEFAULT 'SUCCESS'");

  sqliteDb.exec(`
    CREATE INDEX IF NOT EXISTS idx_documents_sha256 ON documents(sha256_hash);
    CREATE INDEX IF NOT EXISTS idx_documents_folder ON documents(folder_id);
    CREATE INDEX IF NOT EXISTS idx_documents_status ON documents(status);
    CREATE INDEX IF NOT EXISTS idx_documents_college ON documents(college_id);
    CREATE INDEX IF NOT EXISTS idx_documents_dept ON documents(department_id);
  `);

  const insertFolder = sqliteDb.prepare(
    `INSERT OR IGNORE INTO folders (id, name, slug, parent_id, access_level) VALUES (?, ?, ?, ?, ?)`
  );
  for (const f of DEFAULT_FOLDERS) {
    insertFolder.run(f.id, f.name, f.slug, f.parent_id, f.access_level);
  }

  const insertRole = sqliteDb.prepare(`INSERT OR IGNORE INTO roles (id, name, description, scope) VALUES (?, ?, ?, ?)`);
  for (const r of ROLES_SEED) insertRole.run(r.id, r.name, r.description, r.scope);

  const insertPerm = sqliteDb.prepare(`INSERT OR IGNORE INTO permissions (id, name, description, module, action) VALUES (?, ?, ?, ?, ?)`);
  for (const p of PERMISSIONS_SEED) insertPerm.run(p.id, p.name, p.description, p.module, p.action);

  const insertRP = sqliteDb.prepare(`INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)`);
  for (const [roleName, permNames] of Object.entries(ROLE_PERMISSION_MAP)) {
    const role = ROLES_SEED.find((r) => r.name === roleName);
    if (!role) continue;
    for (const pName of permNames) {
      const perm = PERMISSIONS_SEED.find((p) => p.name === pName);
      if (perm) insertRP.run(role.id, perm.id);
    }
  }

  // Seed default platform-wide document categories from existing folders (non-destructive)
  const insertCat = sqliteDb.prepare(
    `INSERT OR IGNORE INTO document_categories (id, college_id, parent_id, name, code, category_type, module, folder_id, keywords_json, is_active, sort_order)
     VALUES (?, NULL, NULL, ?, ?, ?, 'documents', ?, ?, 1, ?)`
  );
  TAXONOMY.forEach((t, idx) => {
    insertCat.run(`cat_${t.id}`, t.name, t.id.toUpperCase(), t.id === 'naac' ? 'NAAC' : 'GENERAL', t.id, JSON.stringify(t.keywords), idx + 1);
  });
  sqliteDb.prepare(`INSERT OR IGNORE INTO taxonomy_versions (scope_key, version) VALUES ('global', 1)`).run();

  mode = 'sqlite';
}

export async function initDb() {
  if (config.databaseUrl) {
    try {
      const needsSsl = /sslmode=|neon\.tech/i.test(config.databaseUrl);
      let connStr = config.databaseUrl;
      if (needsSsl && !/uselibpqcompat=/i.test(connStr)) {
        connStr += (connStr.includes('?') ? '&' : '?') + 'uselibpqcompat=true';
      }
      const pool = new Pool({
        connectionString: connStr,
        connectionTimeoutMillis: 10000,
        ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {}),
      });
      await pool.query('SELECT 1');
      const schemaSql = fs.readFileSync(new URL('./schema.sql', import.meta.url), 'utf8');
      await pool.query(schemaSql);
      for (const f of DEFAULT_FOLDERS) {
        await pool.query(
          `INSERT INTO folders (id, name, slug, parent_id, access_level) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING`,
          [f.id, f.name, f.slug, f.parent_id, f.access_level]
        );
      }
      for (const r of ROLES_SEED) {
        await pool.query(
          `INSERT INTO roles (id, name, description, scope) VALUES ($1,$2,$3,$4) ON CONFLICT (name) DO NOTHING`,
          [r.id, r.name, r.description, r.scope]
        );
      }
      for (const p of PERMISSIONS_SEED) {
        await pool.query(
          `INSERT INTO permissions (id, name, description, module, action) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (name) DO NOTHING`,
          [p.id, p.name, p.description, p.module, p.action]
        );
      }
      for (const [roleName, permNames] of Object.entries(ROLE_PERMISSION_MAP)) {
        const role = ROLES_SEED.find((r) => r.name === roleName);
        for (const pName of permNames) {
          const perm = PERMISSIONS_SEED.find((p) => p.name === pName);
          if (role && perm) {
            await pool.query(
              `INSERT INTO role_permissions (role_id, permission_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
              [role.id, perm.id]
            );
          }
        }
      }
      for (let idx = 0; idx < TAXONOMY.length; idx++) {
        const t = TAXONOMY[idx];
        await pool.query(
          `INSERT INTO document_categories (id, college_id, parent_id, name, code, category_type, module, folder_id, keywords_json, is_active, sort_order)
           VALUES ($1, NULL, NULL, $2, $3, $4, 'documents', $5, $6, TRUE, $7) ON CONFLICT (id) DO NOTHING`,
          [`cat_${t.id}`, t.name, t.id.toUpperCase(), t.id === 'naac' ? 'NAAC' : 'GENERAL', t.id, JSON.stringify(t.keywords), idx + 1]
        );
      }
      await pool.query(`INSERT INTO taxonomy_versions (scope_key, version) VALUES ('global', 1) ON CONFLICT (scope_key) DO NOTHING`);
      pgPool = pool;
      mode = 'postgres';
      return mode;
    } catch (err) {
      console.warn('[db] PostgreSQL connection failed, falling back to SQLite:', err?.message || err);
      initSqlite();
      return mode;
    }
  }
  initSqlite();
  return mode;
}

export function getDbMode() {
  return mode;
}

export function getDbConnection() {
  return { mode, pgPool, sqliteDb };
}

function parseDocRow(row) {
  if (!row) return null;
  return {
    ...row,
    is_deleted: Boolean(row.is_deleted),
    timings: typeof row.timings_json === 'string' ? JSON.parse(row.timings_json || '{}') : (row.timings_json || {}),
  };
}

function buildTenantScopeSql(tenant, startParamIdx = 1) {
  if (!tenant || tenant.scope === 'platform') {
    return { sql: '', params: [] };
  }
  const clauses = [];
  const params = [];
  let idx = startParamIdx;
  if (mode === 'postgres') {
    clauses.push(`college_id = $${idx++}`);
    params.push(tenant.collegeId);
    if (tenant.scope === 'department') {
      clauses.push(`(department_id IS NULL OR department_id = $${idx++})`);
      params.push(tenant.departmentId);
    }
  } else {
    clauses.push(`college_id = ?`);
    params.push(tenant.collegeId);
    if (tenant.scope === 'department') {
      clauses.push(`(department_id IS NULL OR department_id = ?)`);
      params.push(tenant.departmentId);
    }
  }
  return { sql: clauses.join(' AND '), params };
}

export const db = {
  // --- Colleges & Departments ---
  async createCollege(data) {
    const code = data.code.trim().toUpperCase();
    const status = data.status || 'ACTIVE';
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO colleges (id, code, name, college_type, university_affiliation, address, city, state, country, postal_code, contact_email, contact_phone, website, logo_url, establishment_year, accreditation_info, status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
         ON CONFLICT (code) DO UPDATE SET name=EXCLUDED.name RETURNING *`,
        [
          data.id, code, data.name.trim(), data.collegeType || null, data.universityAffiliation || null,
          data.address || null, data.city || null, data.state || null, data.country || null, data.postalCode || null,
          data.contactEmail || null, data.contactPhone || null, data.website || null, data.logoUrl || null,
          data.establishmentYear ? Number(data.establishmentYear) : null, data.accreditationInfo || null, status,
        ]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT OR IGNORE INTO colleges (id, code, name, college_type, university_affiliation, address, city, state, country, postal_code, contact_email, contact_phone, website, logo_url, establishment_year, accreditation_info, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      data.id, code, data.name.trim(), data.collegeType || null, data.universityAffiliation || null,
      data.address || null, data.city || null, data.state || null, data.country || null, data.postalCode || null,
      data.contactEmail || null, data.contactPhone || null, data.website || null, data.logoUrl || null,
      data.establishmentYear ? Number(data.establishmentYear) : null, data.accreditationInfo || null, status
    );
    return sqliteDb.prepare(`SELECT * FROM colleges WHERE code = ?`).get(code);
  },

  async getCollegeById(id) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM colleges WHERE id = $1`, [id]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM colleges WHERE id = ?`).get(id) || null;
  },

  async getCollegeByCode(code) {
    const clean = code.trim().toUpperCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM colleges WHERE UPPER(code) = $1`, [clean]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM colleges WHERE UPPER(code) = ?`).get(clean) || null;
  },

  async updateCollege(id, patch) {
    const cur = await this.getCollegeById(id);
    if (!cur) return null;
    const f = {
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      code: patch.code !== undefined ? patch.code.trim().toUpperCase() : cur.code,
      college_type: patch.collegeType !== undefined ? patch.collegeType : cur.college_type,
      university_affiliation: patch.universityAffiliation !== undefined ? patch.universityAffiliation : cur.university_affiliation,
      address: patch.address !== undefined ? patch.address : cur.address,
      city: patch.city !== undefined ? patch.city : cur.city,
      state: patch.state !== undefined ? patch.state : cur.state,
      country: patch.country !== undefined ? patch.country : cur.country,
      postal_code: patch.postalCode !== undefined ? patch.postalCode : cur.postal_code,
      contact_email: patch.contactEmail !== undefined ? patch.contactEmail : cur.contact_email,
      contact_phone: patch.contactPhone !== undefined ? patch.contactPhone : cur.contact_phone,
      website: patch.website !== undefined ? patch.website : cur.website,
      logo_url: patch.logoUrl !== undefined ? patch.logoUrl : cur.logo_url,
      establishment_year: patch.establishmentYear !== undefined ? (patch.establishmentYear ? Number(patch.establishmentYear) : null) : cur.establishment_year,
      accreditation_info: patch.accreditationInfo !== undefined ? patch.accreditationInfo : cur.accreditation_info,
      status: patch.status ?? cur.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE colleges SET name=$1, code=$2, college_type=$3, university_affiliation=$4, address=$5, city=$6, state=$7, country=$8, postal_code=$9, contact_email=$10, contact_phone=$11, website=$12, logo_url=$13, establishment_year=$14, accreditation_info=$15, status=$16 WHERE id=$17`,
        [f.name, f.code, f.college_type, f.university_affiliation, f.address, f.city, f.state, f.country, f.postal_code, f.contact_email, f.contact_phone, f.website, f.logo_url, f.establishment_year, f.accreditation_info, f.status, id]
      );
      return this.getCollegeById(id);
    }
    sqliteDb.prepare(
      `UPDATE colleges SET name=?, code=?, college_type=?, university_affiliation=?, address=?, city=?, state=?, country=?, postal_code=?, contact_email=?, contact_phone=?, website=?, logo_url=?, establishment_year=?, accreditation_info=?, status=? WHERE id=?`
    ).run(f.name, f.code, f.college_type, f.university_affiliation, f.address, f.city, f.state, f.country, f.postal_code, f.contact_email, f.contact_phone, f.website, f.logo_url, f.establishment_year, f.accreditation_info, f.status, id);
    return this.getCollegeById(id);
  },

  async revokeSessionsForCollege(collegeId) {
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE sessions SET revoked_at=NOW() WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE college_id = $1)`,
        [collegeId]
      );
      return;
    }
    sqliteDb.prepare(
      `UPDATE sessions SET revoked_at=datetime('now') WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE college_id = ?)`
    ).run(collegeId);
  },

  async listCollegesPaginated({ search = '', status = '', sortBy = 'created_at', sortDir = 'desc', page = 1, limit = 20, tenant = null } = {}) {
    const offset = (page - 1) * limit;
    const SORT_COLS = { name: 'c.name', code: 'c.code', status: 'c.status', created_at: 'c.created_at' };
    const orderCol = SORT_COLS[sortBy] || 'c.created_at';
    const orderDir = sortDir?.toLowerCase() === 'asc' ? 'ASC' : 'DESC';

    if (mode === 'postgres') {
      const where = [];
      const params = [];
      if (tenant && tenant.scope !== 'platform') {
        params.push(tenant.collegeId);
        where.push(`c.id = $${params.length}`);
      }
      if (search.trim()) {
        params.push(`%${search.trim().toLowerCase()}%`);
        where.push(`(LOWER(c.name) LIKE $${params.length} OR LOWER(c.code) LIKE $${params.length} OR LOWER(COALESCE(c.city,'')) LIKE $${params.length})`);
      }
      if (status) {
        params.push(status);
        where.push(`c.status = $${params.length}`);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const countRes = await pgPool.query(`SELECT COUNT(*)::int AS total FROM colleges c ${whereSql}`, params);
      params.push(limit, offset);
      const { rows } = await pgPool.query(
        `SELECT c.*,
                (SELECT COUNT(*)::int FROM departments d WHERE d.college_id = c.id) AS dept_count,
                (SELECT COUNT(*)::int FROM users u WHERE u.college_id = c.id) AS user_count,
                (SELECT COUNT(*)::int FROM documents doc WHERE doc.college_id = c.id AND doc.is_deleted = FALSE) AS doc_count
         FROM colleges c ${whereSql}
         ORDER BY ${orderCol} ${orderDir}
         LIMIT $${params.length - 1} OFFSET $${params.length}`,
        params
      );
      return { items: rows, total: countRes.rows[0].total, page, limit };
    }

    const where = [];
    const params = [];
    if (tenant && tenant.scope !== 'platform') {
      where.push(`c.id = ?`);
      params.push(tenant.collegeId);
    }
    if (search.trim()) {
      const term = `%${search.trim().toLowerCase()}%`;
      where.push(`(LOWER(c.name) LIKE ? OR LOWER(c.code) LIKE ? OR LOWER(COALESCE(c.city,'')) LIKE ?)`);
      params.push(term, term, term);
    }
    if (status) {
      where.push(`c.status = ?`);
      params.push(status);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const total = sqliteDb.prepare(`SELECT COUNT(*) AS total FROM colleges c ${whereSql}`).get(...params).total;
    const rows = sqliteDb.prepare(
      `SELECT c.*,
              (SELECT COUNT(*) FROM departments d WHERE d.college_id = c.id) AS dept_count,
              (SELECT COUNT(*) FROM users u WHERE u.college_id = c.id) AS user_count,
              (SELECT COUNT(*) FROM documents doc WHERE doc.college_id = c.id AND doc.is_deleted = 0) AS doc_count
       FROM colleges c ${whereSql}
       ORDER BY ${orderCol} ${orderDir}
       LIMIT ? OFFSET ?`
    ).all(...params, limit, offset);
    return { items: rows, total, page, limit };
  },

  async getCollegeDetails(collegeId) {
    const college = await this.getCollegeById(collegeId);
    if (!college) return null;
    const [deptsRes, usersRes, docsRes, auditRes] = await Promise.all([
      this.listDepartmentsPaginated({ collegeId, page: 1, limit: 100 }),
      this.listUsers({ collegeId, page: 1, limit: 50 }),
      this.listDocuments({ page: 1, limit: 20, tenant: { scope: 'college', collegeId } }),
      mode === 'postgres'
        ? pgPool.query(`SELECT * FROM audit_logs WHERE college_id = $1 OR entity_id = $1 ORDER BY created_at DESC LIMIT 20`, [collegeId]).then((r) => r.rows)
        : Promise.resolve(sqliteDb.prepare(`SELECT * FROM audit_logs WHERE college_id = ? OR entity_id = ? ORDER BY created_at DESC LIMIT 20`).all(collegeId, collegeId)),
    ]);
    return {
      college,
      departments: deptsRes.items,
      users: usersRes.items,
      administrators: usersRes.items.filter((u) => ['COLLEGE_ADMIN', 'PRINCIPAL', 'HOD'].includes(u.role_name)),
      documents: docsRes.items,
      totalDocuments: docsRes.total,
      activity: auditRes,
    };
  },

  async createDepartment({ id, collegeId, code, name, description = null, hodUserId = null, status = 'ACTIVE' }) {
    const cleanCode = code.trim().toUpperCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO departments (id, college_id, code, name, description, hod_user_id, status)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (college_id, code) DO UPDATE SET name=EXCLUDED.name RETURNING *`,
        [id, collegeId, cleanCode, name.trim(), description, hodUserId, status]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT OR IGNORE INTO departments (id, college_id, code, name, description, hod_user_id, status) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, cleanCode, name.trim(), description, hodUserId, status);
    return sqliteDb.prepare(`SELECT * FROM departments WHERE college_id = ? AND code = ?`).get(collegeId, cleanCode);
  },

  async getDepartmentByCodeInCollege(collegeId, code) {
    const clean = code.trim().toUpperCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM departments WHERE college_id = $1 AND UPPER(code) = $2`, [collegeId, clean]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM departments WHERE college_id = ? AND UPPER(code) = ?`).get(collegeId, clean) || null;
  },

  async updateDepartment(id, patch) {
    const cur = await this.getDepartmentById(id);
    if (!cur) return null;
    const f = {
      name: patch.name !== undefined ? patch.name.trim() : cur.name,
      code: patch.code !== undefined ? patch.code.trim().toUpperCase() : cur.code,
      description: patch.description !== undefined ? patch.description : cur.description,
      hod_user_id: patch.hodUserId !== undefined ? patch.hodUserId : cur.hod_user_id,
      status: patch.status ?? cur.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE departments SET name=$1, code=$2, description=$3, hod_user_id=$4, status=$5 WHERE id=$6`,
        [f.name, f.code, f.description, f.hod_user_id, f.status, id]
      );
      return this.getDepartmentById(id);
    }
    sqliteDb.prepare(
      `UPDATE departments SET name=?, code=?, description=?, hod_user_id=?, status=? WHERE id=?`
    ).run(f.name, f.code, f.description, f.hod_user_id, f.status, id);
    return this.getDepartmentById(id);
  },

  async listDepartmentsPaginated({ search = '', collegeId = '', status = '', sortBy = 'created_at', sortDir = 'desc', page = 1, limit = 20, tenant = null } = {}) {
    const offset = (page - 1) * limit;
    const SORT_COLS = { name: 'd.name', code: 'd.code', status: 'd.status', created_at: 'd.created_at' };
    const orderCol = SORT_COLS[sortBy] || 'd.created_at';
    const orderDir = sortDir?.toLowerCase() === 'asc' ? 'ASC' : 'DESC';

    if (mode === 'postgres') {
      const where = [];
      const params = [];
      if (tenant && tenant.scope !== 'platform') {
        params.push(tenant.collegeId);
        where.push(`d.college_id = $${params.length}`);
        if (tenant.scope === 'department') {
          params.push(tenant.departmentId);
          where.push(`d.id = $${params.length}`);
        }
      }
      if (collegeId) {
        params.push(collegeId);
        where.push(`d.college_id = $${params.length}`);
      }
      if (search.trim()) {
        params.push(`%${search.trim().toLowerCase()}%`);
        where.push(`(LOWER(d.name) LIKE $${params.length} OR LOWER(d.code) LIKE $${params.length})`);
      }
      if (status) {
        params.push(status);
        where.push(`d.status = $${params.length}`);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const countRes = await pgPool.query(`SELECT COUNT(*)::int AS total FROM departments d ${whereSql}`, params);
      params.push(limit, offset);
      const { rows } = await pgPool.query(
        `SELECT d.*, c.name AS college_name, c.code AS college_code,
                h.full_name AS hod_name, h.email AS hod_email,
                (SELECT COUNT(*)::int FROM users u JOIN roles r ON u.role_id = r.id WHERE u.department_id = d.id AND r.name IN ('FACULTY','HOD')) AS faculty_count,
                (SELECT COUNT(*)::int FROM users u JOIN roles r ON u.role_id = r.id WHERE u.department_id = d.id AND r.name = 'STUDENT') AS student_count
         FROM departments d
         JOIN colleges c ON d.college_id = c.id
         LEFT JOIN users h ON d.hod_user_id = h.id
         ${whereSql}
         ORDER BY ${orderCol} ${orderDir}
         LIMIT $${params.length - 1} OFFSET $${params.length}`,
        params
      );
      return { items: rows, total: countRes.rows[0].total, page, limit };
    }

    const where = [];
    const params = [];
    if (tenant && tenant.scope !== 'platform') {
      where.push(`d.college_id = ?`);
      params.push(tenant.collegeId);
      if (tenant.scope === 'department') {
        where.push(`d.id = ?`);
        params.push(tenant.departmentId);
      }
    }
    if (collegeId) {
      where.push(`d.college_id = ?`);
      params.push(collegeId);
    }
    if (search.trim()) {
      const term = `%${search.trim().toLowerCase()}%`;
      where.push(`(LOWER(d.name) LIKE ? OR LOWER(d.code) LIKE ?)`);
      params.push(term, term);
    }
    if (status) {
      where.push(`d.status = ?`);
      params.push(status);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const total = sqliteDb.prepare(`SELECT COUNT(*) AS total FROM departments d ${whereSql}`).get(...params).total;
    const rows = sqliteDb.prepare(
      `SELECT d.*, c.name AS college_name, c.code AS college_code,
              h.full_name AS hod_name, h.email AS hod_email,
              (SELECT COUNT(*) FROM users u JOIN roles r ON u.role_id = r.id WHERE u.department_id = d.id AND r.name IN ('FACULTY','HOD')) AS faculty_count,
              (SELECT COUNT(*) FROM users u JOIN roles r ON u.role_id = r.id WHERE u.department_id = d.id AND r.name = 'STUDENT') AS student_count
       FROM departments d
       JOIN colleges c ON d.college_id = c.id
       LEFT JOIN users h ON d.hod_user_id = h.id
       ${whereSql}
       ORDER BY ${orderCol} ${orderDir}
       LIMIT ? OFFSET ?`
    ).all(...params, limit, offset);
    return { items: rows, total, page, limit };
  },

  // --- Users, Roles, Permissions & Sessions ---
  async getRoleByName(name) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM roles WHERE name = $1`, [name]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM roles WHERE name = ?`).get(name) || null;
  },

  async countUsersByRole(roleName) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT COUNT(*)::int AS c FROM users u JOIN roles r ON u.role_id = r.id WHERE r.name = $1`,
        [roleName]
      );
      return rows[0].c;
    }
    return sqliteDb.prepare(
      `SELECT COUNT(*) AS c FROM users u JOIN roles r ON u.role_id = r.id WHERE r.name = ?`
    ).get(roleName).c;
  },

  async countActiveSuperAdmins() {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT COUNT(*)::int AS c FROM users u JOIN roles r ON u.role_id = r.id WHERE r.name = 'SUPER_ADMIN' AND u.status = 'ACTIVE'`
      );
      return rows[0].c;
    }
    return sqliteDb.prepare(
      `SELECT COUNT(*) AS c FROM users u JOIN roles r ON u.role_id = r.id WHERE r.name = 'SUPER_ADMIN' AND u.status = 'ACTIVE'`
    ).get().c;
  },

  async listRoles() {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT id, name, description, scope FROM roles ORDER BY name ASC`);
      return rows;
    }
    return sqliteDb.prepare(`SELECT id, name, description, scope FROM roles ORDER BY name ASC`).all();
  },

  async listColleges(tenant = null) {
    if (tenant && tenant.scope !== 'platform' && tenant.collegeId) {
      if (mode === 'postgres') {
        const { rows } = await pgPool.query(`SELECT id, code, name, status FROM colleges WHERE id = $1`, [tenant.collegeId]);
        return rows;
      }
      return sqliteDb.prepare(`SELECT id, code, name, status FROM colleges WHERE id = ?`).all(tenant.collegeId);
    }
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT id, code, name, status FROM colleges ORDER BY name ASC`);
      return rows;
    }
    return sqliteDb.prepare(`SELECT id, code, name, status FROM colleges ORDER BY name ASC`).all();
  },

  async listDepartments(collegeId = null) {
    if (collegeId) {
      if (mode === 'postgres') {
        const { rows } = await pgPool.query(`SELECT id, college_id, code, name, status FROM departments WHERE college_id = $1 ORDER BY name ASC`, [collegeId]);
        return rows;
      }
      return sqliteDb.prepare(`SELECT id, college_id, code, name, status FROM departments WHERE college_id = ? ORDER BY name ASC`).all(collegeId);
    }
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT id, college_id, code, name, status FROM departments ORDER BY name ASC`);
      return rows;
    }
    return sqliteDb.prepare(`SELECT id, college_id, code, name, status FROM departments ORDER BY name ASC`).all();
  },

  async getDepartmentById(id) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM departments WHERE id = $1`, [id]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM departments WHERE id = ?`).get(id) || null;
  },

  async listUsers({ search = '', role = '', collegeId = '', departmentId = '', status = '', sortBy = 'created_at', sortDir = 'desc', page = 1, limit = 20, tenant = null } = {}) {
    const offset = (page - 1) * limit;
    const SORT_COLS = {
      full_name: 'u.full_name',
      email: 'u.email',
      status: 'u.status',
      last_login_at: 'u.last_login_at',
      created_at: 'u.created_at',
    };
    const orderCol = SORT_COLS[sortBy] || 'u.created_at';
    const orderDir = sortDir?.toLowerCase() === 'asc' ? 'ASC' : 'DESC';

    if (mode === 'postgres') {
      const where = [];
      const params = [];
      if (tenant && tenant.scope !== 'platform') {
        params.push(tenant.collegeId);
        where.push(`u.college_id = $${params.length}`);
        if (tenant.scope === 'department') {
          params.push(tenant.departmentId);
          where.push(`u.department_id = $${params.length}`);
        }
      }
      if (search.trim()) {
        params.push(`%${search.trim().toLowerCase()}%`);
        where.push(`(LOWER(u.full_name) LIKE $${params.length} OR LOWER(u.email) LIKE $${params.length})`);
      }
      if (role) {
        params.push(role);
        where.push(`r.name = $${params.length}`);
      }
      if (collegeId) {
        params.push(collegeId);
        where.push(`u.college_id = $${params.length}`);
      }
      if (departmentId) {
        params.push(departmentId);
        where.push(`u.department_id = $${params.length}`);
      }
      if (status) {
        params.push(status);
        where.push(`u.status = $${params.length}`);
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const countRes = await pgPool.query(
        `SELECT COUNT(*)::int AS total FROM users u JOIN roles r ON u.role_id = r.id ${whereSql}`,
        params
      );
      params.push(limit, offset);
      const { rows } = await pgPool.query(
        `SELECT u.id, u.full_name, u.email, u.phone, u.employee_id, u.designation, u.status,
                u.email_verified, u.last_login_at, u.created_at, u.college_id, u.department_id,
                r.name AS role_name, r.scope AS role_scope,
                c.name AS college_name, c.code AS college_code,
                d.name AS department_name, d.code AS department_code
         FROM users u
         JOIN roles r ON u.role_id = r.id
         LEFT JOIN colleges c ON u.college_id = c.id
         LEFT JOIN departments d ON u.department_id = d.id
         ${whereSql}
         ORDER BY ${orderCol} ${orderDir}
         LIMIT $${params.length - 1} OFFSET $${params.length}`,
        params
      );
      return { items: rows, total: countRes.rows[0].total, page, limit };
    }

    const where = [];
    const params = [];
    if (tenant && tenant.scope !== 'platform') {
      where.push(`u.college_id = ?`);
      params.push(tenant.collegeId);
      if (tenant.scope === 'department') {
        where.push(`u.department_id = ?`);
        params.push(tenant.departmentId);
      }
    }
    if (search.trim()) {
      const term = `%${search.trim().toLowerCase()}%`;
      where.push(`(LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ?)`);
      params.push(term, term);
    }
    if (role) {
      where.push(`r.name = ?`);
      params.push(role);
    }
    if (collegeId) {
      where.push(`u.college_id = ?`);
      params.push(collegeId);
    }
    if (departmentId) {
      where.push(`u.department_id = ?`);
      params.push(departmentId);
    }
    if (status) {
      where.push(`u.status = ?`);
      params.push(status);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const total = sqliteDb.prepare(
      `SELECT COUNT(*) AS total FROM users u JOIN roles r ON u.role_id = r.id ${whereSql}`
    ).get(...params).total;
    const rows = sqliteDb.prepare(
      `SELECT u.id, u.full_name, u.email, u.phone, u.employee_id, u.designation, u.status,
              u.email_verified, u.last_login_at, u.created_at, u.college_id, u.department_id,
              r.name AS role_name, r.scope AS role_scope,
              c.name AS college_name, c.code AS college_code,
              d.name AS department_name, d.code AS department_code
       FROM users u
       JOIN roles r ON u.role_id = r.id
       LEFT JOIN colleges c ON u.college_id = c.id
       LEFT JOIN departments d ON u.department_id = d.id
       ${whereSql}
       ORDER BY ${orderCol} ${orderDir}
       LIMIT ? OFFSET ?`
    ).all(...params, limit, offset);
    return { items: rows, total, page, limit };
  },

  async updateUser(id, patch) {
    const current = await this.getUserById(id);
    if (!current) return null;
    const fields = {
      full_name: patch.fullName ?? current.full_name,
      phone: patch.phone !== undefined ? patch.phone : current.phone,
      employee_id: patch.employeeId !== undefined ? patch.employeeId : current.employee_id,
      designation: patch.designation !== undefined ? patch.designation : current.designation,
      college_id: patch.collegeId !== undefined ? patch.collegeId : current.college_id,
      department_id: patch.departmentId !== undefined ? patch.departmentId : current.department_id,
      role_id: patch.roleId ?? current.role_id,
      status: patch.status ?? current.status,
    };
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE users SET full_name=$1, phone=$2, employee_id=$3, designation=$4, college_id=$5, department_id=$6, role_id=$7, status=$8, updated_at=NOW() WHERE id=$9`,
        [fields.full_name, fields.phone, fields.employee_id, fields.designation, fields.college_id, fields.department_id, fields.role_id, fields.status, id]
      );
      return this.getUserById(id);
    }
    sqliteDb.prepare(
      `UPDATE users SET full_name=?, phone=?, employee_id=?, designation=?, college_id=?, department_id=?, role_id=?, status=?, updated_at=datetime('now') WHERE id=?`
    ).run(fields.full_name, fields.phone, fields.employee_id, fields.designation, fields.college_id, fields.department_id, fields.role_id, fields.status, id);
    return this.getUserById(id);
  },

  async updateUserStatus(id, status) {
    if (mode === 'postgres') {
      await pgPool.query(`UPDATE users SET status=$1, updated_at=NOW() WHERE id=$2`, [status, id]);
      return this.getUserById(id);
    }
    sqliteDb.prepare(`UPDATE users SET status=?, updated_at=datetime('now') WHERE id=?`).run(status, id);
    return this.getUserById(id);
  },

  async getUserActivity(userId, limit = 25) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT id, actor_id, user_name, user_role, action, entity_type, entity_id, result, created_at
         FROM audit_logs WHERE actor_id = $1 OR entity_id = $1 ORDER BY created_at DESC LIMIT $2`,
        [userId, limit]
      );
      return rows;
    }
    return sqliteDb.prepare(
      `SELECT id, actor_id, user_name, user_role, action, entity_type, entity_id, result, created_at
       FROM audit_logs WHERE actor_id = ? OR entity_id = ? ORDER BY created_at DESC LIMIT ?`
    ).all(userId, userId, limit);
  },

  async createUser({ id, collegeId = null, departmentId = null, fullName, email, phone = null, employeeId = null, designation = null, passwordHash, roleId, status = 'ACTIVE', emailVerified = false }) {
    const cleanEmail = email.trim().toLowerCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO users (id, college_id, department_id, full_name, email, phone, employee_id, designation, password_hash, role_id, status, email_verified)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
        [id, collegeId, departmentId, fullName, cleanEmail, phone, employeeId, designation, passwordHash, roleId, status, emailVerified]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO users (id, college_id, department_id, full_name, email, phone, employee_id, designation, password_hash, role_id, status, email_verified)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, collegeId, departmentId, fullName, cleanEmail, phone, employeeId, designation, passwordHash, roleId, status, emailVerified ? 1 : 0);
    return this.getUserById(id);
  },

  async getUserByEmail(email) {
    const cleanEmail = email.trim().toLowerCase();
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT u.*, r.name AS role_name, r.scope AS role_scope, c.code AS college_code, c.name AS college_name, d.code AS department_code, d.name AS department_name
         FROM users u
         JOIN roles r ON u.role_id = r.id
         LEFT JOIN colleges c ON u.college_id = c.id
         LEFT JOIN departments d ON u.department_id = d.id
         WHERE u.email = $1`,
        [cleanEmail]
      );
      return rows[0] || null;
    }
    return sqliteDb.prepare(
      `SELECT u.*, r.name AS role_name, r.scope AS role_scope, c.code AS college_code, c.name AS college_name, d.code AS department_code, d.name AS department_name
       FROM users u
       JOIN roles r ON u.role_id = r.id
       LEFT JOIN colleges c ON u.college_id = c.id
       LEFT JOIN departments d ON u.department_id = d.id
       WHERE u.email = ?`
    ).get(cleanEmail) || null;
  },

  async getUserById(id) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT u.*, r.name AS role_name, r.scope AS role_scope, c.code AS college_code, c.name AS college_name, d.code AS department_code, d.name AS department_name
         FROM users u
         JOIN roles r ON u.role_id = r.id
         LEFT JOIN colleges c ON u.college_id = c.id
         LEFT JOIN departments d ON u.department_id = d.id
         WHERE u.id = $1`,
        [id]
      );
      return rows[0] || null;
    }
    return sqliteDb.prepare(
      `SELECT u.*, r.name AS role_name, r.scope AS role_scope, c.code AS college_code, c.name AS college_name, d.code AS department_code, d.name AS department_name
       FROM users u
       JOIN roles r ON u.role_id = r.id
       LEFT JOIN colleges c ON u.college_id = c.id
       LEFT JOIN departments d ON u.department_id = d.id
       WHERE u.id = ?`
    ).get(id) || null;
  },

  async getPermissionsForRole(roleId) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT p.name FROM permissions p JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = $1`,
        [roleId]
      );
      return rows.map((r) => r.name);
    }
    return sqliteDb.prepare(
      `SELECT p.name FROM permissions p JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ?`
    ).all(roleId).map((r) => r.name);
  },

  async updateUserLoginFailure(userId, failedAttempts, lockedUntilIso) {
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE users SET failed_login_attempts=$1, locked_until=$2, updated_at=NOW() WHERE id=$3`,
        [failedAttempts, lockedUntilIso, userId]
      );
      return;
    }
    sqliteDb.prepare(
      `UPDATE users SET failed_login_attempts=?, locked_until=?, updated_at=datetime('now') WHERE id=?`
    ).run(failedAttempts, lockedUntilIso, userId);
  },

  async updateUserLoginSuccess(userId) {
    if (mode === 'postgres') {
      await pgPool.query(
        `UPDATE users SET failed_login_attempts=0, locked_until=NULL, last_login_at=NOW(), updated_at=NOW() WHERE id=$1`,
        [userId]
      );
      return;
    }
    sqliteDb.prepare(
      `UPDATE users SET failed_login_attempts=0, locked_until=NULL, last_login_at=datetime('now'), updated_at=datetime('now') WHERE id=?`
    ).run(userId);
  },

  async updateUserPassword(userId, passwordHash) {
    if (mode === 'postgres') {
      await pgPool.query(`UPDATE users SET password_hash=$1, updated_at=NOW() WHERE id=$2`, [passwordHash, userId]);
      return;
    }
    sqliteDb.prepare(`UPDATE users SET password_hash=?, updated_at=datetime('now') WHERE id=?`).run(passwordHash, userId);
  },

  async createSession({ id, userId, refreshTokenHash, userAgent = '', ipAddress = '', expiresAtIso }) {
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO sessions (id, user_id, refresh_token_hash, user_agent, ip_address, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
        [id, userId, refreshTokenHash, userAgent, ipAddress, expiresAtIso]
      );
      return;
    }
    sqliteDb.prepare(
      `INSERT INTO sessions (id, user_id, refresh_token_hash, user_agent, ip_address, expires_at) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, userId, refreshTokenHash, userAgent, ipAddress, expiresAtIso);
  },

  async findSessionByTokenHash(refreshTokenHash) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM sessions WHERE refresh_token_hash = $1`, [refreshTokenHash]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM sessions WHERE refresh_token_hash = ?`).get(refreshTokenHash) || null;
  },

  async getSessionById(sessionId) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM sessions WHERE id = $1`, [sessionId]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM sessions WHERE id = ?`).get(sessionId) || null;
  },

  async revokeSession(sessionId) {
    if (mode === 'postgres') {
      await pgPool.query(`UPDATE sessions SET revoked_at=NOW() WHERE id=$1 AND revoked_at IS NULL`, [sessionId]);
      return;
    }
    sqliteDb.prepare(`UPDATE sessions SET revoked_at=datetime('now') WHERE id=? AND revoked_at IS NULL`).run(sessionId);
  },

  async revokeAllUserSessions(userId, exceptSessionId = null) {
    if (mode === 'postgres') {
      if (exceptSessionId) {
        await pgPool.query(`UPDATE sessions SET revoked_at=NOW() WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL`, [userId, exceptSessionId]);
      } else {
        await pgPool.query(`UPDATE sessions SET revoked_at=NOW() WHERE user_id=$1 AND revoked_at IS NULL`, [userId]);
      }
      return;
    }
    if (exceptSessionId) {
      sqliteDb.prepare(`UPDATE sessions SET revoked_at=datetime('now') WHERE user_id=? AND id<>? AND revoked_at IS NULL`).run(userId, exceptSessionId);
    } else {
      sqliteDb.prepare(`UPDATE sessions SET revoked_at=datetime('now') WHERE user_id=? AND revoked_at IS NULL`).run(userId);
    }
  },

  async createPasswordResetToken({ id, userId, tokenHash, expiresAtIso }) {
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES ($1,$2,$3,$4)`,
        [id, userId, tokenHash, expiresAtIso]
      );
      return;
    }
    sqliteDb.prepare(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)`
    ).run(id, userId, tokenHash, expiresAtIso);
  },

  async findPasswordResetToken(tokenHash) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM password_reset_tokens WHERE token_hash = $1`, [tokenHash]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM password_reset_tokens WHERE token_hash = ?`).get(tokenHash) || null;
  },

  async markPasswordResetUsed(id) {
    if (mode === 'postgres') {
      await pgPool.query(`UPDATE password_reset_tokens SET used_at=NOW() WHERE id=$1`, [id]);
      return;
    }
    sqliteDb.prepare(`UPDATE password_reset_tokens SET used_at=datetime('now') WHERE id=?`).run(id);
  },

  // --- Folders & Documents (Tenant-Aware) ---
  async listFolders(tenant = null) {
    const scope = buildTenantScopeSql(tenant, 1);
    const docFilter = scope.sql ? `AND ${scope.sql.replace(/\b(college_id|department_id)\b/g, 'd.$1')}` : '';

    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `SELECT f.*, COUNT(d.id)::int AS doc_count
         FROM folders f
         LEFT JOIN documents d ON d.folder_id = f.id AND d.is_deleted = FALSE ${docFilter}
         WHERE f.college_id IS NULL ${tenant?.collegeId ? `OR f.college_id = $${scope.params.length + 1}` : ''}
         GROUP BY f.id
         ORDER BY CASE WHEN f.id = 'all' THEN 0 ELSE 1 END, f.name ASC`,
        tenant?.collegeId ? [...scope.params, tenant.collegeId] : scope.params
      );
      const totalRes = await pgPool.query(
        `SELECT COUNT(*)::int AS total FROM documents d WHERE d.is_deleted = FALSE ${docFilter}`,
        scope.params
      );
      return rows.map((r) => (r.id === 'all' ? { ...r, doc_count: totalRes.rows[0].total } : r));
    }

    const folderWhere = tenant?.collegeId ? `WHERE (f.college_id IS NULL OR f.college_id = ?)` : '';
    const folderParams = tenant?.collegeId ? [...scope.params, tenant.collegeId] : scope.params;
    const rows = sqliteDb.prepare(`
      SELECT f.*, COUNT(d.id) AS doc_count
      FROM folders f
      LEFT JOIN documents d ON d.folder_id = f.id AND d.is_deleted = 0 ${docFilter}
      ${folderWhere}
      GROUP BY f.id
      ORDER BY CASE WHEN f.id = 'all' THEN 0 ELSE 1 END, f.name ASC
    `).all(...folderParams);

    const total = sqliteDb.prepare(
      `SELECT COUNT(*) AS total FROM documents d WHERE d.is_deleted = 0 ${docFilter}`
    ).get(...scope.params).total;
    return rows.map((r) => (r.id === 'all' ? { ...r, doc_count: total } : r));
  },

  async createFolder({ id, name, slug, parentId = null, collegeId = null, department = 'GLOBAL', accessLevel = 'All Faculty' }) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO folders (id, name, slug, parent_id, college_id, department, access_level) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
        [id, name, slug, parentId, collegeId, department, accessLevel]
      );
      return rows[0];
    }
    sqliteDb.prepare(
      `INSERT INTO folders (id, name, slug, parent_id, college_id, department, access_level) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, name, slug, parentId, collegeId, department, accessLevel);
    return sqliteDb.prepare(`SELECT * FROM folders WHERE id = ?`).get(id);
  },

  async findDocumentByChecksum(sha256Hash, collegeId = null) {
    if (mode === 'postgres') {
      const { rows } = collegeId
        ? await pgPool.query(
            `SELECT * FROM documents WHERE sha256_hash = $1 AND college_id = $2 AND is_deleted = FALSE LIMIT 1`,
            [sha256Hash, collegeId]
          )
        : await pgPool.query(
            `SELECT * FROM documents WHERE sha256_hash = $1 AND college_id IS NULL AND is_deleted = FALSE LIMIT 1`,
            [sha256Hash]
          );
      return parseDocRow(rows[0]);
    }
    const row = collegeId
      ? sqliteDb.prepare(`SELECT * FROM documents WHERE sha256_hash = ? AND college_id = ? AND is_deleted = 0 LIMIT 1`).get(sha256Hash, collegeId)
      : sqliteDb.prepare(`SELECT * FROM documents WHERE sha256_hash = ? AND college_id IS NULL AND is_deleted = 0 LIMIT 1`).get(sha256Hash);
    return parseDocRow(row);
  },

  async createDocument(doc) {
    const timingsStr = JSON.stringify(doc.timings || {});
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `INSERT INTO documents (
          id, title, original_filename, mime_type, file_size_bytes, sha256_hash,
          storage_key, thumbnail_key, page_count, folder_id, college_id, department_id, owner_user_id,
          category, document_type, department, academic_year, uploaded_by, status, timings_json
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20::jsonb)
        RETURNING *`,
        [
          doc.id, doc.title, doc.originalFilename, doc.mimeType, doc.fileSizeBytes, doc.sha256Hash,
          doc.storageKey, doc.thumbnailKey || null, doc.pageCount || 1, doc.folderId || null,
          doc.collegeId || null, doc.departmentId || null, doc.ownerUserId || null,
          doc.category || 'Uncategorized', doc.documentType || null, doc.department || 'CSE',
          doc.academicYear || '2026-27', doc.uploadedBy || 'Faculty', doc.status || 'uploaded', timingsStr,
        ]
      );
      return parseDocRow(rows[0]);
    }
    sqliteDb.prepare(`
      INSERT INTO documents (
        id, title, original_filename, mime_type, file_size_bytes, sha256_hash,
        storage_key, thumbnail_key, page_count, folder_id, college_id, department_id, owner_user_id,
        category, document_type, department, academic_year, uploaded_by, status, timings_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      doc.id, doc.title, doc.originalFilename, doc.mimeType, doc.fileSizeBytes, doc.sha256Hash,
      doc.storageKey, doc.thumbnailKey || null, doc.pageCount || 1, doc.folderId || null,
      doc.collegeId || null, doc.departmentId || null, doc.ownerUserId || null,
      doc.category || 'Uncategorized', doc.documentType || null, doc.department || 'CSE',
      doc.academicYear || '2026-27', doc.uploadedBy || 'Faculty', doc.status || 'uploaded', timingsStr
    );
    return this.getDocument(doc.id);
  },

  async getDocument(id) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM documents WHERE id = $1`, [id]);
      return parseDocRow(rows[0]);
    }
    const row = sqliteDb.prepare(`SELECT * FROM documents WHERE id = ?`).get(id);
    return parseDocRow(row);
  },

  async updateDocument(id, patch) {
    const current = await this.getDocument(id);
    if (!current) return null;
    const mergedTimings = JSON.stringify({ ...(current.timings || {}), ...(patch.timings || {}) });
    const fields = {
      title: patch.title ?? current.title,
      thumbnail_key: patch.thumbnailKey ?? current.thumbnail_key,
      page_count: patch.pageCount ?? current.page_count,
      folder_id: patch.folderId !== undefined ? patch.folderId : current.folder_id,
      category: patch.category ?? current.category,
      document_type: patch.documentType !== undefined ? patch.documentType : current.document_type,
      status: patch.status ?? current.status,
      classification_confidence: patch.classificationConfidence !== undefined ? patch.classificationConfidence : current.classification_confidence,
      naac_criterion: patch.naacCriterion !== undefined ? patch.naacCriterion : current.naac_criterion,
      extracted_text: patch.extractedText !== undefined ? patch.extractedText : current.extracted_text,
      compact_summary: patch.compactSummary !== undefined ? patch.compactSummary : current.compact_summary,
      error_message: patch.errorMessage !== undefined ? patch.errorMessage : current.error_message,
      is_deleted: patch.isDeleted !== undefined ? (patch.isDeleted ? 1 : 0) : (current.is_deleted ? 1 : 0),
      archived_at: patch.archivedAt !== undefined ? patch.archivedAt : current.archived_at,
      archived_by: patch.archivedBy !== undefined ? patch.archivedBy : current.archived_by,
      restored_at: patch.restoredAt !== undefined ? patch.restoredAt : current.restored_at,
      restored_by: patch.restoredBy !== undefined ? patch.restoredBy : current.restored_by,
    };

    if (mode === 'postgres') {
      const { rows } = await pgPool.query(
        `UPDATE documents SET
          title=$1, thumbnail_key=$2, page_count=$3, folder_id=$4, category=$5,
          document_type=$6, status=$7, classification_confidence=$8, naac_criterion=$9,
          extracted_text=$10, compact_summary=$11, timings_json=$12::jsonb, error_message=$13,
          is_deleted=$14, archived_at=$15, archived_by=$16, restored_at=$17, restored_by=$18, updated_at=NOW()
        WHERE id=$19 RETURNING *`,
        [
          fields.title, fields.thumbnail_key, fields.page_count, fields.folder_id, fields.category,
          fields.document_type, fields.status, fields.classification_confidence, fields.naac_criterion,
          fields.extracted_text, fields.compact_summary, mergedTimings, fields.error_message,
          Boolean(fields.is_deleted), fields.archived_at, fields.archived_by, fields.restored_at, fields.restored_by, id,
        ]
      );
      return parseDocRow(rows[0]);
    }
    sqliteDb.prepare(`
      UPDATE documents SET
        title=?, thumbnail_key=?, page_count=?, folder_id=?, category=?,
        document_type=?, status=?, classification_confidence=?, naac_criterion=?,
        extracted_text=?, compact_summary=?, timings_json=?, error_message=?,
        is_deleted=?, archived_at=?, archived_by=?, restored_at=?, restored_by=?, updated_at=datetime('now')
      WHERE id=?
    `).run(
      fields.title, fields.thumbnail_key, fields.page_count, fields.folder_id, fields.category,
      fields.document_type, fields.status, fields.classification_confidence, fields.naac_criterion,
      fields.extracted_text, fields.compact_summary, mergedTimings, fields.error_message,
      fields.is_deleted, fields.archived_at, fields.archived_by, fields.restored_at, fields.restored_by, id
    );
    return this.getDocument(id);
  },

  async listDocuments({ folderId = 'all', search = '', page = 1, limit = 25, includeDeleted = false, tenant = null } = {}) {
    const offset = (page - 1) * limit;
    const term = `%${search.trim().toLowerCase()}%`;

    if (mode === 'postgres') {
      const where = [`is_deleted = $1`];
      const params = [includeDeleted];
      const scope = buildTenantScopeSql(tenant, 2);
      if (scope.sql) {
        where.push(scope.sql);
        params.push(...scope.params);
      }
      if (folderId && folderId !== 'all') {
        params.push(folderId);
        where.push(`folder_id = $${params.length}`);
      }
      if (search.trim()) {
        params.push(term);
        where.push(`(LOWER(title) LIKE $${params.length} OR LOWER(extracted_text) LIKE $${params.length} OR LOWER(category) LIKE $${params.length})`);
      }
      const whereSql = where.join(' AND ');
      const countRes = await pgPool.query(`SELECT COUNT(*)::int AS total FROM documents WHERE ${whereSql}`, params);
      params.push(limit, offset);
      const { rows } = await pgPool.query(
        `SELECT * FROM documents WHERE ${whereSql} ORDER BY created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
        params
      );
      return { items: rows.map(parseDocRow), total: countRes.rows[0].total, page, limit };
    }

    const where = [`is_deleted = ?`];
    const params = [includeDeleted ? 1 : 0];
    const scope = buildTenantScopeSql(tenant, 2);
    if (scope.sql) {
      where.push(scope.sql);
      params.push(...scope.params);
    }
    if (folderId && folderId !== 'all') {
      where.push(`folder_id = ?`);
      params.push(folderId);
    }
    if (search.trim()) {
      where.push(`(LOWER(title) LIKE ? OR LOWER(extracted_text) LIKE ? OR LOWER(category) LIKE ?)`);
      params.push(term, term, term);
    }
    const whereSql = where.join(' AND ');
    const total = sqliteDb.prepare(`SELECT COUNT(*) AS total FROM documents WHERE ${whereSql}`).get(...params).total;
    const rows = sqliteDb.prepare(
      `SELECT * FROM documents WHERE ${whereSql} ORDER BY created_at DESC LIMIT ? OFFSET ?`
    ).all(...params, limit, offset);
    return { items: rows.map(parseDocRow), total, page, limit };
  },

  async getOcrCache(cacheKey) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM ocr_cache WHERE cache_key = $1`, [cacheKey]);
      return rows[0] || null;
    }
    const row = sqliteDb.prepare(`SELECT * FROM ocr_cache WHERE cache_key = ?`).get(cacheKey);
    if (!row) return null;
    return { ...row, pages_json: JSON.parse(row.pages_json || '[]') };
  },

  async setOcrCache(entry) {
    const pagesStr = JSON.stringify(entry.pages || []);
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO ocr_cache (cache_key, sha256_hash, ocr_version, page_count, extracted_text, pages_json, ocr_duration_ms)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7) ON CONFLICT (cache_key) DO NOTHING`,
        [entry.cacheKey, entry.sha256Hash, entry.ocrVersion, entry.pageCount, entry.extractedText, pagesStr, entry.ocrDurationMs]
      );
      return;
    }
    sqliteDb.prepare(
      `INSERT OR IGNORE INTO ocr_cache (cache_key, sha256_hash, ocr_version, page_count, extracted_text, pages_json, ocr_duration_ms)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(entry.cacheKey, entry.sha256Hash, entry.ocrVersion, entry.pageCount, entry.extractedText, pagesStr, entry.ocrDurationMs);
  },

  async getClassificationCache(cacheKey) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM classification_cache WHERE cache_key = $1`, [cacheKey]);
      return rows[0] || null;
    }
    return sqliteDb.prepare(`SELECT * FROM classification_cache WHERE cache_key = ?`).get(cacheKey) || null;
  },

  async setClassificationCache(entry) {
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO classification_cache (cache_key, text_hash, taxonomy_version, category, document_type, confidence, naac_criterion, provider, reasoning)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (cache_key) DO NOTHING`,
        [entry.cacheKey, entry.textHash, entry.taxonomyVersion, entry.category, entry.documentType, entry.confidence, entry.naacCriterion || null, entry.provider, entry.reasoning || '']
      );
      return;
    }
    sqliteDb.prepare(
      `INSERT OR IGNORE INTO classification_cache (cache_key, text_hash, taxonomy_version, category, document_type, confidence, naac_criterion, provider, reasoning)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(entry.cacheKey, entry.textHash, entry.taxonomyVersion, entry.category, entry.documentType, entry.confidence, entry.naacCriterion || null, entry.provider, entry.reasoning || '');
  },

  async logAudit({ id, actorId = null, userName, userRole, collegeId = null, departmentId = null, action, entityType = 'document', entityId, ipAddress = null, result = 'SUCCESS', details = {} }) {
    const detailsStr = JSON.stringify(details);
    if (mode === 'postgres') {
      await pgPool.query(
        `INSERT INTO audit_logs (id, actor_id, user_name, user_role, college_id, department_id, action, entity_type, entity_id, ip_address, result, details_json)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)`,
        [id, actorId, userName, userRole, collegeId, departmentId, action, entityType, entityId, ipAddress, result, detailsStr]
      );
      return;
    }
    sqliteDb.prepare(
      `INSERT INTO audit_logs (id, actor_id, user_name, user_role, college_id, department_id, action, entity_type, entity_id, ip_address, result, details_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, actorId, userName, userRole, collegeId, departmentId, action, entityType, entityId, ipAddress, result, detailsStr);
  },

  async listAuditLogs(limit = 50) {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1`, [limit]);
      return rows;
    }
    return sqliteDb.prepare(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?`).all(limit);
  },

  async ping() {
    if (mode === 'postgres') {
      await pgPool.query('SELECT 1');
      return { ok: true, engine: 'postgresql' };
    }
    sqliteDb.prepare('SELECT 1').get();
    return { ok: true, engine: 'sqlite' };
  },

  async getDashboardOverview() {
    if (mode === 'postgres') {
      const { rows } = await pgPool.query(`
        SELECT
          (SELECT COUNT(*)::int FROM colleges) AS total_colleges,
          (SELECT COUNT(*)::int FROM departments) AS total_departments,
          (SELECT COUNT(*)::int FROM users) AS total_users,
          (SELECT COUNT(*)::int FROM users WHERE status = 'ACTIVE') AS active_users,
          (SELECT COUNT(*)::int FROM documents WHERE is_deleted = FALSE) AS total_documents,
          (SELECT COUNT(*)::int FROM documents WHERE is_deleted = TRUE) AS archived_documents,
          (SELECT COALESCE(SUM(file_size_bytes), 0)::bigint FROM documents WHERE is_deleted = FALSE) AS total_storage_bytes
      `);
      const r = rows[0];
      return {
        totalColleges: r.total_colleges,
        totalDepartments: r.total_departments,
        totalUsers: r.total_users,
        activeUsers: r.active_users,
        totalDocuments: r.total_documents,
        archivedDocuments: r.archived_documents,
        totalStorageBytes: Number(r.total_storage_bytes),
      };
    }

    const r = sqliteDb.prepare(`
      SELECT
        (SELECT COUNT(*) FROM colleges) AS total_colleges,
        (SELECT COUNT(*) FROM departments) AS total_departments,
        (SELECT COUNT(*) FROM users) AS total_users,
        (SELECT COUNT(*) FROM users WHERE status = 'ACTIVE') AS active_users,
        (SELECT COUNT(*) FROM documents WHERE is_deleted = 0) AS total_documents,
        (SELECT COUNT(*) FROM documents WHERE is_deleted = 1) AS archived_documents,
        (SELECT COALESCE(SUM(file_size_bytes), 0) FROM documents WHERE is_deleted = 0) AS total_storage_bytes
    `).get();
    return {
      totalColleges: r.total_colleges,
      totalDepartments: r.total_departments,
      totalUsers: r.total_users,
      activeUsers: r.active_users,
      totalDocuments: r.total_documents,
      archivedDocuments: r.archived_documents,
      totalStorageBytes: Number(r.total_storage_bytes),
    };
  },

  async getUserAnalytics() {
    if (mode === 'postgres') {
      const [byRole, byStatus, trend, byCollege] = await Promise.all([
        pgPool.query(`SELECT r.name AS role, COUNT(u.id)::int AS count FROM roles r LEFT JOIN users u ON u.role_id = r.id GROUP BY r.name ORDER BY count DESC`),
        pgPool.query(`SELECT status, COUNT(*)::int AS count FROM users GROUP BY status`),
        pgPool.query(`SELECT TO_CHAR(created_at::date, 'YYYY-MM-DD') AS date, COUNT(*)::int AS count FROM users GROUP BY created_at::date ORDER BY date DESC LIMIT 14`),
        pgPool.query(`SELECT COALESCE(c.name, 'Platform / Unassigned') AS college, COUNT(u.id)::int AS count FROM users u LEFT JOIN colleges c ON u.college_id = c.id GROUP BY c.name ORDER BY count DESC`),
      ]);
      return {
        byRole: byRole.rows,
        byStatus: byStatus.rows,
        registrationTrend: trend.rows.reverse(),
        byCollege: byCollege.rows,
      };
    }

    const byRole = sqliteDb.prepare(`
      SELECT r.name AS role, COUNT(u.id) AS count
      FROM roles r LEFT JOIN users u ON u.role_id = r.id
      GROUP BY r.name ORDER BY count DESC
    `).all();
    const byStatus = sqliteDb.prepare(`SELECT status, COUNT(*) AS count FROM users GROUP BY status`).all();
    const registrationTrend = sqliteDb.prepare(`
      SELECT substr(created_at, 1, 10) AS date, COUNT(*) AS count
      FROM users GROUP BY substr(created_at, 1, 10)
      ORDER BY date DESC LIMIT 14
    `).all().reverse();
    const byCollege = sqliteDb.prepare(`
      SELECT COALESCE(c.name, 'Platform / Unassigned') AS college, COUNT(u.id) AS count
      FROM users u LEFT JOIN colleges c ON u.college_id = c.id
      GROUP BY c.name ORDER BY count DESC
    `).all();
    return { byRole, byStatus, registrationTrend, byCollege };
  },

  async getDocumentAnalytics() {
    const now = new Date();
    const monthStart = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}-01`;

    if (mode === 'postgres') {
      const [summary, byCategory, byDepartment] = await Promise.all([
        pgPool.query(`
          SELECT
            COUNT(*) FILTER (WHERE is_deleted = FALSE)::int AS total_documents,
            COUNT(*) FILTER (WHERE is_deleted = TRUE)::int AS archived_documents,
            COUNT(*) FILTER (WHERE is_deleted = FALSE AND created_at >= $1)::int AS uploaded_this_month,
            COALESCE(SUM(file_size_bytes) FILTER (WHERE is_deleted = FALSE), 0)::bigint AS total_storage_bytes
          FROM documents
        `, [monthStart]),
        pgPool.query(`SELECT category, COUNT(*)::int AS count FROM documents WHERE is_deleted = FALSE GROUP BY category ORDER BY count DESC`),
        pgPool.query(`SELECT department, COUNT(*)::int AS count FROM documents WHERE is_deleted = FALSE GROUP BY department ORDER BY count DESC`),
      ]);
      const s = summary.rows[0];
      return {
        totalDocuments: s.total_documents,
        archivedDocuments: s.archived_documents,
        uploadedThisMonth: s.uploaded_this_month,
        totalStorageBytes: Number(s.total_storage_bytes),
        byCategory: byCategory.rows,
        byDepartment: byDepartment.rows,
      };
    }

    const s = sqliteDb.prepare(`
      SELECT
        SUM(CASE WHEN is_deleted = 0 THEN 1 ELSE 0 END) AS total_documents,
        SUM(CASE WHEN is_deleted = 1 THEN 1 ELSE 0 END) AS archived_documents,
        SUM(CASE WHEN is_deleted = 0 AND created_at >= ? THEN 1 ELSE 0 END) AS uploaded_this_month,
        COALESCE(SUM(CASE WHEN is_deleted = 0 THEN file_size_bytes ELSE 0 END), 0) AS total_storage_bytes
      FROM documents
    `).get(monthStart);
    const byCategory = sqliteDb.prepare(`
      SELECT category, COUNT(*) AS count FROM documents WHERE is_deleted = 0 GROUP BY category ORDER BY count DESC
    `).all();
    const byDepartment = sqliteDb.prepare(`
      SELECT department, COUNT(*) AS count FROM documents WHERE is_deleted = 0 GROUP BY department ORDER BY count DESC
    `).all();
    return {
      totalDocuments: s.total_documents || 0,
      archivedDocuments: s.archived_documents || 0,
      uploadedThisMonth: s.uploaded_this_month || 0,
      totalStorageBytes: Number(s.total_storage_bytes || 0),
      byCategory,
      byDepartment,
    };
  },

  async getOcrAnalytics() {
    if (mode === 'postgres') {
      const [counts, recent] = await Promise.all([
        pgPool.query(`
          SELECT
            COUNT(*) FILTER (WHERE status = 'automatically_filed' AND is_deleted = FALSE)::int AS automatically_filed,
            COUNT(*) FILTER (WHERE status = 'awaiting_confirmation' AND is_deleted = FALSE)::int AS awaiting_confirmation,
            COUNT(*) FILTER (WHERE category = 'Uncategorized' AND is_deleted = FALSE)::int AS unclassified,
            COUNT(*) FILTER (WHERE status = 'failed' AND is_deleted = FALSE)::int AS failed_docs
          FROM documents
        `),
        pgPool.query(`
          SELECT id, title, category, status, classification_confidence, timings_json, updated_at
          FROM documents WHERE is_deleted = FALSE ORDER BY updated_at DESC LIMIT 10
        `),
      ]);
      return {
        ...counts.rows[0],
        recentJobs: recent.rows.map((r) => ({ ...r, timings: r.timings_json || {} })),
      };
    }

    const counts = sqliteDb.prepare(`
      SELECT
        SUM(CASE WHEN status = 'automatically_filed' AND is_deleted = 0 THEN 1 ELSE 0 END) AS automatically_filed,
        SUM(CASE WHEN status = 'awaiting_confirmation' AND is_deleted = 0 THEN 1 ELSE 0 END) AS awaiting_confirmation,
        SUM(CASE WHEN category = 'Uncategorized' AND is_deleted = 0 THEN 1 ELSE 0 END) AS unclassified,
        SUM(CASE WHEN status = 'failed' AND is_deleted = 0 THEN 1 ELSE 0 END) AS failed_docs
      FROM documents
    `).get();
    const recent = sqliteDb.prepare(`
      SELECT id, title, category, status, classification_confidence, timings_json, updated_at
      FROM documents WHERE is_deleted = 0 ORDER BY updated_at DESC LIMIT 10
    `).all();
    return {
      automatically_filed: counts.automatically_filed || 0,
      awaiting_confirmation: counts.awaiting_confirmation || 0,
      unclassified: counts.unclassified || 0,
      failed_docs: counts.failed_docs || 0,
      recentJobs: recent.map((r) => ({ ...r, timings: JSON.parse(r.timings_json || '{}') })),
    };
  },

  async listOcrJobs({ collegeId = '', departmentId = '', status = '', search = '', dateFrom = '', dateTo = '', page = 1, limit = 20, tenant = null } = {}) {
    const offset = (page - 1) * limit;
    const where = [`d.is_deleted = ${mode === 'postgres' ? 'FALSE' : '0'}`];
    const params = [];
    const isPg = mode === 'postgres';

    if (tenant && tenant.scope !== 'platform') {
      params.push(tenant.collegeId);
      where.push(`d.college_id = ${isPg ? `$${params.length}` : '?'}`);
      if (tenant.scope === 'department') {
        params.push(tenant.departmentId);
        where.push(`(d.department_id IS NULL OR d.department_id = ${isPg ? `$${params.length}` : '?'})`);
      }
    } else if (collegeId) {
      params.push(collegeId);
      where.push(`d.college_id = ${isPg ? `$${params.length}` : '?'}`);
    }

    if (departmentId) {
      params.push(departmentId);
      where.push(`d.department_id = ${isPg ? `$${params.length}` : '?'}`);
    }
    if (status) {
      params.push(status);
      where.push(`d.status = ${isPg ? `$${params.length}` : '?'}`);
    }
    if (dateFrom) {
      params.push(dateFrom);
      where.push(`d.created_at >= ${isPg ? `$${params.length}` : '?'}`);
    }
    if (dateTo) {
      params.push(`${dateTo} 23:59:59`);
      where.push(`d.created_at <= ${isPg ? `$${params.length}` : '?'}`);
    }
    if (search.trim()) {
      const term = `%${search.trim().toLowerCase()}%`;
      if (isPg) {
        params.push(term);
        where.push(`(LOWER(d.title) LIKE $${params.length} OR LOWER(d.category) LIKE $${params.length})`);
      } else {
        params.push(term, term);
        where.push(`(LOWER(d.title) LIKE ? OR LOWER(d.category) LIKE ?)`);
      }
    }

    const whereSql = `WHERE ${where.join(' AND ')}`;
    const countSql = `SELECT COUNT(*)::int AS total FROM documents d ${whereSql}`.replace('::int', isPg ? '::int' : '');
    const listSql = `
      SELECT d.id, d.title, d.original_filename, d.mime_type, d.college_id, d.department_id,
             d.department, d.category, d.document_type, d.status, d.classification_confidence,
             d.timings_json, d.error_message, d.created_at, d.updated_at,
             LENGTH(COALESCE(d.extracted_text, '')) AS extracted_text_length,
             c.name AS college_name, dept.name AS department_name,
             dc.provider AS classifier_provider, dc.ai_reasoning
      FROM documents d
      LEFT JOIN colleges c ON d.college_id = c.id
      LEFT JOIN departments dept ON d.department_id = dept.id
      LEFT JOIN document_classifications dc ON d.id = dc.document_id
      ${whereSql}
      ORDER BY d.updated_at DESC
      LIMIT ${isPg ? `$${params.length + 1}` : '?'} OFFSET ${isPg ? `$${params.length + 2}` : '?'}
    `;

    if (isPg) {
      const total = (await pgPool.query(countSql, params)).rows[0].total;
      const rows = (await pgPool.query(listSql, [...params, limit, offset])).rows;
      return {
        items: rows.map((r) => ({ ...r, has_extracted_text: Number(r.extracted_text_length) > 0, timings: r.timings_json || {} })),
        total,
        page,
        limit,
      };
    }

    const total = sqliteDb.prepare(countSql).get(...params).total;
    const rows = sqliteDb.prepare(listSql).all(...params, limit, offset);
    return {
      items: rows.map((r) => ({ ...r, has_extracted_text: Number(r.extracted_text_length) > 0, timings: JSON.parse(r.timings_json || '{}') })),
      total,
      page,
      limit,
    };
  },
};
