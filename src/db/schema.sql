-- Production PostgreSQL Schema for CollegeOps (Document Management + Auth/RBAC + Multi-College)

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
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS departments (
  id TEXT PRIMARY KEY,
  college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  hod_user_id TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(college_id, code)
);

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  scope TEXT NOT NULL DEFAULT 'department',
  created_at TIMESTAMPTZ DEFAULT NOW()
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
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  last_login_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_users_college ON users(college_id);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  refresh_token_hash TEXT NOT NULL UNIQUE,
  user_agent TEXT,
  ip_address TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  last_used_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS folders (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  description TEXT,
  parent_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  department_id TEXT REFERENCES departments(id) ON DELETE SET NULL,
  department TEXT DEFAULT 'GLOBAL',
  access_level TEXT DEFAULT 'All Faculty',
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_folders_parent ON folders(parent_id);
CREATE INDEX IF NOT EXISTS idx_folders_college ON folders(college_id);

CREATE TABLE IF NOT EXISTS documents (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size_bytes BIGINT NOT NULL,
  sha256_hash TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  thumbnail_key TEXT,
  page_count INTEGER DEFAULT 1,
  folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
  college_id TEXT REFERENCES colleges(id) ON DELETE SET NULL,
  department_id TEXT REFERENCES departments(id) ON DELETE SET NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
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
  timings_json JSONB DEFAULT '{}'::jsonb,
  error_message TEXT,
  is_deleted BOOLEAN DEFAULT FALSE,
  archived_at TIMESTAMPTZ,
  archived_by TEXT,
  restored_at TIMESTAMPTZ,
  restored_by TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_documents_sha256 ON documents(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_documents_folder ON documents(folder_id);
CREATE INDEX IF NOT EXISTS idx_documents_status ON documents(status);
CREATE INDEX IF NOT EXISTS idx_documents_college ON documents(college_id);
CREATE INDEX IF NOT EXISTS idx_documents_dept ON documents(department_id);
CREATE INDEX IF NOT EXISTS idx_documents_deleted_created ON documents(is_deleted, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE INDEX IF NOT EXISTS idx_users_created ON users(created_at);

CREATE TABLE IF NOT EXISTS ocr_cache (
  cache_key TEXT PRIMARY KEY,
  sha256_hash TEXT NOT NULL,
  ocr_version TEXT NOT NULL,
  page_count INTEGER NOT NULL,
  extracted_text TEXT NOT NULL,
  pages_json JSONB NOT NULL,
  ocr_duration_ms INTEGER NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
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
  created_at TIMESTAMPTZ DEFAULT NOW()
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
  details_json JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_college_created ON audit_logs(college_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_dept_created ON audit_logs(department_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_entity_type ON audit_logs(entity_type);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_logs(result);

-- Academic Configuration (Phase 5)
CREATE TABLE IF NOT EXISTS academic_years (
  id TEXT PRIMARY KEY,
  college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  start_date TEXT NOT NULL,
  end_date TEXT NOT NULL,
  is_current BOOLEAN NOT NULL DEFAULT FALSE,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_acad_years_college ON academic_years(college_id);
CREATE INDEX IF NOT EXISTS idx_semesters_year ON semesters(academic_year_id);
CREATE INDEX IF NOT EXISTS idx_programmes_college ON programmes(college_id);
CREATE INDEX IF NOT EXISTS idx_subjects_college ON subjects(college_id);
CREATE INDEX IF NOT EXISTS idx_calendar_year ON academic_calendar_events(academic_year_id);

-- Document Categories & Intelligent Taxonomy (Phase 6)
CREATE TABLE IF NOT EXISTS document_categories (
  id TEXT PRIMARY KEY,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  parent_id TEXT REFERENCES document_categories(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  code TEXT NOT NULL,
  description TEXT,
  category_type TEXT NOT NULL DEFAULT 'GENERAL',
  module TEXT NOT NULL DEFAULT 'documents',
  folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
  keywords_json TEXT NOT NULL DEFAULT '[]',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_by TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(college_id, code)
);

CREATE TABLE IF NOT EXISTS naac_criteria (
  id TEXT PRIMARY KEY,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(college_id, code)
);

CREATE TABLE IF NOT EXISTS naac_subcriteria (
  id TEXT PRIMARY KEY,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  criterion_id TEXT NOT NULL REFERENCES naac_criteria(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(criterion_id, code)
);

CREATE TABLE IF NOT EXISTS naac_indicators (
  id TEXT PRIMARY KEY,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  subcriterion_id TEXT NOT NULL REFERENCES naac_subcriteria(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS taxonomy_versions (
  scope_key TEXT PRIMARY KEY,
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TIMESTAMPTZ DEFAULT NOW()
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
  confirmed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_doc_cats_college ON document_categories(college_id, is_active);
CREATE INDEX IF NOT EXISTS idx_doc_cats_parent ON document_categories(parent_id);
CREATE INDEX IF NOT EXISTS idx_naac_sub_crit ON naac_subcriteria(criterion_id);
CREATE INDEX IF NOT EXISTS idx_cat_mappings_college ON document_category_mappings(college_id, category_id);

-- Integrations Management (Phase 10)
CREATE TABLE IF NOT EXISTS integrations (
  id TEXT PRIMARY KEY,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  category TEXT NOT NULL,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  is_configured BOOLEAN NOT NULL DEFAULT FALSE,
  config_json TEXT NOT NULL DEFAULT '{}',
  encrypted_secrets_json TEXT,
  key_version TEXT DEFAULT 'v1',
  connection_status TEXT NOT NULL DEFAULT 'Unknown',
  last_checked_at TIMESTAMPTZ,
  last_success_at TIMESTAMPTZ,
  last_failure_at TIMESTAMPTZ,
  failure_count INTEGER NOT NULL DEFAULT 0,
  last_response_ms INTEGER,
  last_error TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(college_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_integrations_cat ON integrations(category, is_enabled);

-- Platform Security Policies (Phase 11)
CREATE TABLE IF NOT EXISTS security_policies (
  id TEXT PRIMARY KEY,
  policy_json TEXT NOT NULL,
  updated_by TEXT,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Notifications Management & Centralized Delivery (Phase 12)
CREATE TABLE IF NOT EXISTS notification_templates (
  id TEXT PRIMARY KEY,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  code TEXT NOT NULL,
  channel TEXT NOT NULL DEFAULT 'in_app',
  subject TEXT,
  body TEXT NOT NULL,
  variables_json TEXT NOT NULL DEFAULT '[]',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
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
  scheduled_at TIMESTAMPTZ,
  dispatched_at TIMESTAMPTZ,
  status TEXT NOT NULL DEFAULT 'draft',
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notification_recipients (
  id TEXT PRIMARY KEY,
  notification_id TEXT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  read_at TIMESTAMPTZ,
  delivery_status TEXT NOT NULL DEFAULT 'pending',
  delivered_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW(),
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
  attempted_at TIMESTAMPTZ DEFAULT NOW(),
  delivered_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS notification_preferences (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  college_id TEXT REFERENCES colleges(id) ON DELETE CASCADE,
  in_app_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  sms_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  category_preferences_json TEXT NOT NULL DEFAULT '{}',
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_college ON notifications(college_id);
CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status);
CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_scheduled ON notifications(scheduled_at);
CREATE INDEX IF NOT EXISTS idx_notif_recip_notif ON notification_recipients(notification_id);
CREATE INDEX IF NOT EXISTS idx_notif_recip_user_unread ON notification_recipients(user_id, read_at);
CREATE INDEX IF NOT EXISTS idx_notif_recip_college ON notification_recipients(college_id);
CREATE INDEX IF NOT EXISTS idx_notif_attempts_notif ON notification_delivery_attempts(notification_id);
CREATE INDEX IF NOT EXISTS idx_notif_attempts_recip ON notification_delivery_attempts(recipient_id);
CREATE INDEX IF NOT EXISTS idx_notif_templates_college ON notification_templates(college_id, is_active);

-- Student Management, Academic Batches & Sections (Student Module Phase 1)
CREATE TABLE IF NOT EXISTS academic_batches (
  id TEXT PRIMARY KEY,
  college_id TEXT NOT NULL REFERENCES colleges(id) ON DELETE CASCADE,
  programme_id TEXT NOT NULL REFERENCES programmes(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  start_year INTEGER NOT NULL,
  end_year INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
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
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(college_id, usn_roll_number)
);

CREATE INDEX IF NOT EXISTS idx_acad_batches_college ON academic_batches(college_id, programme_id);
CREATE INDEX IF NOT EXISTS idx_acad_sections_batch ON academic_sections(batch_id);
CREATE INDEX IF NOT EXISTS idx_acad_sections_college ON academic_sections(college_id, department_id);
CREATE INDEX IF NOT EXISTS idx_student_profiles_college ON student_profiles(college_id, department_id);
CREATE INDEX IF NOT EXISTS idx_student_profiles_batch_sec ON student_profiles(batch_id, section_id);
