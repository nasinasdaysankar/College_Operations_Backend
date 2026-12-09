import { getDbMode, initDb } from './index.js';

const direction = process.argv[2] || 'up';

if (direction === 'up') {
  await initDb();
  console.log(`[migrate] Schema and RBAC seed applied successfully (db=${getDbMode()}).`);
} else if (direction === 'down') {
  console.log('[migrate] Reversible rollback instructions:');
  console.log('  PostgreSQL: DROP TABLE IF EXISTS password_reset_tokens, sessions, role_permissions, permissions, roles, users, departments, colleges CASCADE;');
  console.log('  Documents/Folders: ALTER TABLE documents DROP COLUMN IF EXISTS college_id, DROP COLUMN IF EXISTS department_id, DROP COLUMN IF EXISTS owner_user_id;');
} else {
  console.error(`Unknown migration direction: ${direction}`);
  process.exit(1);
}
