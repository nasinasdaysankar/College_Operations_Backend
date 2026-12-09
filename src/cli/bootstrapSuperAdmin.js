import crypto from 'node:crypto';
import { hashPassword } from '../auth/password.js';
import { db, initDb } from '../db/index.js';

/**
 * Secure one-time Super Admin bootstrap CLI.
 * Usage:
 *   BOOTSTRAP_ADMIN_EMAIL=admin@college.edu BOOTSTRAP_ADMIN_PASSWORD='StrongPassword!' npm run bootstrap-admin
 */
async function main() {
  await initDb();

  const email = process.env.BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  const fullName = process.env.BOOTSTRAP_ADMIN_NAME?.trim() || 'Platform Super Admin';

  if (!email || !password || password.length < 10) {
    console.error('Error: Provide BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD (min 10 chars) via environment variables.');
    process.exit(1);
  }

  const existingSuperAdmins = await db.countUsersByRole('SUPER_ADMIN');
  if (existingSuperAdmins > 0) {
    console.error('Aborted: A SUPER_ADMIN account already exists. Bootstrap is a one-time operation.');
    process.exit(1);
  }

  const role = await db.getRoleByName('SUPER_ADMIN');
  if (!role) {
    console.error('Error: SUPER_ADMIN role not found in database.');
    process.exit(1);
  }

  const userId = crypto.randomUUID();
  const passwordHash = await hashPassword(password);

  await db.createUser({
    id: userId,
    collegeId: null,
    departmentId: null,
    fullName,
    email,
    passwordHash,
    roleId: role.id,
    status: 'ACTIVE',
    emailVerified: true,
  });

  await db.logAudit({
    id: crypto.randomUUID(),
    actorId: userId,
    userName: fullName,
    userRole: 'SUPER_ADMIN',
    action: 'SUPER_ADMIN_BOOTSTRAPPED',
    entityType: 'user',
    entityId: userId,
    details: { email },
  });

  console.log(`[bootstrap] SUPER_ADMIN created successfully: ${email} (id=${userId})`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
