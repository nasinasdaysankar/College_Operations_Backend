import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { generateOpaqueToken, hashOpaqueToken } from '../auth/jwt.js';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { DEFAULT_SECURITY_POLICY, securityRepo } from '../db/securityRepo.js';
import { buildApp } from '../index.js';

test('Phase 11 Security Settings, Password Policy, Session Revocation & Login Protection Suite', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'SecPass123';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `sec-col-a-${suffix}`, code: `SEC_A_${suffix}`, name: 'SEC Col A' });
  const colB = await db.createCollege({ id: `sec-col-b-${suffix}`, code: `SEC_B_${suffix}`, name: 'SEC Col B' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const studentRole = await db.getRoleByName('STUDENT');

  const superEmail = `sec.super.${suffix}@college.edu`;
  const adminAEmail = `sec.admina.${suffix}@college.edu`;
  const adminBEmail = `sec.adminb.${suffix}@college.edu`;
  const stuAEmail = `sec.stua.${suffix}@college.edu`;
  const stuBEmail = `sec.stub.${suffix}@college.edu`;

  await db.createUser({ id: `u-sec-sup-${suffix}`, fullName: 'SEC Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-sec-ada-${suffix}`, collegeId: colA.id, fullName: 'SEC Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-sec-adb-${suffix}`, collegeId: colB.id, fullName: 'SEC Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-sec-sta-${suffix}`, collegeId: colA.id, fullName: 'SEC Stu A', email: stuAEmail, passwordHash: passHash, roleId: studentRole.id });
  await db.createUser({ id: `u-sec-stb-${suffix}`, collegeId: colB.id, fullName: 'SEC Stu B', email: stuBEmail, passwordHash: passHash, roleId: studentRole.id });

  t.after(async () => {
    await securityRepo.updatePolicy(DEFAULT_SECURITY_POLICY, 'test-cleanup');
    await app.close();
  });

  async function loginWithCookies(email, password = pass) {
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    const body = await res.json();
    const setCookie = res.headers.get('set-cookie') || '';
    return { status: res.status, body, setCookie };
  }

  const superLogin = await loginWithCookies(superEmail);
  assert.equal(superLogin.status, 200);
  const superToken = superLogin.body.accessToken;

  const adminALogin = await loginWithCookies(adminAEmail);
  assert.equal(adminALogin.status, 200);
  const adminAToken = adminALogin.body.accessToken;

  const stuALogin = await loginWithCookies(stuAEmail);
  assert.equal(stuALogin.status, 200);
  const stuAToken = stuALogin.body.accessToken;

  const stuBLogin = await loginWithCookies(stuBEmail);
  assert.equal(stuBLogin.status, 200);

  await t.test('1. RBAC enforcement on security overview & policies', async () => {
    const stuOv = await fetch(`${baseUrl}/admin/security/overview`, {
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(stuOv.status, 403);

    const supOv = await fetch(`${baseUrl}/admin/security/overview`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(supOv.status, 200);
    const ovData = await supOv.json();
    assert.ok(ovData.stats.activeSessions >= 4);
    assert.equal(ovData.capabilities.passwordHistorySupported, false);

    // COLLEGE_ADMIN can view overview for their own college, but cannot modify global policies
    const admOv = await fetch(`${baseUrl}/admin/security/overview`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(admOv.status, 200);

    const admPut = await fetch(`${baseUrl}/admin/security/policies`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ passwordMinLength: 10 }),
    });
    assert.equal(admPut.status, 403);
  });

  await t.test('2. Policy validation rejects unsafe values and protects essential controls', async () => {
    const shortMin = await fetch(`${baseUrl}/admin/security/policies`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ passwordMinLength: 4 }),
    });
    assert.equal(shortMin.status, 400);

    const disableGeneric = await fetch(`${baseUrl}/admin/security/policies`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ enforceGenericLoginErrors: false }),
    });
    assert.equal(disableGeneric.status, 400);

    const disableRotation = await fetch(`${baseUrl}/admin/security/policies`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshTokenRotationEnabled: false }),
    });
    assert.equal(disableRotation.status, 400);
  });

  await t.test('3. Password policy enforcement on user creation, password change & reset', async () => {
    const updateRes = await fetch(`${baseUrl}/admin/security/policies`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        passwordMinLength: 10,
        requireUppercase: true,
        requireLowercase: true,
        requireNumbers: true,
        requireSpecialChars: true,
      }),
    });
    assert.equal(updateRes.status, 200);

    // User creation with weak password fails
    const weakUserRes = await fetch(`${baseUrl}/admin/users`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Weak Pass User',
        email: `weak.${suffix}@college.edu`,
        collegeId: colA.id,
        role: 'FACULTY',
        password: 'Password12', // missing special char
      }),
    });
    assert.equal(weakUserRes.status, 400);

    // Change password with weak password fails
    const weakChangeRes = await fetch(`${baseUrl}/auth/change-password`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${stuAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ currentPassword: pass, newPassword: 'Password12' }),
    });
    assert.equal(weakChangeRes.status, 400);

    // Confirm password reset with weak password fails, strong password succeeds
    const resetToken = generateOpaqueToken();
    await db.createPasswordResetToken({
      id: crypto.randomUUID(),
      userId: `u-sec-stb-${suffix}`,
      tokenHash: hashOpaqueToken(resetToken),
      expiresAtIso: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
    });

    const weakReset = await fetch(`${baseUrl}/auth/confirm-password-reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: resetToken, newPassword: 'Password12' }),
    });
    assert.equal(weakReset.status, 400);

    const strongReset = await fetch(`${baseUrl}/auth/confirm-password-reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: resetToken, newPassword: 'StrongPass!2026' }),
    });
    assert.equal(strongReset.status, 200);
  });

  await t.test('4. Session listing, cross-college isolation, revocation & refresh rejection', async () => {
    // Re-login stuB with new password to create an active session
    const stuBNewLogin = await loginWithCookies(stuBEmail, 'StrongPass!2026');
    assert.equal(stuBNewLogin.status, 200);
    const stuBNewToken = stuBNewLogin.body.accessToken;
    const stuBCookie = stuBNewLogin.setCookie.split(';')[0];

    // Super Admin lists active sessions (no refresh_token_hash exposed)
    const listRes = await fetch(`${baseUrl}/admin/security/sessions?status=active&limit=100`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.ok(listData.items.every((s) => s.refreshTokenHash === undefined && s.refresh_token_hash === undefined));

    const stuBSession = listData.items.find((s) => s.userId === `u-sec-stb-${suffix}`);
    assert.ok(stuBSession);

    // College Admin A cannot see or revoke Col B's session
    const admASessions = await fetch(`${baseUrl}/admin/security/sessions?status=active&limit=100`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(admASessions.status, 200);
    const admASessData = await admASessions.json();
    assert.ok(admASessData.items.every((s) => s.collegeId === colA.id));

    const crossRevoke = await fetch(`${baseUrl}/admin/security/sessions/${stuBSession.id}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(crossRevoke.status, 403);

    // Super Admin revokes stuB's session
    const revokeRes = await fetch(`${baseUrl}/admin/security/sessions/${stuBSession.id}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(revokeRes.status, 200);

    // Revoked session's access token is rejected
    const meAfterRevoke = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${stuBNewToken}` },
    });
    assert.equal(meAfterRevoke.status, 401);

    // Revoked session's refresh token cannot obtain another access token
    const refreshAfterRevoke = await fetch(`${baseUrl}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: stuBCookie },
    });
    assert.equal(refreshAfterRevoke.status, 401);

    // Revoke all sessions for stuA
    const revokeAllRes = await fetch(`${baseUrl}/admin/security/users/u-sec-sta-${suffix}/revoke-sessions`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(revokeAllRes.status, 200);

    const stuAMeAfter = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(stuAMeAfter.status, 401);

    // Cleanup expired sessions
    const cleanupRes = await fetch(`${baseUrl}/admin/security/sessions/cleanup-expired`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(cleanupRes.status, 200);
  });

  await t.test('5. Brute-force lockout, generic login errors, rate limiting & security events', async () => {
    // Lower maxFailedLoginAttempts to 3 and loginRateLimitPerMinute to 12 for testing
    const polRes = await fetch(`${baseUrl}/admin/security/policies`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        maxFailedLoginAttempts: 3,
        lockoutDurationMinutes: 5,
        loginRateLimitPerMinute: 12,
        passwordResetRateLimitPerMinute: 2,
      }),
    });
    assert.equal(polRes.status, 200);

    // Generic error for unknown vs wrong password
    const unknownRes = await loginWithCookies(`nonexistent.${suffix}@college.edu`, 'Wrong123!');
    const wrongRes1 = await loginWithCookies(stuAEmail, 'Wrong123!');
    assert.equal(unknownRes.status, 401);
    assert.equal(wrongRes1.status, 401);
    assert.equal(unknownRes.body.error, wrongRes1.body.error);

    // Trigger lockout on stuA (attempts 2 and 3)
    const wrongRes2 = await loginWithCookies(stuAEmail, 'Wrong123!');
    assert.equal(wrongRes2.status, 401);
    const wrongRes3 = await loginWithCookies(stuAEmail, 'Wrong123!');
    assert.equal(wrongRes3.status, 401);

    // 4th attempt should return 423 Locked
    const lockedRes = await loginWithCookies(stuAEmail, pass);
    assert.equal(lockedRes.status, 423);

    // Password reset rate limit (max 2/min)
    const reset1 = await fetch(`${baseUrl}/auth/request-password-reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: stuAEmail }),
    });
    assert.equal(reset1.status, 200);
    const reset2 = await fetch(`${baseUrl}/auth/request-password-reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: stuAEmail }),
    });
    assert.equal(reset2.status, 200);
    const reset3 = await fetch(`${baseUrl}/auth/request-password-reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: stuAEmail }),
    });
    assert.equal(reset3.status, 429);

    // Login rate limit (12/min - keep sending until 429)
    let rateLimited = false;
    for (let i = 0; i < 6; i += 1) {
      const r = await loginWithCookies(stuAEmail, 'Wrong123!');
      if (r.status === 429) {
        rateLimited = true;
        break;
      }
    }
    assert.equal(rateLimited, true);

    // Security events audit log check
    const eventsRes = await fetch(`${baseUrl}/admin/security/events?limit=50`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(eventsRes.status, 200);
    const eventsData = await eventsRes.json();
    const actions = new Set(eventsData.items.map((e) => e.action));
    assert.ok(actions.has('SECURITY_POLICY_UPDATED'));
    assert.ok(actions.has('SECURITY_SESSION_REVOKED'));
    assert.ok(actions.has('SECURITY_USER_SESSIONS_REVOKED'));
    assert.ok(actions.has('LOGIN_FAILED'));
  });
});
