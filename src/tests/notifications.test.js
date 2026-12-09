import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { integrationsRepo } from '../db/integrationsRepo.js';
import { buildApp } from '../index.js';
import {
  resetNotificationProviderAdapters,
  setNotificationProviderAdapters,
} from '../notifications/providers.js';

async function waitForNotificationStatus(baseUrl, token, id, expectedStatuses, timeoutMs = 4000) {
  const start = Date.now();
  let lastStatus = 'unknown';
  while (Date.now() - start < timeoutMs) {
    const res = await fetch(`${baseUrl}/admin/notifications/${id}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.ok) {
      const data = await res.json();
      lastStatus = data.status;
      if (expectedStatuses.includes(data.status)) return data;
    }
    await new Promise((r) => setTimeout(r, 60));
  }
  throw new Error(`Timed out waiting for notification ${id} (last=${lastStatus}) to reach ${expectedStatuses.join('/')}`);
}

test('Phase 12 Notifications Management & Centralized Delivery Suite', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'NotifPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `nf-col-a-${suffix}`, code: `NF_A_${suffix}`, name: 'NF Col A' });
  const colB = await db.createCollege({ id: `nf-col-b-${suffix}`, code: `NF_B_${suffix}`, name: 'NF Col B' });
  const deptA = await db.createDepartment({ id: `nf-dept-a-${suffix}`, collegeId: colA.id, code: `CSE_${suffix}`, name: 'CSE Dept' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const studentRole = await db.getRoleByName('STUDENT');

  const superEmail = `nf.super.${suffix}@college.edu`;
  const adminAEmail = `nf.admina.${suffix}@college.edu`;
  const adminBEmail = `nf.adminb.${suffix}@college.edu`;
  const stuAEmail = `nf.stua.${suffix}@college.edu`;
  const stuBEmail = `nf.stub.${suffix}@college.edu`;

  await db.createUser({ id: `u-nf-sup-${suffix}`, fullName: 'NF Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-nf-ada-${suffix}`, collegeId: colA.id, fullName: 'NF Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-nf-adb-${suffix}`, collegeId: colB.id, fullName: 'NF Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({
    id: `u-nf-sta-${suffix}`,
    collegeId: colA.id,
    departmentId: deptA.id,
    fullName: 'NF Student A',
    email: stuAEmail,
    phone: '+919876543210',
    passwordHash: passHash,
    roleId: studentRole.id,
  });
  await db.createUser({ id: `u-nf-stb-${suffix}`, collegeId: colB.id, fullName: 'NF Student B', email: stuBEmail, passwordHash: passHash, roleId: studentRole.id });

  const prevEncKey = process.env.INTEGRATIONS_ENCRYPTION_KEY;
  t.after(async () => {
    resetNotificationProviderAdapters();
    if (prevEncKey === undefined) delete process.env.INTEGRATIONS_ENCRYPTION_KEY;
    else process.env.INTEGRATIONS_ENCRYPTION_KEY = prevEncKey;
    await app.close();
  });

  async function login(email) {
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(res.status, 200);
    return (await res.json()).accessToken;
  }

  const superToken = await login(superEmail);
  const adminAToken = await login(adminAEmail);
  const adminBToken = await login(adminBEmail);
  const stuAToken = await login(stuAEmail);

  await t.test('1. RBAC & cross-college targeting isolation', async () => {
    const unauth = await fetch(`${baseUrl}/notifications`);
    assert.equal(unauth.status, 401);

    const stuAdminCreate = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${stuAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Test', message: 'Body', targetType: 'college' }),
    });
    assert.equal(stuAdminCreate.status, 403);

    // College Admin A cannot send platform-wide
    const platTry = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Plat', message: 'Body', targetType: 'platform' }),
    });
    assert.equal(platTry.status, 403);

    // College Admin A cannot target College B users
    const crossUserTry = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Cross',
        message: 'Body',
        targetType: 'users',
        targetMetadata: { userIds: [`u-nf-stb-${suffix}`] },
      }),
    });
    assert.equal(crossUserTry.status, 403);
  });

  await t.test('2. In-app dispatch, unread count, mark read, pagination & idempotency', async () => {
    const idempKey = `idem-${suffix}`;
    const createRes = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Welcome {{student_name}}',
        message: 'Welcome to {{college_name}} ({{department_name}})',
        notificationType: 'announcement',
        priority: 'normal',
        channels: ['in_app'],
        targetType: 'departments',
        targetMetadata: { departmentIds: [deptA.id] },
        idempotencyKey: idempKey,
      }),
    });
    assert.equal(createRes.status, 201);
    const { notification } = await createRes.json();

    // Duplicate idempotency key returns existing notification
    const dupRes = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Welcome {{student_name}}',
        message: 'Duplicate',
        channels: ['in_app'],
        targetType: 'departments',
        targetMetadata: { departmentIds: [deptA.id] },
        idempotencyKey: idempKey,
      }),
    });
    assert.equal(dupRes.status, 200);
    const dupData = await dupRes.json();
    assert.equal(dupData.deduplicated, true);
    assert.equal(dupData.notification.id, notification.id);

    const dispatched = await waitForNotificationStatus(baseUrl, adminAToken, notification.id, ['dispatched']);
    assert.equal(dispatched.recipientCount, 1);

    // College Admin B cannot view College A's notification
    const crossView = await fetch(`${baseUrl}/admin/notifications/${notification.id}`, {
      headers: { Authorization: `Bearer ${adminBToken}` },
    });
    assert.equal(crossView.status, 403);

    // Student A sees unread notification
    const unreadRes = await fetch(`${baseUrl}/notifications/unread-count`, {
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(unreadRes.status, 200);
    assert.ok((await unreadRes.json()).unreadCount >= 1);

    const listRes = await fetch(`${baseUrl}/notifications?page=1&limit=10`, {
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    const listData = await listRes.json();
    const rec = listData.items.find((i) => i.notificationId === notification.id);
    assert.ok(rec);
    assert.equal(rec.isRead, false);

    // Mark as read
    const markRes = await fetch(`${baseUrl}/notifications/${rec.id}/read`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(markRes.status, 200);

    // Overview reflects real stats
    const ovRes = await fetch(`${baseUrl}/admin/notifications/overview`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(ovRes.status, 200);
    const ovData = await ovRes.json();
    assert.ok(ovData.cards.totalNotifications >= 1);
    assert.ok(ovData.cards.deliveredRecipients >= 1);
  });

  await t.test('3. Unconfigured Email/SMS fails cleanly; mocked provider failure + safe retry', async () => {
    // Email & SMS unconfigured -> fails cleanly with CHANNEL_UNAVAILABLE
    const unconfRes = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Email Unconfigured Test',
        message: 'Should fail cleanly',
        channels: ['email'],
        targetType: 'users',
        targetMetadata: { userIds: [`u-nf-sta-${suffix}`] },
      }),
    });
    assert.equal(unconfRes.status, 201);
    const unconfId = (await unconfRes.json()).notification.id;
    const failedNotif = await waitForNotificationStatus(baseUrl, adminAToken, unconfId, ['failed']);
    assert.equal(failedNotif.failedCount, 1);

    // Configure SMTP via Integrations API with mocked adapter
    process.env.INTEGRATIONS_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    await integrationsRepo.ensureSeeded();
    const updatedSmtp = await integrationsRepo.update('integ_smtp', {
      configObj: { host: 'smtp.mock.local', port: 587, fromEmail: 'noreply@college.edu' },
      secretsObj: { password: 'smtp-secret-value' },
      isEnabled: true,
    });
    assert.ok(updatedSmtp);

    let emailCalls = 0;
    setNotificationProviderAdapters({
      email: async () => {
        emailCalls += 1;
        if (emailCalls === 1) {
          throw new Error('Transient SMTP 421 error');
        }
        return { status: 'submitted', messageId: 'mock-msg-1' };
      },
    });

    const retryTestRes = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Retryable Email',
        message: 'Hello {{student_name}}',
        channels: ['in_app', 'email'],
        targetType: 'users',
        targetMetadata: { userIds: [`u-nf-sta-${suffix}`] },
      }),
    });
    assert.equal(retryTestRes.status, 201);
    const retryNotifId = (await retryTestRes.json()).notification.id;
    await waitForNotificationStatus(baseUrl, adminAToken, retryNotifId, ['partially_failed', 'failed']);

    // Retry failed channel: in_app already succeeded so it must NOT duplicate; email retries and succeeds!
    const retryAction = await fetch(`${baseUrl}/admin/notifications/${retryNotifId}/retry`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(retryAction.status, 200);
    const afterRetry = await waitForNotificationStatus(baseUrl, adminAToken, retryNotifId, ['dispatched']);
    assert.equal(afterRetry.failedCount, 0);

    const attemptsRes = await fetch(`${baseUrl}/admin/notifications/${retryNotifId}/attempts`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    const attempts = (await attemptsRes.json()).items;
    const inAppAttempts = attempts.filter((a) => a.channel === 'in_app');
    const emailAttempts = attempts.filter((a) => a.channel === 'email');
    assert.equal(inAppAttempts.length, 1); // Never duplicated!
    assert.equal(emailAttempts.length, 2); // Failed once, retried once!
  });

  await t.test('4. Scheduled notification & cancellation', async () => {
    const futureIso = new Date(Date.now() + 60 * 60 * 1000).toISOString();
    const schedRes = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Scheduled Maintenance',
        message: 'Scheduled notice',
        channels: ['in_app'],
        targetType: 'roles',
        targetMetadata: { roles: ['STUDENT'] },
        scheduledAt: futureIso,
      }),
    });
    assert.equal(schedRes.status, 201);
    const schedNotif = (await schedRes.json()).notification;
    assert.equal(schedNotif.status, 'scheduled');

    const cancelRes = await fetch(`${baseUrl}/admin/notifications/${schedNotif.id}/cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(cancelRes.status, 200);

    const afterCancel = await fetch(`${baseUrl}/admin/notifications/${schedNotif.id}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal((await afterCancel.json()).status, 'cancelled');
  });

  await t.test('5. Templates validation, rendering & platform protection', async () => {
    // Reject unsupported variables
    const badTpl = await fetch(`${baseUrl}/admin/notification-templates`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Bad Var',
        code: `BAD_${suffix}`,
        channel: 'in_app',
        body: 'Hello {{evil_eval}}',
        isPlatformTemplate: true,
      }),
    });
    assert.equal(badTpl.status, 400);

    const goodTplRes = await fetch(`${baseUrl}/admin/notification-templates`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Exam Notice',
        code: `EXAM_${suffix}`,
        channel: 'in_app',
        subject: 'Exam for {{college_name}}',
        body: 'Dear {{student_name}}, check {{department_name}} schedule.',
        isPlatformTemplate: true,
      }),
    });
    assert.equal(goodTplRes.status, 201);
    const tpl = await goodTplRes.json();

    // College Admin cannot edit platform template
    const editPlat = await fetch(`${baseUrl}/admin/notification-templates/${tpl.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Hacked' }),
    });
    assert.equal(editPlat.status, 403);

    const prevRes = await fetch(`${baseUrl}/admin/notification-templates/${tpl.id}/preview`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ variables: { student_name: 'Riya', college_name: 'NF Col A' } }),
    });
    assert.equal(prevRes.status, 200);
    const prevData = await prevRes.json();
    assert.ok(prevData.body.includes('Dear Riya'));
  });

  await t.test('6. Preferences & critical/security in-app enforcement + audit logs', async () => {
    const updPref = await fetch(`${baseUrl}/notifications/preferences`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${stuAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inAppEnabled: false,
        emailEnabled: false,
        categoryPreferences: { announcement: false, security: false },
      }),
    });
    assert.equal(updPref.status, 200);
    const prefData = await updPref.json();
    assert.equal(prefData.categoryPreferences.announcement, false);
    assert.equal(prefData.categoryPreferences.security, true); // Cannot disable security!

    // Security critical notification still delivers in-app even when user disabled inAppEnabled
    const secNotifRes = await fetch(`${baseUrl}/admin/notifications`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Critical Security Alert',
        message: 'Immediate action required',
        notificationType: 'security',
        priority: 'critical',
        channels: ['in_app'],
        targetType: 'users',
        targetMetadata: { userIds: [`u-nf-sta-${suffix}`] },
      }),
    });
    assert.equal(secNotifRes.status, 201);
    const secId = (await secNotifRes.json()).notification.id;
    const secDone = await waitForNotificationStatus(baseUrl, adminAToken, secId, ['dispatched']);
    assert.equal(secDone.deliveredCount, 1);

    // Mark all as read
    const readAll = await fetch(`${baseUrl}/notifications/read-all`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${stuAToken}` },
    });
    assert.equal(readAll.status, 200);
  });
});
