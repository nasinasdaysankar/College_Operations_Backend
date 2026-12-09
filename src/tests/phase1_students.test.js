import assert from 'node:assert/strict';
import test from 'node:test';
import * as XLSX from 'xlsx';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 1 Student Management, Batches, Sections & Bulk Import Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'StuTest!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `st-col-a-${suffix}`, code: `STA_${suffix}`, name: `ST College A ${suffix}` });
  const colB = await db.createCollege({ id: `st-col-b-${suffix}`, code: `STB_${suffix}`, name: `ST College B ${suffix}` });

  const deptA = await db.createDepartment({ id: `st-dept-a-${suffix}`, collegeId: colA.id, code: `CSEA_${suffix}`, name: 'CSE A' });
  const deptB = await db.createDepartment({ id: `st-dept-b-${suffix}`, collegeId: colB.id, code: `CSEB_${suffix}`, name: 'CSE B' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const facultyRole = await db.getRoleByName('FACULTY');

  const superEmail = `st.super.${suffix}@college.edu`;
  const adminAEmail = `st.admin.a.${suffix}@college.edu`;
  const adminBEmail = `st.admin.b.${suffix}@college.edu`;
  const facultyAEmail = `st.fac.a.${suffix}@college.edu`;

  await db.createUser({ id: `u-st-sup-${suffix}`, fullName: 'ST Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-st-ada-${suffix}`, collegeId: colA.id, fullName: 'ST Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-st-adb-${suffix}`, collegeId: colB.id, fullName: 'ST Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-st-faca-${suffix}`, collegeId: colA.id, departmentId: deptA.id, fullName: 'ST Faculty A', email: facultyAEmail, passwordHash: passHash, roleId: facultyRole.id });

  t.after(async () => { await app.close(); });

  async function login(email, password = pass) {
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(res.status, 200);
    return (await res.json()).accessToken;
  }

  const superToken = await login(superEmail);
  const adminAToken = await login(adminAEmail);
  const adminBToken = await login(adminBEmail);
  const facultyToken = await login(facultyAEmail);

  let progAId;
  let batchAId;
  let sectionAId;
  let studentAId;
  const studentAEmail = `rahul.${suffix}@student.edu`;
  const studentAPass = 'StudentPass!99';

  await t.test('1. Empty state check for new college', async () => {
    const res = await fetch(`${baseUrl}/admin/students?collegeId=${colA.id}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.total, 0);
    assert.deepEqual(data.items, []);
  });

  await t.test('2. Batch & Section creation and validation', async () => {
    const progRes = await fetch(`${baseUrl}/admin/academic/programmes`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'B.Tech CSE', code: `BTCSE_${suffix}` }),
    });
    assert.equal(progRes.status, 201);
    progAId = (await progRes.json()).id;

    // Invalid year range rejected
    const badBatch = await fetch(`${baseUrl}/admin/academic/batches`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ programmeId: progAId, name: 'Bad Batch', startYear: 2028, endYear: 2024 }),
    });
    assert.equal(badBatch.status, 400);

    // Valid batch
    const batchRes = await fetch(`${baseUrl}/admin/academic/batches`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ programmeId: progAId, name: `CSE-2024-2028-${suffix}`, startYear: 2024, endYear: 2028 }),
    });
    assert.equal(batchRes.status, 201);
    batchAId = (await batchRes.json()).id;

    // Duplicate batch rejected
    const dupBatch = await fetch(`${baseUrl}/admin/academic/batches`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ programmeId: progAId, name: `CSE-2024-2028-${suffix}`, startYear: 2024, endYear: 2028 }),
    });
    assert.equal(dupBatch.status, 409);

    // Valid section
    const secRes = await fetch(`${baseUrl}/admin/academic/sections`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ programmeId: progAId, batchId: batchAId, departmentId: deptA.id, name: 'A', capacity: 60 }),
    });
    assert.equal(secRes.status, 201);
    sectionAId = (await secRes.json()).id;

    // Duplicate section in same batch rejected
    const dupSec = await fetch(`${baseUrl}/admin/academic/sections`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ programmeId: progAId, batchId: batchAId, departmentId: deptA.id, name: 'A', capacity: 60 }),
    });
    assert.equal(dupSec.status, 409);
  });

  await t.test('3. Student creation, duplicate USN/email, and invalid relationship checks', async () => {
    // Invalid cross-college department
    const badRel = await fetch(`${baseUrl}/admin/students`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Bad Rel',
        email: `badrel.${suffix}@student.edu`,
        usnRollNumber: `USN_BAD_${suffix}`,
        departmentId: deptB.id,
      }),
    });
    assert.equal(badRel.status, 400);

    // Create valid student
    const stuRes = await fetch(`${baseUrl}/admin/students`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Rahul Sharma',
        email: studentAEmail,
        phone: '9876543210',
        usnRollNumber: `1MS24CS001_${suffix}`,
        departmentId: deptA.id,
        programmeId: progAId,
        batchId: batchAId,
        sectionId: sectionAId,
        admissionYear: 2024,
        password: studentAPass,
      }),
    });
    assert.equal(stuRes.status, 201);
    const { student } = await stuRes.json();
    studentAId = student.id;
    assert.equal(student.fullName, 'Rahul Sharma');
    assert.equal(student.passwordHash, undefined);
    assert.equal(student.password_hash, undefined);

    // Duplicate email rejected
    const dupEmail = await fetch(`${baseUrl}/admin/students`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Rahul Clone',
        email: studentAEmail,
        usnRollNumber: `1MS24CS002_${suffix}`,
      }),
    });
    assert.equal(dupEmail.status, 409);

    // Duplicate USN in same college rejected
    const dupUsn = await fetch(`${baseUrl}/admin/students`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Rahul Clone 2',
        email: `rahul2.${suffix}@student.edu`,
        usnRollNumber: `1MS24CS001_${suffix}`,
      }),
    });
    assert.equal(dupUsn.status, 409);
  });

  await t.test('4. Tenant isolation, RBAC & own student profile', async () => {
    // College Admin B cannot view College A student
    const crossGet = await fetch(`${baseUrl}/admin/students/${studentAId}`, {
      headers: { Authorization: `Bearer ${adminBToken}` },
    });
    assert.equal(crossGet.status, 403);

    // College Admin B listStudents excludes College A student
    const listB = await fetch(`${baseUrl}/admin/students`, {
      headers: { Authorization: `Bearer ${adminBToken}` },
    });
    assert.equal(listB.status, 200);
    const listBData = await listB.json();
    assert.equal(listBData.items.some((s) => s.id === studentAId), false);

    // Faculty cannot create students
    const facCreate = await fetch(`${baseUrl}/admin/students`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${facultyToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ fullName: 'Unauth', email: `u.${suffix}@s.edu`, usnRollNumber: 'U1' }),
    });
    assert.equal(facCreate.status, 403);

    // Student can log in and fetch own profile
    const stuToken = await login(studentAEmail, studentAPass);
    const meProf = await fetch(`${baseUrl}/student/profile`, {
      headers: { Authorization: `Bearer ${stuToken}` },
    });
    assert.equal(meProf.status, 200);
    const meProfData = await meProf.json();
    assert.equal(meProfData.student.usnRollNumber, `1MS24CS001_${suffix}`);
    assert.equal(meProfData.student.batchName, `CSE-2024-2028-${suffix}`);
  });

  await t.test('5. Bulk CSV preview & XLSX import with row-level error reporting', async () => {
    const tmplRes = await fetch(`${baseUrl}/admin/students/import-template`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(tmplRes.status, 200);
    const tmplText = await tmplRes.text();
    assert.ok(tmplText.includes('Student Name,Email,Phone,USN/Roll Number'));

    const rows = [
      {
        'Student Name': 'Ananya Rao',
        Email: `ananya.${suffix}@student.edu`,
        Phone: '9988776655',
        'USN/Roll Number': `1MS24CS010_${suffix}`,
        College: colA.code,
        Department: deptA.code,
        Programme: `BTCSE_${suffix}`,
        Batch: `CSE-2024-2028-${suffix}`,
        Section: 'A',
        'Admission Year': 2024,
      },
      {
        'Student Name': 'Invalid Row',
        Email: 'not-an-email',
        Phone: '',
        'USN/Roll Number': `1MS24CS011_${suffix}`,
        College: colA.code,
        Department: deptA.code,
        Programme: `BTCSE_${suffix}`,
        Batch: `CSE-2024-2028-${suffix}`,
        Section: 'A',
        'Admission Year': 2024,
      },
    ];

    const wb = XLSX.utils.book_new();
    const ws = XLSX.utils.json_to_sheet(rows);
    XLSX.utils.book_append_sheet(wb, ws, 'Students');
    const xlsxBuf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });

    const formPreview = new FormData();
    formPreview.append('file', new Blob([xlsxBuf], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }), 'students.xlsx');
    formPreview.append('dryRun', 'true');

    const prevRes = await fetch(`${baseUrl}/admin/students/import?dryRun=true`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
      body: formPreview,
    });
    assert.equal(prevRes.status, 200);
    const prevData = await prevRes.json();
    assert.equal(prevData.dryRun, true);
    assert.equal(prevData.successCount, 1);
    assert.equal(prevData.failedCount, 1);

    // Confirm preview did NOT commit Ananya yet
    const checkBefore = await fetch(`${baseUrl}/admin/students?search=${encodeURIComponent(`ananya.${suffix}`)}`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal((await checkBefore.json()).total, 0);

    // Run actual import
    const formCommit = new FormData();
    formCommit.append('file', new Blob([xlsxBuf], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }), 'students.xlsx');
    const impRes = await fetch(`${baseUrl}/admin/students/import`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
      body: formCommit,
    });
    assert.equal(impRes.status, 200);
    const impData = await impRes.json();
    assert.equal(impData.dryRun, false);
    assert.equal(impData.successCount, 1);
    assert.equal(impData.failedCount, 1);
    assert.equal(impData.errors.length, 1);
    assert.equal(impData.errors[0].rowNumber, 3);

    // Confirm Ananya was committed
    const checkAfter = await fetch(`${baseUrl}/admin/students?search=${encodeURIComponent(`ananya.${suffix}`)}`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal((await checkAfter.json()).total, 1);
  });

  await t.test('6. Student status deactivation', async () => {
    const res = await fetch(`${baseUrl}/admin/students/${studentAId}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'INACTIVE' }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.student.enrollmentStatus, 'INACTIVE');
    assert.equal(data.student.accountStatus, 'DEACTIVATED');
  });
});
