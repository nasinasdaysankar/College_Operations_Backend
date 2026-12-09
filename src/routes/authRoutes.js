import crypto from 'node:crypto';
import { generateOpaqueToken, hashOpaqueToken, signAccessToken } from '../auth/jwt.js';
import { hashPassword, verifyPassword } from '../auth/password.js';
import { requireAuth } from '../auth/rbac.js';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { getCachedSecurityPolicy, validatePasswordAgainstPolicy } from '../db/securityRepo.js';

const REFRESH_COOKIE_NAME = 'college_ops_refresh';

function setRefreshCookie(reply, refreshToken) {
  const policy = getCachedSecurityPolicy();
  const ttlDays = policy?.refreshTokenTtlDays || config.refreshTokenTtlDays;
  reply.setCookie(REFRESH_COOKIE_NAME, refreshToken, {
    httpOnly: true,
    secure: config.nodeEnv === 'production',
    sameSite: 'lax',
    path: '/api/v1/auth',
    maxAge: ttlDays * 24 * 60 * 60,
  });
}

function clearRefreshCookie(reply) {
  reply.clearCookie(REFRESH_COOKIE_NAME, {
    httpOnly: true,
    secure: config.nodeEnv === 'production',
    sameSite: 'lax',
    path: '/api/v1/auth',
  });
}

function sanitizeUserResponse(user, permissions) {
  return {
    id: user.id,
    name: user.full_name,
    fullName: user.full_name,
    email: user.email,
    role: user.role_name,
    scope: user.role_scope,
    collegeId: user.college_id || null,
    collegeCode: user.college_code || null,
    departmentId: user.department_id || null,
    department: user.department_code || 'GLOBAL',
    status: user.status,
    emailVerified: Boolean(user.email_verified),
    permissions,
  };
}

export async function registerAuthRoutes(fastify) {
  fastify.post(
    '/api/v1/auth/login',
    {
      config: {
        rateLimit: {
          max: () => getCachedSecurityPolicy().loginRateLimitPerMinute || 10,
          timeWindow: '1 minute',
        },
      },
    },
    async (request, reply) => {
      const { email, password } = request.body || {};
      if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
        return reply.code(400).send({ error: 'Email and password are required' });
      }

      const user = await db.getUserByEmail(email);
      if (!user) {
        await db.logAudit({
          id: crypto.randomUUID(),
          userName: email.trim().toLowerCase(),
          userRole: 'UNKNOWN',
          action: 'LOGIN_FAILED',
          entityType: 'auth',
          entityId: email.trim().toLowerCase(),
          ipAddress: request.ip,
          result: 'FAILURE',
          details: { reason: 'user_not_found' },
        });
        return reply.code(401).send({ error: 'Invalid email or password' });
      }

      if (user.status !== 'ACTIVE') {
        return reply.code(403).send({ error: `Account is ${user.status.toLowerCase()}` });
      }

      if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
        return reply.code(423).send({ error: 'Account temporarily locked due to failed login attempts' });
      }

      const valid = await verifyPassword(user.password_hash, password);
      const policy = getCachedSecurityPolicy();
      if (!valid) {
        const nextAttempts = (user.failed_login_attempts || 0) + 1;
        const maxAttempts = policy.maxFailedLoginAttempts || 5;
        const lockoutMins = policy.lockoutDurationMinutes || 15;
        const lockedUntil = nextAttempts >= maxAttempts
          ? new Date(Date.now() + lockoutMins * 60 * 1000).toISOString()
          : null;
        await db.updateUserLoginFailure(user.id, nextAttempts, lockedUntil);
        await db.logAudit({
          id: crypto.randomUUID(),
          actorId: user.id,
          userName: user.full_name,
          userRole: user.role_name,
          collegeId: user.college_id,
          departmentId: user.department_id,
          action: 'LOGIN_FAILED',
          entityType: 'auth',
          entityId: user.id,
          ipAddress: request.ip,
          result: 'FAILURE',
          details: { attempts: nextAttempts, locked: Boolean(lockedUntil) },
        });
        return reply.code(401).send({ error: 'Invalid email or password' });
      }

      await db.updateUserLoginSuccess(user.id);
      const permissions = await db.getPermissionsForRole(user.role_id);

      const sessionId = crypto.randomUUID();
      const refreshToken = generateOpaqueToken();
      const refreshTokenHash = hashOpaqueToken(refreshToken);
      const ttlDays = policy.refreshTokenTtlDays || config.refreshTokenTtlDays;
      const expiresAtIso = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000).toISOString();

      await db.createSession({
        id: sessionId,
        userId: user.id,
        refreshTokenHash,
        userAgent: String(request.headers['user-agent'] || '').slice(0, 200),
        ipAddress: request.ip,
        expiresAtIso,
      });

      const accessToken = await signAccessToken({
        userId: user.id,
        sessionId,
        role: user.role_name,
      });

      setRefreshCookie(reply, refreshToken);

      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: user.id,
        userName: user.full_name,
        userRole: user.role_name,
        collegeId: user.college_id,
        departmentId: user.department_id,
        action: 'LOGIN_SUCCESS',
        entityType: 'auth',
        entityId: sessionId,
        ipAddress: request.ip,
        result: 'SUCCESS',
      });

      return {
        accessToken,
        user: sanitizeUserResponse(user, permissions),
        permissions,
      };
    }
  );

  fastify.post('/api/v1/auth/refresh', async (request, reply) => {
    const rawRefresh = request.cookies?.[REFRESH_COOKIE_NAME] || request.body?.refreshToken;
    if (!rawRefresh || typeof rawRefresh !== 'string') {
      return reply.code(401).send({ error: 'Refresh token missing' });
    }

    const tokenHash = hashOpaqueToken(rawRefresh);
    const existingSession = await db.findSessionByTokenHash(tokenHash);
    if (!existingSession) {
      return reply.code(401).send({ error: 'Invalid refresh token' });
    }

    // Refresh-token reuse detection: if a rotated/revoked token is replayed, revoke ALL sessions for this user
    if (existingSession.revoked_at) {
      await db.revokeAllUserSessions(existingSession.user_id);
      clearRefreshCookie(reply);
      await db.logAudit({
        id: crypto.randomUUID(),
        actorId: existingSession.user_id,
        userName: 'SECURITY_SYSTEM',
        userRole: 'SYSTEM',
        action: 'REFRESH_TOKEN_REUSE_DETECTED',
        entityType: 'session',
        entityId: existingSession.id,
        ipAddress: request.ip,
        result: 'FAILURE',
      });
      return reply.code(401).send({ error: 'Refresh token reuse detected; all sessions revoked' });
    }

    if (new Date(existingSession.expires_at).getTime() <= Date.now()) {
      await db.revokeSession(existingSession.id);
      clearRefreshCookie(reply);
      return reply.code(401).send({ error: 'Refresh token expired' });
    }

    const user = await db.getUserById(existingSession.user_id);
    if (!user || user.status !== 'ACTIVE') {
      await db.revokeSession(existingSession.id);
      clearRefreshCookie(reply);
      return reply.code(401).send({ error: 'Account inactive' });
    }

    // Rotate refresh token atomically
    await db.revokeSession(existingSession.id);
    const newSessionId = crypto.randomUUID();
    const newRefreshToken = generateOpaqueToken();
    const newRefreshHash = hashOpaqueToken(newRefreshToken);
    const ttlDays = getCachedSecurityPolicy().refreshTokenTtlDays || config.refreshTokenTtlDays;
    const expiresAtIso = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000).toISOString();

    await db.createSession({
      id: newSessionId,
      userId: user.id,
      refreshTokenHash: newRefreshHash,
      userAgent: String(request.headers['user-agent'] || '').slice(0, 200),
      ipAddress: request.ip,
      expiresAtIso,
    });

    const permissions = await db.getPermissionsForRole(user.role_id);
    const accessToken = await signAccessToken({
      userId: user.id,
      sessionId: newSessionId,
      role: user.role_name,
    });

    setRefreshCookie(reply, newRefreshToken);

    return {
      accessToken,
      user: sanitizeUserResponse(user, permissions),
      permissions,
    };
  });

  fastify.post('/api/v1/auth/logout', async (request, reply) => {
    const rawRefresh = request.cookies?.[REFRESH_COOKIE_NAME] || request.body?.refreshToken;
    if (rawRefresh && typeof rawRefresh === 'string') {
      const session = await db.findSessionByTokenHash(hashOpaqueToken(rawRefresh));
      if (session) {
        await db.revokeSession(session.id);
        await db.logAudit({
          id: crypto.randomUUID(),
          actorId: session.user_id,
          userName: session.user_id,
          userRole: 'USER',
          action: 'LOGOUT',
          entityType: 'session',
          entityId: session.id,
          ipAddress: request.ip,
        });
      }
    }
    clearRefreshCookie(reply);
    return { loggedOut: true };
  });

  fastify.post('/api/v1/auth/logout-all', { preHandler: [requireAuth] }, async (request, reply) => {
    await db.revokeAllUserSessions(request.auth.user.id);
    clearRefreshCookie(reply);
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: request.auth.user.id,
      userName: request.auth.user.fullName,
      userRole: request.auth.user.role,
      collegeId: request.auth.user.collegeId,
      action: 'LOGOUT_ALL',
      entityType: 'user',
      entityId: request.auth.user.id,
      ipAddress: request.ip,
    });
    return { loggedOutAll: true };
  });

  fastify.get('/api/v1/auth/me', { preHandler: [requireAuth] }, async (request) => {
    const user = await db.getUserById(request.auth.user.id);
    return {
      user: sanitizeUserResponse(user, request.auth.permissions),
      permissions: request.auth.permissions,
    };
  });

  fastify.post('/api/v1/auth/change-password', { preHandler: [requireAuth] }, async (request, reply) => {
    const { currentPassword, newPassword } = request.body || {};
    if (!currentPassword || !newPassword || typeof newPassword !== 'string') {
      return reply.code(400).send({ error: 'Current password and new password are required' });
    }
    const policyCheck = validatePasswordAgainstPolicy(newPassword);
    if (!policyCheck.valid) {
      return reply.code(400).send({ error: policyCheck.errors.join('; '), details: policyCheck.errors });
    }

    const user = await db.getUserById(request.auth.user.id);
    const valid = await verifyPassword(user.password_hash, currentPassword);
    if (!valid) {
      return reply.code(401).send({ error: 'Current password is incorrect' });
    }

    const newHash = await hashPassword(newPassword);
    await db.updateUserPassword(user.id, newHash);
    await db.revokeAllUserSessions(user.id, request.auth.sessionId);

    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: user.id,
      userName: user.full_name,
      userRole: user.role_name,
      collegeId: user.college_id,
      action: 'PASSWORD_CHANGED',
      entityType: 'user',
      entityId: user.id,
      ipAddress: request.ip,
    });

    return { changed: true };
  });

  fastify.post(
    '/api/v1/auth/request-password-reset',
    {
      config: {
        rateLimit: {
          max: () => getCachedSecurityPolicy().passwordResetRateLimitPerMinute || 5,
          timeWindow: '1 minute',
        },
      },
    },
    async (request) => {
      const { email } = request.body || {};
      if (email && typeof email === 'string') {
        const user = await db.getUserByEmail(email);
        if (user) {
          const token = generateOpaqueToken();
          await db.createPasswordResetToken({
            id: crypto.randomUUID(),
            userId: user.id,
            tokenHash: hashOpaqueToken(token),
            expiresAtIso: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
          });
          await db.logAudit({
            id: crypto.randomUUID(),
            actorId: user.id,
            userName: user.full_name,
            userRole: user.role_name,
            action: 'PASSWORD_RESET_REQUESTED',
            entityType: 'user',
            entityId: user.id,
            ipAddress: request.ip,
          });
        }
      }
      // Always return generic response to prevent email enumeration
      return { requested: true, message: 'If an account exists, a password reset link has been issued.' };
    }
  );

  fastify.post('/api/v1/auth/confirm-password-reset', async (request, reply) => {
    const { token, newPassword } = request.body || {};
    if (!token || !newPassword || typeof newPassword !== 'string') {
      return reply.code(400).send({ error: 'Valid reset token and new password are required' });
    }
    const policyCheck = validatePasswordAgainstPolicy(newPassword);
    if (!policyCheck.valid) {
      return reply.code(400).send({ error: policyCheck.errors.join('; '), details: policyCheck.errors });
    }
    const record = await db.findPasswordResetToken(hashOpaqueToken(token));
    if (!record || record.used_at || new Date(record.expires_at).getTime() <= Date.now()) {
      return reply.code(400).send({ error: 'Invalid or expired reset token' });
    }
    const newHash = await hashPassword(newPassword);
    await db.updateUserPassword(record.user_id, newHash);
    await db.markPasswordResetUsed(record.id);
    await db.revokeAllUserSessions(record.user_id);
    const targetUser = await db.getUserById(record.user_id);
    await db.logAudit({
      id: crypto.randomUUID(),
      actorId: record.user_id,
      userName: targetUser?.full_name || record.user_id,
      userRole: targetUser?.role_name || 'USER',
      collegeId: targetUser?.college_id || null,
      departmentId: targetUser?.department_id || null,
      action: 'PASSWORD_RESET_COMPLETED',
      entityType: 'user',
      entityId: record.user_id,
      ipAddress: request.ip,
      result: 'SUCCESS',
    });
    return { reset: true };
  });
}
