import { db } from '../db/index.js';
import { verifyAccessToken } from './jwt.js';

/**
 * Verifies JWT signature, expiry, session revocation, and active user status.
 * Loads role & permissions directly from the database (never trusts client claims).
 */
export async function requireAuth(request, reply) {
  const authHeader = request.headers.authorization || '';
  let token = '';

  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (request.routeOptions?.url === '/api/v1/documents/events' && request.query?.token) {
    // EventSource in browsers cannot send custom Authorization headers
    token = String(request.query.token);
  }

  if (!token) {
    return reply.code(401).send({ error: 'Authentication required' });
  }

  let payload;
  try {
    payload = await verifyAccessToken(token);
  } catch {
    return reply.code(401).send({ error: 'Invalid or expired access token' });
  }

  if (!payload.sub || !payload.sid) {
    return reply.code(401).send({ error: 'Malformed access token' });
  }

  const session = await db.getSessionById(payload.sid);
  if (!session || session.revoked_at || new Date(session.expires_at).getTime() <= Date.now()) {
    return reply.code(401).send({ error: 'Session expired or revoked' });
  }

  const user = await db.getUserById(payload.sub);
  if (!user || user.status !== 'ACTIVE') {
    return reply.code(401).send({ error: 'Account inactive or not found' });
  }

  const permissions = await db.getPermissionsForRole(user.role_id);

  request.auth = {
    sessionId: session.id,
    user: {
      id: user.id,
      fullName: user.full_name,
      email: user.email,
      role: user.role_name,
      scope: user.role_scope,
      collegeId: user.college_id || null,
      collegeCode: user.college_code || null,
      departmentId: user.department_id || null,
      departmentCode: user.department_code || null,
      status: user.status,
      emailVerified: Boolean(user.email_verified),
    },
    permissions,
    tenant: {
      scope: user.role_scope,
      collegeId: user.college_id || null,
      departmentId: user.department_id || null,
    },
  };
}

export function requirePermission(permission) {
  return async (request, reply) => {
    if (!request.auth) {
      return reply.code(401).send({ error: 'Authentication required' });
    }
    const { permissions } = request.auth;
    if (permissions.includes('*') || permissions.includes(permission)) {
      return;
    }
    return reply.code(403).send({ error: `Forbidden: missing permission '${permission}'` });
  };
}

/**
 * Multi-college & department-level tenant isolation check for single-document access.
 */
export function canAccessDocument(auth, doc) {
  if (!auth || !doc) return false;
  if (auth.user.scope === 'platform') {
    return true;
  }
  if (!doc.college_id || doc.college_id !== auth.user.collegeId) {
    return false;
  }
  if (auth.user.scope === 'college') {
    return true;
  }
  // Department scope (HOD, FACULTY, STAFF, STUDENT)
  return !doc.department_id || doc.department_id === auth.user.departmentId;
}
