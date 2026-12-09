import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { config } from '../config.js';
import { getCachedSecurityPolicy } from '../db/securityRepo.js';

function getSecretKey() {
  return new TextEncoder().encode(config.jwtSecret);
}

export async function signAccessToken({ userId, sessionId, role }) {
  const policy = getCachedSecurityPolicy();
  const expiresIn = policy?.accessTokenTtlMinutes ? `${policy.accessTokenTtlMinutes}m` : config.jwtExpiresIn;
  return new SignJWT({ sid: sessionId, role })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime(expiresIn)
    .sign(getSecretKey());
}

export async function verifyAccessToken(token) {
  const { payload } = await jwtVerify(token, getSecretKey(), {
    algorithms: ['HS256'],
  });
  return payload;
}

export function generateOpaqueToken() {
  return crypto.randomBytes(48).toString('base64url');
}

export function hashOpaqueToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
