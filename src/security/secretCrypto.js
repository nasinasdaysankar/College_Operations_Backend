import crypto from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;

function getEncryptionKeyBuffer(overrideKey = null) {
  const raw = overrideKey ?? process.env.INTEGRATIONS_ENCRYPTION_KEY;
  if (!raw || !String(raw).trim()) {
    const err = new Error('INTEGRATIONS_ENCRYPTION_KEY environment variable is required to encrypt or decrypt integration secrets.');
    err.code = 'MISSING_ENCRYPTION_KEY';
    throw err;
  }
  const trimmed = String(raw).trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  // Derive a 32-byte key from arbitrary-length secret passphrase
  return crypto.createHash('sha256').update(trimmed).digest();
}

export function isEncryptionKeyConfigured() {
  return Boolean(process.env.INTEGRATIONS_ENCRYPTION_KEY && process.env.INTEGRATIONS_ENCRYPTION_KEY.trim());
}

/**
 * Encrypts a JSON-serializable secrets object with AES-256-GCM.
 * Never falls back to plaintext.
 */
export function encryptSecrets(secretsObj, overrideKey = null) {
  const key = getEncryptionKeyBuffer(overrideKey);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const plaintext = Buffer.from(JSON.stringify(secretsObj || {}), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return JSON.stringify({
    v: 'v1',
    alg: ALGORITHM,
    iv: iv.toString('base64'),
    tag: authTag.toString('base64'),
    data: ciphertext.toString('base64'),
  });
}

export function decryptSecrets(encryptedPayloadStr, overrideKey = null) {
  if (!encryptedPayloadStr) return {};
  const key = getEncryptionKeyBuffer(overrideKey);
  const parsed = typeof encryptedPayloadStr === 'string' ? JSON.parse(encryptedPayloadStr) : encryptedPayloadStr;
  const iv = Buffer.from(parsed.iv, 'base64');
  const tag = Buffer.from(parsed.tag, 'base64');
  const data = Buffer.from(parsed.data, 'base64');
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

export function maskSecretFields(encryptedPayloadStr) {
  if (!encryptedPayloadStr) return { hasSecrets: false, maskedFields: {} };
  try {
    const secrets = decryptSecrets(encryptedPayloadStr);
    const maskedFields = {};
    for (const k of Object.keys(secrets)) {
      if (secrets[k]) maskedFields[k] = '••••••••';
    }
    return { hasSecrets: Object.keys(maskedFields).length > 0, maskedFields };
  } catch {
    return { hasSecrets: true, maskedFields: { secret: '••••••••' } };
  }
}
