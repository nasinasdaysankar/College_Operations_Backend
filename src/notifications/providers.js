import net from 'node:net';
import tls from 'node:tls';
import { integrationsRepo } from '../db/integrationsRepo.js';
import { decryptSecrets } from '../security/secretCrypto.js';

let customAdapters = {
  email: null,
  sms: null,
};

/**
 * Allows automated tests to inject mocked email/SMS provider adapters without
 * touching real external SMTP servers or SMS gateways.
 */
export function setNotificationProviderAdapters({ email = null, sms = null } = {}) {
  customAdapters = { email, sms };
}

export function resetNotificationProviderAdapters() {
  customAdapters = { email: null, sms: null };
}

export function isValidPhoneNumber(phone) {
  if (!phone || typeof phone !== 'string') return false;
  const cleaned = phone.replace(/[\s\-().]/g, '');
  return /^\+?[0-9]{8,15}$/.test(cleaned);
}

function sanitizeErrorMessage(err) {
  return String(err?.message || err || 'Provider delivery error')
    .replace(/key=[^&\s]+/gi, 'key=***')
    .replace(/Bearer\s+[^\s]+/gi, 'Bearer ***')
    .slice(0, 300);
}

function sanitizeProviderMeta(meta) {
  if (!meta || typeof meta !== 'object') return {};
  const forbidden = /pass|secret|token|key|auth|credential/i;
  const safe = {};
  for (const [k, v] of Object.entries(meta)) {
    if (!forbidden.test(k)) {
      safe[k] = v;
    }
  }
  return safe;
}

async function loadIntegrationConfig(provider) {
  await integrationsRepo.ensureSeeded();
  const list = await integrationsRepo.list({});
  const summary = list.find((i) => i.provider === provider);
  if (!summary) return null;
  const raw = await integrationsRepo.getRawById(summary.id);
  if (!raw) return null;

  let config = {};
  try { config = JSON.parse(raw.config_json || '{}'); } catch { config = {}; }

  let secrets = {};
  if (raw.encrypted_secrets_json) {
    try {
      secrets = decryptSecrets(raw.encrypted_secrets_json);
    } catch {
      return { raw, config, secrets: {}, decryptError: true };
    }
  }
  return { raw, config, secrets, decryptError: false };
}

/**
 * Minimal RFC-5321 SMTP client over net/tls so no external email dependency is required.
 */
async function sendRawSmtp({ host, port, secure, username, password, from, to, subject, text }) {
  return new Promise((resolve, reject) => {
    const useTls = Boolean(secure) || Number(port) === 465;
    const socket = useTls
      ? tls.connect({ host, port: Number(port), rejectUnauthorized: false })
      : net.createConnection({ host, port: Number(port) });

    socket.setTimeout(6000);
    let buffer = '';
    let step = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };

    const sendLine = (line) => {
      socket.write(`${line}\r\n`);
    };

    socket.on('timeout', () => fail(new Error('SMTP connection timed out')));
    socket.on('error', (err) => fail(err));

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      if (!buffer.endsWith('\n')) return;
      const lines = buffer.trim().split(/\r?\n/);
      const last = lines[lines.length - 1] || '';
      if (/^\d{3}-/.test(last)) return; // multi-line response continues
      const code = parseInt(last.slice(0, 3), 10);
      buffer = '';

      if (Number.isNaN(code) || code >= 400) {
        return fail(new Error(`SMTP error ${code || ''}: ${last.slice(0, 120)}`));
      }

      if (step === 0) {
        step = 1;
        sendLine('EHLO collegeops.local');
      } else if (step === 1) {
        if (username && password) {
          step = 2;
          sendLine('AUTH LOGIN');
        } else {
          step = 4;
          sendLine(`MAIL FROM:<${from}>`);
        }
      } else if (step === 2) {
        step = 3;
        sendLine(Buffer.from(username).toString('base64'));
      } else if (step === 3) {
        step = 4;
        sendLine(Buffer.from(password).toString('base64'));
      } else if (step === 4) {
        step = 5;
        sendLine(`MAIL FROM:<${from}>`);
      } else if (step === 5) {
        step = 6;
        sendLine(`RCPT TO:<${to}>`);
      } else if (step === 6) {
        step = 7;
        sendLine('DATA');
      } else if (step === 7) {
        step = 8;
        const safeSubj = String(subject || 'Notification').replace(/[\r\n]+/g, ' ');
        const payload = [
          `From: ${from}`,
          `To: ${to}`,
          `Subject: ${safeSubj}`,
          'MIME-Version: 1.0',
          'Content-Type: text/plain; charset=utf-8',
          '',
          String(text || '').replace(/^\./gm, '..'),
          '.',
        ].join('\r\n');
        socket.write(`${payload}\r\n`);
      } else if (step === 8) {
        step = 9;
        sendLine('QUIT');
        if (!settled) {
          settled = true;
          socket.end();
          resolve({ accepted: true, messageId: last.split(' ').pop() || null });
        }
      }
    });
  });
}

export async function dispatchChannelDelivery({ channel, recipient, subject, body, htmlBody = null, metadata = {} }) {
  if (channel === 'in_app') {
    return {
      status: 'delivered',
      provider: 'in_app_db',
      providerMessageId: `inapp_${recipient.recipientId}`,
    };
  }

  if (channel === 'email') {
    if (!recipient.email) {
      return {
        status: 'failed',
        provider: 'smtp_email',
        errorCode: 'MISSING_EMAIL',
        errorMessage: 'Recipient has no email address',
      };
    }

    const integ = await loadIntegrationConfig('smtp_email');
    if (!integ || !integ.raw.is_enabled || !integ.raw.is_configured || !integ.config.host || !integ.config.port) {
      return {
        status: 'unavailable',
        provider: 'smtp_email',
        errorCode: 'CHANNEL_UNAVAILABLE',
        errorMessage: 'SMTP email integration is not configured or disabled',
      };
    }
    if (integ.decryptError) {
      return {
        status: 'unavailable',
        provider: 'smtp_email',
        errorCode: 'ENCRYPTION_KEY_MISSING',
        errorMessage: 'Cannot decrypt SMTP credentials: INTEGRATIONS_ENCRYPTION_KEY missing or invalid',
      };
    }

    try {
      if (customAdapters.email) {
        const res = await customAdapters.email({
          to: recipient.email,
          from: integ.config.fromEmail || 'noreply@collegeops.local',
          subject,
          text: body,
          html: htmlBody,
          config: sanitizeProviderMeta(integ.config),
          metadata,
        });
        return {
          status: res?.status || 'submitted',
          provider: 'smtp_email',
          providerMessageId: res?.messageId || null,
          errorCode: res?.errorCode || null,
          errorMessage: res?.errorMessage || null,
        };
      }

      const res = await sendRawSmtp({
        host: integ.config.host,
        port: integ.config.port,
        secure: integ.config.secure,
        username: integ.config.username || '',
        password: integ.secrets.password || integ.secrets.apiKey || '',
        from: integ.config.fromEmail || 'noreply@collegeops.local',
        to: recipient.email,
        subject,
        text: body,
      });
      return {
        status: 'submitted',
        provider: 'smtp_email',
        providerMessageId: res.messageId || null,
      };
    } catch (err) {
      return {
        status: 'failed',
        provider: 'smtp_email',
        errorCode: 'SMTP_SEND_ERROR',
        errorMessage: sanitizeErrorMessage(err),
      };
    }
  }

  if (channel === 'sms') {
    if (!isValidPhoneNumber(recipient.phone)) {
      return {
        status: 'failed',
        provider: 'sms_gateway',
        errorCode: 'INVALID_PHONE',
        errorMessage: 'Recipient phone number is missing or invalid',
      };
    }

    const integ = await loadIntegrationConfig('sms_gateway');
    if (!integ || !integ.raw.is_enabled || !integ.raw.is_configured || !integ.config.endpointUrl) {
      return {
        status: 'unavailable',
        provider: 'sms_gateway',
        errorCode: 'CHANNEL_UNAVAILABLE',
        errorMessage: 'SMS gateway integration is not configured or disabled',
      };
    }
    if (integ.decryptError) {
      return {
        status: 'unavailable',
        provider: 'sms_gateway',
        errorCode: 'ENCRYPTION_KEY_MISSING',
        errorMessage: 'Cannot decrypt SMS credentials: INTEGRATIONS_ENCRYPTION_KEY missing or invalid',
      };
    }

    try {
      if (customAdapters.sms) {
        const res = await customAdapters.sms({
          to: recipient.phone,
          senderId: integ.config.senderId || 'COLLOPS',
          message: body,
          config: sanitizeProviderMeta(integ.config),
          metadata,
        });
        return {
          status: res?.status || 'submitted',
          provider: 'sms_gateway',
          providerMessageId: res?.messageId || null,
          errorCode: res?.errorCode || null,
          errorMessage: res?.errorMessage || null,
        };
      }

      const headers = { 'Content-Type': 'application/json' };
      const apiToken = integ.secrets.apiKey || integ.secrets.token;
      if (apiToken) headers.Authorization = `Bearer ${apiToken}`;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const resp = await fetch(integ.config.endpointUrl, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            to: recipient.phone,
            senderId: integ.config.senderId || 'COLLOPS',
            message: body,
          }),
          signal: controller.signal,
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          return {
            status: 'failed',
            provider: 'sms_gateway',
            errorCode: `HTTP_${resp.status}`,
            errorMessage: sanitizeErrorMessage(data?.error || `Gateway returned HTTP ${resp.status}`),
          };
        }
        return {
          status: data?.status === 'delivered' ? 'delivered' : 'submitted',
          provider: 'sms_gateway',
          providerMessageId: data?.messageId || data?.id || null,
        };
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      return {
        status: 'failed',
        provider: 'sms_gateway',
        errorCode: 'SMS_SEND_ERROR',
        errorMessage: sanitizeErrorMessage(err),
      };
    }
  }

  return {
    status: 'failed',
    provider: 'unknown',
    errorCode: 'UNSUPPORTED_CHANNEL',
    errorMessage: `Unsupported channel: ${channel}`,
  };
}
