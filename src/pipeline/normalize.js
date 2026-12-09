import crypto from 'node:crypto';

/**
 * Stage C: Text Normalization & Compact Representation Builder
 * Extracts title, headings, and relevant sections so AI classification
 * never receives an unnecessarily huge full-document payload.
 */
export function normalizeAndCompactText(rawText = '') {
  const start = performance.now();
  const cleaned = rawText
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  const lines = cleaned
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  const title = lines[0] ? lines[0].slice(0, 160) : '';
  const headings = lines
    .filter((l) => l.length >= 4 && l.length <= 100 && (/^[A-Z0-9\s:.-]+$/.test(l) || /^(criterion|unit|module|section|part|subject|department|course|naac)/i.test(l)))
    .slice(0, 12);

  // Extract academic entities
  const yearMatch = cleaned.match(/\b(20\d{2}[-–]\d{2,4})\b/);
  const deptMatch = cleaned.match(/\b(CSE|ECE|ISE|EEE|MECH|CIVIL|AIML|AIDS)\b/i);
  const naacMatch = cleaned.match(/criterion\s*([1-7])(?:\.(\d+))?/i);

  // Build compact representation (<= 1500 chars): title + headings + first/last relevant snippets
  const parts = [];
  if (title) parts.push(`TITLE: ${title}`);
  if (headings.length > 0) parts.push(`HEADINGS: ${headings.join(' | ')}`);
  if (cleaned.length <= 1200) {
    parts.push(`BODY: ${cleaned}`);
  } else {
    parts.push(`EXCERPT_START: ${cleaned.slice(0, 750)}`);
    parts.push(`EXCERPT_END: ${cleaned.slice(-400)}`);
  }

  const compactText = parts.join('\n').slice(0, 1500);
  const textHash = crypto.createHash('sha256').update(compactText).digest('hex');

  return {
    cleanedText: cleaned,
    compactText,
    textHash,
    entities: {
      academicYear: yearMatch ? yearMatch[1] : null,
      department: deptMatch ? deptMatch[1].toUpperCase() : null,
      naacCriterion: naacMatch ? `Criterion ${naacMatch[1]}${naacMatch[2] ? `.${naacMatch[2]}` : ''}` : null,
    },
    normalizeDurationMs: Math.round(performance.now() - start),
  };
}
