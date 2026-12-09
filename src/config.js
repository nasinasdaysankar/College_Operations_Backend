import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

export const config = {
  port: parseInt(process.env.PORT || '8080', 10),
  nodeEnv: process.env.NODE_ENV || 'development',
  databaseUrl: process.env.DATABASE_URL || '',
  redisUrl: process.env.REDIS_URL || 'redis://127.0.0.1:6379',
  storageDir: path.resolve(ROOT_DIR, process.env.STORAGE_DIR || './storage'),
  jwtSecret: process.env.JWT_SECRET || 'dev-change-in-production-min-32-chars-secret',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '15m',
  refreshTokenTtlDays: parseInt(process.env.REFRESH_TOKEN_TTL_DAYS || '7', 10),
  corsAllowedOrigins: (process.env.CORS_ALLOWED_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  geminiApiKey: process.env.GEMINI_API_KEY || '',
  openaiApiKey: process.env.OPENAI_API_KEY || '',
  aiProvider: process.env.AI_PROVIDER || 'auto',
  ocrConcurrency: parseInt(process.env.OCR_CONCURRENCY || '4', 10),
  workerConcurrency: parseInt(process.env.WORKER_CONCURRENCY || '4', 10),
  maxFileSizeBytes: parseInt(process.env.MAX_FILE_SIZE_BYTES || String(50 * 1024 * 1024), 10),
  ocrVersion: 'v1.0',
  taxonomyVersion: 'v1.0',
};

export const TAXONOMY = [
  {
    id: 'naac',
    name: 'NAAC Documents',
    documentTypes: ['NAAC Evidence Documents', 'AQAR Report', 'SSR Evidence'],
    keywords: ['naac', 'criterion', 'subcriterion', 'accreditation', 'iqac', 'aqar', 'ssr', 'peer team', 'metrics', 'dvv'],
    naacCriteria: [1, 2, 3, 4, 5, 6, 7],
  },
  {
    id: 'feedback',
    name: 'Feedback Forms',
    documentTypes: ['Student Feedback Forms', 'Course Exit Survey', 'Alumni Feedback'],
    keywords: ['feedback', 'survey', 'satisfaction', 'rating', 'course exit', 'questionnaire', 'evaluation form', 'stakeholder'],
  },
  {
    id: 'course',
    name: 'B.Tech Course Files',
    documentTypes: ['Course Files', 'Lesson Plans', 'Question Papers', 'Lab Manual', 'Syllabus'],
    keywords: ['syllabus', 'lesson plan', 'course file', 'question paper', 'midterm', 'semester exam', 'lab manual', 'co-po', 'bloom', 'b.tech', 'curriculum', 'module'],
  },
  {
    id: 'academic',
    name: 'Academic Records',
    documentTypes: ['Student Certificates', 'Mark Sheets', 'Attendance Records', 'Academic Calendar', 'Examination Results', 'Faculty Certificates'],
    keywords: ['mark sheet', 'grade card', 'transcript', 'attendance', 'certificate', 'academic calendar', 'examination result', 'usn', 'roll no', 'cgpa', 'sgpa', 'bonafide'],
  },
  {
    id: 'reports',
    name: 'Reports',
    documentTypes: ['Meeting Minutes', 'Research Publications', 'Faculty Achievements', 'Infrastructure Records'],
    keywords: ['minutes of meeting', 'mom', 'research', 'publication', 'journal', 'conference', 'ieee', 'achievement', 'infrastructure', 'annual report', 'audit report'],
  },
];

export const ALLOWED_MIME_TYPES = new Set([
  'application/pdf',
  'image/jpeg',
  'image/png',
  'image/webp',
  'text/plain',
  'text/csv',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);
