'use strict';

const path = require('path');
const dotenv = require('dotenv');
const { z } = require('zod');

dotenv.config({ path: path.resolve(__dirname, '../../.env') });

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  PGHOST: z.string().min(1).default('localhost'),
  PGPORT: z.coerce.number().int().min(1).max(65535).default(5432),
  PGDATABASE: z.string().min(1),
  PGUSER: z.string().min(1),
  PGPASSWORD: z.string().min(1),
  PGSCHEMA: z.string().regex(/^[a-z_][a-z0-9_]*$/).default('uni'),
  SESSION_COOKIE_NAME: z.string().min(1).default('urs_sid'),
  SESSION_TTL_HOURS: z.coerce.number().int().positive().default(8),
  MAX_FAILED_LOGINS: z.coerce.number().int().positive().default(5),
  LOCKOUT_MINUTES: z.coerce.number().int().positive().default(15),
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  const invalidFields = Array.from(
    new Set(parsed.error.issues.map((issue) => issue.path.join('.') || 'unknown'))
  );
  console.error(`Invalid or missing environment variables: ${invalidFields.join(', ')}`);
  process.exit(1);
}

module.exports = Object.freeze(parsed.data);
