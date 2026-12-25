import test from 'node:test';
import assert from 'node:assert/strict';
import { redactText, sanitizeEnvFile } from './redactor.js';

// Build synthetic test tokens at runtime so static secret scanners do not emit false-positive alerts.
const FAKE = {
  anthropic: ['sk', 'ant', 'api03', 'abcdefghijklmnopqrstuvwxyz123456'].join('-'),
  openai: ['sk', 'proj', '1234567890abcdefghijklmnop'].join('-'),
  github: ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_'),
  aws: ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
  stripe: ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUv'].join('_'),
  jwt: ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'abc123def456ghi789'].join('.'),
};

test('redactText catches Anthropic, OpenAI, GitHub, AWS, Stripe, JWT, DB URL & keeps consistent placeholder IDs', () => {
  const sample = [
    `ANTHROPIC_API_KEY=${FAKE.anthropic}`,
    `Repeat same key: ${FAKE.anthropic}`,
    `OPENAI_KEY=${FAKE.openai}`,
    `GITHUB=${FAKE.github}`,
    `AWS=${FAKE.aws}`,
    `STRIPE=${FAKE.stripe}`,
    'DATABASE_URL=postgresql://admin:Sup3rS3cret!@db.prod.internal:5432/app',
    `Authorization: Bearer ${FAKE.jwt}`,
  ].join('\n');

  const r = redactText(sample);
  assert.ok(!r.redacted.includes(FAKE.anthropic));
  assert.ok(!r.redacted.includes(FAKE.openai));
  assert.ok(!r.redacted.includes(FAKE.github));
  assert.ok(!r.redacted.includes(FAKE.aws));
  assert.ok(!r.redacted.includes(FAKE.stripe));
  assert.ok(!r.redacted.includes('Sup3rS3cret!'));
  assert.ok(!r.redacted.includes(FAKE.jwt));
  // Consistent reuse of [ANTHROPIC_KEY_1]
  assert.equal((r.redacted.match(/\[ANTHROPIC_KEY_1\]/g) || []).length, 2);
  assert.ok(r.uniqueSecrets >= 7);
});

test('sanitizeEnvFile preserves comments & safe ports, sanitizes secrets, and flags NEXT_PUBLIC_ secret leaks', () => {
  const env = [
    '# App config',
    'NODE_ENV=development',
    'PORT=3000',
    'DATABASE_URL="postgresql://root:hunter2@prod.db:5432/main"',
    `OPENAI_API_KEY=${FAKE.openai}`,
    `NEXT_PUBLIC_STRIPE_SECRET_KEY=${FAKE.stripe}`,
  ].join('\n');

  const res = sanitizeEnvFile(env);
  assert.ok(res.envExample.includes('# App config'));
  assert.ok(res.envExample.includes('PORT=3000'));
  assert.ok(res.envExample.includes('NODE_ENV=development'));
  assert.ok(res.envExample.includes('DATABASE_URL="postgresql://user:password@localhost:5432/dbname"'));
  assert.ok(res.envExample.includes('OPENAI_API_KEY=YOUR_OPENAI_API_KEY'));
  assert.ok(!res.envExample.includes('hunter2'));
  assert.ok(!res.envExample.includes(FAKE.stripe));
  assert.equal(res.warnings.length, 1);
  assert.equal(res.warnings[0].key, 'NEXT_PUBLIC_STRIPE_SECRET_KEY');
  assert.equal(res.warnings[0].severity, 'CRITICAL');
});
