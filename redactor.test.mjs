import test from 'node:test';
import assert from 'node:assert/strict';
import { redactText, sanitizeEnvFile } from './redactor.js';

test('redactText catches Anthropic, OpenAI, GitHub, AWS, Stripe, JWT, DB URL & keeps consistent placeholder IDs', () => {
  const sample = [
    'ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456',
    'Repeat same key: sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456',
    'OPENAI_KEY=sk-proj-1234567890abcdefghijklmnop',
    'GITHUB=ghp_1234567890abcdefghijklmnopqrstuvwxyz',
    'AWS=AKIAIOSFODNN7EXAMPLE',
    'STRIPE=sk_live_51AbCdEfGhIjKlMnOpQrStUv',
    'DATABASE_URL=postgresql://admin:Sup3rS3cret!@db.prod.internal:5432/app',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789',
  ].join('\n');

  const r = redactText(sample);
  assert.ok(!r.redacted.includes('sk-ant-api03'));
  assert.ok(!r.redacted.includes('sk-proj-1234'));
  assert.ok(!r.redacted.includes('ghp_1234'));
  assert.ok(!r.redacted.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!r.redacted.includes('sk_live_51'));
  assert.ok(!r.redacted.includes('Sup3rS3cret!'));
  assert.ok(!r.redacted.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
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
    'OPENAI_API_KEY=sk-proj-abcdef1234567890abcdef1234',
    'NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_51AbCdEfGhIjKlMnOpQrStUv',
  ].join('\n');

  const res = sanitizeEnvFile(env);
  assert.ok(res.envExample.includes('# App config'));
  assert.ok(res.envExample.includes('PORT=3000'));
  assert.ok(res.envExample.includes('NODE_ENV=development'));
  assert.ok(res.envExample.includes('DATABASE_URL="postgresql://user:password@localhost:5432/dbname"'));
  assert.ok(res.envExample.includes('OPENAI_API_KEY=YOUR_OPENAI_API_KEY'));
  assert.ok(!res.envExample.includes('hunter2'));
  assert.ok(!res.envExample.includes('sk_live_51'));
  assert.equal(res.warnings.length, 1);
  assert.equal(res.warnings[0].key, 'NEXT_PUBLIC_STRIPE_SECRET_KEY');
  assert.equal(res.warnings[0].severity, 'CRITICAL');
});
