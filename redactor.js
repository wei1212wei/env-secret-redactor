// Browser-Local Secret Redactor & .env.example Sanitizer — Core Engine (Zero dependencies, MIT)

export const SECRET_PATTERNS = [
  {
    id: 'PEM_PRIVATE_KEY',
    label: 'PEM Private Key Block',
    tag: 'PRIVATE_KEY',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    id: 'ANTHROPIC_KEY',
    label: 'Anthropic API Key',
    tag: 'ANTHROPIC_KEY',
    regex: /\bsk-ant-[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    id: 'OPENAI_KEY',
    label: 'OpenAI API Key',
    tag: 'OPENAI_KEY',
    regex: /\bsk-(?:proj-|svcacct-)?[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    id: 'GOOGLE_API_KEY',
    label: 'Google / Gemini API Key',
    tag: 'GOOGLE_API_KEY',
    regex: /\bAIza[0-9A-Za-z_-]{30,45}\b/g,
  },
  {
    id: 'GITHUB_TOKEN',
    label: 'GitHub Personal / OAuth Token',
    tag: 'GITHUB_TOKEN',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  },
  {
    id: 'AWS_ACCESS_KEY',
    label: 'AWS Access Key ID',
    tag: 'AWS_ACCESS_KEY',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'STRIPE_KEY',
    label: 'Stripe Live / Webhook Secret',
    tag: 'STRIPE_SECRET',
    regex: /\b(?:sk_live|rk_live|sk_test|whsec)_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    id: 'SLACK_TOKEN',
    label: 'Slack Token',
    tag: 'SLACK_TOKEN',
    regex: /\bxox[baprs]-[0-9a-zA-Z-]{16,}\b/g,
  },
  {
    id: 'SENDGRID_KEY',
    label: 'SendGrid API Key',
    tag: 'SENDGRID_KEY',
    regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'DB_CONN_URL',
    label: 'Database URL with Credentials',
    tag: 'DB_CREDENTIALS_URL',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s"'`]+:[^@\s"'`]+@[^\s"'`]+/gi,
  },
  {
    id: 'JWT_TOKEN',
    label: 'JWT (JSON Web Token)',
    tag: 'JWT_TOKEN',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: 'BEARER_HEADER',
    label: 'Authorization Bearer Token',
    tag: 'BEARER_TOKEN',
    regex: /(\bAuthorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{12,})/gi,
    preservePrefixGroup: true,
  },
  {
    id: 'BASIC_HEADER',
    label: 'Authorization Basic Credentials',
    tag: 'BASIC_AUTH',
    regex: /(\bAuthorization\s*:\s*Basic\s+)([A-Za-z0-9+/=]{8,})/gi,
    preservePrefixGroup: true,
  },
  {
    id: 'GENERIC_KV_SECRET',
    label: 'Key-Value Secret / Password',
    tag: 'SECRET_VALUE',
    regex: /(\b[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|PASSWORD|PASSWD|AUTH_TOKEN)\b\s*[:=]\s*["']?)([^\s"'`,;]{8,})(["']?)/gi,
    preserveWrapGroups: true,
  },
];

const PII_PATTERNS = [
  {
    id: 'EMAIL_ADDR',
    label: 'Email Address',
    tag: 'EMAIL',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: 'IPV4_ADDR',
    label: 'IPv4 Address',
    tag: 'IPV4',
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  },
];

function maskPreview(raw) {
  const s = String(raw || '').replace(/\s+/g, ' ');
  if (s.length <= 10) return s.slice(0, 3) + '…';
  return `${s.slice(0, 6)}…${s.slice(-4)}`;
}

export function redactText(inputText, options = {}) {
  let out = String(inputText || '');
  const includePii = Boolean(options.includePii);
  const rules = includePii ? [...SECRET_PATTERNS, ...PII_PATTERNS] : SECRET_PATTERNS;

  const valueToPlaceholder = new Map();
  const tagCounters = new Map();
  const findings = [];
  let totalMatches = 0;

  function getPlaceholder(rule, secretVal) {
    // Skip already-redacted placeholders
    if (/^\[[A-Z0-9_]+_\d+\]$/.test(secretVal)) return secretVal;
    const key = `${rule.tag}::${secretVal}`;
    if (valueToPlaceholder.has(key)) {
      totalMatches += 1;
      return valueToPlaceholder.get(key);
    }
    const nextIdx = (tagCounters.get(rule.tag) || 0) + 1;
    tagCounters.set(rule.tag, nextIdx);
    const placeholder = `[${rule.tag}_${nextIdx}]`;
    valueToPlaceholder.set(key, placeholder);
    totalMatches += 1;
    findings.push({
      id: rule.id,
      label: rule.label,
      placeholder,
      preview: maskPreview(secretVal),
    });
    return placeholder;
  }

  for (const rule of rules) {
    const rx = new RegExp(rule.regex.source, rule.regex.flags);
    if (rule.preservePrefixGroup) {
      out = out.replace(rx, (_full, prefix, secretVal) => {
        return prefix + getPlaceholder(rule, secretVal);
      });
    } else if (rule.preserveWrapGroups) {
      out = out.replace(rx, (_full, prefix, secretVal, suffix) => {
        if (/^\[[A-Z0-9_]+_\d+\]$/.test(secretVal)) return _full;
        return prefix + getPlaceholder(rule, secretVal) + (suffix || '');
      });
    } else {
      out = out.replace(rx, (match) => getPlaceholder(rule, match));
    }
  }

  return {
    redacted: out,
    totalMatches,
    uniqueSecrets: findings.length,
    findings,
  };
}

const SAFE_CONFIG_KEYS = new Set([
  'PORT', 'HOST', 'NODE_ENV', 'APP_ENV', 'ENV', 'LOG_LEVEL', 'DEBUG', 'TZ',
  'NEXT_TELEMETRY_DISABLED', 'CI', 'REGION', 'AWS_REGION', 'AWS_DEFAULT_REGION',
]);

const CLIENT_PUBLIC_PREFIX_RE = /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_)/i;
const SENSITIVE_KEY_NAME_RE = /(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN_KEY|DATABASE_URL|AUTH_TOKEN|API_KEY)/i;

export function sanitizeEnvFile(rawEnv, options = {}) {
  const preserveSafeValues = options.preserveSafeValues !== false;
  const lines = String(rawEnv || '').split(/\r?\n/);
  const outLines = [];
  const warnings = [];
  let sanitizedCount = 0;
  let preservedCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      outLines.push(line);
      continue;
    }

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) {
      outLines.push(line);
      continue;
    }

    const rawKeyPart = line.slice(0, eqIdx);
    const keyClean = rawKeyPart.replace(/^\s*export\s+/, '').trim();
    const rawVal = line.slice(eqIdx + 1).trim();
    const unquotedVal = rawVal.replace(/^["']|["']$/g, '');

    // Check critical client-side exposure (NEXT_PUBLIC_ / VITE_ / REACT_APP_ holding secrets)
    const isClientPublic = CLIENT_PUBLIC_PREFIX_RE.test(keyClean);
    const valLooksLikeSecret = /^(?:sk-|sk_live_|rk_live_|ghp_|github_pat_|AKIA|xox[baprs]-|SG\.)/.test(unquotedVal)
      || /^(?:postgres|mysql|mongodb|redis)/i.test(unquotedVal);
    if (isClientPublic && (SENSITIVE_KEY_NAME_RE.test(keyClean) || valLooksLikeSecret)) {
      warnings.push({
        line: i + 1,
        severity: 'CRITICAL',
        key: keyClean,
        message: `${keyClean} uses a browser-exposed public prefix (${keyClean.match(CLIENT_PUBLIC_PREFIX_RE)[0]}*) and looks like a server secret! Never expose secret keys to client bundles.`,
      });
    }

    const isSafeLiteral = /^(?:true|false|\d{1,5}|development|production|staging|test|localhost|127\.0\.0\.1|0\.0\.0\.0|info|debug|warn|error)$/i.test(unquotedVal);
    if (preserveSafeValues && (SAFE_CONFIG_KEYS.has(keyClean.toUpperCase()) || isSafeLiteral) && !valLooksLikeSecret) {
      outLines.push(`${rawKeyPart}=${rawVal}`);
      preservedCount += 1;
      continue;
    }

    sanitizedCount += 1;
    let placeholder = `YOUR_${keyClean.toUpperCase()}`;
    if (/^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\//i.test(unquotedVal)) {
      const proto = unquotedVal.split('://')[0].toLowerCase();
      placeholder = `${proto}://user:password@localhost:5432/dbname`;
    } else if (/^https?:\/\//i.test(unquotedVal)) {
      placeholder = 'https://your-service.example.com';
    } else if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(unquotedVal)) {
      placeholder = 'you@example.com';
    }

    const hasQuotes = (rawVal.startsWith('"') && rawVal.endsWith('"')) || (rawVal.startsWith("'") && rawVal.endsWith("'"));
    const quoteChar = hasQuotes ? rawVal[0] : '';
    outLines.push(`${rawKeyPart}=${quoteChar}${placeholder}${quoteChar}`);
  }

  return {
    envExample: outLines.join('\n'),
    sanitizedCount,
    preservedCount,
    warnings,
  };
}
