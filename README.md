# Browser-Local Log & Prompt Secret Redactor + Safe `.env.example` Generator

**Live Tool (100% Browser-Local, Zero Uploads):** https://wei1212wei.github.io/env-secret-redactor/

Scrub API keys, JWTs, Bearer/Basic headers, PEM private keys, and database URLs inside browser RAM before pasting logs or configs into ChatGPT, Claude Code, Cursor, or GitHub Issues — or convert `.env` files into commit-safe `.env.example` templates with `NEXT_PUBLIC_` / `VITE_` client-bundle exposure warnings.

## Features
- **14+ Secret Pattern Detectors + Optional PII Toggle (Email & IPv4)**: Anthropic (`sk-ant-`), OpenAI (`sk-`), Google/Gemini (`AIza`), GitHub (`ghp_`/`github_pat_`), AWS (`AKIA`), Stripe (`sk_live_`/`whsec_`), Slack (`xox*`), SendGrid (`SG.`), JWTs, Bearer/Basic headers, PEM private key blocks, and DB URLs with passwords.
- **Consistent Indexed Placeholders**: Repeated secrets reuse the exact same placeholder (`[ANTHROPIC_KEY_1]`) so AI coding agents can still trace token/session mismatches accurately.
- **`.env` → `.env.example` Sanitizer & Client-Exposure Audit**: Preserves comments and safe config flags (`PORT`, `NODE_ENV`) while flagging critical `NEXT_PUBLIC_*`, `VITE_*`, and `REACT_APP_*` variables holding server secrets.

## Run Unit Tests
```bash
node --test redactor.test.mjs
```

## License
MIT
