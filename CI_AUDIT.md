# CI audit — vaultkey

Last detected failure: deploy: fatal: unable to access 'https://github.com/Gzeu/vaultkey/': The requested URL returned error: 403

## Verification checklist
- `permissions: contents: read` in workflow
- `cache:` only when a lockfile is committed (npm / pnpm / yarn / pip / Cargo.lock)
- Build and test commands match the detected stack (Python)
- No secrets in env; no dependency upgrade before CI is green

## Local reproduction
```
python -m venv .venv
```
