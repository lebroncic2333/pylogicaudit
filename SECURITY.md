# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **PyLogicAudit** (especially sandbox escape vectors in `engine/sandbox.py`, SSRF bypasses in `engine/git_miner.py`, or credential exposure issues), please do **not** open a public issue with exploit details.

Instead, report it privately via GitHub Security Advisories or email the maintainer directly at **yexianglun0731@gmail.com** with:
- A concise description of the issue and affected component;
- Minimal steps or snippet to reproduce;
- Impact assessment.

## Public Cloud Deployment Checklist

When exposing **PyLogicAudit** on a public network:
1. Set `PYLOGICAUDIT_PUBLIC_CLOUD_MODE=true` to block local filesystem traversal outside the workspace cache.
2. Keep `PYLOGICAUDIT_MAX_CONCURRENT_JOBS` bounded (default `2`–`3`) to prevent CPU/RAM exhaustion from concurrent Z3 solver jobs.
3. Never commit `.env` or paste production LLM API keys into client-side logs or screenshots.
4. Run inside an isolated container (`Dockerfile`) with least-privilege permissions.
