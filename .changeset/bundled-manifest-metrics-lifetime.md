---
"@seamless-auth/core": patch
---

Syncs the bundled adapter manifest with the auth API's `main` (API 0.24.3), adding `GET /internal/metrics/lifetime` from API #653. A manifest fetch that fails at startup no longer hides that route from an adapter.
