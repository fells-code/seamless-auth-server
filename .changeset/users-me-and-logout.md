---
"@seamless-auth/core": patch
"@seamless-auth/express": patch
"@seamless-auth/fastify": patch
"@seamless-auth/nextjs": patch
---

`/users/me` passes an upstream 429 or 5xx (including the adapter's own `502 upstream_unavailable`) through with the auth API's body instead of answering 401, so a client no longer signs the user out during an outage or while rate limited. A 401 or a response with no user is still a 401.

Logout always clears the session cookies. `DELETE /logout` and `DELETE /logout/all` now reach their handler when the access cookie is missing or fails verification, or the auth API rejects the silent refresh, and the handler clears the pre-auth cookie as well as the access, registration and refresh cookies, so a custom `preAuthCookieName` is no longer left behind. When no access token reaches the handler there is no session it can revoke, so it clears the cookies and answers 204 without calling the auth API. A silent refresh that fails because the auth API is down or rate limiting still answers with that error and keeps the cookies, since the session may be live and a retry can revoke it. `logoutHandler` takes an optional `preAuthCookieName`.
