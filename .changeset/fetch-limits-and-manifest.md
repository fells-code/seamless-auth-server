---
"@seamless-auth/core": patch
"@seamless-auth/express": patch
"@seamless-auth/fastify": patch
"@seamless-auth/nextjs": patch
---

Bound the bodies the adapters read and stop following redirects on their remaining fetches.

- The console proxy in every adapter no longer follows a redirect (the API serves the console with redirects off) and refuses an upstream body over 10 MiB, answering 502 for either (an `opaqueredirect` response included). A `304` still passes through.
- OIDC discovery in the resource server no longer follows a redirect, and its 256 KiB cap is now enforced while reading rather than after the whole body is buffered.
- The Next.js adapter caps a JSON request body at 100 KiB while reading, so a chunked body that declares no length gets a 413 too.
- New `readCappedBytes`, `readCappedResponse` and `BodyTooLargeError` exports in `@seamless-auth/core` do this reading.

The runtime adapter manifest is not signed, so it is now accepted only within limits the adapter can enforce on its own: it is fetched only over https or as plain http from `localhost`, `127.0.0.1` or `[::1]`, read up to 1 MiB, and used only when its `apiVersion` is a release (`x.y.z`) not older than the bundled copy's. A local stack that reaches the API by a container name over http now uses the bundled manifest. Otherwise the bundled manifest is used, as it already was when the fetch failed. `fetchManifest: false` still pins route handling to the installed version.
