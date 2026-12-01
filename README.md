# Helmet header policy study

This standalone Node.js study checks a two-directive Content Security Policy
using Helmet 8.3.0. It verifies that the middleware writes the exact header
value `default-src 'self';object-src 'none'`, preserves existing response
headers, and calls the next handler once after setting the header. A local
checker rejects missing or duplicate directives and disallowed values. The
examples use synthetic request and response objects in memory. The study
covers this specific policy contract.

## Run locally

Use Node.js 18 or later. From the repository root, install the locked
dependency and run the package and policy checks.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node verify-package.mjs
node --test --test-concurrency=1 policy.test.mjs
```

Dependency setup contacts the npm registry. Both Node.js checks run offline
without opening a server or listener.

## Dependency and source reference

The lockfile fixes the official Helmet 8.3.0 npm artifact and its SHA-512
integrity. The study references Helmet's 8.3.0 source commit. The npm registry
does not record a Git commit for the artifact, so source and artifact are
verified separately.

Helmet is MIT-licensed and credited to Evan Hahn and Adam Baldwin. npm
installs Helmet's license alongside the dependency. This repository contains
the independent study. Helmet's license applies to the dependency.

[Helmet source commit](https://github.com/helmetjs/helmet/commit/75f1a98ec3cf092cc985985efcc0479265c9fe32) ? [Helmet license](https://github.com/helmetjs/helmet/blob/75f1a98ec3cf092cc985985efcc0479265c9fe32/LICENSE) ? [npm artifact metadata](https://registry.npmjs.org/helmet/8.3.0)
