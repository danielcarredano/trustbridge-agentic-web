# Security policy

## Scope

TrustBridge is an early-stage, browser-native protocol demonstration. The current implementation is not suitable as a production authorization service or as the sole security boundary for financial, infrastructure, or safety-critical actions.

## Reporting a vulnerability

Please do not publish an exploitable security report before coordinating a fix. Open a private security advisory through GitHub's **Security → Advisories** workflow for this repository, including:
- affected commit or file;
- clear reproduction steps;
- demonstrated impact and required preconditions;
- a suggested mitigation, if known.

## Current security boundaries

- Private demo keys are non-exportable Web Crypto keys held in memory and are not persisted.
- The trusted identity registry, token graph, revocation state, and audit log exist only in the current browser session.
- The demo has no server-side relying party, remote trust bootstrap, remote key discovery, persistent revocation, or durable audit anchor.
- The audit chain detects modification of exported events but is not a signed or externally anchored transparency log.
- Browser origin security, XSS prevention, dependency hygiene, and host integrity remain part of the deployment trust boundary.

Do not enter production secrets, real payment instructions, or customer data into the demo.
