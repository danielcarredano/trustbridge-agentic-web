# Contributing

1. Create a focused branch from `main`.
2. Keep the protocol fail-closed. Add a negative test for every new authorization path.
3. Keep the runtime browser-native and dependency-free unless a dependency is justified and reviewed.
4. Run `npm run check` before opening a pull request.
5. Update the manifest, schemas, architecture notes, and adversarial tests when protocol semantics change.
6. Do not introduce persistent private-key storage or widen authority implicitly.

Pull requests should explain the threat model, compatibility impact, test evidence, and any remaining limitations.
