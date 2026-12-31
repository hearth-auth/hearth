## 1. Server

- [x] 1.1 Remove the version store, the `sv` claim, the two feed routes and the two bump routes.
- [x] 1.2 Remove the `hearth.sv_feed` seed permission and the error code.
- [x] 1.3 Remove the routes from the OpenAPI document and regenerate the admin clients.

## 2. SDKs

- [x] 2.1 Remove the session-version cache and the bump helpers from each SDK. Done for TypeScript, Go and Python. The unsupported PHP SDK keeps `getSessionVersion()`, which has no route to call.

## 3. Documents

- [x] 3.1 Remove the guide, and correct the guides that pointed to it.
- [x] 3.2 On archive, take "session-version (`sv`) revocation" out of the Purpose of `rbac-token-claims`.
