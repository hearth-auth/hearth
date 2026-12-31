## MODIFIED Requirements

### Requirement: Supported SDK set
The project SHALL publish and test exactly three SDKs: TypeScript (`@hearth-auth/sdk`), Go and Python. The Kotlin, Rust and Node (`@hearth-auth/node`) SDKs SHALL NOT be published or tested in CI.

The PHP SDK is not supported. It SHALL NOT be released, and the README, the guides and the docs site SHALL NOT offer it. Its source stays in `sdks/php`, and CI MAY keep testing it. Statements about PHP elsewhere in this specification describe that source; they are not a promise to users.

#### Scenario: CI runs the supported set
- **WHEN** CI runs on a pull request that changes the folder of a supported SDK
- **THEN** the job of that SDK and the shared conformance jobs run
- **AND** on `main` the TypeScript, Go and Python jobs all run, and no Kotlin, Rust or Node SDK job exists

#### Scenario: Release run
- **WHEN** the release run finds commits since the last SDK tags
- **THEN** it cuts TypeScript, Go and Python SDK tags, and no `sdk-php-v*` tag

#### Scenario: Node features live in the TypeScript SDK
- **WHEN** a developer uses the Express/Fastify middleware, Next.js helpers, or discovery from `@hearth-auth/sdk`
- **THEN** each of these is available there, with the behaviour the Node SDK had
