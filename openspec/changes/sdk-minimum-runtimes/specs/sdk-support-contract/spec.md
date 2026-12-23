## ADDED Requirements

### Requirement: Lowest runtime versions
Each SDK SHALL state its lowest supported runtime in its package metadata and in its guide, and CI SHALL run the unit tests on that runtime: Python 3.11, Node.js 20, and the Go version in `sdks/go/go.mod`. The TypeScript SDK SHALL accept as its optional Next.js peer only 14.2.25 and later 14 releases, and 15.2.3 and later.

#### Scenario: Install on an older Python
- **WHEN** pip on Python 3.10 installs `hearth-sdk`
- **THEN** pip refuses the version, and names the Python version that it needs
