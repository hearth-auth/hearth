## MODIFIED Requirements

### Requirement: An operator can be created on the host
`hearth admin create` SHALL create a new active account in the system realm that holds `hearth.admin`, and SHALL print to stdout one link that sets the password of the account and works once. It SHALL work whether or not other operators exist, and SHALL say when they do. It SHALL NOT change an existing account. The sign-in rules of the system realm, the second factor included, SHALL hold for the new account. The audit trail of the system realm SHALL record the account and its rights with the issuer `host CLI`. The link's token SHALL NOT be written to a log or to the audit trail.

The command SHALL refuse, and create no account, when another process holds the store, when the store is a cluster node's and `--sole-cluster-node` is not given, when the key-encryption key is missing or not the store's, when the role `realm.admin` of the system realm does not give `hearth.admin`, and when the store has no realm and no account in the system realm, because the setup page is the way in there. It SHALL refuse a folder that holds no store and leave that folder as it is.

When the command succeeds, the setup link of the first start SHALL NOT work any more, also after a restart. A server SHALL open the setup page at its start only when it has no realm and no account in the system realm, when `hearth migrate` filled a data directory that had neither, or when an earlier setup was not completed. With `onboarding.enabled: false` the setup page SHALL stay closed, also when the data directory holds a setup token.

#### Scenario: Nobody is left
- **WHEN** no account holds `hearth.admin` in the system realm and `hearth admin create --user ops@example.com` runs on the stopped server
- **THEN** the account exists, holds `hearth.admin`, and its password can be set once with the printed link

#### Scenario: The address is taken
- **WHEN** an account in the system realm already has the address
- **THEN** the command fails, names another address as the way out, and the account is unchanged

#### Scenario: The setup page was never used
- **WHEN** a server still has the setup link of its first start and `hearth admin create` succeeds
- **THEN** that link shows no setup page after the next start

#### Scenario: The folder holds no store
- **WHEN** the data directory is empty
- **THEN** the command fails and the data directory is still empty

#### Scenario: The server is running
- **WHEN** `hearth serve` holds the store
- **THEN** the command fails and says to stop the server
