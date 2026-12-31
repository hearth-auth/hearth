# outbound-calls Specification

## Purpose
Which addresses Hearth may connect to when it calls out: the endpoints of login providers, the networks that an operator names for them, a company certificate authority, and the addresses that other people enter.
## Requirements
### Requirement: Hearth calls login providers at public addresses unless a network is named
For calls to the endpoints of a configured identity provider, Hearth SHALL connect only to public addresses and to addresses inside `security.login_providers.allowed_networks`. The list SHALL be empty by default. The check SHALL look at the address that the connection uses, so that a name which later points elsewhere is refused too. With `HTTPS_PROXY`, the proxy makes the connection: Hearth SHALL check the address of the host before the call, and the check of the connection then sees the address of the proxy. So a name that changes after the first check is not refused by Hearth, and the proxy must block private addresses. `https` SHALL be required and redirects SHALL NOT be followed, whatever the list holds.

#### Scenario: A provider in a named network
- **WHEN** `allowed_networks` holds `10.20.0.0/16` and a provider's `token_endpoint` resolves to `10.20.0.5`
- **THEN** Hearth calls it

#### Scenario: A provider in another private network
- **WHEN** `allowed_networks` holds `10.20.0.0/16` and a provider's `token_endpoint` resolves to `10.30.0.5`
- **THEN** Hearth does not connect

#### Scenario: Nothing named
- **WHEN** `security.login_providers` is not set and a provider's `token_endpoint` resolves to a private address
- **THEN** Hearth does not connect

### Requirement: Some addresses can never be named
Hearth SHALL refuse to start, and `hearth config validate` SHALL fail, if an entry of `allowed_networks` is not wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` or `fc00::/7`. Loopback, link-local and cloud metadata addresses SHALL stay refused, also when a named network covers one.

#### Scenario: A link-local network
- **WHEN** `allowed_networks` holds `169.254.0.0/16`
- **THEN** `hearth config validate` fails and names the entry

#### Scenario: A metadata address inside a named network
- **WHEN** `allowed_networks` holds `fc00::/7`
- **THEN** Hearth still does not connect to `fd00:ec2::254`

### Requirement: A company authority is trusted besides the public ones
If `security.login_providers.ca_file` is set, Hearth SHALL trust the certificates in it for these calls, besides the public authorities. A file that cannot be read, or holds no certificate, SHALL fail `hearth config validate` and the start.

#### Scenario: A certificate of the company authority
- **WHEN** a provider's certificate is signed by an authority in `ca_file`
- **THEN** the call works
- **AND** a server with a certificate of an unknown authority is still refused

### Requirement: Addresses that other people enter stay public
Webhooks, back-channel logout addresses and client metadata documents SHALL be called only at public addresses, with the public authorities, whatever `security.login_providers` holds. The rule about `HTTPS_PROXY` above holds here too. An administrator of one realm can enter such an address, and a stranger that of a metadata document.

#### Scenario: A webhook in a named network
- **WHEN** `allowed_networks` holds `10.20.0.0/16` and an administrator enters a webhook at `10.20.0.5`
- **THEN** the webhook is refused

#### Scenario: A logout address in a named network
- **WHEN** `allowed_networks` holds `10.20.0.0/16` and an application's back-channel logout address resolves to `10.20.0.5`
- **THEN** Hearth does not connect

#### Scenario: A metadata document in a named network
- **WHEN** a client identifies itself with a document address that resolves to a named private network
- **THEN** Hearth does not connect

### Requirement: The refusal of an address does not describe the network
If Hearth refuses an address that an administrator or a client entered, the answer SHALL be the same for a host that cannot be found and for a host with a refused address, and SHALL NOT hold the address. The server log SHALL name both.

#### Scenario: An unknown host and a private one
- **WHEN** an administrator tests a webhook at an unknown host, and one at a host with a private address
- **THEN** both answers have the same text

### Requirement: The secret of a webhook is never shown
No answer of the admin API SHALL hold the signing secret of a webhook, the answers to creating and changing the webhook included. A backup archive (`POST /admin/backup`) is the one exception: it holds the secret, so that a restored webhook still signs. A caller that lost the secret SHALL be able to set a new one.

#### Scenario: A webhook is created and read
- **WHEN** an administrator creates a webhook with a secret, reads it, lists all webhooks and changes one
- **THEN** none of the answers holds the secret
- **AND** deliveries are signed with it

