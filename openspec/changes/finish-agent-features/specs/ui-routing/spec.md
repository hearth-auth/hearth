## ADDED Requirements

### Requirement: Pages of a switched-off agent capability do not exist
When `agent_auth.capabilities.identity` is off, every page under `/ui/admin/realms/{realm_name}/agents` MUST answer `404`. When `agent_auth.capabilities.approval` is off, every page under `/ui/account/approvals` and `/ui/admin/realms/{realm_name}/approvals` MUST answer `404`. No page and no realm navigation SHALL link to a page that is switched off. `/ui/consent/delegations` SHALL be served in every configuration, because ordinary applications can exchange tokens too. While `identity` is off, the account page SHALL link to it only for a user who has an active delegation.

#### Scenario: Approvals are switched off
- **WHEN** `approval` is off and a user opens `/ui/account`, or an operator opens the realm navigation
- **THEN** neither links to approvals
- **AND** `/ui/account/approvals` and `/ui/admin/realms/acme/approvals` answer `404`

#### Scenario: Agents are switched off and an application acts for the user
- **WHEN** `identity` is off and an application holds a delegation of the user
- **THEN** the account page links to `/ui/consent/delegations`, and the user can revoke it there

### Requirement: Operators manage agents in the console
The console SHALL list the agents of a realm at `/ui/admin/realms/{realm_name}/agents`, in pages and with a filter by status. Each row SHALL show the name, the owner by name, the status, the creation time and, for an agent that is not served, the reason. An operator SHALL be able to create an agent there, with an owner given by e-mail address or organization slug, and to suspend, reactivate, revoke and delete it and to issue a new client secret. A client secret MUST be shown once, to the session that made it. Each change MUST be recorded in the audit log with the operator as the actor. The pages of the application that is an agent's login SHALL link to the agent. The approval pages of the console SHALL show the name of the agent and the e-mail address of the user, and link to the agent.

#### Scenario: An agent is created in the console
- **WHEN** an operator submits the form for a new agent
- **THEN** the page of the agent shows its client ID and its secret
- **AND** the same page opened again does not show the secret
- **AND** an `AgentCreated` event names the operator

#### Scenario: The owner is unknown
- **WHEN** no user of the realm has the e-mail address, and no organization has the slug
- **THEN** no agent is created, and the form is shown again with the reason and the typed values

## MODIFIED Requirements

### Requirement: R-4 Realm names exclude admin route keywords
A realm name MUST NOT collide with any first-segment sub-resource keyword used under `/ui/admin/realms/{name}/...`. Realm-name validation SHALL reject these names when `hearth.yaml` is checked:

`abuse`, `admins`, `agents`, `api`, `applications`, `approvals`, `audit`, `claims`, `config`, `delete`, `groups`, `identity-providers`, `new`, `organizations`, `permissions`, `rbac`, `sessions`, `settings`, `status`, `test-email`, `users`, `webhooks`

The set SHALL be closed. Adding a new sub-resource keyword to the route map MUST also add it to this set.

#### Scenario: A reserved name
- **WHEN** `hearth.yaml` declares a realm named `users` or `agents`
- **THEN** `hearth config validate` and the start refuse the file because the name is reserved

#### Scenario: Every route keyword is reserved
- **WHEN** a route exists whose first segment under `/ui/admin/realms/{name}/` is a literal keyword
- **THEN** that keyword is in the reserved set

#### Scenario: Regression — route keywords missing from the reserved set
- **WHEN** `hearth.yaml` declares a realm named `webhooks`, `config`, `identity-providers`, `abuse` or `approvals`
- **THEN** `hearth config validate` and the start refuse the file because the name is reserved
