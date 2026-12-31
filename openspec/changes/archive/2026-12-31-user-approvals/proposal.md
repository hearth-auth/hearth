## Why

An approved tool call could not be made: the capability token named the agent, and the caller's token
named the user. Only an agent administrator could ask for an approval and grant it, with the same
credential. The approval did not name the parameters of the call, and no record said who decided.

## What Changes

- **BREAKING** An agent asks for an approval with a delegated token. Hearth takes the agent, the user
  and the delegation chain from that token. Administrators no longer create requests.
- **BREAKING** A request carries the `parameters` of the call. The approval covers exactly these, once.
- The user that the agent acts for decides, in the account area or through the API. Agent
  administrators still can. An agent, a client or a delegated token never can.
- **BREAKING** Only the agent that asked gets the capability token, when it reads the approved request.
  The approver gets the new status.
- The request, the page and the audit log name who asked and who decided.
- **BREAKING** The approval webhook is removed. No shipped configuration could switch it on.

## Capabilities

### Modified Capabilities
- `agent-approvals`: who asks, who decides, what an approval covers, and how the call is made.

## Impact

`/v1/approval-requests`, `/v1/tools/invoke`, a new page `/ui/account/approvals`, the console's approval
pages, and the audit records of a decision.
