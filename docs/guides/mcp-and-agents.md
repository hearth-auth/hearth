# Protect an MCP Server and Work with Agents

**Reader:** an operator who runs Hearth, and a developer who runs an MCP server or an agent.

**What you get:** in part 1, an MCP client signs a user in through Hearth and calls a tool on your MCP server. In part 2, an agent does the same for a user, and a person approves the dangerous calls.

In the examples, `https://auth.example.com` is Hearth with the realm `acme`, and `https://mcp.example.com/mcp` is an MCP server with the tools `read_mail` and `delete_mail`.

---

## Part 1: Protect an MCP server

### Step 1: Declare the server in hearth.yaml

```yaml
realms:
  acme:
    auth:
      dcr:
        mode: open      # an MCP client may register itself; see step 2

    permissions:
      - name: tool.read_mail.invoke
        display_name: "Read mail"
      - name: tool.delete_mail.invoke_with_approval
        display_name: "Delete mail, each time after an approval"

    roles:
      - name: mail.reader
        permissions: [tool.read_mail.invoke]
      - name: mail.user
        permissions: [tool.read_mail.invoke, tool.delete_mail.invoke_with_approval]

    applications:
      mail-mcp-server:  # the MCP server signs in to Hearth as this application
        name: "Mail MCP server"
        confidential: true
        client_secret: "${MAIL_MCP_SERVER_SECRET}"
        grant_types: [client_credentials]

    protected_resources:
      - resource_uri: "https://mcp.example.com/mcp"
        display_name: "Mail tools"
        introspection_client: mail-mcp-server
        scopes:
          - name: mail:read
            display_name: "Read your mail"
            permissions: [tool.read_mail.invoke]
          - name: mail:delete
            display_name: "Delete your mail"
            permissions: [tool.delete_mail.invoke_with_approval]

agent_auth:
  capabilities:
    identity: true
    approval: true      # adds POST /v1/tools/invoke
```

- `resource_uri` is the address that clients connect to. It must be `https`, unless Hearth runs with `--dev`.
- A tool permission is `tool.<tool>.invoke`, `tool.<tool>.invoke_with_approval` or `tool.<tool>.deny`. For many tools at once, use `toolgroup.<group>.…` and declare the group in [`tool_registry`](configuration-reference.md#realmsnametool_registry).
- A scope names at least one permission. A scope whose name starts with `mcp:` has the form `mcp:<category>:<action>`.

Restart Hearth, because a reload does not switch on `agent_auth`. For later changes to the realm, `hearth config reload --config /etc/hearth/hearth.yaml` is enough. Then give each user a role that holds the permissions: `mail.reader` or `mail.user`, in the console or with `POST /admin/users/{id}/roles`.

**A user gets a scope only as a whole.** If a scope names two tools and the user may use only one of them, the sign-in ends with `invalid_scope`, "a requested scope is not available". This also happens when the client asks for two scopes and the user holds only one. MCP clients ask for every scope that your server offers. So give each tool, or each set of tools that always goes together, its own scope, and offer only the scopes that every user of the server holds. In this example that is `mail:read`.

### Step 2: Decide how clients register

A standard MCP client knows only the address of your server, so it registers itself at `POST /realms/acme/register`. A realm refuses that by default (`403`). You have three choices:

- **`dcr.mode: open`**, as above. Anybody can register a client. The user still sees a consent page that names the client and the tools, and such a client never gets more than the user agreed to.
- **Client ID Metadata Documents**, for clients that support them: see the [API reference](api-reference.md#client-id-metadata-documents).
- **Register each client yourself** and enter its client ID in the client's settings. Give the exact redirect address. For `http://127.0.0.1` or `http://[::1]`, any port is accepted; for `http://localhost`, the port counts too.

`dcr.mode: authenticated` needs a token at the registration, which standard MCP clients do not send.

### Step 3: Write the MCP server

This is a complete server with the official Python SDK (`pip install "mcp>=2.4"`). It listens on port 8000; put a proxy with TLS for `mcp.example.com` in front of it.

```python
import os

import httpx2
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

HEARTH = "https://auth.example.com"
ISSUER = f"{HEARTH}/realms/acme"
RESOURCE = "https://mcp.example.com/mcp"
REALM_ID = os.environ["HEARTH_REALM_ID"]
CLIENT = (os.environ["MAIL_MCP_SERVER_ID"], os.environ["MAIL_MCP_SERVER_SECRET"])


class HearthVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        async with httpx2.AsyncClient(auth=CLIENT) as http:
            answer = await http.post(f"{ISSUER}/introspect", data={"token": token})
        answer.raise_for_status()
        info = answer.json()
        if not info["active"] or info["aud"] != RESOURCE:
            return None
        return AccessToken(
            token=token,
            client_id=info["client_id"],
            scopes=info.get("scope", "").split(),
            expires_at=info["exp"],
            resource=RESOURCE,
            subject=info["sub"],
        )


async def check_tool(tool: str, parameters: dict) -> None:
    async with httpx2.AsyncClient() as http:
        answer = await http.post(
            f"{HEARTH}/v1/tools/invoke",
            headers={"Authorization": f"Bearer {get_access_token().token}", "X-Realm-ID": REALM_ID},
            json={"tool": tool, "parameters": parameters},
        )
    if answer.status_code != 200:
        raise ToolError(answer.text)


server = MCPServer(
    "Mail",
    token_verifier=HearthVerifier(),
    auth=AuthSettings(
        issuer_url=ISSUER,
        resource_server_url=RESOURCE,
        required_scopes=["mail:read"],
        validate_token_resource=True,
    ),
)


@server.tool()
async def read_mail(id: int) -> str:
    await check_tool("read_mail", {"id": id})
    return f"Mail {id} of user {get_access_token().subject}"


server.run(
    "streamable-http",
    host="127.0.0.1",
    port=8000,
    transport_security=TransportSecuritySettings(allowed_hosts=["mcp.example.com"]),
)
```

The console shows the two IDs: `HEARTH_REALM_ID` on the page of the realm, and `MAIL_MCP_SERVER_ID` (the client ID) on the page of the application "Mail MCP server".

The server does four things. In another language or SDK, they are the same:

1. **It refuses a request without a token with `401`** and says where its document is. Without this header a client cannot find Hearth:

   ```bash
   curl -si -X POST https://mcp.example.com/mcp | grep -i www-authenticate
   # www-authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
   ```

2. **It serves its own protected-resource document** (RFC 9728). The document names the issuer of the realm, `https://auth.example.com/realms/acme`, and the scopes that a client asks for. Your server must serve it. The document of the same name on the Hearth server describes Hearth, not your MCP server.

3. **It checks each token by introspection**, with the login of `mail-mcp-server`. Only the `introspection_client` of the resource gets an answer about its tokens. `active: false` means refuse. A token of a disabled user, an ended session or a suspended agent is `active: false` from then on.
4. **It asks `POST /v1/tools/invoke` before each tool call**, with the caller's token and the realm ID in `X-Realm-ID`. Hearth answers `200` or a refusal. **It does not run the tool**; your server does that.

Do not decide with the `scope` alone. It does not change when a user loses a role, and an agent that signs in for itself can have the scope without any permission. `/v1/tools/invoke` counts what the user holds now, also through a tool group; a deny wins; and it writes each allowed call to the audit log.

### Step 4: Connect a client

Any MCP client that supports the MCP authorization flow can now connect to `https://mcp.example.com/mcp`. In a program with the Python SDK, `httpx2.AsyncClient(auth=BrowserAuth("Mail client"))` does the sign-in; `BrowserAuth` is in `mcp.client.oauth`.

The browser opens, the user signs in at Hearth and approves "Read your mail", and the tool answers.

### When it does not work

| What you see | Cause |
|---|---|
| The client says that registration is not allowed, or `/register` answers `403` | `auth.dcr.mode` is not `open` (step 2) |
| `invalid_scope` after the sign-in | The user does not hold every permission of the scopes, or `protected_resources` does not declare a scope that the client asks for |
| `invalid_target` | The `resource` of the client is not a `resource_uri` of the realm |
| Hearth's own error page about the redirect address, for a client that you registered | The address is not the registered one. With `localhost`, compare the port too |
| Your server answers `401` to a fresh token | The introspection says `active: false`: your server does not use the login of the `introspection_client` |
| `/v1/tools/invoke` answers `404` | `agent_auth.capabilities.approval` is not on |
| `403 tool_access_denied` | The token does not carry the tool, or the user lost the permission |

---

## Part 2: Agents

An **agent** in Hearth is an identity of its own for a program that acts for people. It has a name, an owner (a user or an organization), a status, and a login with a client ID and a secret.

An agent acts **only through a user**. It exchanges the user's access token for a delegated token. This token names the user in `sub` and the agent in `act.sub`, holds only the tools that the scope names and the user holds, and ends when the user's token ends.

**A role for the agent itself does nothing.** `POST /admin/users/{id}/roles` accepts the ID of an agent, but the agent's own token never carries permissions, and its tool calls answer `403`. Give the tools to the users, not to the agent.

### Step 1: Create the agent

You need `agent_auth.capabilities.identity: true`. Create the agent in the console under **Realm → Agents**, or with the access token of an administrator of the realm (see [Admin API](admin-api.md)):

```bash
curl -s -X POST https://auth.example.com/v1/agents \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "X-Realm-ID: $REALM_ID" \
  -H "Content-Type: application/json" \
  -d "{\"display_name\": \"Mail assistant\", \"owner_type\": \"user\", \"owner_id\": \"$OWNER_ID\"}"
```

The answer, or the console, shows the `id` of the agent, `login.client_id` and, only this once, `login.client_secret`.

### Step 2: Let it act for the users of an app

The user signs in to your app, not to the agent. The app must list the agent in `token_exchange_clients`:

```yaml
realms:
  acme:
    permissions:        # as in part 1
      - { name: tool.read_mail.invoke, display_name: "Read mail" }
      - { name: tool.delete_mail.invoke_with_approval, display_name: "Delete mail, each time after an approval" }

    scopes:
      - name: mail:read
        display_name: "Read your mail"
        permissions: [tool.read_mail.invoke]
      - name: mail:delete
        display_name: "Delete your mail"
        permissions: [tool.delete_mail.invoke_with_approval]

    applications:
      assistant:
        name: "Assistant"
        trust_level: first_party
        redirect_uris: ["https://assistant.example.com/callback"]
        token_exchange_clients: ["a4591f26-e676-4fd9-8029-3ed508f5e97c"]   # the id of the agent
```

These are scopes of the realm, for a token for Hearth itself. They have the same names as the scopes of the MCP server, so one sign-in serves both. The app signs the user in with `scope=openid mail:read mail:delete` and hands the access token to the agent.

### Step 3: Exchange the token and call the tool

```bash
curl -s -u "$AGENT_ID:$AGENT_SECRET" https://auth.example.com/realms/acme/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  --data-urlencode "subject_token=$USER_TOKEN" \
  -d resource=https://mcp.example.com/mcp \
  -d scope=mail:read
```

The `access_token` of the answer is a token for the MCP server. The agent sends it as `Authorization: Bearer …`. The server of part 1 accepts it without a change and sees the user in `sub`. The rules of the exchange are in the [API reference](api-reference.md#token-exchange-acting-for-a-user).

### Step 4: Ask for an approval

A tool that the user holds as `invoke_with_approval` answers `403 tool_approval_required` until a person approves the call.

1. The agent exchanges the user's token again, with `scope=mail:delete` and without `resource`. With this token, `$DELEGATED_TOKEN`, it asks:

   ```bash
   curl -s -X POST https://auth.example.com/v1/approval-requests \
     -H "Authorization: Bearer $DELEGATED_TOKEN" -H "X-Realm-ID: $REALM_ID" \
     -H "Content-Type: application/json" \
     -d '{"tool": "delete_mail", "parameters": {"id": 1}, "context": "Clean-up you asked for"}'
   ```

2. The user decides at `https://auth.example.com/ui/account/approvals`. Send the user there from your app. If Hearth can send mail, the user also gets a mail that a request waits, at most one in five minutes. The request ends after one hour.
3. The agent reads the answer at `GET /v1/approval-requests/{id}` with its own token (`grant_type=client_credentials`) and the same `X-Realm-ID`. After the approval it has `capability_token.token`.
4. The call to `/v1/tools/invoke` with this token in the header `X-Capability-Token`, and the same tool and parameters, answers `200` once. If your MCP server makes that call, the agent must hand it the capability token.

[Approving a tool call](api-reference.md#approving-a-tool-call) has the limits and the other ways to decide.

### Stop an agent

| Who | How | Effect |
|---|---|---|
| Administrator of the realm | **Realm → Agents** in the console, or `POST /v1/agents/{id}/suspend` | Its tokens, delegated ones too, are refused at the next check. `POST /v1/agents/{id}/reactivate` allows new ones after about a minute; the old ones stay refused |
| Administrator of the realm | `POST /v1/agents/{id}/revoke` | The same, for good. `DELETE /v1/agents/{id}` removes the agent |
| Administrator of the realm | Disable the owner | Hearth [does not serve the agent](api-reference.md#the-owner-of-an-agent) while its owner is disabled |
| Operator | Take the agent out of `token_exchange_clients` | It gets no new delegated token for users of that app |
| The user | **Account → Manage delegations** (`https://auth.example.com/ui/consent/delegations`) | Ends the delegated tokens of the agent. It gets no new one until the user signs in to the app again |
| Hearth | More than 1,000 requests of the agent in 60 seconds on one node | Hearth suspends the agent. See [The request limit of an agent](api-reference.md#the-request-limit-of-an-agent) |

An API that checks only the signature of a token accepts it until it expires. Use introspection where an agent must stop at once.
