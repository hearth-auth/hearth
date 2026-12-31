## Why

The admin console is for operators: accounts of the system realm that hold `hearth.admin`. The dashboard, the account pages and the consent page asked only for `hearth.admin`, and the "not found" page asked for nothing. So users of an ordinary realm could get the console's menu, whose pages all answer them with `403`, and an administrator of such a realm got the server-wide part of the dashboard.

## What Changes

- One check decides who is an operator, for the console's pages and for the menu.
- The dashboard shows server-wide totals, configuration warnings and dropped realms to operators only.
- The dashboard's text names the system realm.

## Impact

- `ui-routing`: one new requirement.
- Code: `src/protocol/web/handlers/dashboard.rs`, `src/protocol/web/handlers_common.rs`, `src/protocol/web/auth.rs`, `templates/ui/dashboard.html`.
- An administrator of an ordinary realm keeps every right they have through the admin API.
