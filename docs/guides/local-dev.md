# Local Development Guide

This guide is for work in the Hearth repository. To try Hearth with the published program and no
Rust toolchain, see [Getting Started](getting-started.mdx).

No Docker required. Hearth ships with a built-in **mailcatcher** transport that
captures every outbound email in-process and serves them in a browser UI.

---

## Quick start

```bash
# One-time setup
make setup            # enables repo git hooks
make tailwind-install # downloads Tailwind CLI (needed for CSS changes only)

# Start the dev server
make dev              # = cargo run --features dev-endpoints -- serve --dev
```

The server binds to `http://127.0.0.1:8420` with the built-in mailcatcher active and
keeps its data in `./data/dev`. Open `http://127.0.0.1:8420/dev` to sign in as an
administrator with one click.

---

## Email in dev mode

`--dev` auto-enables the **mailcatcher** transport. All outbound emails
(verification links, password resets, magic links, setup notifications) are
captured in-process instead of being sent over SMTP.

On startup the terminal prints the address of the inbox and its password:

```text
  Dev:     http://127.0.0.1:8420/dev  ← sign in here
  Mail:    http://127.0.0.1:8420/dev/mail  pw: <random 16-char password>
```

Set `HEARTH_MAILCATCHER_PASSWORD` to choose the password yourself.

Open `http://127.0.0.1:8420/dev/mail` in your browser, enter the password, and
you will see a list of all captured emails. Click any email to view its full
HTML body with working, clickable links (links open in a new tab).

The inbox holds the last 50 emails. It resets when the server restarts.

### Transport selection rules

| Config `email.transport` | `--dev` behaviour |
|--------------------------|-------------------|
| `log` (default)          | Upgraded to `mailcatcher` silently |
| `smtp`                   | Upgraded to `mailcatcher` + startup warning |
| `mailcatcher`            | Used as-is |
| `sendgrid` / `postmark` / `mailgun` / `mailtrap` | Kept unchanged (intentional — test against real provider) |

The warning for SMTP override looks like:

```
WARN dev mode: overriding smtp transport → mailcatcher (no Docker required);
     set email.transport = mailcatcher explicitly to silence this warning
```

To silence it, add `email.transport: mailcatcher` to your `hearth.yaml` (or
remove the smtp block entirely).

---

## First-run setup flow

You need this flow only to test it, or with a program that was built without
`dev-endpoints`: that one has no `/dev` page. The server logs a one-time setup URL:

```
WARN first-run setup required: open this URL to create the initial admin account
     setup_url=http://127.0.0.1:8420/ui/setup?token=<token>
```

Open that URL. The setup wizard will:
1. Ask for your admin email and password.
2. Send a **verification email** to the mailcatcher inbox.
3. Open `http://127.0.0.1:8420/dev/mail`, click the email, then click
   **"Complete Setup"** to activate your account.

The setup token is single-use and stored as `.setup_token` in the data
directory: `./data/dev` with `make dev`, `$TMPDIR/hearth-dev-onboarding` when `--dev` has no data directory.

---

## Development commands

| Command | What it does |
|---------|-------------|
| `make dev` | Start dev server (mailcatcher, data in `./data/dev`) |
| `make dev-reset` | Delete `./data/dev` |
| `make check` | clippy + fmt + structure check + test quality + nextest — run before every PR |
| `make test` | `cargo nextest run --workspace --features hearth/dev-endpoints` |
| `make css` | Rebuild Tailwind CSS (needed after template changes) |
| `bacon test` | TDD watch loop |

---

## Persistent dev storage

`make dev` keeps its data. A bare `serve --dev` puts it in a temp directory, and the next start
uses a new one. To keep the data, name a directory:

```bash
HEARTH_DEV_DATA_DIR=./data/dev cargo run --features dev-endpoints -- serve --dev
```

or set `storage.data_dir` in a config file and start with `serve --dev -c hearth.yaml`. `--dev` refuses
the data directory of a production server.

Without `--dev` the server applies the production rules: it needs TLS, keys and a real mail
transport, and it refuses `email.transport: mailcatcher`.

---

## Production deployment

Container images, systemd units, and Helm charts live in [`deploy/`](https://github.com/hearth-auth/hearth/tree/main/deploy/).
See [`deploy/README.md`](https://github.com/hearth-auth/hearth/blob/main/deploy/README.md) for deployment instructions.
