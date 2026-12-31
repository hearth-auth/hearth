# Ask a new user for required details

## Why

A realm can declare a user attribute as `required`. The sign-up form, an invitation, an identity
provider and a mail link cannot supply such a value, so in that realm they create no account at
all: the page tells the person to ask an administrator. Operators who want a phone number or a
cost centre from every user must create each account by hand.

## What Changes

- A new key `ask_user` on `attribute_definitions.users[]` in `hearth.yaml`, off by default. It
  marks a required value that the user may type in.
- An account that lacks such a value is created, with a new required action `COMPLETE_PROFILE`.
- A page `/required-action/COMPLETE_PROFILE` asks for the missing values during the sign-in and
  then continues to the application.
- A required value without `ask_user` works as before: no account is created without it.

## Impact

- Affected specs: `required-details` (new capability).
- Affected code: `src/identity` (attribute rules, account creation, one new method), `src/config`
  (one key), `src/protocol/web/required_action`.
- A stored user can carry a new action. A server older than this change cannot read such a user, so
  `ask_user` is set only after every node runs the new version.
