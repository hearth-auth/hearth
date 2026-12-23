## 1. Tests first (red)

- [x] 1.1 `tests/access_cut_off.rs`: each way to cut off a user or an app against each place that accepts a token, a code, a link or a half-finished sign-in; refresh with a pending action; a removed organization member.
- [x] 1.2 `src/identity/engine/tests/access_cut_races.rs`: a cut-off at the moment of a sign-in, a device redemption and a new membership; a failed write; a realm suspension that cannot end a session.

## 2. Implementation

- [x] 2.1 `src/identity/engine/access_cut.rs`: the change and the end of the sessions in one conditional write, and a second write for sessions opened during the last attempt, with a new access generation.
- [x] 2.2 Sessions, authorization codes, device approvals, sign-in links and the cookie of a half-finished sign-in are bound to the access generation.
- [x] 2.3 `check_token_alive` in `src/identity/engine/token_validation.rs`, used for every token.
- [x] 2.4 Archiving or deleting an app and withdrawing consent end the app's codes, families and sessions.
- [x] 2.5 `docs/guides/admin-api.md`: what deleting an application stops.
- [x] 2.6 `IdentityFacade::start_session` takes the access generation that the sign-in was proved under; a required-action flow carries it to its end.
- [x] 2.7 A code or device approval is spent only while its row is unchanged; a password link is bound to the user's access generation; sign-ins without a pause do not hold off a cut-off.
- [x] 2.8 A role or a permission in an organization is given only to a member.
- [x] 2.9 Disabling a user again ends the sessions that a failed second write left open.
- [x] 2.10 A decision or a poll of a device code is stored only while its row is unchanged.
