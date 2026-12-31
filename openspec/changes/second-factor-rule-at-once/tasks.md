## 1. Tests

- [x] 1.1 `tests/entry_point_invariants.rs`: the token routes issue nothing to an unproved sign-in when the rule is on
- [x] 1.2 `tests/second_factor_rule_at_once.rs`: a proved sign-in is served, a refusal uses nothing up, a rule of one application holds for that application only, `webauthn_required` asks for a passkey, a token without a user is served

## 2. Implementation

- [x] 2.1 One check of the rule against a proof, used by sign-in and by the four grants
- [x] 2.2 The configuration reference
