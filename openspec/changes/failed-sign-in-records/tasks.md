## 1. Record

- [x] 1.1 Test first: each sign-in method writes one `login_failed` with its method and address. Then one shared step in the identity engine.
- [x] 1.2 Test first: `session_created` names the method and second factor, and a sign-in refused by the network policy is recorded.

## 2. Limit

- [x] 2.1 Test first: a flood writes no more events than the limit, known and unknown accounts share it, another realm is not affected, and the next event holds the number left out.

## 3. Account and fault

- [x] 3.1 Test first: a refused passkey or link names the claimed account, a passkey as second factor is recorded as the second step, and a fault of the server is not recorded.

## 4. Right proof, closed account

- [x] 4.1 Test first: the right password or passkey of a disabled or unverified account writes one `login_failed` with its method and reason, and a provider sign-in, which its own page records, writes no second one.
