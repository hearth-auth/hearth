## ADDED Requirements

### Requirement: The config editor does not write the file
The console's config editor SHALL offer to edit, check, compare and download a copy of `hearth.yaml`, and SHALL have no route that writes the file on the server. The page, the comparison and the download SHALL show a literal secret as `<hidden-secret>` and a `${VAR}` reference as it is written. Hearth SHALL refuse to load a file in which a value is `<hidden-secret>`. The answer to a check SHALL NOT hold the value of an environment variable or of a hidden secret.

#### Scenario: An operator downloads the file
- **WHEN** `hearth.yaml` holds a literal `client_secret` and an operator downloads it from the console
- **THEN** the download holds `<hidden-secret>` in its place, and the file on the server is unchanged

#### Scenario: A checked document refers to a server secret
- **WHEN** a document that puts `${HEARTH_KEK}` in a field that echoes its value is checked
- **THEN** the answer names the field and says that the value is not valid, without the value

### Requirement: The setup wizard creates no realm
The first step of the setup wizard SHALL show how to declare a realm in `hearth.yaml` and SHALL create no realm. The application step SHALL answer `404` for a realm that does not exist.

#### Scenario: The realm is not loaded yet
- **WHEN** an operator continues with realm `acme` before Hearth has loaded a file that declares it
- **THEN** the answer is `404`, says to declare the realm in `hearth.yaml`, and no realm exists
