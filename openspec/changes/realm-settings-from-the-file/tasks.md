## 1. Refuse the writes

- [x] 1.1 The REST writes of a realm's config, branding and email templates answer `405` and change nothing. Test: `every_write_of_a_realm_setting_is_refused_and_changes_nothing`
- [x] 1.2 The console's write of a realm's config answers `405` and changes nothing. Test: `the_console_refuses_a_change_of_realm_settings`
- [x] 1.3 Remove the operations from the OpenAPI document and the generated SDK admin clients

## 2. The config editor is download only

- [x] 2.1 Remove both routes that write the file. Test: `the_console_has_no_route_that_writes_the_file`
- [x] 2.2 Hide literal secrets on the page and in the download, and refuse a file that still holds the marker. Test: `the_page_and_the_download_hide_a_literal_secret`
- [x] 2.3 Never answer a check with a value from the environment. Test: `a_check_never_answers_with_a_value_from_the_environment`

## 3. Data stays out of the file, realms stay out of the console

- [x] 3.1 Refuse `realms.<name>.organizations`. Test: `organizations_are_data_and_not_a_setting`
- [x] 3.2 The setup wizard shows how to declare a realm and creates none. Test: `the_wizard_does_not_create_a_realm`

## 4. The settings of the file do what they say

- [x] 4.1 `auth.mfa_required_roles` counts every way to hold a role. Tests: `mfa_required_roles_applies_to_a_role_held_through_a_group`, `mfa_required_roles_applies_to_a_role_held_through_a_parent_role`, `mfa_required_roles_applies_to_a_role_held_in_an_organization`
- [x] 4.2 The mail of the `VERIFY_EMAIL` action uses the realm's template and branding. Test: `the_verify_email_mail_uses_the_template_and_the_branding_of_the_realm`
- [x] 4.3 The check names the realms that the file would archive. Test: `a_check_names_the_realms_that_the_file_would_archive`
- [x] 4.4 The retention page and the manual prune use `audit.retention_days`. Test: `the_retention_of_the_file_wins_over_a_stored_one`
- [x] 4.5 `hearth config reload` checks the file before the signal. Test: `config_reload_checks_the_file_before_it_looks_for_the_server`
