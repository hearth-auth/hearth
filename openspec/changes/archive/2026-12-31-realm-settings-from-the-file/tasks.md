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

## 5. Declared applications

- [x] 5.1 Refuse every change of a declared application. Test: `rest_refuses_every_change_of_a_yaml_managed_application`
- [x] 5.2 Apply every declared field on each reconcile. Test: `every_key_of_a_declared_application_follows_the_file`
- [x] 5.3 Apply the secret of the file and refuse a generated one. Tests: `the_secret_of_a_declared_application_follows_the_file`, `a_new_secret_for_a_declared_application_comes_from_the_file_only`
- [x] 5.4 Store that an application is declared. Test: `an_imported_application_is_not_declared_because_of_its_id`
- [x] 5.5 Archive the applications of a removed block. Tests: `a_declared_application_is_switched_off_when_the_whole_block_is_removed`, `a_code_does_not_outlive_the_declaration_it_was_issued_under`
- [x] 5.6 Reconcile a suspended realm. Test: `a_suspended_realm_takes_the_settings_of_the_file`
- [x] 5.7 One rule for consent. Test: `an_application_without_a_trust_level_asks_for_consent`

## 6. One file for all realms

- [x] 6.1 Go through all realms and report every failure. Test: `one_message_names_every_realm_that_failed_and_the_others_take_the_file`
- [x] 6.2 Apply the whole file to a suspended realm. Test: `a_suspended_realm_takes_everything_from_the_file`
- [x] 6.3 Skip a stuck or just deleted realm. Tests: `a_realm_stuck_in_its_deletion_is_skipped`, `a_declared_realm_that_was_just_deleted_does_not_stop_the_start`
- [x] 6.4 Refuse in the check what the file alone shows. Tests: `the_check_refuses_an_application_without_grant_types_before_a_write`, `the_check_refuses_a_reserved_realm_name`
- [x] 6.5 Mark a declared application before its change. Test: `an_application_whose_change_was_refused_belongs_to_the_file_all_the_same`

- [x] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
