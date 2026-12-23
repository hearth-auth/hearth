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

## 4. Declared applications

- [x] 4.1 Refuse every change of a declared application. Test: `rest_refuses_every_change_of_a_yaml_managed_application`
- [x] 4.2 Apply every declared field on each reconcile. Test: `every_key_of_a_declared_application_follows_the_file`
