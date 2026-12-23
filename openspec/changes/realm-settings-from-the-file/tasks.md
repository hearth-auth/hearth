## 1. Refuse the writes

- [x] 1.1 The REST writes of a realm's config, branding and email templates answer `405` and change nothing. Test: `every_write_of_a_realm_setting_is_refused_and_changes_nothing`
- [x] 1.2 The console's write of a realm's config answers `405` and changes nothing. Test: `the_console_refuses_a_change_of_realm_settings`
- [x] 1.3 Remove the operations from the OpenAPI document and the generated SDK admin clients
