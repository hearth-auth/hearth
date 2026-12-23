## 1. Implementation

- [x] 1.1 Compare the granted permissions and the scope kind before a take-over. Tests: `the_file_does_not_take_over_a_role_made_by_hand_with_other_rights`, `the_file_takes_over_a_role_made_by_hand_with_the_same_rights`, `the_file_may_extend_a_built_in_role_of_a_new_realm`
- [x] 1.2 A change by hand ends the management by the file. Test: `a_role_that_left_the_file_and_was_changed_by_hand_is_not_taken_over`
- [x] 1.3 Report the role as a named failure and apply the rest. Test: `a_role_made_by_hand_with_other_rights_is_a_named_failure`
- [x] 1.4 Children, grandchildren and seed users wait for the role. Test: `nothing_in_the_file_uses_a_role_of_the_same_name_that_was_made_by_hand`
- [x] 1.5 Say it in the guide of `hearth.yaml`
