## 1. The leader applies the file

- [x] 1.1 A new realm is created once. Test: `nodes_that_start_or_reload_together_create_a_new_realm_once`
- [x] 1.2 A new leader applies a new file, never an old one. Tests: `a_new_leader_applies_a_new_file_and_never_an_old_one`, `only_a_leader_applies_and_only_a_file_that_the_cluster_never_applied`
- [x] 1.3 Each node restarts in turn with a new file. Test: `a_restart_of_each_node_in_turn_brings_a_new_file_in_once`

## 2. A node with another file

- [x] 2.1 It changes nothing and is not ready. Test: `a_node_with_another_file_changes_nothing_and_is_not_ready`
- [x] 2.2 What is compared. Test: `the_shared_digest_covers_what_the_store_takes_and_nothing_of_the_node`
