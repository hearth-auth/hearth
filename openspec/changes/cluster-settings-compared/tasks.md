## 1. The settings that must fit

- [x] 1.1 The issuer. Tests: `a_new_issuer_on_one_node_after_the_other_ends_with_every_node_ready`, `the_node_that_the_majority_does_not_agree_with_is_the_one_that_is_not_ready`, `without_a_majority_the_leader_is_right`
- [x] 1.2 The pepper and its rotation. Tests: `a_pepper_that_the_other_nodes_cannot_read_makes_its_node_not_ready`, `a_pepper_rotation_in_three_steps_keeps_every_node_ready`

## 2. All others

- [x] 2.1 They are named. Test: `another_setting_that_differs_is_named_and_its_node_stays_ready`
- [x] 2.2 No value leaves the node. Test: `what_goes_to_other_nodes_is_bound_to_the_cluster_and_survives_the_wire`
