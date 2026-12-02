(ns jepsen.hearth.members-test
  "The membership API client: the body it parses and the refusals it
  retries."
  (:require [clojure.test :refer [deftest is testing]]
            [jepsen.hearth.members :as members]))

(def body
  "A GET /admin/cluster/members answer during a replacement of voter 3."
  {"leader_id"   1
   "voters"      [{"node_id" 1 "address" "10.77.0.11:7443" "role" "voter" "lag" 0}
                  {"node_id" 2 "address" "10.77.0.12:7443" "role" "voter" "lag" 0}
                  {"node_id" 3 "address" "10.77.0.13:7443" "role" "voter" "lag" nil}]
   "learners"    [{"node_id" 9 "address" "10.77.0.14:7443" "role" "learner" "lag" 12}]
   "joint"       false
   "voter_sets"  [[1 2 3]]
   "retired"     [4]
   "peers_drift" false})

(deftest a-membership-body-parses-to-ids
  (is (= {:leader   1
          :voters   #{1 2 3}
          :learners #{9}
          :joint    false
          :retired  #{4}
          :lag      {1 0 2 0 3 nil 9 12}}
         (members/parse-membership body))))

(defn- refused [code & {:as more}]
  {:call :add :node-id 9 :type :fail :error (merge {:status 409 :code code} more)})

(deftest transient-refusals-are-retried
  (testing "nothing changed, and time or a heal can lift the refusal"
    (doseq [r [(refused "HEARTH_CLUSTER_UNAVAILABLE")
               (refused "HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS")
               (refused "HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE")
               (refused "HEARTH_CLUSTER_LEARNER_NOT_READY" :reason "not_caught_up")
               {:call :add :node-id 9 :type :fail :error {:client :refused}}]]
      (is (members/retry? r) (pr-str r))))
  (testing "a refusal that says the call is wrong is final"
    (doseq [r [(refused "HEARTH_CLUSTER_TOO_FEW_VOTERS")
               (refused "HEARTH_CLUSTER_TARGET_IS_LEADER")
               (refused "HEARTH_CLUSTER_WRONG_ROLE")
               (refused "HEARTH_CLUSTER_NODE_ID_USED")
               (refused "HEARTH_CLUSTER_LEARNER_NOT_READY" :reason "wrong_node_id")]]
      (is (not (members/retry? r)) (pr-str r))))
  (testing "an unknown outcome is not a refusal"
    (is (not (members/retry? {:call :promote :node-id 9 :type :info
                              :error {:status 503
                                      :code "HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN"}})))))
