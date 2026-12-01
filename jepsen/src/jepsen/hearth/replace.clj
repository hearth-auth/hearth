(ns jepsen.hearth.replace
  "The node-replacement workload (section 6; cluster-membership-changes task
  4.3): the set workload while the partition faults run and, every
  `replace-interval` seconds on average, a voter is replaced by the
  documented procedure (spec: \"A voter is replaced\"). The harness kills a
  voter, starts a free node with a Raft ID never used and
  cluster.join_existing, adds it and replaces the voter with it through the
  admin API. See jepsen.hearth.membership.

  Checkers: the set checkers over the members after the heal, and the
  membership checker."
  (:require [jepsen.hearth.membership :as membership]))

(def replace-interval
  "Mean seconds between two replacements."
  40)

(defn workload
  "The set workload with replacements."
  [opts db]
  (membership/workload* opts db {:ops       [:replace]
                                 :interval  replace-interval
                                 :register? false}))
