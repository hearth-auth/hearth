(ns jepsen.hearth.membership-test
  "The membership workload: how it picks each change from the membership it
  read, how it settles the containers after the heal, and the checkers it
  composes. The membership checker itself is proven in
  membership-checker-test, the set and register checkers in theirs."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [jepsen.checker :as checker]
            [jepsen.generator :as gen]
            [jepsen.history :as h]
            [jepsen.independent :as independent]
            [jepsen.nemesis :as n]
            [jepsen.store :as store]
            [jepsen.hearth.membership :as membership]))

(def ^:private tmp-store
  (str (System/getProperty "java.io.tmpdir") "/hearth-membership-test-store"))

;; The register checker writes per-key results into the test's store.
(use-fixtures :each
  (fn [t] (with-redefs [store/base-dir tmp-store] (t))))

(def nodes ["n1" "n2" "n3" "n4" "n5"])

(def ids
  "Node -> the Raft ID it hosts: n1..n5 host 1..5."
  (zipmap nodes (range 1 6)))

(defn- m
  "A membership read: `voters`, `learners`, and the leader (the lowest voter)."
  [voters learners]
  {:leader (first (sort voters)) :voters (set voters) :learners (set learners)
   :joint false :retired #{}})

(deftest a-free-node-hosts-no-member
  (is (= ["n4" "n5"] (membership/free-nodes ids (m [1 2 3] []))))
  (is (= ["n5"] (membership/free-nodes ids (m [1 2 3] [4]))))
  (is (= [] (membership/free-nodes ids (m [1 2 3 4 5] []))))
  (is (= "n4" (membership/node-of (assoc ids "n4" 9) 9))))

(deftest the-leader-is-never-the-target
  (testing "replace takes a voter other than the leader"
    (is (= #{2 3} (set (membership/replaceable (m [1 2 3] []))))))
  (testing "remove takes a learner, or a voter other than the leader above 3 voters"
    (is (= #{4} (set (membership/removable (m [1 2 3] [4])))))
    (is (= #{2 3 4} (set (membership/removable (m [1 2 3 4] [])))))))

(deftest each-change-is-picked-only-when-it-can-run
  (testing "3 voters and 2 spares: add a learner or replace a voter"
    (is (= [:add-learner :replace] (membership/feasible ids (m [1 2 3] [])))))
  (testing "a learner: every change"
    (is (= [:add-learner :promote :remove :replace]
           (membership/feasible ids (m [1 2 3] [4])))))
  (testing "5 voters: only remove"
    (is (= [:remove] (membership/feasible ids (m [1 2 3 4 5] [])))))
  (testing "the pick stays among the allowed changes"
    (dotimes [_ 50]
      (is (#{:add-learner :replace} (membership/pick-op ids (m [1 2 3] []) membership/ops)))
      (is (= :replace (membership/pick-op ids (m [1 2 3] []) [:replace])))
      (is (= :replace (membership/pick-op ids nil [:replace]))))))

(deftest after-the-heal-member-nodes-run-and-the-others-stay-down
  (let [ids  (assoc ids "n3" 3 "n4" 9)
        plan (membership/resolve-plan ids #{"n2" "n5"} (m [1 2 9] [4]))]
    (testing "n2 hosts voter 2 and was held down: start it"
      (is (= ["n2"] (:start plan))))
    (testing "n3 hosts 3, which is no longer a member: hold it down"
      (is (= ["n3"] (:hold plan))))
    (testing "the nodes that answer the final reads"
      (is (= ["n1" "n2" "n4"] (:nodes plan))))
    (testing "member 4 has no node: n4 hosts 9 now"
      (is (= [4] (:orphans plan))))))

(defn- op-pair [process f value & {:as more}]
  [(merge {:process process :type :invoke :f f :value (when-not (= :nemesis process) value)}
          (when (= :nemesis process) {:type :info}) more)
   (merge {:process process :type (if (= :nemesis process) :info :ok) :f f :value value}
          more)])

(deftest the-final-nodes-come-from-the-resolve-op
  (let [hist (h/history (vec (concat (op-pair :nemesis :resolve-membership
                                              {:nodes ["n1" "n2" "n4"]}))))]
    (is (= ["n1" "n2" "n4"] (membership/final-nodes {:nodes nodes} hist))))
  (testing "without one, every node"
    (is (= nodes (membership/final-nodes {:nodes nodes} (h/history []))))))

(deftest set-and-register-ops-reach-only-their-checker
  (is (membership/set-op? {:process 0 :f :read :value #{1 2}}))
  (is (not (membership/set-op? {:process 5 :f :read :value (independent/tuple 0 1)})))
  (is (not (membership/set-op? {:process :nemesis :f :remove :value {:calls []}})))
  (is (membership/register-op? {:process 5 :f :write :value (independent/tuple 0 1)}))
  (is (not (membership/register-op? {:process 0 :f :add :value 1}))))

(def test-map {:name       "membership-unit"
               :start-time (java.time.ZonedDateTime/now)
               :nodes      nodes})

(defn- history
  "A run: one change (voter 3 replaced by 6 on n4), set adds and register
  writes, the resolve op, the final membership, and final reads on
  `read-nodes`, where n2's set read returns `n2-items`."
  [read-nodes n2-items]
  (let [view (fn [id] {:id id :members #{1 2 6} :leader 1 :voters #{1 2 6}
                       :learners #{} :joint false :retired #{3}})]
    (h/history
      (vec (concat
             (op-pair 0 :add 1)
             (op-pair 5 :write (independent/tuple 0 3))
             (op-pair :nemesis :replace
                      {:calls [{:call :add :node-id 6 :type :ok}
                               {:call :replace :node-id 3 :new-node-id 6 :type :ok}]})
             (op-pair :nemesis :resolve-membership {:nodes ["n1" "n2" "n4"]})
             (op-pair :nemesis :final-membership
                      {:views {"n1" (view 1) "n2" (view 2) "n4" (view 6)} :unread {}})
             (mapcat (fn [i node]
                       (concat (op-pair (+ 10 i) :read (if (= "n2" node) (set n2-items) #{1})
                                        :node node)
                               (op-pair (+ 20 i) :read (independent/tuple 0 3) :node node)))
                     (range) read-nodes))))))

(defn- check [hist]
  (checker/check (membership/checker {:initial {:voters #{1 2 3} :learners #{}}})
                 test-map hist {}))

(deftest the-checkers-see-their-own-ops
  (testing "every checker passes a clean run with reads on the final members only"
    (let [r (check (history ["n1" "n2" "n4"] [1]))]
      (is (true? (:valid? r)) (pr-str r))
      (is (true? (get-in r [:set :valid?])))
      (is (true? (get-in r [:register :valid?])))
      (is (true? (get-in r [:membership :valid?])))))
  (testing "planted violation: an acknowledged add missing on member n2"
    (let [r (check (history ["n1" "n2" "n4"] []))]
      (is (false? (:valid? r)))
      (is (= {"n2" #{1}} (get-in r [:set :every-node :missing])) (pr-str (:set r)))))
  (testing "planted violation: member n4 never read"
    (let [r (check (history ["n1" "n2"] [1]))]
      (is (false? (:valid? r)))
      (is (= ["n4"] (get-in r [:set :every-node :unread])) (pr-str (:set r))))))

(deftest the-nemesis-handles-the-membership-ops
  (is (= #{:add-learner :promote :remove :replace :resolve-membership :final-membership}
         (set (n/fs (membership/nemesis nil (atom {})))))))
