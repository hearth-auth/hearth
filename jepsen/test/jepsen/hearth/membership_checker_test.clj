(ns jepsen.hearth.membership-checker-test
  "The membership checker (spec: \"The membership checker\") on hand-written
  histories, each with a planted violation (spec: \"The checkers are proven
  before they are trusted\")."
  (:require [clojure.test :refer [deftest is testing]]
            [jepsen.checker :as checker]
            [jepsen.history :as h]
            [jepsen.hearth.membership-checker :as mc]))

(def initial
  "Voters 1, 2 and 3, as the membership test starts."
  {:voters #{1 2 3} :learners #{}})

(defn- change
  "A membership nemesis op `f` whose calls are `calls`: its invocation and
  its completion, as Jepsen records nemesis ops (both :info)."
  [f & calls]
  [{:process :nemesis :type :info :f f :value nil}
   {:process :nemesis :type :info :f f :value {:calls (vec calls)}}])

(defn- call
  "One membership call and its outcome."
  ([kind node-id type]
   {:call kind :node-id node-id :type type})
  ([kind node-id new-node-id type]
   {:call kind :node-id node-id :new-node-id new-node-id :type type}))

(defn- view
  "What a node reports after the heal: the members it applied (its own
  status) and the membership it is answered (GET /admin/cluster/members)."
  [id voters learners & {:keys [joint retired] :or {joint false retired #{}}}]
  {:id       id
   :members  (into (set voters) learners)
   :leader   (first (sort voters))
   :voters   (set voters)
   :learners (set learners)
   :joint    joint
   :retired  (set retired)})

(defn- final
  "The final membership op: every node in `views` answered."
  [views & {:keys [unread] :or {unread {}}}]
  [{:process :nemesis :type :info :f :final-membership :value nil}
   {:process :nemesis :type :info :f :final-membership
    :value {:views views :unread unread}}])

(defn- history [& op-pairs]
  (h/history (vec (apply concat op-pairs))))

(defn- check [hist]
  (checker/check (mc/checker {:initial initial}) {:nodes ["n1" "n2" "n3" "n4" "n5"]}
                 hist {}))

(def replace-3-by-4
  "Node 4 added, then put in voter 3's place; both acknowledged."
  (change :replace (call :add 4 :ok) (call :replace 3 4 :ok)))

(deftest acknowledged-changes-that-every-node-reports-are-valid
  (let [r (check (history replace-3-by-4
                          (final {"n1" (view 1 [1 2 4] [] :retired [3])
                                  "n2" (view 2 [1 2 4] [] :retired [3])
                                  "n4" (view 4 [1 2 4] [] :retired [3])})))]
    (is (true? (:valid? r)) (pr-str r))))

(deftest a-retired-id-that-is-still-a-voter-is-invalid
  (testing "planted violation: voter 3's replacement was acknowledged, and 3 still votes"
    (let [r (check (history replace-3-by-4
                            (final {"n1" (view 1 [1 2 3] [4])
                                    "n2" (view 2 [1 2 3] [4])
                                    "n3" (view 3 [1 2 3] [4])
                                    "n4" (view 4 [1 2 3] [4])})))]
      (is (false? (:valid? r)))
      (is (= #{3} (:retired-voters r)) (pr-str r))
      (testing "no history of acknowledged changes leads there either"
        (is (= [{:voters #{1 2 3} :learners #{4}}] (:unreachable r)) (pr-str r))))))

(deftest nodes-that-disagree-are-invalid
  (testing "planted violation: one live member reports voters 1, 2, 4, another 1, 2, 3"
    (let [r (check (history (change :replace (call :add 4 :ok) (call :replace 3 4 :info))
                            (final {"n1" (view 1 [1 2 4] [])
                                    "n2" (view 2 [1 2 3] [4])})))]
      (is (false? (:valid? r)))
      (is (= #{"n1" "n2"} (set (keys (:disagree r)))) (pr-str r))
      (testing "each view alone is reachable: the replace's outcome is unknown"
        (is (empty? (:unreachable r)) (pr-str r))))))

(deftest a-node-whose-own-members-differ-from-its-answer-disagrees
  (testing "GET /admin/cluster/members is the leader's answer; status is the node's own"
    (let [r (check (history replace-3-by-4
                            (final {"n1" (view 1 [1 2 4] [])
                                    "n2" (assoc (view 2 [1 2 4] []) :members #{1 2 3 4})})))]
      (is (false? (:valid? r)))
      (is (= #{"n2"} (set (keys (:disagree r)))) (pr-str r)))))

(deftest an-unknown-outcome-may-go-either-way
  (doseq [[label views] {"it happened"      {"n1" (view 1 [1 2 4] [])
                                             "n2" (view 2 [1 2 4] [])}
                         "it did not happen" {"n1" (view 1 [1 2 3] [4])
                                              "n2" (view 2 [1 2 3] [4])}}]
    (testing label
      (let [r (check (history (change :replace (call :add 4 :ok) (call :replace 3 4 :info))
                              (final views)))]
        (is (true? (:valid? r)) (pr-str r))))))

(deftest a-failed-change-that-took-effect-is-invalid
  (testing "planted violation: a refused promote, and the learner votes"
    (let [r (check (history (change :add-learner (call :add 4 :ok))
                            (change :promote (call :promote 4 :fail))
                            (final {"n1" (view 1 [1 2 3 4] [])
                                    "n2" (view 2 [1 2 3 4] [])})))]
      (is (false? (:valid? r)))
      (is (= [{:voters #{1 2 3 4} :learners #{}}] (:unreachable r)) (pr-str r)))))

(deftest an-acknowledged-change-that-is-missing-is-invalid
  (testing "planted violation: an acknowledged remove of learner 4, and 4 is still there"
    (let [r (check (history (change :add-learner (call :add 4 :ok))
                            (change :remove (call :remove 4 :ok))
                            (final {"n1" (view 1 [1 2 3] [4])
                                    "n2" (view 2 [1 2 3] [4])})))]
      (is (false? (:valid? r)))
      (is (= [{:voters #{1 2 3} :learners #{4}}] (:unreachable r)) (pr-str r)))))

(deftest repeated-calls-are-idempotent
  (testing "a retried add and promote of a voter change nothing; a retried remove neither"
    (let [r (check (history (change :add-learner (call :add 4 :info) (call :add 4 :ok))
                            (change :promote (call :promote 4 :ok) (call :promote 4 :ok))
                            (change :remove (call :remove 2 :info) (call :remove 2 :ok)
                                    (call :remove 2 :ok))
                            (final {"n1" (view 1 [1 3 4] [] :retired [2])
                                    "n3" (view 3 [1 3 4] [] :retired [2])
                                    "n4" (view 4 [1 3 4] [] :retired [2])})))]
      (is (true? (:valid? r)) (pr-str r)))))

(deftest fewer-than-three-voters-is-invalid
  (testing "planted violation: two voters after the heal"
    (let [r (check (history (change :remove (call :remove 3 :info))
                            (final {"n1" (view 1 [1 2] [])
                                    "n2" (view 2 [1 2] [])})))]
      (is (false? (:valid? r)))
      (is (= 2 (:voter-count r)) (pr-str r)))))

(deftest a-joint-membership-after-the-heal-is-invalid
  (testing "planted violation: the change was never finished"
    (let [r (check (history (change :replace (call :add 4 :ok) (call :replace 3 4 :info))
                            (final {"n1" (view 1 [1 2 3 4] [] :joint true)
                                    "n2" (view 2 [1 2 3 4] [] :joint true)})))]
      (is (false? (:valid? r)))
      (is (true? (:joint r)) (pr-str r)))))

(deftest a-member-that-did-not-answer-is-invalid
  (let [r (check (history replace-3-by-4
                          (final {"n1" (view 1 [1 2 4] [])}
                                 :unread {"n2" {:status 503}})))]
    (is (false? (:valid? r)))
    (is (= ["n2"] (:unread r)) (pr-str r))))

(deftest a-history-without-a-final-membership-read-is-invalid
  (let [r (check (history replace-3-by-4))]
    (is (false? (:valid? r)))
    (is (some? (:error r)))))
