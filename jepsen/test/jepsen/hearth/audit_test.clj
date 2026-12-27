(ns jepsen.hearth.audit-test
  "The audit-chain checker (W7) on hand-written histories, with planted
  violations (spec: \"The checkers are proven before they are trusted\")."
  (:require [clojure.test :refer [deftest is testing]]
            [jepsen.checker :as checker]
            [jepsen.history :as h]
            [jepsen.hearth.audit :as audit]))

(def test-map {:nodes ["n1" "n2" "n3"]})

(defn- change [process type]
  [{:process process :type :invoke :f :change :value process}
   {:process process :type type :f :change :value process}])

(defn- verify
  "A :verify on `node` that returns the server's {ok, event_count}."
  [process node ok count]
  [{:process process :type :invoke :f :verify :value nil :node node}
   {:process process :type :ok :f :verify :node node
    :value {:ok ok :event-count count}}])

(defn- check [& ops]
  (checker/check (audit/checker) test-map
                 (h/history (vec (apply concat ops))) {}))

(deftest every-node-verifies-the-chain
  (let [r (check (change 0 :ok) (change 1 :ok)
                 (verify 0 "n1" true 12) (verify 1 "n2" true 12) (verify 2 "n3" true 12))]
    (is (true? (:valid? r)) (pr-str r))))

(deftest a-broken-chain-is-invalid
  (testing "planted violation: n2's chain does not verify"
    (let [r (check (change 0 :ok) (change 1 :ok)
                   (verify 0 "n1" true 12) (verify 1 "n2" false 12) (verify 2 "n3" true 12))]
      (is (false? (:valid? r)))
      (is (= ["n2"] (:broken r)) (pr-str r)))))

(deftest a-node-left-unverified-is-invalid
  (let [r (check (change 0 :ok) (verify 0 "n1" true 12) (verify 1 "n2" true 12))]
    (is (false? (:valid? r)))
    (is (= ["n3"] (:unverified r)) (pr-str r))))

(deftest a-run-with-no-acknowledged-change-proves-nothing
  (let [r (check (change 0 :fail)
                 (verify 0 "n1" true 1) (verify 1 "n2" true 1) (verify 2 "n3" true 1))]
    (is (false? (:valid? r)))
    (is (re-find #"no admin change" (:error r)) (pr-str r))))

(def users {"id-1" "owed-1@jepsen.test", "id-2" "owed-2@jepsen.test", "id-9" "admin@jepsen.test"})

(defn- event [resource] {"resource_id" resource "metadata" nil})

(deftest a-tally-names-what-does-not-match
  (is (= {:present [1 2] :no-event [] :several [] :strangers [] :late 1}
         (audit/tally users [(event "id-1")
                             (assoc (event "id-2") "metadata" {"changed_at_micros" 5})])))
  (is (= {:present [1 2] :no-event [2] :several [1] :strangers ["gone"] :late 0}
         (audit/tally users [(event "id-1") (event "id-1") (event "gone")]))))

(deftest an-event-that-is-in-the-chain-twice-is-counted-twice
  (let [first-write  (assoc (event "id-1") "id" "e" "integrity_hash" "aa")
        second-write (assoc first-write "integrity_hash" "bb")
        events       (-> {}
                         (audit/add-page [first-write])
                         (audit/add-page [first-write second-write]))]
    (is (= [1] (:several (audit/tally users (vals events)))))))

(def clean {:present [0 1 2] :no-event [] :several [] :strangers [] :late 0})

(defn- final-read [process node value]
  [{:process process :type :invoke :f :read :value nil}
   {:process process :type :ok :f :read :node node :value value}])

(defn- check-events
  "Two changes, 1 without an answer and 2 with the unknown outcome, then a
  final read of `n1-value` on n1 and a clean one on the others."
  [n1-value & more]
  (checker/check (audit/events-checker) test-map
                 (h/history
                   (vec (apply concat
                               (change 0 :ok)
                               [{:process 1 :type :invoke :f :change :value 1}
                                {:process 1 :type :info :f :change :value 1
                                 :error {:client :connect}}
                                {:process 2 :type :invoke :f :change :value 2}
                                {:process 2 :type :info :f :change :value 2
                                 :error {:status 503}}]
                               (final-read 0 "n1" n1-value)
                               (final-read 3 "n2" clean)
                               (or more [(final-read 4 "n3" clean)]))))
                 {}))

(deftest one-event-for-each-user-is-valid
  (is (true? (:valid? (check-events clean)))))

(deftest an-event-may-be-missing-only-when-the-change-was-not-acknowledged
  (let [r (check-events (assoc clean :no-event [1 2]))]
    (is (true? (:valid? r)) (pr-str r))
    (is (= {"n1" [1 2]} (:unknown-without r))))
  (let [r (check-events (assoc clean :no-event [0]))]
    (is (false? (:valid? r)))
    (is (= {"n1" [0]} (:missing r)) (pr-str r))))

(deftest an-acknowledged-user-that-a-node-does-not-have-is-invalid
  (let [r (check-events (assoc clean :present [1 2]))]
    (is (false? (:valid? r)))
    (is (= {"n1" [0]} (:lost r)) (pr-str r))))

(deftest a-user-of-a-refused-change-is-invalid
  (let [refused [{:process 4 :type :invoke :f :change :value 7}
                 {:process 4 :type :fail :f :change :value 7 :error {:status 503}}]
        r       (check-events (assoc clean :present [0 1 2 7] :no-event [7])
                              (into refused (final-read 4 "n3" clean)))]
    (is (false? (:valid? r)))
    (is (= {"n1" [7]} (:made-though-refused r)) (pr-str r))
    (is (= {} (:unknown-without r)))))

(deftest a-second-event-or-an-event-of-no-user-is-invalid
  (is (= {"n1" [1]} (:several (check-events (assoc clean :several [1])))))
  (is (false? (:valid? (check-events (assoc clean :several [1])))))
  (is (false? (:valid? (check-events (assoc clean :strangers ["gone"]))))))

(deftest a-node-without-a-final-read-of-its-events-is-invalid
  (let [r (check-events clean [])]
    (is (false? (:valid? r)))
    (is (= ["n3"] (:unread r)) (pr-str r))))
