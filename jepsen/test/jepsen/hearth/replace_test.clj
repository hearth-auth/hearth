(ns jepsen.hearth.replace-test
  "The node-replacement workload's schedule (section 6). Its checkers are
  the set and membership checkers, proven in set-test and
  membership-checker-test."
  (:require [clojure.test :refer [deftest is]]
            [jepsen.generator :as gen]
            [jepsen.hearth.replace :as replace]))

(def nodes ["n1" "n2" "n3" "n4" "n5"])

(deftest the-workload-only-replaces-voters
  (let [w (replace/workload {:nodes nodes :initial-voters 3 :time-limit 60} nil)]
    (dotimes [_ 20]
      (is (= {:type :info :f :replace}
             (-> (gen/op (:nemesis-generator w) {:nodes nodes}
                         (gen/context {:concurrency 1 :nodes nodes}))
                 first
                 (select-keys [:type :f])))))
    (is (= {:type :info :f :resolve-membership} (:heal-generator w)))
    (is (= {:type :info :f :final-membership} (:final-nemesis-generator w)))))

(deftest the-replacement-has-no-register-workload
  (let [w (replace/workload {:nodes nodes :initial-voters 3 :time-limit 60} nil)]
    (is (nil? (:register-client (:client w))))))
