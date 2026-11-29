(ns jepsen.hearth.staleness
  "The bounded-staleness workload (R2; design decision 7): one
  writer thread writes increasing values to one user's display_name; every
  other client thread reads it on its own node, during partitions that cut
  off one side or the leader.

  Checker: a read invoked more than `read-lag-ms` after a write was
  acknowledged shows that write or a later one. A node that cannot keep up
  must answer unavailable, never serve the older value (G1, closed)."
  (:require [jepsen [checker :as checker]
                    [client :as client]
                    [generator :as gen]]
            [jepsen.history :as h]
            [jepsen.hearth [admin :as admin]
                           [http :as http]
                           [register :as register]]))

(def read-lag-ms
  "cluster.read_lag_threshold_ms: gen-configs.sh leaves it at the server's
  default, 1250."
  1250)

(def ^:private ns-per-ms 1000000)

(def write-timeout-ms
  "How long a write waits on one node before it tries the next."
  3000)

(defn- floors
  "time -> [value completed-at] of the highest value acknowledged by then,
  from the :ok writes, as a sorted map."
  [history]
  (->> history
       (filter #(and (= :write (:f %)) (= :ok (:type %))))
       (sort-by :time)
       (reduce (fn [[m best] op]
                 (let [best (if (or (nil? best) (< (first best) (:value op)))
                              [(:value op) (:time op)]
                              best)]
                   [(assoc m (:time op) best) best]))
               [(sorted-map) nil])
       first))

(defn- min-or-nil [xs] (when (seq xs) (reduce min xs)))

(defn- step-backs
  "The reads of `values`, acknowledged writes' values, that a node served
  after it had served a higher value. A node applies the log in order, and
  a higher value was written after the acknowledged landing of a lower one,
  so such a read shows another landing: an attempt of unknown outcome that
  reached the leader late."
  [values reads]
  (let [on (group-by :node reads)]
    (filter (fn [{:keys [node value start]}]
              (and (values value)
                   (some #(and (< (:end %) start)
                               (some? (:value %))
                               (< value (:value %)))
                         (get on node))))
            reads)))

(defn- overwritten-by
  "value -> the lowest acknowledged value proven to have landed after it,
  for each value that may land late, or nil when none is proven: an :info
  write's, and an acknowledged write's with an earlier attempt of unknown
  outcome (its :unknown-attempts). The outcome of
  an :info write is unknown: it may land at any time after its invocation,
  also after a later acknowledged write (a write that timed out on a cut-off
  leader is forwarded to the new leader once the partition heals), so a read
  of its value below the floor is not stale by itself. It is once a later
  acknowledged write `u` is known to have landed after it, because the
  register then held `u` or a later value:

  - a read showed the value before `u` was invoked, or
  - a node showed the value, and a read on that node invoked after that one
    ended showed `u` (a node applies the log in order).

  An acknowledged value `u` landed before any higher one, so a floor at or
  above `u` has overwritten the :info value too.

  An acknowledged write's earlier attempt may land late too: a later attempt
  succeeded on another node, later writes followed, and then the first
  attempt reached the leader and set the register back. Every acknowledged
  `u` above the value was written after its acknowledged landing, so only
  the late landing needs a proof, and a read shows it only when its node had
  served a higher value before (`step-backs`).

  A write with more than one attempt of unknown outcome (its
  :unknown-attempts) may land once per attempt, so a landing seen before
  `u` does not rule out another after it: such a value maps to nil."
  [history reads]
  (let [writes  (filter #(= :write (:f %)) history)
        oks     (for [op    writes
                      :when (= :ok (:type op))]
                  {:value (:value op) :start (:time (h/invocation history op))})
        ok?     (into #{} (map :value) oks)
        infos   (filter #(= :info (:type %)) writes)
        again   (filter #(and (= :ok (:type %)) (pos? (:unknown-attempts % 0))) writes)
        ; value -> how many of its landings are unknown
        unknown (into {} (concat (for [op infos] [(:value op) (:unknown-attempts op 1)])
                                 (for [op again] [(:value op) (:unknown-attempts op)])))
        info-v  (into #{} (map :value) infos)
        seen-v  (->> (concat (filter (comp info-v :value) reads)
                             (step-backs (into #{} (map :value) again) reads))
                     (group-by :value))
        on      (group-by :node reads)]
    (into {}
          (for [[v k] unknown]
            [v (when (= 1 k)
                 (let [seen       (get seen-v v)
                       first-seen (min-or-nil (map :end seen))
                       by-time    (when first-seen
                                    (min-or-nil (for [w     oks
                                                      :when (and (< first-seen (:start w))
                                                                 (< v (:value w)))]
                                                  (:value w))))
                       ; Per node, the first read of v that ended there.
                       first-on   (reduce (fn [m {:keys [node end]}]
                                            (update m node #(if % (min % end) end)))
                                          {} seen)
                       by-node    (min-or-nil
                                    (for [[node end] first-on
                                          r          (get on node)
                                          :when      (and (< end (:start r))
                                                          (ok? (:value r))
                                                          (< v (:value r)))]
                                      (:value r)))]
                   (min-or-nil (remove nil? [by-time by-node]))))]))))

(defn checker
  "Valid when no :ok read invoked more than the test map's :read-lag-ms
  (default `read-lag-ms`) after a write was acknowledged returned a lower
  value, and at least one read had such a write to check against (a run
  with none proves nothing). A lower value that may have landed late (an
  :info write's, or an acknowledged write's with an attempt of unknown
  outcome) is excused until a write at or below the floor is proven to have
  overwritten it (see `overwritten-by`). Each read carries the :node it ran
  on."
  []
  (reify checker/Checker
    (check [_ test history _opts]
      (let [lag     (* ns-per-ms (:read-lag-ms test read-lag-ms))
            floor   (floors history)
            reads   (vec (for [op    history
                               :when (and (= :read (:f op)) (= :ok (:type op)))]
                           {:node  (:node op)
                            :value (:value op)
                            :start (:time (h/invocation history op))
                            :end   (:time op)}))
            late    (overwritten-by history reads)
            checked (for [{:keys [node value start]} reads
                          :let  [[_ [v at]] (first (rsubseq floor <= (- start lag)))]
                          :when v]
                      {:node              node
                       :read              value
                       :expected-at-least v
                       :after-ms          (quot (- start at) ns-per-ms)})
            excused (fn [{:keys [read expected-at-least]}]
                      (and (contains? late read)
                           (let [u (get late read)]
                             (or (nil? u) (< expected-at-least u)))))
            stale   (vec (filter #(and (< (or (:read %) -1) (:expected-at-least %))
                                       (not (excused %)))
                                 checked))]
        (cond
          (empty? checked)
          {:valid?      false
           :read-lag-ms (quot lag ns-per-ms)
           :error       "no read followed an acknowledged write by the threshold; the run proves nothing"}

          (seq stale)
          {:valid?      false
           :read-lag-ms (quot lag ns-per-ms)
           :checked     (count checked)
           :stale       stale
           :error       "a read missed a write acknowledged more than the threshold before it"}

          :else
          {:valid? true :read-lag-ms (quot lag ns-per-ms) :checked (count checked)})))))

(defn write-outcome
  "The completion of a write from its attempts' HTTP results, in order. A
  write any attempt of which has an unknown outcome is :info unless a later
  attempt succeeded: the earlier attempt may still land, after the refusals
  that followed it. The completion carries :unknown-attempts, how many
  attempts may still land, also when a later attempt succeeded: the earlier
  one may then land after later writes."
  [results]
  (let [completion (http/outcome :write (peek (vec results)))
        unknown    (count (filter #(= :info (:type (http/outcome :write %))) results))]
    (cond-> completion
      (pos? unknown)                                     (assoc :unknown-attempts unknown)
      (and (pos? unknown) (not= :ok (:type completion))) (assoc :type :info))))

(defrecord Client [db state node]
  client/Client
  (open! [this _test node] (assoc this :node node))

  (setup! [_ test]
    (admin/session! db test)
    (locking state
      (when-not (:user @state)
        (let [r (admin/request! db (first (:nodes test)) "/admin/users"
                                {:method :post
                                 :json   {"email" "r2@jepsen.test" "display_name" "init"}})]
          (swap! state assoc :user
                 (or (get-in r [:body "id"])
                     (throw (ex-info "creating the R2 user failed"
                                     {:status (:status r) :body (:body r)}))))))))

  (invoke! [_ test op]
    (let [path (str "/admin/users/" (:user @state))]
      (case (:f op)
        ; Tries each node in turn, from this client's own: the writes must
        ; reach the side of the partition that can commit them.
        :write (loop [[at & more] (cons node (remove #{node} (:nodes test)))
                      results     []]
                 (let [r       (admin/request! db at path
                                               {:method  :patch
                                                :timeout write-timeout-ms
                                                :json    {"display_name"
                                                          (register/render-value (:value op))}})
                       results (conj results r)]
                   (if (and (not= 200 (:status r)) (seq more))
                     (recur more results)
                     (assoc (merge op (write-outcome results)) :written-on at))))
        :read  (let [r (admin/request! db node path {})]
                 (if (= 200 (:status r))
                   (assoc op :type :ok :node node
                          :value (register/parse-value (get-in r [:body "display_name"])))
                   (assoc (http/complete op :read r) :node node))))))

  (teardown! [_ _test])
  (close! [_ _test]))

(defn workload
  "One writer thread writes 1, 2, 3, ... and reads on its own node between
  writes; the other client threads read on their own nodes."
  [_opts db]
  {:client    (->Client db (atom {}) nil)
   :generator (gen/reserve
                1 (->> (range 1 Long/MAX_VALUE)
                       (mapcat (fn [n] [{:f :write :value n} {:f :read}]))
                       (gen/stagger 1/10))
                (gen/stagger 1/20 (gen/repeat {:f :read})))
   :checker   (checker)})
