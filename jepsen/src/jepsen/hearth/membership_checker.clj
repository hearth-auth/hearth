(ns jepsen.hearth.membership-checker
  "The membership checker (spec: \"The membership checker\"; design.md,
  Tests, layer 5). It reads two things from the history:

    - every membership call the membership nemesis made: each nemesis op
      whose completion value holds :calls, a vector of
      {:call :add|:promote|:remove|:replace, :node-id n, :new-node-id m
       (replace only), :type :ok|:info|:fail};
    - the :final-membership op after the heal: {:views {node view}
      :unread {node reason}}, one view per live member. A view is the
      node's own applied members (:members, from GET /admin/cluster/status)
      and the membership it is answered by GET /admin/cluster/members
      (:voters, :learners, :joint, :retired, :leader).

  It is valid when every live member answered and all report the same
  voters and learners; that membership is not joint, is reachable from
  the initial one through the calls (an :ok call took effect, a :fail call
  did not, an :info call may have), has at least `min-voters` voters, and
  no voter is an ID whose remove or replace was acknowledged.

  The model holds voters and learners only. The leader writes a removed ID
  to the retired set before it proposes the membership change (design
  decision 6), so a removal interrupted between the two leaves an ID
  retired and still a member: \"retired\" here means retired by an
  acknowledged call. The views' own :retired lists are kept in the result."
  (:require [clojure.set :as set]
            [jepsen.checker :as checker]))

(def min-voters
  "Design decision 7: the cluster never shrinks below 3 voters."
  3)

(defn step
  "The membership after `call` took effect on `m`, or nil when it cannot
  have succeeded from `m`. Each call is idempotent on its target state, as
  the server answers a repeat (design decision 1): adding a member, promoting
  a voter, removing a non-member, and replacing a gone voter by a voter
  change nothing."
  [{:keys [voters learners] :as m} {:keys [call node-id new-node-id]}]
  (let [member? (or (contains? voters node-id) (contains? learners node-id))]
    (case call
      :add     (if member? m (update m :learners conj node-id))
      :promote (cond (contains? voters node-id) m
                     (contains? learners node-id) {:voters   (conj voters node-id)
                                                   :learners (disj learners node-id)}
                     :else nil)
      :remove  {:voters (disj voters node-id) :learners (disj learners node-id)}
      :replace (cond (and (contains? voters node-id) (contains? learners new-node-id))
                     {:voters   (-> voters (disj node-id) (conj new-node-id))
                      :learners (disj learners new-node-id)}

                     (and (not member?) (contains? voters new-node-id))
                     m

                     :else nil))))

(defn reachable
  "Every membership the calls, in order, can lead to from `initial`. An :ok
  call took effect, a :fail call did not, an :info call may have."
  [initial calls]
  (reduce (fn [states c]
            (let [stepped (into #{} (keep #(step % c)) states)]
              (case (:type c)
                :ok   stepped
                :fail states
                :info (into states stepped))))
          #{initial}
          calls))

(defn calls
  "Every membership call in the history, in order."
  [history]
  (->> history
       (filter #(and (= :nemesis (:process %)) (map? (:value %))))
       (mapcat #(get-in % [:value :calls]))
       vec))

(defn acknowledged-retirements
  "The IDs whose remove or replace was acknowledged."
  [calls]
  (into #{}
        (keep #(when (and (= :ok (:type %)) (#{:remove :replace} (:call %)))
                 (:node-id %)))
        calls))

(defn final-membership
  "The value of the last completed :final-membership op, or nil."
  [history]
  (->> history
       (filter #(and (= :final-membership (:f %)) (map? (:value %))
                     (contains? (:value %) :views)))
       last
       :value))

(defn- membership-of
  "The voters and learners a view reports."
  [view]
  {:voters (set (:voters view)) :learners (set (:learners view))})

(defn- disagreement
  "node -> view of the nodes that disagree: every node when the views
  report more than one membership, plus each node whose own members differ
  from the membership it was answered."
  [views]
  (let [split?  (< 1 (count (set (map membership-of (vals views)))))
        own-ok? (fn [v] (= (set (:members v))
                           (set/union (set (:voters v)) (set (:learners v)))))]
    (into (sorted-map)
          (filter (fn [[_ v]] (or split? (not (own-ok? v)))))
          views)))

(defn check-final
  "Checks the final membership `final` against the calls."
  [initial calls final]
  (let [views      (:views final)
        unread     (vec (sort (keys (:unread final))))
        answers    (vec (distinct (map membership-of (vals views))))
        states     (reachable initial calls)
        retired    (acknowledged-retirements calls)
        disagree   (disagreement views)
        unreach    (vec (remove states answers))
        ret-voters (into #{} (mapcat #(set/intersection retired (:voters %))) answers)
        voter-cnt  (when (seq answers) (apply min (map (comp count :voters) answers)))
        joint      (boolean (some :joint (vals views)))
        reported   (into (sorted-map)
                         (keep (fn [[node v]]
                                 (let [both (set/intersection (set (:retired v))
                                                              (set (:members v)))]
                                   (when (seq both) [node both]))))
                         views)]
    {:valid?          (and (seq views) (empty? unread) (empty? disagree) (empty? unreach)
                           (empty? ret-voters) (not joint) (<= min-voters voter-cnt))
     :membership      (when (= 1 (count answers)) (first answers))
     :calls           (count calls)
     :unknown-calls   (count (filter #(= :info (:type %)) calls))
     :reachable-count (count states)
     :unread          unread
     :disagree        disagree
     :unreachable     unreach
     :retired-voters  ret-voters
     :voter-count     voter-cnt
     :joint           joint
     ; Retired by the server's own list and still a member: an interrupted
     ; removal (design decision 6). Shown, not judged.
     :reported-retired-members reported}))

(defn checker
  "The membership checker. `initial` is the membership the test starts
  with, {:voters #{..} :learners #{..}}."
  [{:keys [initial]}]
  (reify checker/Checker
    (check [_ _test history _opts]
      (let [final (final-membership history)]
        (if (nil? final)
          {:valid? false
           :error  "no :final-membership op completed; the membership after the heal is unknown"}
          (let [r (check-final initial (calls history) final)]
            (cond-> r
              (empty? (:views final))
              (assoc :error "no live member reported its membership"))))))))
