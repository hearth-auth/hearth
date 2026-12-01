(ns jepsen.hearth.membership
  "The membership workload and nemesis (cluster-membership-changes task 4.2;
  spec: \"The harness injects real faults\", \"The membership checker\").

  The cluster starts with 3 voters; the other 2 nodes are spares, held down.
  The nemesis changes the membership through the admin API, between the
  partition and kill -9 faults:

    :add-learner  start a free node (one that hosts no member) with a Raft ID
                  never used and cluster.join_existing, then add it
    :promote      promote a learner
    :remove       remove a learner, or a voter other than the leader while
                  there are more than 3; a removed node is held down
    :replace      kill a voter other than the leader and hold it down, start
                  a free node with a new ID, add it, and replace the voter
                  with it (spec: \"A voter is replaced\")

  Each change reads GET /admin/cluster/members first and picks its target
  from that answer. It sends each call to a running member at random, so a
  follower forwards some of them. It repeats a call until :ok, a refusal
  that will not lift, or `call-deadline-ms`: every call is idempotent on its
  target state. With probability `leader-kill-probability` the first call is
  followed, a few ms after it is sent, by kill -9 of the leader; the leader
  restarts when the call returns. The op's :value holds every call and its
  outcome (:calls), the input of the membership checker.

  After the heal, :resolve-membership reads the membership until it is not
  joint, starts the nodes that host a member and holds the others down. The
  nodes converge, :final-membership records what each member reports, and
  the clients read on every member.

  Workload: the set and register workloads, their clients routed away from
  held-down nodes. Checkers: theirs, over the members after the heal, plus
  the membership checker."
  (:require [clojure.set :as set]
            [clojure.tools.logging :refer [info warn]]
            [jepsen [checker :as checker]
                    [client :as client]
                    [control :as c]
                    [db :as db]
                    [generator :as gen]
                    [history :as h]
                    [independent :as independent]
                    [nemesis :as n]]
            [jepsen.hearth [db :as hdb]
                           [deferred :as deferred]
                           [members :as members]
                           [membership-checker :as mc]
                           [register :as register]
                           [set :as hset]]))

(def ops
  "The membership changes."
  [:add-learner :promote :remove :replace])

(def change-interval
  "Mean seconds between two membership changes."
  20)

(def call-deadline-ms
  "How long a change repeats one call."
  45000)

(def retry-interval-ms 1000)

(def read-deadline-ms
  "How long a change tries to read the membership before it gives up."
  20000)

(def resolve-deadline-ms
  "How long :resolve-membership waits for a membership that is not joint."
  120000)

(def final-read-deadline-ms
  "How long a final read or a final membership read retries one node."
  120000)

(def leader-kill-probability 1/3)

(def leader-kill-delays-ms
  "How long after sending a call the leader is killed. A change commits two
  or three Raft entries in a few ms here, so most delays are short."
  [0 2 5 10 20 50 100])

(defn- now-ns [] (System/nanoTime))

(defn- deadline [ms] (+ (now-ns) (* 1000000 (long ms))))

(defn- before? [deadline-ns] (< (now-ns) deadline-ns))

(defn- rand-nth-or-nil [xs] (when (seq xs) (rand-nth (vec xs))))

(defn- by-number [nodes] (vec (sort-by hdb/node-number nodes)))

;; Picking a change: pure functions of the containers' IDs (node -> the ID it
;; hosts) and a membership read (members/parse-membership).

(defn member-ids
  "The voters and learners of membership `m`."
  [{:keys [voters learners]}]
  (set/union (set voters) (set learners)))

(defn free-nodes
  "The nodes whose ID is not a member: spares, and nodes whose ID was
  removed. Each can start a new member."
  [ids m]
  (let [members (member-ids m)]
    (by-number (keep (fn [[node id]] (when-not (contains? members id) node)) ids))))

(defn node-of
  "The node that hosts ID `id` now, or nil."
  [ids id]
  (some (fn [[node i]] (when (= i id) node)) ids))

(defn replaceable
  "The voters a replace may take: any but the leader (the server refuses
  the leader, design decision 7)."
  [{:keys [voters leader]}]
  (vec (sort (disj (set voters) leader))))

(defn removable
  "The members a remove may take: any learner, and a voter other than the
  leader while more than `mc/min-voters` vote."
  [{:keys [voters learners] :as m}]
  (vec (sort (concat learners
                     (when (< mc/min-voters (count voters)) (replaceable m))))))

(defn feasible
  "The changes that can run on membership `m`, in `ops` order."
  [ids m]
  (let [free? (seq (free-nodes ids m))]
    (cond-> []
      free?                               (conj :add-learner)
      (seq (:learners m))                 (conj :promote)
      (seq (removable m))                 (conj :remove)
      (and free? (seq (replaceable m)))   (conj :replace))))

(defn pick-op
  "A change among `allowed` that can run on `m`, at random; any of
  `allowed` when none can (or `m` is unknown). The nemesis checks again."
  [ids m allowed]
  (let [can (when m (filter (set (feasible ids m)) allowed))]
    (rand-nth (vec (or (seq can) allowed)))))

(defn resolve-plan
  "What the harness does after the heal, given the containers' IDs, the
  held-down nodes and the membership: :start the held-down nodes that host
  a member, :hold the running nodes that do not. :nodes are the nodes that
  host a member, which answer the final reads; :orphans are member IDs that
  no node hosts any more."
  [ids stopped m]
  (let [members (member-ids m)
        hosts?  (fn [[_ id]] (contains? members id))
        hosting (by-number (map key (filter hosts? ids)))]
    {:nodes   hosting
     :start   (filterv (set stopped) hosting)
     :hold    (by-number (remove (set stopped) (map key (remove hosts? ids))))
     :orphans (vec (sort (remove (set (vals ids)) members)))}))

(defn final-nodes
  "The nodes that must answer the final reads: those :resolve-membership
  found hosting a member, or every node when it found none."
  [test history]
  (or (->> history
           (filter #(and (= :resolve-membership (:f %)) (map? (:value %))
                         (contains? (:value %) :nodes)))
           last :value :nodes)
      (:nodes test)))

(defn register-op?
  "A client op of the register workload: its values are key-value tuples."
  [op]
  (and (not= :nemesis (:process op)) (independent/tuple? (:value op))))

(defn set-op?
  "A client op of the set workload."
  [op]
  (and (not= :nemesis (:process op)) (not (independent/tuple? (:value op)))))

(defn initial-membership
  "The membership the test starts with: the initial voters' IDs."
  [opts]
  {:voters   (into (sorted-set) (map hdb/node-number) (hdb/initial-voters opts))
   :learners #{}})

;; The nemesis.

(defn- ids [db] (:ids @(:state db)))

(defn- running-members
  "The running nodes that host a member of `m`; every running node when
  none does or `m` is unknown."
  [db test m]
  (let [running (hdb/running-nodes db test)
        hosting (when m (filterv #(contains? (member-ids m) (hdb/node-id db %)) running))]
    (if (seq hosting) hosting running)))

(defn- read-membership!
  "GET /admin/cluster/members on the running members, the last known
  leader first, until one answers or `deadline-ns`. Returns the membership,
  also kept in `state`, or nil."
  [db test state deadline-ns]
  (loop []
    (let [last-m (:membership @state)
          leader (some->> (:leader last-m) (node-of (ids db)))
          nodes  (distinct (remove nil? (cons (when (some #{leader} (hdb/running-nodes db test))
                                                leader)
                                              (shuffle (running-members db test last-m)))))
          m      (some #(:membership (members/list! db %)) nodes)]
      (cond
        m                    (do (swap! state assoc :membership m) m)
        (before? deadline-ns) (do (Thread/sleep (long retry-interval-ms)) (recur))
        :else                nil))))

(defn- with-leader-kill!
  "Runs `call` (a membership call) in a future, kills `leader` with SIGKILL
  a moment later, and restarts it when the call returns, unless the harness
  holds it down. Returns the call's record, marked with the kill."
  [db test leader call]
  (let [delay-ms (rand-nth leader-kill-delays-ms)
        answer   (future (call))]
    (Thread/sleep (long delay-ms))
    (info "kill -9 of leader" leader delay-ms "ms after a membership call")
    (c/on-nodes test [leader] (fn [_ _] (hdb/kill!*)))
    (let [r @answer]
      (c/on-nodes test [leader] (fn [t node] (db/start! db t node)))
      (assoc r :killed-leader leader :kill-after-ms delay-ms))))

(defn- drive!
  "Sends `(send! node)` to a running member until it answers :ok, a refusal
  that will not lift, or `call-deadline-ms` passes. A call is idempotent on
  its target state, so an :info call is sent again: the repeat finds out
  whether it took effect. With `kill-leader` (a node), the first call is
  hit by `with-leader-kill!`. Every call is appended to `calls`. Returns
  the calls of this drive."
  [db test state calls send! kill-leader]
  (let [until (deadline call-deadline-ms)]
    (loop [kill kill-leader, mine []]
      (let [node  (rand-nth (running-members db test (:membership @state)))
            r     (if kill
                    (with-leader-kill! db test kill #(send! node))
                    (send! node))
            mine' (conj mine r)]
        (swap! calls conj r)
        (info "membership call" (pr-str (dissoc r :address)))
        (if (and (not= :ok (:type r))
                 (or (= :info (:type r)) (members/retry? r))
                 (before? until))
          (do (Thread/sleep (long retry-interval-ms))
              (recur nil mine'))
          mine')))))

(defn- ok? [drive] (= :ok (:type (peek drive))))

(defn- all-failed?
  "True when no call of `drive` can have changed anything."
  [drive]
  (every? #(= :fail (:type %)) drive))

(defn- leader-to-kill
  "The node of `m`'s leader, at random with `leader-kill-probability`, when
  it runs."
  [db test m]
  (when (< (rand) leader-kill-probability)
    (let [node (some->> (:leader m) (node-of (ids db)))]
      (when (some #{node} (hdb/running-nodes db test)) node))))

(defn- add-learner!
  [db test state calls m]
  (if-let [node (rand-nth-or-nil (free-nodes (ids db) m))]
    (let [id    (hdb/start-joiner! db test node)
          drive (drive! db test state calls
                        #(members/add! db % id (hdb/peer-address node))
                        (leader-to-kill db test m))]
      ; Never a member: stop the joiner, which waits to be added for ever.
      (when (all-failed? drive) (hdb/hold-down! db test node))
      {:node node :id id})
    {:skipped "no free node"}))

(defn- promote!
  [db test state calls m]
  (if-let [id (rand-nth-or-nil (:learners m))]
    (do (drive! db test state calls #(members/promote! db % id) (leader-to-kill db test m))
        {:id id})
    {:skipped "no learner"}))

(defn- remove!
  [db test state calls m]
  (if-let [id (rand-nth-or-nil (removable m))]
    (let [node  (node-of (ids db) id)
          drive (drive! db test state calls #(members/remove! db % id)
                        (leader-to-kill db test m))]
      ; A removed node goes inert (design decision 6); hold it down so its
      ; node can host a new member.
      (when (and node (ok? drive)) (hdb/hold-down! db test node))
      {:id id :node node})
    {:skipped "nothing to remove"}))

(defn- replace!
  [db test state calls m]
  (let [dead  (rand-nth-or-nil (replaceable m))
        spare (rand-nth-or-nil (free-nodes (ids db) m))
        down  (some->> dead (node-of (ids db)))]
    (if-not (and dead spare down)
      {:skipped "no voter to replace, or no free node"}
      (do
        (hdb/hold-down! db test down)
        (let [new  (hdb/start-joiner! db test spare)
              add  (drive! db test state calls
                           #(members/add! db % new (hdb/peer-address spare)) nil)
              swap (when (ok? add)
                     (drive! db test state calls #(members/replace! db % dead new)
                             (leader-to-kill db test m)))]
          (cond
            (ok? swap) nil
            ; The voter is still a voter: bring it back. Resolve settles an
            ; unknown outcome after the heal.
            (or (nil? swap) (all-failed? swap)) (hdb/release! db test down))
          (when (all-failed? add) (hdb/hold-down! db test spare))
          {:dead dead :dead-node down :new new :node spare})))))

(def ^:private changes
  {:add-learner add-learner! :promote promote! :remove remove! :replace replace!})

(defn- change!
  "Runs one change on a fresh membership read."
  [db test state f]
  (let [calls (atom [])]
    (try
      (if-let [m (read-membership! db test state (deadline read-deadline-ms))]
        (assoc ((changes f) db test state calls m) :before m :calls @calls)
        {:skipped "no member answered GET /admin/cluster/members" :calls []})
      (catch Exception e
        (warn e "membership change" f "threw")
        {:error (str e) :calls @calls}))))

(defn- resolve!
  "After the heal: the membership once it is not joint; the nodes that host
  a member started, the others held down."
  [db test state]
  (let [until (deadline resolve-deadline-ms)
        m     (loop []
                (let [m (read-membership! db test state until)]
                  (if (and m (:joint m) (before? until))
                    (do (Thread/sleep (long retry-interval-ms)) (recur))
                    m)))]
    (if-not m
      {:error "no member answered GET /admin/cluster/members"}
      (let [plan (resolve-plan (ids db) (:stopped @(:state db)) m)]
        (info "membership after the heal:" (members/describe m) "plan" (pr-str plan))
        (doseq [node (:hold plan)] (hdb/hold-down! db test node))
        (doseq [node (:start plan)] (hdb/release! db test node))
        (swap! state assoc :final-nodes (:nodes plan))
        (assoc plan :membership m)))))

(defn- final-view!
  "What `node` reports: its own applied members (cluster status) and the
  membership GET /admin/cluster/members answers there. Retries until both
  answer, up to `final-read-deadline-ms`. Returns [:view v] or [:unread e]."
  [db node]
  (let [until (deadline final-read-deadline-ms)
        id    (hdb/node-id db node)]
    (loop []
      (let [s (members/status! db node id)
            l (when-not (:error s) (members/list! db node))]
        (cond
          (:membership l)
          [:view (merge (select-keys (:membership l) [:leader :voters :learners :joint :retired])
                        {:id id :role (:role s) :members (:members s)})]

          (before? until)
          (do (Thread/sleep (long retry-interval-ms)) (recur))

          :else
          [:unread (or (:error s) (:error l))])))))

(defn- final-membership!
  [db test state]
  (let [nodes   (or (:final-nodes @state) (hdb/running-nodes db test))
        answers (into {} (pmap (fn [node] [node (final-view! db node)]) nodes))]
    {:views  (into (sorted-map) (keep (fn [[n [k v]]] (when (= :view k) [n v]))) answers)
     :unread (into (sorted-map) (keep (fn [[n [k v]]] (when (= :unread k) [n v]))) answers)}))

(defn nemesis
  "The membership nemesis. `state` is an atom the workload shares: the last
  membership read (:membership) and the nodes resolved after the heal
  (:final-nodes)."
  [db state]
  (reify
    n/Reflection
    (fs [_] #{:add-learner :promote :remove :replace :resolve-membership :final-membership})

    n/Nemesis
    (setup! [this _test] this)

    (invoke! [_ test op]
      (assoc op :type :info
             :value (case (:f op)
                      :resolve-membership (resolve! db test state)
                      :final-membership   (final-membership! db test state)
                      (change! db test state (:f op)))))

    (teardown! [_ _test])))

;; The client and the workload.

(defn- route
  "The node a client op runs on: its :target, the client's own node unless
  the harness holds it down, or else a running node at random."
  [db test node op]
  (or (:target op)
      (when-not (hdb/stopped? db node) node)
      (rand-nth-or-nil (hdb/running-nodes db test))
      node))

(defrecord Client [db set-client register-client node]
  client/Client
  (open! [this _test node] (assoc this :node node))

  (setup! [_ test]
    (client/setup! set-client test)
    (when register-client (client/setup! register-client test)))

  (invoke! [_ test op]
    (let [target (route db test node op)]
      (cond
        (independent/tuple? (:value op))
        (client/invoke! (assoc register-client :node target) test op)

        ; A final read retries its member, as the set workload's final
        ; reads do.
        (and (= :read (:f op)) (:target op))
        (let [c     (assoc set-client :node target)
              until (deadline final-read-deadline-ms)]
          (loop []
            (let [r (client/invoke! c test op)]
              (if (or (= :ok (:type r)) (not (before? until)))
                r
                (do (Thread/sleep (long retry-interval-ms)) (recur))))))

        :else
        (client/invoke! (assoc set-client :node target) test op))))

  (teardown! [_ _test])
  (close! [_ _test]))

(defn- final-reads
  "After the heal: one set read on each member's node, and one read of each
  written register key there. Built when the run reaches it."
  [state register-state]
  (deferred/deferred
    (fn []
      (let [nodes (:final-nodes @state)]
        (concat (for [node nodes] {:f :read :target node})
                (when register-state
                  (for [k (:touched @register-state), node nodes]
                    {:f :read :value (independent/tuple k nil) :target node})))))))

(defn- on-ops
  "The checker `(make nodes-of)` over the ops `pred` keeps, so the set and
  register checkers each see only their own ops. `nodes-of` names the
  nodes `final-nodes` finds in the whole history."
  [pred make]
  (reify checker/Checker
    (check [_ test history opts]
      (let [nodes (final-nodes test history)]
        (checker/check (make (fn [_test _history] nodes)) test
                       (h/filter pred history) opts)))))

(defn checker
  "The set checkers, the register checkers (unless :register? is false),
  each over the members after the heal, and the membership checker from
  `initial`."
  [{:keys [initial register?] :or {register? true}}]
  (checker/compose
    (cond-> {:set        (on-ops set-op? hset/checker)
             :membership (mc/checker {:initial initial})}
      register? (assoc :register (on-ops register-op? register/checker)))))

(defn workload*
  "A workload with membership changes among `ops`, one per `interval`
  seconds on average; the register workload too when `register?`."
  [opts db {:keys [ops interval register?]}]
  (let [initial (initial-membership opts)
        state   (atom {:membership initial})
        set-w   (hset/workload opts db)
        reg-w   (when register? (register/workload opts db))]
    {:client                  (->Client db (:client set-w) (:client reg-w) nil)
     ; The set workload on the first thread per node, the register on the rest.
     :generator               (if reg-w
                                (gen/reserve (count (:nodes opts)) (:generator set-w)
                                             (:generator reg-w))
                                (:generator set-w))
     :final-generator         (final-reads state (some-> reg-w :client :state))
     :nemesis                 (nemesis db state)
     :nemesis-generator       (gen/stagger interval
                                           (fn []
                                             {:type :info
                                              :f    (pick-op (some-> db :state deref :ids)
                                                             (:membership @state) ops)}))
     :heal-generator          {:type :info :f :resolve-membership}
     :final-nemesis-generator {:type :info :f :final-membership}
     :checker                 (checker {:initial initial :register? register?})}))

(defn workload
  "Every membership change, with the set and register workloads."
  [opts db]
  (workload* opts db {:ops ops :interval change-interval :register? true}))
