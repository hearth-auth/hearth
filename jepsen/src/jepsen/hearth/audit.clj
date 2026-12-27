(ns jepsen.hearth.audit
  "The audit-chain workload (W7; design decision 7): every client
  makes audited admin changes on its own node at the same time; after the
  run, every node verifies the realm's audit hash chain once.

  Checker: the chain verifies on every node (G4, closed).

  The audit-events workload (W3): the same changes under faults; after the
  heal, every user has exactly one user_created event."
  (:require [jepsen [checker :as checker]
                    [client :as client]
                    [generator :as gen]]
            [jepsen.hearth [admin :as admin]
                           [http :as http]]))

(defrecord Client [db node]
  client/Client
  (open! [this _test node] (assoc this :node node))

  (setup! [_ test] (admin/session! db test))

  (invoke! [_ _test op]
    (case (:f op)
      ; Creating a user is an audited admin change.
      :change (http/complete op :write
                             (admin/request! db node "/admin/users"
                                             {:method :post
                                              :json   {"email"        (str "w7-" (:value op)
                                                                           "@jepsen.test")
                                                       "display_name" "w7"}}))
      :verify (let [r (admin/request! db node "/admin/audit/verify" {:method :post})]
                (if (= 200 (:status r))
                  (assoc op :type :ok :node node
                         :value {:ok          (get-in r [:body "ok"])
                                 :event-count (get-in r [:body "event_count"])})
                  (assoc (http/complete op :read r) :node node)))))

  (teardown! [_ _test])
  (close! [_ _test]))

(declare checker)

(defn workload
  "Every client thread (one per node) creates users on its own node; after
  the run, each verifies the audit chain on its node until a verification
  succeeds, for at most 120 s."
  [_opts db]
  {:client          (->Client db nil)
   :generator       (->> (range)
                         (map (fn [x] {:f :change :value x}))
                         (gen/stagger 1/20))
   :final-generator (gen/time-limit 120
                                    (gen/each-thread
                                      (gen/until-ok
                                        (gen/stagger 1 (gen/repeat {:f :verify})))))
   :checker         (checker)})

(defn checker
  "Valid when at least one change was acknowledged (a run with none proves
  nothing), every node in the test has a final verification, and every
  final verification found the chain intact. A node's final verification is
  its last :ok :verify; each carries the :node it ran on."
  []
  (reify checker/Checker
    (check [_ test history _opts]
      (let [changed    (count (filter #(and (= :change (:f %)) (= :ok (:type %))) history))
            finals     (into {}
                             (comp (filter #(and (= :verify (:f %)) (= :ok (:type %))))
                                   (map (juxt :node :value)))
                             history)
            unverified (vec (remove finals (:nodes test)))
            broken     (vec (sort (keep (fn [[node v]] (when-not (true? (:ok v)) node))
                                        finals)))]
        (cond
          (zero? changed)
          {:valid? false
           :error  "no admin change was acknowledged; the run proves nothing"}

          (or (seq unverified) (seq broken))
          {:valid?     false
           :changed    changed
           :unverified unverified
           :broken     broken
           :finals     (into (sorted-map) finals)
           :error      "the audit chain does not verify on every node"}

          :else
          {:valid? true :changed changed :finals (into (sorted-map) finals)})))))

(def ^:private pages-of-events
  "Events per GET /admin/audit page (the server's maximum)."
  200)

(defn- read-users
  "Every user on `node` as {id email}, or the failed page's result."
  [db node]
  (loop [cursor nil, users {}]
    (let [r (admin/request! db node
                            (str "/admin/users?limit=100"
                                 (when cursor (str "&cursor=" cursor)))
                            {})]
      (if (not= 200 (:status r))
        r
        (let [page   (get-in r [:body "items"])
              users' (into users (map (juxt #(get % "id") #(get % "email"))) page)
              next   (get-in r [:body "next_cursor"])]
          (if (and next (seq page))
            (recur next users')
            {:users users'}))))))

(defn add-page
  "Adds a page of events to `events`, keyed by the chain hash: it removes the
  overlap of two pages, and keeps an event that is in the chain twice, which
  has one event ID."
  [events page]
  (into events (map (juxt #(get % "integrity_hash") identity)) page))

(defn- read-events
  "Every user_created event on `node` as {chain-hash event}, oldest first
  page by page, or the failed page's result. Two pages overlap in the events
  of one timestamp."
  [db node]
  (loop [from 0, events {}]
    (let [r (admin/request! db node
                            (str "/admin/audit?action=user_created&limit=" pages-of-events
                                 "&start_time=" from)
                            {})]
      (if (not= 200 (:status r))
        r
        (let [page    (get-in r [:body "events"])
              events' (add-page events page)
              next    (get (peek (vec page)) "timestamp")]
          (if (and (= pages-of-events (count page)) (not= next from))
            (recur next events')
            {:events events'}))))))

(defn tally
  "Compares the users ({id email}) with the user_created events: the items
  that have a user (:present), those whose user has :no-event or :several,
  the :strangers (events of no user), and how many events are :late."
  [users events]
  (let [per-user (frequencies (map #(get % "resource_id") events))
        items    (into (sorted-map)
                       (keep (fn [[id email]]
                               (when-let [[_ x] (re-matches #"^owed-(\d+)@jepsen\.test$"
                                                            (str email))]
                                 [(parse-long x) (get per-user id 0)])))
                       users)
        with     (fn [pred] (vec (keep (fn [[x n]] (when (pred n) x)) items)))]
    {:present   (vec (keys items))
     :no-event  (with zero?)
     :several   (with #(< 1 %))
     :strangers (vec (sort (remove users (keys per-user))))
     :late      (count (filter #(get-in % ["metadata" "changed_at_micros"]) events))}))

(defrecord EventsClient [db node]
  client/Client
  (open! [this _test node] (assoc this :node node))

  (setup! [_ test] (admin/session! db test))

  (invoke! [_ _test op]
    (case (:f op)
      :change (http/complete op :write
                             (admin/request! db node "/admin/users"
                                             {:method :post
                                              :json   {"email"        (str "owed-" (:value op)
                                                                           "@jepsen.test")
                                                       "display_name" "owed"}}))
      :read (let [u (read-users db node)
                  e (when (:users u) (read-events db node))]
              (if (:events e)
                (assoc op :type :ok :node node :value (tally (:users u) (vals (:events e))))
                (assoc (http/complete op :read (or e u)) :node node)))))

  (teardown! [_ _test])
  (close! [_ _test]))

(def late-events-ms
  "How long the nodes get after the heal to write the events they kept: the
  18 s in which a first write may still land, and the longest pause (30 s)
  between two rounds."
  60000)

(defn events-checker
  "Valid when every node has a final read, and in each one every
  acknowledged user is there and has one user_created event, no user has
  several, no refused creation left a user, and every event has a user. A user
  whose creation had an unknown outcome may have no event (CONSISTENCY.md, W3,
  limits): it is in :unknown-without."
  []
  (reify checker/Checker
    (check [_ test history _opts]
      (let [ended      (fn [end]
                         (into #{}
                               (comp (filter #(and (= :change (:f %)) (= end (:type %))))
                                     (map :value))
                               history))
            acked      (ended :ok)
            refused    (ended :fail)
            finals     (into (sorted-map)
                             (comp (filter #(and (= :read (:f %)) (= :ok (:type %))))
                                   (map (juxt :node :value)))
                             history)
            unread     (vec (remove finals (:nodes test)))
            per-node   (fn [items-of]
                         (into (sorted-map)
                               (keep (fn [[node v]]
                                       (when-let [xs (seq (items-of v))] [node (vec xs)])))
                               finals))
            made       (per-node #(filter refused (:present %)))
            missing    (per-node #(filter acked (:no-event %)))
            lost       (per-node #(sort (remove (set (:present %)) acked)))
            several    (per-node :several)
            strangers  (per-node :strangers)]
        {:valid?             (and (boolean (seq acked)) (empty? unread) (empty? lost)
                                  (empty? made) (empty? missing) (empty? several)
                                  (empty? strangers))
         :changed            (count acked)
         :unread             unread
         :lost               lost
         :made-though-refused made
         :missing            missing
         :several            several
         :strangers          strangers
         :unknown-without    (per-node #(remove (into acked refused) (:no-event %)))
         :late               (into (sorted-map) (map (fn [[n v]] [n (:late v)])) finals)}))))

(defn events-workload
  "Every client creates users on its own node during the faults. After the
  heal the nodes get `late-events-ms`, then every node lists its users and
  their events until a read succeeds, for at most 120 s."
  [_opts db]
  {:client          (->EventsClient db nil)
   :generator       (->> (range)
                         (map (fn [x] {:f :change :value x}))
                         (gen/stagger 1/20))
   :final-generator (gen/phases
                      (gen/sleep (/ late-events-ms 1000))
                      (gen/time-limit 120
                                      (gen/each-thread
                                        (gen/until-ok
                                          (gen/stagger 1 (gen/repeat {:f :read}))))))
   :checker         (events-checker)})
