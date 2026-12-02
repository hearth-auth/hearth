(ns jepsen.hearth.members
  "The membership admin API, /admin/cluster/members (cluster-membership-
  changes design decision 1), called with the operator's system-realm
  token. Any member takes a call: a follower forwards it to the leader.

  Each change returns one call record for the history (spec: \"A voter is
  replaced\": the history records each membership call and its outcome):

    {:call :add|:promote|:remove|:replace, :node-id n, :new-node-id m,
     :address a, :via node, :type :ok|:info|:fail, :error {...}}

  :type follows the write mapping of jepsen.hearth.http, where
  HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN is :info."
  (:require [clojure.string :as str]
            [jepsen.hearth [db :as hdb]
                           [http :as http]]))

(def call-timeout-ms
  "Longer than the server's bound on a forwarded call (cluster.write_timeout_ms,
  10 s by default, plus two election timeouts plus 2 s), so its answer
  arrives before the client gives up."
  30000)

(def list-timeout-ms
  "A read of the membership: no change waits behind it."
  10000)

(defn- request!
  [db node method path body timeout-ms]
  (http/request! (hdb/http-client db) (str (hdb/node-url node) path)
                 (cond-> {:method  method
                          :headers {"Authorization" (str "Bearer " (hdb/operator-token db))
                                    "X-Realm-ID"    hdb/system-realm}
                          :timeout timeout-ms}
                   body (assoc :json body))))

(defn parse-membership
  "The membership body of GET /admin/cluster/members (or of a promote,
  remove or replace) as {:leader :voters :learners :joint :retired :lag},
  with :lag node ID -> the leader's lag for it (nil: never matched)."
  [body]
  (let [ids     (fn [k] (into (sorted-set) (map #(get % "node_id")) (get body k)))
        members (concat (get body "voters") (get body "learners"))]
    {:leader   (get body "leader_id")
     :voters   (ids "voters")
     :learners (ids "learners")
     :joint    (boolean (get body "joint"))
     :retired  (into (sorted-set) (get body "retired"))
     :lag      (into (sorted-map) (map (juxt #(get % "node_id") #(get % "lag"))) members)}))

(defn list!
  "GET /admin/cluster/members on `node`: {:membership m} or {:error result}."
  [db node]
  (let [r (request! db node :get "/admin/cluster/members" nil list-timeout-ms)]
    (if (= 200 (:status r))
      {:membership (parse-membership (:body r))}
      {:error (or (some->> (:error r) (hash-map :client))
                  {:status (:status r) :code (get-in r [:body "error_code"])})})))

(defn- call!
  "Sends one membership change and returns its call record."
  [db node record method path body]
  (let [r (request! db node method path body call-timeout-ms)
        o (http/outcome :write r)]
    (cond-> (merge record {:via node :type (:type o)})
      (:error o) (assoc :error (cond-> (:error o)
                                 (get-in r [:body "reason"])
                                 (assoc :reason (get-in r [:body "reason"])))))))

(defn add!
  "POST /admin/cluster/members: add `id` at `address` as a learner."
  [db node id address]
  (call! db node {:call :add :node-id id :address address}
         :post "/admin/cluster/members" {"node_id" id "address" address}))

(defn promote!
  "POST /admin/cluster/members/{id}/promote."
  [db node id]
  (call! db node {:call :promote :node-id id}
         :post (str "/admin/cluster/members/" id "/promote") nil))

(defn remove!
  "DELETE /admin/cluster/members/{id}."
  [db node id]
  (call! db node {:call :remove :node-id id}
         :delete (str "/admin/cluster/members/" id) nil))

(defn replace!
  "POST /admin/cluster/members/{dead}/replace with {new_node_id}."
  [db node dead new]
  (call! db node {:call :replace :node-id dead :new-node-id new}
         :post (str "/admin/cluster/members/" dead "/replace") {"new_node_id" new}))

(def transient-codes
  "Refusals that time or a heal can lift: retry the call."
  #{"HEARTH_CLUSTER_UNAVAILABLE"
    "HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS"
    "HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE"})

(defn retry?
  "True for a :fail call worth sending again: a refusal in
  `transient-codes`, a learner that has not caught up, or a connection
  refused (nothing was sent)."
  [record]
  (let [{:keys [code reason client]} (:error record)]
    (and (= :fail (:type record))
         (or (contains? transient-codes code)
             (and (= "HEARTH_CLUSTER_LEARNER_NOT_READY" code) (= "not_caught_up" reason))
             (= :refused client)))))

(defn status!
  "GET /admin/cluster/status on `node`: {:role r :members #{ids}} with the
  members this node applied (its own ID and its peers'), or {:error ..}."
  [db node id]
  (let [r (hdb/cluster-status db node)]
    (if (= 200 (:status r))
      {:role    (get-in r [:body "role"])
       :members (into (sorted-set id) (map #(get % "id")) (get-in r [:body "peers"]))}
      {:error (or (some->> (:error r) (hash-map :client))
                  {:status (:status r) :body (:body r)})})))

(defn describe
  "A one-line summary of a membership for the log."
  [{:keys [leader voters learners joint retired]}]
  (str "leader " leader ", voters " (str/join "," voters)
       ", learners " (str/join "," learners)
       (when joint ", joint") ", retired " (str/join "," retired)))
