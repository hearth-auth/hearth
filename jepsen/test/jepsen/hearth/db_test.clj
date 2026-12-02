(ns jepsen.hearth.db-test
  "The per-run material (the node configs gen-configs.sh writes, the peer
  certificates) and the node IDs of the membership tests."
  (:require [clojure.java.shell]
            [clojure.test :refer [deftest is testing]]
            [jepsen.hearth.db :as hdb]))

(defn- node-config [read-lag-threshold-ms]
  (slurp (str (hdb/gen-material! ["n1" "n2" "n3"] read-lag-threshold-ms)
              "/nodes/n2/hearth.yaml")))

(deftest the-read-lag-threshold-is-the-server-default-unless-a-test-sets-it
  (is (not (re-find #"read_lag_threshold_ms" (node-config nil))))
  (is (re-find #"(?m)^  read_lag_threshold_ms: 3600000$" (node-config 3600000))))

(defn- subject-alt-names [cert-file]
  (:out (clojure.java.shell/sh "openssl" "x509" "-in" cert-file "-noout"
                               "-ext" "subjectAltName")))

(deftest each-peer-certificate-names-its-node-id
  ; Peers refuse a certificate that names another node (design decision 5).
  (let [dir (hdb/gen-material! ["n1" "n2" "n3"] nil)]
    (is (re-find #"URI:urn:hearth:node:2\b" (subject-alt-names (str dir "/n2-peer.crt"))))
    (is (not (re-find #"urn:hearth:node" (subject-alt-names (str dir "/n2-https.crt")))))))

(deftest spares-join-and-voters-name-only-the-voters
  ; The membership tests start 3 voters and keep 2 spare nodes outside the
  ; cluster (cluster-membership-changes task 4.2).
  (let [dir   (hdb/gen-material! ["n1" "n2" "n3" "n4" "n5"] nil ["n1" "n2" "n3"])
        conf  #(slurp (str dir "/nodes/" %1 "/" %2))
        voter (conf "n2" "hearth.yaml")
        spare (conf "n4" "hearth.yaml")]
    (is (re-find #"id: 1\n" voter))
    (is (re-find #"id: 3\n" voter))
    (is (not (re-find #"id: 4\n" voter)))
    (is (not (re-find #"join_existing" voter)))
    (is (re-find #"(?m)^  join_existing: true$" spare))
    (is (not (re-find #"peers:" spare)))
    (is (re-find #"(?m)^  node_id: 4$" spare))
    (is (= spare (conf "n4" "join.yaml")))
    (is (re-find #"(?m)^  join_existing: true$" (conf "n2" "join.yaml")))))

(deftest a-joiner-config-takes-the-new-id
  (let [dir  (hdb/gen-material! ["n1" "n2" "n3" "n4"] nil ["n1" "n2" "n3"])
        yaml (hdb/joiner-config (slurp (str dir "/nodes/n4/join.yaml")) 9)]
    (is (re-find #"(?m)^  node_id: 9$" yaml))
    (is (not (re-find #"(?m)^  node_id: 4$" yaml)))
    (is (re-find #"(?m)^  peer_address: \"10\.77\.0\.14:7443\"$" yaml))))

(deftest a-new-id-gets-its-own-peer-certificate
  (let [dir  (hdb/gen-material! ["n1" "n2" "n3" "n4"] nil ["n1" "n2" "n3"])
        leaf (hdb/peer-leaf! dir "n4" 9)
        sans (subject-alt-names (:crt leaf))]
    (is (re-find #"URI:urn:hearth:node:9\b" sans))
    (is (re-find #"DNS:n4\b" sans))
    (is (re-find #"IP Address:10\.77\.0\.14\b" sans))
    (is (.isFile (java.io.File. ^String (:key leaf))))))

(deftest a-node-keeps-its-address-under-each-new-id
  (let [nodes ["n1" "n2" "n3" "n4" "n5"]]
    (testing "node nX hosts IDs X, X+5, X+10, ..."
      (is (= "n4" (hdb/id-node nodes 4)))
      (is (= "n4" (hdb/id-node nodes 9)))
      (is (= "n5" (hdb/id-node nodes 10)))
      (is (= "n1" (hdb/id-node nodes 11))))
    (testing "a new ID is the node's lowest one never used"
      (is (= 4 (hdb/fresh-id nodes #{1 2 3} "n4")))
      (is (= 6 (hdb/fresh-id nodes #{1 2 3} "n1")))
      (is (= 11 (hdb/fresh-id nodes #{1 2 3 6} "n1"))))
    (is (= "10.77.0.14:7443" (hdb/peer-address "n4")))))

(deftest the-first-nodes-are-the-initial-voters
  (is (= ["n1" "n2" "n3"] (hdb/initial-voters {:nodes ["n4" "n2" "n1" "n5" "n3"]
                                               :initial-voters 3})))
  (is (= ["n1" "n2" "n3"] (hdb/initial-voters {:nodes ["n3" "n1" "n2"]}))))
