# up.py base out.json: makes 50 users and writes the raw requests that start a session for each
import json, sys, urllib.request
base, out = sys.argv[1:3]
H = {"Content-Type": "application/json"}
def call(path, body):
    r = urllib.request.Request(base + path, method="POST", data=json.dumps(body).encode(), headers=H)
    return json.load(urllib.request.urlopen(r))
b = call("/admin/bootstrap", {})
H["X-Realm-ID"], H["Authorization"] = b["realm_id"], "Bearer " + b["access_token"]
reqs = []
for i in range(50):
    body = json.dumps({"user_id": call("/admin/users", {"email": f"p{i}@x.test", "display_name": "P"})["id"]})
    head = "".join(f"{k}: {v}\r\n" for k, v in H.items())
    reqs.append(f"POST /dev/seed-token HTTP/1.1\r\nHost: 127.0.0.1:8912\r\n{head}Content-Length: {len(body)}\r\n\r\n{body}")
json.dump(reqs, open(out, "w"))
