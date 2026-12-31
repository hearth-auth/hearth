# usage: up.py base out.json  -> bootstraps, makes the introspection client + 50 tokens, writes the raw requests
import sys,json,base64,urllib.request
base,out=sys.argv[1:3]; host=base.split("//")[1]
H={"Content-Type":"application/json"}
def call(m,p,b=None,h={}):
    r=urllib.request.Request(base+p,method=m,data=None if b is None else json.dumps(b).encode(),headers={**H,**h})
    try: return json.load(urllib.request.urlopen(r))
    except urllib.error.HTTPError as e: sys.exit(f"{m} {p}: {e.code} {e.read()[:400]}")
b=call("POST","/admin/bootstrap",{})
H["X-Realm-ID"]=b["realm_id"]; H["Authorization"]="Bearer "+b["access_token"]
c=call("POST","/admin/applications",{"client_name":"rs","grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_basic"})
call("PATCH","/admin/applications/"+c["client_id"],{"access_token_authorization":"introspection"})
reqs=[]
for i in range(50):
    u=call("POST","/admin/users",{"email":f"pool{i}@x.test","display_name":f"P {i}"})
    t=call("POST","/dev/seed-token",{"user_id":u["id"]})["access_token"]
    body=json.dumps({"token":t}); a=base64.b64encode(f'{c["client_id"]}:{c["client_secret"]}'.encode()).decode()
    reqs.append(f'POST /introspect HTTP/1.1\r\nHost: {host}\r\nX-Realm-ID: {b["realm_id"]}\r\nAuthorization: Basic {a}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n{body}')
json.dump(reqs,open(out,"w")); print("realm",b["realm_id"])
