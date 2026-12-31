#!/usr/bin/env python3
"""Signs people in over SAML and provisions users over SCIM against mock-idp, a simulator that
answers the way nine identity providers do (Okta, Entra ID, Google Workspace and others).

A pass means "tested against a simulator". It does not mean "tested with Okta".

usage: check.py HEARTH MOCK_IDP    (paths of the two programs; needs only Python's own library)
"""

import base64
import concurrent.futures
import http.cookiejar
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

WS = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/"
# The attribute names that each provider sends unless its administrator changes them.
ATTRIBUTES = {
    "okta": ("email", "firstName", "lastName"),
    "entra": (WS + "emailaddress", WS + "givenname", WS + "surname"),
    "google": ("NameID", None, None),
    "onelogin": ("User.email", "User.FirstName", "User.LastName"),
    "pingone": ("email", "given_name", "family_name"),
    "jumpcloud": ("email", "firstname", "lastname"),
    "adfs": (WS + "emailaddress", WS + "givenname", WS + "surname"),
    "auth0": (WS + "emailaddress", WS + "givenname", WS + "surname"),
    "keycloak": ("email", "firstName", "lastName"),
}
SIGNED_REQUESTS = ("okta", "entra")
TILES = ("okta", "google")
# Each fault of the simulator, and the reason that Hearth's log must give for the refusal.
REFUSED = {
    "samlUnsigned": "signature",
    "samlBadSignature": "signature",
    "samlWrongCert": "signature",
    "samlSha1": "algorithm",
    "samlSignatureWrapping": "signature",
    "samlWrongIssuer": "issuer",
    "samlWrongAudience": "audience",
    "samlWrongDestination": "destination",
    "samlWrongRecipient": "destination",
    "samlWrongInResponseTo": "invalid_authn_request",
    "samlExpired": "expired",
    "samlNotYetValid": "expired",
    "samlMissingNameId": "parse",
}

failures = []


def check(name, passed, detail=""):
    line = f"ok   {name}\n" if passed else f"FAIL {name} | {detail}\n"
    sys.stdout.write(line)
    if not passed:
        failures.append(name)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(method, url, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, headers, method=method)
    with urllib.request.urlopen(request, timeout=60) as answer:
        text = answer.read()
    return json.loads(text) if text else None


class Form(HTMLParser):
    """The first form of a page that posts a SAML answer."""

    def __init__(self, page):
        super().__init__()
        self.action, self.fields = None, {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and self.action is None:
            self.action = a.get("action")
        if tag == "input" and a.get("name"):
            self.fields[a["name"]] = a.get("value") or ""


class Browser:
    """Keeps cookies and follows redirects. Like a browser, it sends Secure cookies to loopback."""

    def __init__(self):
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("http", "https"))
        jar = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(policy))
        self.opener = urllib.request.build_opener(jar)
        self.answers = 0

    def open(self, url, fields=None, origin=None):
        data = None if fields is None else urllib.parse.urlencode(fields).encode()
        request = urllib.request.Request(url, data, {"Origin": origin} if origin else {})
        try:
            answer = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            answer = error
        return answer.url, answer.read().decode()

    def sign_in(self, url):
        """Opens a sign-in address and carries the provider's answer back to Hearth."""
        at, page = self.open(url)
        for _ in range(2):  # Hearth answers a message from a portal tile with a request of its own
            form = Form(page)
            if "SAMLResponse" in form.fields:
                origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(at))
                at, page = self.open(form.action, form.fields, origin)
                self.answers += 1
        return at, page


class Lab:
    def __init__(self, hearth, simulator, folder):
        self.idp = f"http://127.0.0.1:{free_port()}"
        self.url = f"http://127.0.0.1:{free_port()}"
        self.processes = []
        clean = {"PATH": os.environ["PATH"], "HOME": str(folder)}
        address = urllib.parse.urlsplit(self.idp).netloc
        self.start(folder, [simulator, "-addr", address, "-base-url", self.idp, "-data", ""], clean)
        self.wait(self.idp + "/api")
        self.apps = {}
        config = folder / "hearth.yaml"
        config.write_text(json.dumps(self.config()))  # JSON is valid YAML
        clean["HEARTH_DEV_DATA_DIR"] = str(folder / "data")
        self.start(folder, [hearth, "serve", "--dev", "--config", str(config)], clean)
        self.wait(self.url + "/health")
        for tenant in ATTRIBUTES:
            self.tell_provider_about_hearth(tenant)

    def start(self, folder, command, env):
        log = open(folder / (pathlib.Path(command[0]).name + ".log"), "w")
        process = subprocess.Popen(command, cwd=folder, env=env, stdout=log, stderr=log)
        self.processes.append((process, log.name))

    def wait(self, url):
        for _ in range(300):
            try:
                return urllib.request.urlopen(url, timeout=5).read()
            except OSError:
                for process, log in self.processes:
                    if process.poll() is not None:
                        sys.exit(f"{process.args[0]} stopped:\n{pathlib.Path(log).read_text()[-3000:]}")
                time.sleep(0.1)
        sys.exit(f"{url} did not answer within 30 seconds")

    def stop(self):
        for process, _ in self.processes:
            process.terminate()
            process.wait(20)

    def hearth_log(self):
        text = pathlib.Path(self.processes[1][1]).read_text()
        return re.sub(r"\x1b\[\d*m", "", text)

    def api(self, method, path, body=None):
        return call(method, self.idp + "/api/tenants/" + path, body)

    def config(self):
        realms = {}
        for tenant, names in ATTRIBUTES.items():
            new = {"type": "saml", "name": "Hearth", "entityId": "later", "acsUrl": self.url}
            app = self.apps[tenant] = self.api("POST", f"{tenant}/apps", new)["id"]
            base = f"{self.idp}/t/{tenant}/saml/{app}"
            metadata = ET.fromstring(self.wait(base + "/metadata"))
            der = base64.b64decode(metadata.findtext(".//{*}X509Certificate"))
            provider = {
                "type": "saml",
                "entity_id": metadata.get("entityID"),
                "sso_url": base + "/sso",
                "idp_certificate_pem": ssl.DER_cert_to_PEM_cert(der),
                "want_assertions_signed": True,
                "trust_asserted_email": True,
                "allow_new_users": True,
                "sign_authn_requests": tenant in SIGNED_REQUESTS,
                "portal_sign_in": tenant in TILES,
                "attribute_map": {
                    k: v for k, v in zip(("email", "first_name", "last_name"), names) if v
                },
            }
            realms[tenant] = {
                "auth": {"mfa_required": False},
                "scim": {"bearer_token": self.token(tenant)},
                "federation": {"providers": {"idp": provider}},
            }
        return {
            "server": {"bind_address": "127.0.0.1", "port": int(self.url.rsplit(":", 1)[1])},
            "oidc": {"issuer": self.url},
            "security": {"load_test_unthrottled": True},
            "realms": realms,
        }

    @staticmethod
    def token(tenant):
        return f"simulator-only-{tenant}-0123456789abcdef"

    def tell_provider_about_hearth(self, tenant):
        address = f"{self.url}/ui/realms/{tenant}/federation/saml/metadata?idp=idp"
        text = self.wait(address).decode()
        metadata = ET.fromstring(text)
        consumer = metadata.find(".//{*}AssertionConsumerService")
        app = {"entityId": metadata.get("entityID"), "acsUrl": consumer.get("Location")}
        if tenant in SIGNED_REQUESTS:
            app.update(spSigningCert=text, requireSignedRequests=True)
        self.api("PATCH", f"{tenant}/apps/{self.apps[tenant]}", app)

    def person(self, tenant, name):
        user = {"userName": name, "email": name, "givenName": "Zoë", "familyName": "O'Brien"}
        self.api("POST", f"{tenant}/users", user)
        return name

    def simulate(self, tenant, **what):
        self.api("DELETE", f"{tenant}/simulations")
        self.api("PATCH", f"{tenant}/simulations", what)

    def users(self, tenant):
        url = f"{self.url}/realms/{tenant}/scim/v2/Users?count=200"
        return {u["userName"]: u for u in call("GET", url, token=self.token(tenant))["Resources"]}

    def begin(self, tenant):
        return f"{self.url}/ui/realms/{tenant}/federation/begin?idp=idp&return_to=/ui/account"

    def signed_in(self, browser):
        return urllib.parse.urlsplit(browser.open(self.url + "/ui/account")[0]).path == "/ui/account"


def sign_ins(lab, tenant):
    user = lab.person(tenant, f"saml-{tenant}@people.example")
    lab.simulate(tenant, autoLogin=user)
    for time_ in ("first", "second"):
        browser = Browser()
        at, page = browser.sign_in(lab.begin(tenant))
        check(f"{tenant}: {time_} SAML sign-in", lab.signed_in(browser), f"{at} {page[:300]}")
    account = lab.users(tenant).get(user, {})
    if ATTRIBUTES[tenant][1]:
        name = account.get("name", {})
        got = (name.get("givenName"), name.get("familyName"))
        check(f"{tenant}: the account has the name", got == ("Zoë", "O'Brien"), account)
    if tenant in TILES:
        user = lab.person(tenant, f"tile-{tenant}@people.example")
        lab.simulate(tenant, autoLogin=user)
        browser = Browser()
        at, page = browser.sign_in(f"{lab.idp}/t/{tenant}/saml/{lab.apps[tenant]}/init")
        check(f"{tenant}: sign-in from the portal tile", lab.signed_in(browser), f"{at} {page[:300]}")


def faults(lab, tenant):
    cases = [(fault, {fault: True}, reason) for fault, reason in REFUSED.items()]
    cases.append(("clock 6 minutes behind", {"clockSkewSec": -360}, "expired"))
    cases.append(("authError", {"authError": "access_denied"}, None))
    for name, fault, reason in cases:
        user = lab.person(tenant, re.sub(r"\W", "", name).lower() + "@people.example")
        lab.simulate(tenant, autoLogin=user, **fault)
        browser, before = Browser(), len(lab.hearth_log())
        at, _ = browser.sign_in(lab.begin(tenant))
        log = lab.hearth_log()[before:]
        refused = browser.answers == 1 and at.startswith(lab.url) and not lab.signed_in(browser)
        explained = reason is None or f"reason={reason} " in log
        absent = user not in lab.users(tenant)
        check(f"{tenant}: refuses {name}", refused and explained and absent, f"{at} {log[-600:]}")
    if ATTRIBUTES[tenant][0] == "NameID":
        user = lab.person(tenant, "comment@people.example")
        lab.simulate(tenant, autoLogin=user, samlCommentInjection=True)
        Browser().sign_in(lab.begin(tenant))
        got = [u for u in lab.users(tenant) if u.startswith(user)]
        check(f"{tenant}: reads an address with a comment in full", got == [user + ".evil.example"], got)
    lab.simulate(tenant, autoLogin=lab.person(tenant, "after@people.example"))
    browser = Browser()
    browser.sign_in(lab.begin(tenant))
    check(f"{tenant}: signs in again after the faults", lab.signed_in(browser))


def provisioning(lab, tenant):
    target = {
        "id": "hearth",
        "name": "hearth",
        "baseUrl": f"{lab.url}/realms/{tenant}/scim/v2",
        "token": lab.token(tenant),
    }
    path = f"{tenant}/scim-targets/" + lab.api("POST", f"{tenant}/scim-targets", target)["id"]

    def run(name, action, body=None):
        report = lab.api("POST", f"{path}/{action}", body)
        wrong = [f"{c['name']}: {c['detail'][:200]}" for c in report["checks"] if c["result"] == "fail"]
        check(f"{tenant}: SCIM {name} ({report['passed']} checks)", report["passed"] and not wrong, wrong)

    run("connection test", "test")
    run("conformance suite", "conformance", {})
    user = lab.person(tenant, f"scim-{tenant}@people.example")

    def push(action):
        run(action, "push", {"kind": "user", "id": user, "action": action})
        return lab.users(tenant).get(user, {})

    push("upsert")
    lab.api("PATCH", f"{tenant}/users/{user}", {"givenName": "New", "title": "Head of Sales"})
    check(f"{tenant}: SCIM stores a new name", push("upsert").get("name", {}).get("givenName") == "New")
    check(f"{tenant}: SCIM deactivates", push("deactivate").get("active") is False)
    check(f"{tenant}: SCIM activates again", push("upsert").get("active") is True)


def main():
    hearth, simulator = (str(pathlib.Path(p).resolve()) for p in sys.argv[1:3])
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(hearth, simulator, pathlib.Path(folder))
        try:
            def everything(tenant):
                sign_ins(lab, tenant)
                provisioning(lab, tenant)

            with concurrent.futures.ThreadPoolExecutor() as pool:
                list(pool.map(everything, ATTRIBUTES))
            # The address comes from an attribute at one of them and from the NameID at the other.
            for tenant in ("onelogin", "google"):
                faults(lab, tenant)
        finally:
            lab.stop()
    print(f"{len(failures)} failed" if failures else "all passed")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
