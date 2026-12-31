"""Minimal FastAPI server that accepts Hearth access tokens."""

import os

from fastapi import Depends, FastAPI

from hearth import HearthClient
from hearth.fastapi import HearthFastAPIDep, VerifiedClaims, require_permission

# The realm's issuer is the only place signing keys come from. Never derive it
# from the token: a caller chooses what an unverified token says.
client = HearthClient(os.environ["HEARTH_URL"], os.environ["HEARTH_REALM"])

# Checks signature, issuer, audience and expiry. Answers 401 when a check fails,
# and 503 without signing keys.
auth = HearthFastAPIDep(client=client, mode="embedded")
Admin = require_permission("hearth.admin", dep=auth)

app = FastAPI()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def index():
    return {"message": "Hearth FastAPI example: call /api/me with a Bearer token"}


@app.get("/api/me")
def me(claims: VerifiedClaims = Depends(auth)):
    return {
        "sub": claims.sub,
        "roles": claims.roles,
        "groups": claims.groups,
        "permissions": claims.permissions,
    }


@app.get("/api/admin-only")
def admin_only(claims: Admin):
    return {"message": f"Welcome, {claims.sub}! This endpoint requires hearth.admin."}
