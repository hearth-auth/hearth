import os

from django.core.management.utils import get_random_secret_key

from hearth import HearthClient

# The realm's issuer is the only place signing keys come from. Never derive it
# from the token: a caller chooses what an unverified token says.
HEARTH_CLIENT = HearthClient(os.environ["HEARTH_URL"], os.environ["HEARTH_REALM"])

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # Checks the token of every request that has one, and sets
    # request.hearth_claims. A bad token gets 401.
    "hearth.django.HearthDjangoMiddleware",
]

ROOT_URLCONF = "urls"
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
# This example signs nothing, so a new key on each start is enough.
SECRET_KEY = get_random_secret_key()
