import msal
import os
from dotenv import load_dotenv

load_dotenv()

TENANT_ID = os.getenv("TENANT_ID")          # Azure AD tenant (Directory) ID
CLIENT_ID = os.getenv("CLIENT_ID")          # App Registration client ID
CLIENT_SECRET = os.getenv("CLIENT_SECRET")  # App Registration secret value

# ".default" means use the statically configured API permissions granted to this app
SCOPE = ["https://graph.microsoft.com/.default"]

# created once so MSAL's in-memory token cache is reused across calls
_app = None

def get_access_token():
    global _app
    # checked here rather than at import time so main.py's startup check can report every missing variable at once
    missing = [name for name, value in (("TENANT_ID", TENANT_ID), ("CLIENT_ID", CLIENT_ID), ("CLIENT_SECRET", CLIENT_SECRET)) if not value]
    if missing:
        raise RuntimeError(f"{', '.join(missing)} not set (see .env.example)")

    # OAuth2 authority endpoint - token issuing endpoint
    authority = f"https://login.microsoftonline.com/{TENANT_ID}"

    # use MSAL (Microsoft Authentication Library) to perform OAuth2 Client Credentials flow to return access_token (string)
    if _app is None:
        _app = msal.ConfidentialClientApplication(
            client_id=CLIENT_ID,
            client_credential=CLIENT_SECRET,
            authority=authority,
            validate_authority=False
        )

    # returns the cached token while it is valid and requests a new one shortly before it expires
    result = _app.acquire_token_for_client(scopes=SCOPE)
    if "access_token" not in result:
        raise RuntimeError(f"Token acquisition failed: {result}")
    return result["access_token"]
