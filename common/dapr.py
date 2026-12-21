"""Small client for the Dapr sidecar HTTP API, used by the masker and depseudo.

    Secrets come from Vault through the Dapr secret store,
    the Strategy B vault is Redis through the Dapr state store.
"""
import os
import time

import requests

# The sidecar runs next to the service and listens on localhost
DAPR_URL = f"http://localhost:{os.environ.get('DAPR_HTTP_PORT', '3500')}/v1.0"
STATE_URL = f"{DAPR_URL}/state/statestore"
session = requests.Session()


def wait_until_ready():
    # waits 100 seconds max until the sidecar can reach Vault and Redis
    deadline = time.time() + 100
    while time.time() < deadline:
        try:
            if session.get(f"{DAPR_URL}/healthz/outbound", timeout=1).status_code == 204:
                return
        except requests.RequestException:
            pass

        time.sleep(0.5)

    raise RuntimeError("Dapr sidecar not ready")


def get_secrets():
    # Returns all keys of the secret, HMAC key, vault keys and the analyst token
    # Dapr component vault, secret pseudo
    response = session.get(f"{DAPR_URL}/secrets/vault/pseudo", timeout=5)
    response.raise_for_status()
    return response.json()


def get_state(key):
    # Returns the stored value, or None if the key does not exist
    response = session.get(f"{STATE_URL}/{key}", timeout=5)

    # 204 means the key does not exist
    if response.status_code == 204:
        return None

    response.raise_for_status()
    return response.json()


def save_state(key, value, first_write=False):
    # Stores one key and returns True on success,
    # first_write can make it fail if the key already exists
    state_item = {"key": key, "value": value}
    if first_write:
        state_item["options"] = {"concurrency": "first-write"}

    response = session.post(STATE_URL, json=[state_item], timeout=5)
    return response.status_code == 204
