"""Pseudonymization strategies used by the masker, both return pseudonyms like user_1a2b3c4d5e6f7a8b.

    Strategy A, keyed HMAC, the same value always gets the same pseudonym without any shared state.
    Strategy B, shared vault, a random pseudonym is stored in Redis through the Dapr state store,
    so the depseudo service can reverse it later for an authorised analyst.
"""
import base64
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import dapr


def _hmac(key, entity_type, value):
    # HMAC-SHA256 of type and value, the type keeps for instance user x and host x apart
    return hmac.new(key, f"{entity_type}:{value}".encode(), hashlib.sha256).hexdigest()


class StrategyA:
    def __init__(self, keys):
        self.key = base64.b64decode(keys["hmac_key"])

    # Defining the __call__ method so that we can easily use the instance like pseudonymizer("user", "alice.novak")
    def __call__(self, entity_type, value):
        # 16 hex characters are 64 bits, the chance of collision in n values is about n * n / 2^65
        # for a million values that is 10^12 / 3.7 * 10^19, about 3 in 100 million
        return f"{entity_type}_{_hmac(self.key, entity_type, value)[:16]}"


class StrategyB:
    """random pseudonyms stored in the shared vault"""

    # Two records PER ONE value stored in the vault
    # fwd:<type>:<HMAC of the value> -> {"pseudonym": pseudonym}, the key holds a HMAC
    # rev:<pseudonym> -> {"entity_type": type, "encrypted_value": value encrypted with AES-GCM} - for depseudo

    def __init__(self, keys, race_protection):
        self.index_key = base64.b64decode(keys["index_key"])
        self.cipher = AESGCM(base64.b64decode(keys["enc_key"]))
        self.race_protection = race_protection

        # Pseudonyms THIS INSTANCE already used, saves a call to the vault.
        # Measured without NER, about 21 times faster, 34 379 events/s with the cache and 1 607 without it.
        # a Python dict is a hash table implemented in C, the lookup should be really fast
        self.cache = {}

    # Defining the __call__ method so that we can easily use the instance like pseudonymizer("user", "alice.novak")
    def __call__(self, entity_type, value):
        # Returns the pseudonym from the vault or creates a new value for a new random pseudonyn
        # Check local cache first
        if (entity_type, value) in self.cache:
            return self.cache[(entity_type, value)]

        # blind index, the Redis key holds a HMAC of the value, never the value itself
        forward_key = f"fwd:{entity_type}:{_hmac(self.index_key, entity_type, value)[:32]}"
        stored = dapr.get_state(forward_key)
        if stored:
            self.cache[(entity_type, value)] = stored["pseudonym"]
            return stored["pseudonym"]

        # value not in the vault yet, new random pseudonym
        pseudonym = f"{entity_type}_{secrets.token_hex(8)}"

        # The reverse record is written first, a crash between the two writes then leaves
        # only an unused record, never a pseudonym in the output that cannot be reversed.
        # The pseudonym is given to AES-GCM as AAD, additional authenticated data, it is not encrypted,
        # but the value can be decrypted only together with the same pseudonym.
        # An encrypted value copied into the record of another pseudonym then fails to decrypt.
        nonce = os.urandom(12)
        ciphertext = self.cipher.encrypt(nonce, value.encode(), pseudonym.encode())
        reverse_record = {"entity_type": entity_type, "encrypted_value": base64.b64encode(nonce + ciphertext).decode()}
        if not dapr.save_state(f"rev:{pseudonym}", reverse_record):
            raise RuntimeError("state store write failed")

        # without race protection a plain write, two instances can overwrite each other (first-write race)
        if not self.race_protection:
            dapr.save_state(forward_key, {"pseudonym": pseudonym})

        # with race protection the write fails if another instance was faster, its pseudonym is used then
        elif not dapr.save_state(forward_key, {"pseudonym": pseudonym}, first_write=True):
            stored = dapr.get_state(forward_key)
            if not stored:
                raise RuntimeError(f"state store write failed for {forward_key}")
            pseudonym = stored["pseudonym"]

        self.cache[(entity_type, value)] = pseudonym
        return pseudonym
