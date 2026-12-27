"""De-pseudonymization service, reverses a Strategy B pseudonym for authorised persons 

    Request   POST /reveal
    Headers   Authorization: Bearer <analyst_token>, X-Analyst: <name>
    Body      {"pseudonym": "user_ab12...", "reason": "incident #123"}
    Every request, is written to the access log
"""
import base64
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import dapr

ACCESS_LOG = os.environ.get("ACCESS_LOG", "logs/access.log")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        # Handles the whole request essentially
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = None

        # an invalid request continues with an empty body, so it is logged too
        valid_body = isinstance(body, dict)
        if not valid_body:
            body = {}

        pseudonym = str(body.get("pseudonym", ""))
        reason = str(body.get("reason", "")).strip()
        analyst = self.headers.get("X-Analyst", "")
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")

        if self.path != "/reveal":
            status = 404
            result = {"error": "not found"}
        elif not valid_body:
            status = 400
            result = {"error": "invalid JSON"}
        # constant time comparison, so the token cannot be guessed from the response time
        elif not hmac.compare_digest(token.encode(), self.server.token.encode()):
            status = 403
            result = {"error": "not authorised"}
        # both mandatory
        elif not analyst or not reason:
            status = 400
            result = {"error": "X-Analyst header and reason are required"}
        else:
            try:
                # only well-formed pseudonyms reach the state store
                record = None
                if pseudonym.replace("_", "").isalnum():
                    record = dapr.get_state(f"rev:{pseudonym}")

                if record is None:
                    status = 404
                    result = {"error": "unknown pseudonym"}
                else:
                    # 12 bytes nonce and the ciphertext, the pseudonym is the AAD like in the masker
                    nonce_and_ciphertext = base64.b64decode(record["encrypted_value"])
                    nonce = nonce_and_ciphertext[:12]
                    ciphertext = nonce_and_ciphertext[12:]
                    value = self.server.cipher.decrypt(nonce, ciphertext, pseudonym.encode()).decode()
                    status = 200
                    result = {"pseudonym": pseudonym, "type": record["entity_type"], "value": value}
            except Exception as error:
                # state store or decryption failed, the request must still be logged
                print(f"reveal failed {error!r}", flush=True)
                status = 500
                result = {"error": "internal error"}

        # every request is logged, without the revealed value
        log_entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "analyst": analyst,
                 "reason": reason, "client": self.client_address[0], "pseudonym": pseudonym, "status": status}

        with open(ACCESS_LOG, "a") as log_file:
            log_file.write(json.dumps(log_entry) + "\n")

        self.reply(status, result)

    def reply(self, status, response_body):
        # response handler
        response_bytes = json.dumps(response_body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.end_headers()
        self.wfile.write(response_bytes)

def main():
    # keys from Vault through the Dapr secret store
    dapr.wait_until_ready()
    keys = dapr.get_secrets()
    os.makedirs(os.path.dirname(ACCESS_LOG) or ".", exist_ok=True)

    # HTTP server
    server = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    server.cipher = AESGCM(base64.b64decode(keys["enc_key"]))
    server.token = keys["analyst_token"]
    print("depseudo listening on :8000", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
