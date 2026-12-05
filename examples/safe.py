"""EXAMPLE — clean code. The ARES scanner should find 0 issues here."""
import hashlib
import os
import secrets

API_KEY = os.environ["ARES_API_KEY"]  # from the environment, not hardcoded
print(hashlib.sha256(b"password").hexdigest())
print(secrets.token_hex(16))
print("https://example.com")
