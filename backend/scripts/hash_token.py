"""Generate a random access token and the SHA-256 digest to put in config.

Usage: python scripts/hash_token.py            # new random token
       python scripts/hash_token.py <token>    # hash an existing token
Give the token to the user over a secure channel; store only the digest.
"""

import hashlib
import secrets
import sys

token = sys.argv[1] if len(sys.argv) > 1 else secrets.token_urlsafe(32)
print(f"token:        {token}")
print(f"token_sha256: {hashlib.sha256(token.encode()).hexdigest()}")
