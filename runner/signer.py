"""Sign JWT client assertions.

Two signers:
  * KeyVaultSigner: the private key is a non-exportable Azure Key Vault key.
    Key Vault does the RSA signature. The private key never leaves the vault.
  * PemSigner: a local PEM file. Use it only for local development and tests.

Both produce RS256 compact JWTs and expose the public key as a JWK, so the
setup script can register the public half in Okta.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from typing import Protocol


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int_to_b64url(value: int) -> str:
    return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class Signer(Protocol):
    kid: str

    def sign_rs256(self, signing_input: bytes) -> bytes: ...

    def public_jwk(self) -> dict: ...


def client_assertion(signer: Signer, client_id: str, token_url: str, lifetime: int = 300) -> str:
    """Build a private_key_jwt client assertion (RFC 7523) for `client_id`."""
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": signer.kid}
    claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": token_url,
        "iat": now,
        "exp": now + lifetime,
        "jti": str(uuid.uuid4()),
    }
    signing_input = (
        b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url(json.dumps(claims, separators=(",", ":")).encode())
    ).encode()
    return signing_input.decode() + "." + b64url(signer.sign_rs256(signing_input))


class KeyVaultSigner:
    """RSA key held in Azure Key Vault. Needs the 'Key Vault Crypto User' role."""

    def __init__(self, vault_url: str, key_name: str, credential=None):
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.keys.crypto import CryptographyClient

        credential = credential or DefaultAzureCredential()
        key = KeyClient(vault_url, credential).get_key(key_name)
        self._key = key
        self._crypto = CryptographyClient(key, credential)
        # The Key Vault key version is a stable, unique value. Use it as the JWK kid.
        self.kid = key.properties.version

    def sign_rs256(self, signing_input: bytes) -> bytes:
        from azure.keyvault.keys.crypto import SignatureAlgorithm

        digest = hashlib.sha256(signing_input).digest()
        return self._crypto.sign(SignatureAlgorithm.rs256, digest).signature

    def public_jwk(self) -> dict:
        jwk = self._key.key
        return {
            "kty": "RSA",
            "kid": self.kid,
            "alg": "RS256",
            "use": "sig",
            "n": b64url(jwk.n),
            "e": b64url(jwk.e),
        }


class PemSigner:
    """Local RSA private key in a PEM file. For development and tests only."""

    def __init__(self, pem_path: str, kid: str | None = None):
        from cryptography.hazmat.primitives import serialization

        with open(pem_path, "rb") as fh:
            self._key = serialization.load_pem_private_key(fh.read(), password=None)
        numbers = self._key.public_key().public_numbers()
        self._n, self._e = numbers.n, numbers.e
        self.kid = kid or hashlib.sha256(str(self._n).encode()).hexdigest()[:16]

    def sign_rs256(self, signing_input: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        return self._key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())

    def public_jwk(self) -> dict:
        return {
            "kty": "RSA",
            "kid": self.kid,
            "alg": "RS256",
            "use": "sig",
            "n": _int_to_b64url(self._n),
            "e": _int_to_b64url(self._e),
        }


def signer_from_env(prefix: str, env: dict) -> Signer:
    """Pick a signer from settings.

    <PREFIX>_KEY_NAME + KEY_VAULT_URL  -> KeyVaultSigner (recommended)
    <PREFIX>_PEM_PATH                  -> PemSigner (local development only)
    """
    key_name = env.get(f"{prefix}_KEY_NAME")
    pem_path = env.get(f"{prefix}_PEM_PATH")
    if key_name:
        vault = env.get("KEY_VAULT_URL")
        if not vault:
            raise SystemExit(f"{prefix}_KEY_NAME is set, so KEY_VAULT_URL is required.")
        return KeyVaultSigner(vault, key_name)
    if pem_path:
        return PemSigner(pem_path)
    raise SystemExit(f"Set {prefix}_KEY_NAME (Key Vault) or {prefix}_PEM_PATH (local dev).")
