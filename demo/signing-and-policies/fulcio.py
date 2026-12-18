# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Create SCITT statements with one ephemeral GitHub Actions identity."""

import base64
import os
from pathlib import Path
from urllib.parse import quote

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pyscitt import crypto, verify

FULCIO_ROOT = "O6e2zE6VRp1NM0tJyyV62FNwdvqEsMqH_07P5qVGgME"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"


def request_chain(key: ec.EllipticCurvePrivateKey) -> list[str]:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    url = httpx.URL(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"])
    token = httpx.get(
        url.copy_set_param("audience", "sigstore"),
        headers={
            "Authorization": f"Bearer {os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']}"
        },
        timeout=30,
    ).raise_for_status()
    response = httpx.post(
        "https://fulcio.sigstore.dev/api/v2/signingCert",
        headers={"Authorization": f"Bearer {token.json()['value']}"},
        json={
            "certificateSigningRequest": base64.b64encode(
                csr.public_bytes(serialization.Encoding.PEM)
            ).decode("ascii")
        },
        timeout=30,
    ).raise_for_status()
    chain = response.json()["signedCertificateEmbeddedSct"]["chain"]["certificates"]
    if crypto.get_cert_fingerprint_b64url(chain[-1]) != FULCIO_ROOT:
        raise ValueError("Expected the production Sigstore Fulcio root")
    return chain


def main() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    chain = request_chain(key)
    issuer = (
        f"did:x509:0:sha256:{FULCIO_ROOT}::fulcio:issuer:{quote(OIDC_ISSUER, safe='')}"
    )
    repository = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}"
    repo_issuer = f"{issuer}::fulcio:source-repository-uri:{quote(repository, safe='')}"
    private_key = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    out = Path("out")
    out.mkdir(exist_ok=True)
    for number, did in enumerate((issuer, issuer, repo_issuer), start=1):
        print(f"Sample {number} CWT issuer: {did}")
        signer = crypto.Signer(private_key, issuer=did, x5c=chain)
        subject = f"urn:scitt:example:{number}"
        statement = crypto.sign_json_statement(
            signer,
            {"sample": number, "commit": os.environ["GITHUB_SHA"]},
            content_type="application/json",
            feed=subject,
            cwt=True,
        )
        verify.verify_cose_sign1(statement, crypto.get_cert_public_key(chain[0]))
        (out / f"sample-{number}.cose").write_bytes(statement)


if __name__ == "__main__":
    main()
