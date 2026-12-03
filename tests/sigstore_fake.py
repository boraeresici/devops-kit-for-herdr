# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Test helper: a throwaway "Fulcio" CA and Sigstore v0.3 bundles with GitHub workflow
certificate extensions, so the pinned cosign can check identities offline (--trusted-root,
no transparency log). Needs the cryptography package; used only by tests/test_verify.py.
Technique from the Fable review of S3.2."""
import base64
import datetime as dt
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

FULCIO_OID = "1.3.6.1.4.1.57264.1."
EXT = {"issuer": 1, "trigger": 2, "sha": 3, "name": 4, "repo": 5, "ref": 6}


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def make(blob: bytes, san: str, ext: dict, bundle_path: str, root_path: str) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "hdk-test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "hdk-test-fulcio")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(True, None), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .sign(ca_key, hashes.SHA256()))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(name).public_key(leaf_key.public_key())
         .serial_number(2).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(minutes=30))
         .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)
         .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(san)]), True))
    for k, v in ext.items():
        b = b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(FULCIO_OID + str(EXT[k])), v.encode()), False)
    leaf = b.sign(ca_key, hashes.SHA256())
    sig = leaf_key.sign(blob, ec.ECDSA(hashes.SHA256()))
    with open(bundle_path, "w") as f:
        json.dump({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                   "verificationMaterial": {"certificate": {"rawBytes": _b64(leaf.public_bytes(serialization.Encoding.DER))}},
                   "messageSignature": {"messageDigest": {"algorithm": "SHA2_256",
                                                          "digest": _b64(hashlib.sha256(blob).digest())},
                                        "signature": _b64(sig)}}, f)
    with open(root_path, "w") as f:
        json.dump({"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                   "tlogs": [], "ctlogs": [], "timestampAuthorities": [],
                   "certificateAuthorities": [{
                       "subject": {"organization": "hdk-test", "commonName": "hdk-test-fulcio"},
                       "uri": "https://fulcio.example.invalid",
                       "certChain": {"certificates": [{"rawBytes": _b64(ca.public_bytes(serialization.Encoding.DER))}]},
                       "validFor": {"start": (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}}]}, f)
