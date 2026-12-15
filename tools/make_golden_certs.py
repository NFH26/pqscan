"""Create the certificate fixtures the golden file is scored from.

Run once. The private keys are thrown away, so a second run makes different certificates and
the golden file has to be rewritten with them (tools/golden.py --write). That is why the PEM
files are committed and this script is not part of any test run.

    uv run --extra dev python tools/make_golden_certs.py
    uv run --extra dev python tools/golden.py --write

Every certificate carries fixed dates. The scorer compares notAfter with the profile's
milestones, so a fixture that moved with the clock would move the golden file with it.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

OUT = Path(__file__).resolve().parent.parent / "tests" / "golden" / "certs"
START = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject: str, issuer: str, public_key, signing_key, algorithm, *,
                 not_after: dt.datetime, ca: bool, serial: int, sans: list[str] | None = None) -> str:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(START)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in sans]), critical=False
        )
    certificate = builder.sign(signing_key, algorithm)
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _write(name: str, pems: list[str]) -> None:
    (OUT / f"{name}.pem").write_text("".join(pems), encoding="ascii")
    print(f"wrote {name}.pem ({len(pems)} certificate(s))")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    def year(value: int) -> dt.datetime:
        return dt.datetime(value, 6, 1, tzinfo=dt.UTC)

    # 1. RSA-2048 leaf, RSA-2048 intermediate, RSA-4096 root. SHA-256 below the root.
    root = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    inter = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _write("rsa2048-chain", [
        _certificate("www.golden.example", "Golden RSA Issuing CA", leaf.public_key(), inter,
                     hashes.SHA256(), not_after=year(2027), ca=False, serial=101,
                     sans=["www.golden.example"]),
        _certificate("Golden RSA Issuing CA", "Golden RSA Root", inter.public_key(), root,
                     hashes.SHA256(), not_after=year(2030), ca=True, serial=102),
        _certificate("Golden RSA Root", "Golden RSA Root", root.public_key(), root,
                     hashes.SHA384(), not_after=year(2045), ca=True, serial=103),
    ])

    # 2. RSA-3072 leaf with SHA-384, valid past the 2028 milestone.
    leaf3072 = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    _write("rsa3072-chain", [
        _certificate("rsa3072.golden.example", "Golden RSA Issuing CA", leaf3072.public_key(), inter,
                     hashes.SHA384(), not_after=year(2029), ca=False, serial=201,
                     sans=["rsa3072.golden.example"]),
        _certificate("Golden RSA Issuing CA", "Golden RSA Root", inter.public_key(), root,
                     hashes.SHA384(), not_after=year(2030), ca=True, serial=202),
    ])

    # 3. ECDSA P-256 leaf under a P-384 intermediate.
    ec_inter = ec.generate_private_key(ec.SECP384R1())
    ec_leaf256 = ec.generate_private_key(ec.SECP256R1())
    _write("ecdsa-p256-chain", [
        _certificate("p256.golden.example", "Golden ECC Issuing CA", ec_leaf256.public_key(), ec_inter,
                     hashes.SHA256(), not_after=year(2027), ca=False, serial=301,
                     sans=["p256.golden.example"]),
        _certificate("Golden ECC Issuing CA", "Golden ECC Root", ec_inter.public_key(), ec_inter,
                     hashes.SHA384(), not_after=year(2035), ca=True, serial=302),
    ])

    # 4. ECDSA P-384 leaf with SHA-384, valid past the 2030 milestone.
    ec_leaf384 = ec.generate_private_key(ec.SECP384R1())
    _write("ecdsa-p384-chain", [
        _certificate("p384.golden.example", "Golden ECC Issuing CA", ec_leaf384.public_key(), ec_inter,
                     hashes.SHA384(), not_after=year(2032), ca=False, serial=401,
                     sans=["p384.golden.example"]),
        _certificate("Golden ECC Issuing CA", "Golden ECC Root", ec_inter.public_key(), ec_inter,
                     hashes.SHA384(), not_after=year(2035), ca=True, serial=402),
    ])

    # 4b. ECDSA P-384 leaf signed with SHA-256. Key and curve are fine at every ISM level, so
    #     whatever a level says about this chain is about the hash alone.
    ec_leaf384_sha256 = ec.generate_private_key(ec.SECP384R1())
    _write("ecdsa-p384-sha256-chain", [
        _certificate("p384-sha256.golden.example", "Golden ECC Issuing CA", ec_leaf384_sha256.public_key(), ec_inter,
                     hashes.SHA256(), not_after=year(2027), ca=False, serial=411,
                     sans=["p384-sha256.golden.example"]),
        _certificate("Golden ECC Issuing CA", "Golden ECC Root", ec_inter.public_key(), ec_inter,
                     hashes.SHA384(), not_after=year(2035), ca=True, serial=412),
    ])

    # 5. A lone self-signed Ed25519 certificate.
    ed_key = ed25519.Ed25519PrivateKey.generate()
    _write("ed25519-selfsigned", [
        _certificate("ed25519.golden.example", "ed25519.golden.example", ed_key.public_key(), ed_key,
                     None, not_after=year(2027), ca=False, serial=501),
    ])

    # 6 and 7. ML-DSA chains, one per approved parameter set.
    for label, generator, serial in (
        ("mldsa87", mldsa.MLDSA87PrivateKey, 600),
        ("mldsa65", mldsa.MLDSA65PrivateKey, 700),
    ):
        pq_root = generator.generate()
        pq_leaf = generator.generate()
        _write(f"{label}-chain", [
            _certificate(f"{label}.golden.example", f"Golden {label} Root", pq_leaf.public_key(),
                         pq_root, None, not_after=year(2027), ca=False, serial=serial + 1,
                         sans=[f"{label}.golden.example"]),
            _certificate(f"Golden {label} Root", f"Golden {label} Root", pq_root.public_key(),
                         pq_root, None, not_after=year(2035), ca=True, serial=serial + 2),
        ])


if __name__ == "__main__":
    main()
