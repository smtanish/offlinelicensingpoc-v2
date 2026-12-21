"""Self-signed TLS certificate for the issuer in the TEST setup (production uses a proper certificate).

  python scripts/make_tls_cert.py KEY_OUT CERT_OUT [extra hostnames...]
"""
import ipaddress
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def main() -> int:
    key_out, cert_out, *extra = sys.argv[1:]
    key = ec.generate_private_key(ec.SECP256R1())
    names = {"localhost", socket.gethostname(), *extra}
    alt = [x509.DNSName(n) for n in sorted(names)] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "innefu-issuer (test)")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    Path(key_out).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    Path(cert_out).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"wrote {key_out} and {cert_out} for {sorted(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
