"""
Generate self-signed SSL certificate for HTTPS support
Run this script once before starting the app with HTTPS
"""

import os
import subprocess
import sys
import ipaddress

def generate_ssl_certificates():
    """Generate self-signed SSL certificates using OpenSSL"""

    cert_dir = os.path.dirname(os.path.abspath(__file__))
    cert_file = os.path.join(cert_dir, 'cert.pem')
    key_file = os.path.join(cert_dir, 'key.pem')

    # Check if certificates already exist
    if os.path.exists(cert_file) and os.path.exists(key_file):
        print("SSL certificates already exist:")
        print(f"  Certificate: {cert_file}")
        print(f"  Private Key: {key_file}")

        response = input("\nRegenerate certificates? (y/N): ").strip().lower()
        if response != 'y':
            print("Using existing certificates.")
            return True

    print("Generating self-signed SSL certificate...")
    print("-" * 40)

    # Try using Python's cryptography library first
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        import datetime

        # Generate private key
        print("Generating RSA private key (2048 bits)...")
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )

        # Generate certificate
        print("Generating self-signed certificate...")
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Security"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "IDS"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "N45 IDS"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ])

        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.utcnow()
        ).not_valid_after(
            datetime.datetime.utcnow() + datetime.timedelta(days=365)
        ).add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.DNSName("127.0.0.1"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        ).sign(key, hashes.SHA256(), default_backend())

        # Write private key
        with open(key_file, "wb") as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))

        # Write certificate
        with open(cert_file, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

        print("-" * 40)
        print("SSL certificates generated successfully!")
        print(f"  Certificate: {cert_file}")
        print(f"  Private Key: {key_file}")
        print(f"  Valid for: 365 days")
        print("\nNote: This is a self-signed certificate.")
        print("Your browser will show a security warning - this is expected.")
        return True

    except ImportError:
        print("Python 'cryptography' library not found.")
        print("Trying OpenSSL command line...")

    # Fallback to OpenSSL command
    try:
        cmd = [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048',
            '-keyout', key_file,
            '-out', cert_file,
            '-days', '365',
            '-nodes',
            '-subj', '/CN=localhost/O=N45 IDS/C=US'
        ]

        result = subprocess.run(cmd, capture_output=True, text=True)

        if result.returncode == 0:
            print("-" * 40)
            print("SSL certificates generated successfully!")
            print(f"  Certificate: {cert_file}")
            print(f"  Private Key: {key_file}")
            return True
        else:
            print(f"OpenSSL error: {result.stderr}")
            return False

    except FileNotFoundError:
        print("\nERROR: Neither 'cryptography' library nor OpenSSL found.")
        print("\nTo generate SSL certificates, install one of:")
        print("  1. pip install cryptography")
        print("  2. Install OpenSSL and add to PATH")
        return False


if __name__ == '__main__':
    success = generate_ssl_certificates()

    if success:
        print("\n" + "=" * 50)
        print("To run the app with HTTPS:")
        print("  python app.py")
        print("\nAccess the dashboard at:")
        print("  https://localhost:5000")
        print("=" * 50)
    else:
        print("\nSSL certificate generation failed.")
        print("The app will run with HTTP only.")

    sys.exit(0 if success else 1)
