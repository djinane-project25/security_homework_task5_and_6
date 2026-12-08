import os
import json
import base64
import getpass

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag


# ==========================================
# 1. Generate RSA Key Pairs
# ==========================================

def generate_keys():

    os.makedirs("keys", exist_ok=True)

    print("\n[1] Generating RSA key pairs...")

    alice_password = getpass.getpass(
        "Create a password for Alice's private key: "
    )

    bob_password = getpass.getpass(
        "Create a password for Bob's private key: "
    )

    if not alice_password or not bob_password:
        raise ValueError("Passwords cannot be empty.")

    # Generate Alice keys
    alice_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    alice_public = alice_private.public_key()

    # Generate Bob keys
    bob_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    bob_public = bob_private.public_key()

    # Save Alice private key (encrypted)
    with open("keys/alice_private.pem", "wb") as file:
        file.write(
            alice_private.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(
                    alice_password.encode()
                )
            )
        )

    # Save Bob private key (encrypted)
    with open("keys/bob_private.pem", "wb") as file:
        file.write(
            bob_private.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(
                    bob_password.encode()
                )
            )
        )

    # Save Alice public key
    with open("keys/alice_public.pem", "wb") as file:
        file.write(
            alice_public.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    # Save Bob public key
    with open("keys/bob_public.pem", "wb") as file:
        file.write(
            bob_public.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    print("[1] Key pairs generated successfully.")

    return alice_private, bob_private, alice_public, bob_public


# ==========================================
# 2. Prepare Medical Document
# ==========================================

def prepare_document():

    filename = "medical_report.txt"

    if not os.path.exists(filename):

        with open(filename, "w", encoding="utf-8") as file:

            file.write(
                "Patient: Test Patient\n"
                "Age: 35\n"
                "Report: General examination completed.\n"
                "Status: Stable.\n"
            )

    with open(filename, "rb") as file:
        document = file.read()

    print("[2] Original medical document loaded.")

    return document


# ==========================================
# 3. Digital Signature
# ==========================================

def sign_document(document, alice_private):

    signature = alice_private.sign(
        document,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    print("[3] Digital signature created by Dr. Alice.")

    return signature


# ==========================================
# 4. Hybrid Encryption
# ==========================================

def encrypt_document(document, bob_public, signature):

    # Generate AES-256 key
    aes_key = AESGCM.generate_key(bit_length=256)
    # Generate 96-bit nonce
    nonce = os.urandom(12)

    # Encrypt document with AES-GCM
    aes = AESGCM(aes_key)

    encrypted_document = aes.encrypt(
        nonce,
        document,
        None
    )

    print("[4] Document encrypted with AES-256-GCM.")

    # Encrypt AES key with Bob's public key
    encrypted_key = bob_public.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    print("[5] AES key encrypted with Dr. Bob's RSA public key.")

    # Create package
    package = {
        "nonce": base64.b64encode(nonce).decode(),
        "encrypted_key": base64.b64encode(encrypted_key).decode(),
        "encrypted_document": base64.b64encode(
            encrypted_document
        ).decode(),
        "signature": base64.b64encode(signature).decode()
    }

    with open("medical_package.json", "w", encoding="utf-8") as file:
        json.dump(package, file, indent=4)

    print("[6] Secure package saved: medical_package.json")


# ==========================================
# 5. Receive and Decrypt Document
# ==========================================

def receive_package(bob_private, alice_public):

    with open("medical_package.json", "r", encoding="utf-8") as file:
        package = json.load(file)

    # Decode Base64 information
    nonce = base64.b64decode(package["nonce"])

    encrypted_key = base64.b64decode(
        package["encrypted_key"]
    )

    encrypted_document = base64.b64decode(
        package["encrypted_document"]
    )

    signature = base64.b64decode(
        package["signature"]
    )

    # Recover AES key using Bob's private key
    aes_key = bob_private.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    print("AES key recovered successfully.")

    # Decrypt document
    aes = AESGCM(aes_key)

    document = aes.decrypt(
        nonce,
        encrypted_document,
        None
    )

    print("Document decrypted successfully.")

    # Save decrypted document
    with open("decrypted_report.txt", "wb") as file:
        file.write(document)

    # Verify Alice's signature
    try:

        alice_public.verify(
            signature,
            document,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("Signature verification: VALID")
        print("The document is authentic and has not been modified.")

    except InvalidSignature:

        print("Signature verification: INVALID")


# ==========================================
# 6. Tampering Test
# ==========================================

def tampering_test(bob_private, alice_public):

    print("\n--- Tampering Test ---")

    with open("medical_package.json", "r", encoding="utf-8") as file:
        package = json.load(file)

    # Test 1: Modify encrypted payload
    encrypted_data = bytearray(
        base64.b64decode(package["encrypted_document"])
    )

    encrypted_data[0] ^= 1

    try:

        aes_key = bob_private.decrypt(
            base64.b64decode(package["encrypted_key"]),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        aes = AESGCM(aes_key)

        aes.decrypt(
            base64.b64decode(package["nonce"]),
            bytes(encrypted_data),
            None
        )

        print("Encrypted payload: No tampering detected.")

    except InvalidTag:

        print("Encrypted payload: TAMPERING DETECTED!")
        print("AES-GCM authentication failed.")

    # Test 2: Modify decrypted document
    with open("decrypted_report.txt", "rb") as file:
        document = file.read()

    modified_document = document + b"\nModified by attacker."

    try:
        alice_public.verify(
            base64.b64decode(package["signature"]),
            modified_document,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("Modified document: Signature VALID.")

    except InvalidSignature:

        print("Modified document: SIGNATURE INVALID!")
        print("Document integrity verification failed.")


# ==========================================
# 7. Main Program
# ==========================================

def main():

    print("====================================")
    print(" SECURE MEDICAL DOCUMENT EXCHANGE")
    print("====================================")

    try:

        # Generate keys
        alice_private, bob_private, alice_public, bob_public = generate_keys()

        # Prepare document
        document = prepare_document()

        # Alice signs document
        signature = sign_document(
            document,
            alice_private
        )

        # Encrypt document and create package
        encrypt_document(
            document,
            bob_public,
            signature
        )

        # Bob receives the package
        print("\n--- Recipient side: Dr. Bob ---")

        receive_package(
            bob_private,
            alice_public
        )

        # Test tampering
        tampering_test(
            bob_private,
            alice_public
        )

    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:

        print("Application error:", error)

    except Exception as error:

        print("Application error:", error)


# Run the program
main()