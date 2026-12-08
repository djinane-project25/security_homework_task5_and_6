import hashlib
import secrets
import hmac
import json
import os
import getpass

PASSWORD_FILE = "passwords.json"
MANIFEST_FILE = "file_manifest.json"
ITERATIONS = 600000
CHUNK_SIZE = 4096

def register_password():
    print("\n--- Register a Password ---")
    password = getpass.getpass("Enter a test password: ")
    if not password:
        print("Password cannot be empty.")
        return

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        ITERATIONS
    )

    data = {
        "salt": salt.hex(),
        "hash": password_hash.hex(),
        "iterations": ITERATIONS
    }

    with open(PASSWORD_FILE, "w") as file:
        json.dump(data, file, indent=4)

    print("Password registered successfully!")
    print("Only the salt, hash and iteration count were saved.")


# 2. Verify a password
def verify_password():
    print("\n--- Verify a Password ---")

    if not os.path.exists(PASSWORD_FILE):
        print("No password record found. Register first.")
        return

    with open(PASSWORD_FILE, "r") as file:
        data = json.load(file)

    password = getpass.getpass("Enter your test password: ")

    salt = bytes.fromhex(data["salt"])
    stored_hash = bytes.fromhex(data["hash"])
    iterations = data["iterations"]

    entered_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations
    )

    if hmac.compare_digest(entered_hash, stored_hash):
        print("Password verified successfully!")
    else:
        print("Incorrect password!")


# 3. Calculate file hash
def calculate_file_hash():
    print("\n--- Calculate File Hash ---")

    file_path = input("Enter file path: ").strip()

    if not os.path.isfile(file_path):
        print("Error: File not found.")
        return

    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            while True:
                chunk = file.read(CHUNK_SIZE)

                if not chunk:
                    break

                sha256.update(chunk)

        digest = sha256.hexdigest()

        manifest = {
            "filename": os.path.basename(file_path),
            "filepath": os.path.abspath(file_path),
            "sha256": digest
        }

        with open(MANIFEST_FILE, "w") as file:
            json.dump(manifest, file, indent=4)

        print("File hash calculated successfully!")
        print("SHA-256:", digest)
        print("Manifest saved in", MANIFEST_FILE)

    except OSError as error:
        print("File error:", error)


# 4. Verify file integrity
def verify_file_integrity():
    print("\n--- Verify File Integrity ---")

    if not os.path.exists(MANIFEST_FILE):
        print("Error: No file manifest found.")
        return

    try:
        with open(MANIFEST_FILE, "r") as file:
            manifest = json.load(file)

        file_path = manifest["filepath"]
        reference_hash = manifest["sha256"]

        if not os.path.isfile(file_path):
            print("Error: File not found.")
            return

        sha256 = hashlib.sha256()

        with open(file_path, "rb") as file:
            while True:
                chunk = file.read(CHUNK_SIZE)

                if not chunk:
                    break

                sha256.update(chunk)

        current_hash = sha256.hexdigest()

        if hmac.compare_digest(current_hash, reference_hash):
            print("File is unchanged. Integrity verified!")
        else:
            print("WARNING: File has been modified!")

    except (OSError, KeyError, ValueError, TypeError) as error:
        print("Verification error:", error)


# 5. Demonstrate the avalanche effect
def demonstrate_avalanche_effect():
    print("\n--- Avalanche Effect Demonstration ---")

    message1 = "Hello World"
    message2 = "Hello world"

    hash1 = hashlib.sha256(
        message1.encode('utf-8')
    ).digest()

    hash2 = hashlib.sha256(
        message2.encode('utf-8')
    ).digest()
    # Count different bits
    different_bits = sum(
        (byte1 ^ byte2).bit_count()
        for byte1, byte2 in zip(hash1, hash2)
    )

    print("Message 1:", message1)
    print("Message 2:", message2)

    print("\nSHA-256 Hash 1:", hash1.hex())
    print("SHA-256 Hash 2:", hash2.hex())

    print("\nDifferent bits:", different_bits)
    print("Total bits: 256")

    percentage = (different_bits / 256) * 100
    print("Difference percentage: {:.2f}%".format(percentage))


# Main menu
def main():
    while True:
        print("\n======================================")
        print(" SECURE PASSWORD AND FILE INTEGRITY")
        print("              MANAGER")
        print("======================================")
        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate avalanche effect")
        print("0. Exit")
        print("======================================")

        choice = input("Enter your choice: ").strip()

        if choice == "1":
            register_password()

        elif choice == "2":
            verify_password()

        elif choice == "3":
            calculate_file_hash()

        elif choice == "4":
            verify_file_integrity()

        elif choice == "5":
            demonstrate_avalanche_effect()

        elif choice == "0":
            print("Exiting application. Goodbye!")
            break

        else:
            print("Invalid choice! Please select a valid option.")

if __name__ == "__main__":
    main()