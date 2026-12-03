"""
Cryptography Hands-On Lab
Educational demonstrations using the Python cryptography library.
Use only with test data in a controlled learning environment.
"""
import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEY_FILE = Path("fernet.key")
PRIVATE_KEY_FILE = Path("private_key.pem")
PUBLIC_KEY_FILE = Path("public_key.pem")


def load_or_create_fernet():
    if KEY_FILE.exists():
        key = KEY_FILE.read_bytes()
    else:
        key = Fernet.generate_key()
        KEY_FILE.write_bytes(key)
        print("Created fernet.key. Keep this key private and backed up securely.")
    return Fernet(key)


def symmetric_encrypt():
    f = load_or_create_fernet()
    message = input("Enter test text to encrypt: ").encode("utf-8")
    token = f.encrypt(message)
    print("\nEncrypted token (save it for the decrypt option):")
    print(token.decode("utf-8"))


def symmetric_decrypt():
    f = load_or_create_fernet()
    token = input("Paste the encrypted token: ").strip().encode("utf-8")
    try:
        print("\nDecrypted text:", f.decrypt(token).decode("utf-8"))
    except InvalidToken:
        print("Decryption failed: token or key is invalid, or data was changed.")


def hash_text():
    message = input("Enter text to hash: ").encode("utf-8")
    print("SHA-256:", hashlib.sha256(message).hexdigest())
    print("A hash is one-way; it is not decrypted.")


def password_demo():
    password = input("Enter a sample password (do not use a real account password): ").encode()
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
    derived = kdf.derive(password)
    print("Salt (base64):", base64.b64encode(salt).decode())
    print("PBKDF2-HMAC-SHA256 derived value:", base64.b64encode(derived).decode())
    check = input("Re-enter the sample password to verify: ").encode()
    verify_kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
    try:
        verify_kdf.verify(check, derived)
        print("Password verification: MATCH")
    except Exception:
        print("Password verification: NO MATCH")
    print("For a real application, store the salt and derived value; never store plain passwords.")


def load_or_create_rsa_keys():
    if PRIVATE_KEY_FILE.exists() and PUBLIC_KEY_FILE.exists():
        private_key = serialization.load_pem_private_key(PRIVATE_KEY_FILE.read_bytes(), password=None)
        public_key = serialization.load_pem_public_key(PUBLIC_KEY_FILE.read_bytes())
        return private_key, public_key

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    PRIVATE_KEY_FILE.write_bytes(private_bytes)
    PUBLIC_KEY_FILE.write_bytes(public_bytes)
    print("Generated RSA key pair. Keep private_key.pem secret; public_key.pem may be shared.")
    return private_key, private_key.public_key()


def rsa_encrypt_decrypt():
    private_key, public_key = load_or_create_rsa_keys()
    message = input("Enter a short test message (RSA demo): ").encode("utf-8")
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    print("Ciphertext (base64):", base64.b64encode(ciphertext).decode())
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    print("Decrypted message:", plaintext.decode("utf-8"))


def digital_signature_demo():
    private_key, public_key = load_or_create_rsa_keys()
    message = input("Enter a test message to sign: ").encode("utf-8")
    signature = private_key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    print("Signature (base64):", base64.b64encode(signature).decode())
    try:
        public_key.verify(
            signature, message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("Signature verification: VALID")
    except Exception:
        print("Signature verification: INVALID")


def main():
    while True:
        print("\n=== CRYPTOGRAPHY HANDS-ON LAB ===")
        print("1. Symmetric encryption (Fernet)")
        print("2. Symmetric decryption (Fernet)")
        print("3. SHA-256 text hashing")
        print("4. Password hashing and verification (PBKDF2)")
        print("5. RSA public-key encryption and decryption")
        print("6. Digital signature and verification (RSA-PSS)")
        print("0. Exit")
        choice = input("Choose an option: ").strip()
        if choice == "1":
            symmetric_encrypt()
        elif choice == "2":
            symmetric_decrypt()
        elif choice == "3":
            hash_text()
        elif choice == "4":
            password_demo()
        elif choice == "5":
            rsa_encrypt_decrypt()
        elif choice == "6":
            digital_signature_demo()
        elif choice == "0":
            print("Lab closed.")
            break
        else:
            print("Invalid choice. Select 0 to 6.")


if __name__ == "__main__":
    main()
