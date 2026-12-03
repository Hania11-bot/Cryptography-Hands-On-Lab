# Cryptography Hands-On Lab

A beginner-friendly Python lab demonstrating:
- Symmetric encryption and decryption with Fernet (authenticated encryption)
- SHA-256 hashing
- Password hashing and verification with PBKDF2-HMAC-SHA256
- RSA public-key encryption/decryption with OAEP
- RSA digital signatures and verification with PSS

## Requirements
- Python 3.9 or newer
- `cryptography` Python package

## Run on Windows
1. Extract this folder.
2. Open Command Prompt in this folder.
3. Install the library: `py -m pip install -r requirements.txt`
4. Start the program: `py main.py`

You can also open `main.py` in Python IDLE and press F5 after installing the package for the same Python interpreter.

## Generated files and key safety
The program creates `fernet.key`, `private_key.pem`, and `public_key.pem` when required.
- Keep `fernet.key` and `private_key.pem` private. Do not upload them to GitHub.
- `public_key.pem` is designed to be shared, but this sample `.gitignore` excludes only the secret keys.
- If a secret key is lost, data encrypted with it may not be recoverable.
- These demonstrations use temporary sample data. Do not enter real passwords or confidential information.

## Learning notes
Hashing is one-way and is not encryption. PBKDF2 is shown as a password-based key derivation method; production applications should use a well-reviewed password-storage design and appropriate parameters. RSA is demonstrated with OAEP for encryption and PSS for signatures. Real systems often use hybrid encryption for larger data and established protocols rather than custom cryptographic designs.

Educational use only. Run locally with data you own or are authorized to test.
