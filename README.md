# SecureExam — Streamlit Cryptography Project

## Features
- Teacher, Exam Controller and Attacker roles
- Registration/login with password-derived encryption for private key material
- Custom Miller–Rabin probable-prime test and RSA key generation
- RSA-CRT decryption
- ElGamal digital signatures
- AES-256-GCM file encryption
- SHA-256 integrity verification
- Attacker screen with intercepted ciphertext and a weak 48-bit RSA factorization demonstration

## Requirements
- Python 3.9+
- Packages in `requirements.txt`

## Run on Windows
```powershell
cd SecureExam_Streamlit
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```
Then open the local URL shown in the terminal (usually http://localhost:8501).

## First-time demo
1. Register an account with role **Exam Controller**.
2. Register a second account with role **Teacher**.
3. Login as Teacher, upload a file and select the controller.
4. Logout and login as Exam Controller; decrypt and verify the paper.
5. Register/login as Attacker to inspect intercepted ciphertext and run the weak-key attack demo.

## Important implementation notes
- RSA key generation and ElGamal signing are implemented in this project for cryptography-lab demonstration.
- AES-256-GCM is used for authenticated encryption. GCM detects ciphertext modification during decryption.
- Private key material is encrypted with AES-GCM using a key derived from the user's password via PBKDF2-HMAC-SHA256.
- SQLite stores account metadata and encrypted paper records. Paper bytes are stored only as ciphertext under `encrypted_storage/`.
- The weak-key attack uses two 24-bit primes and trial division. It is an intentionally weak demonstration key.
- The app is an educational prototype, not a production exam-delivery system. Production deployment requires HTTPS, stronger key management, access controls, audit logging, backups, secure deletion, and independent cryptographic review.
- Textbook RSA encryption is used for the AES key to make the RSA operation visible in the lab. Production systems should use RSA-OAEP or a modern hybrid encryption protocol.
- Miller–Rabin produces probable primes, not a mathematical proof of primality.
