from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes


def symmetric_demo(message: bytes):
    """Encrypt/decrypt using a symmetric key (same key for both)."""
    # Generate a random symmetric key
    key = Fernet.generate_key()
    f = Fernet(key)

    # Encrypt and decrypt
    ciphertext = f.encrypt(message)
    decrypted = f.decrypt(ciphertext)

    return key, ciphertext, decrypted


def asymmetric_demo(message: bytes):
    """Encrypt/decrypt using RSA (public/private key pair)."""
    # Generate RSA private key (includes public key)
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    # Encrypt with PUBLIC key
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )

    # Decrypt with PRIVATE key
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )

    # (Optional) serialize keys so you can print or save them
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return pem_private, pem_public, ciphertext, plaintext


def main():
    text = input("Enter a short message to encrypt: ")
    data = text.encode("utf-8")

    print("\n=== Symmetric encryption demo (Fernet / AES-based) ===")
    s_key, s_cipher, s_plain = symmetric_demo(data)
    print("Symmetric key (keep this secret!):")
    print(s_key.decode("utf-8"))
    print("\nSymmetric ciphertext:")
    print(s_cipher)
    print("Decrypted (symmetric):", s_plain.decode("utf-8"))

    print("\n=== Asymmetric encryption demo (RSA) ===")
    priv_pem, pub_pem, a_cipher, a_plain = asymmetric_demo(data)
    print("Public key (can be shared):")
    print(pub_pem.decode("utf-8"))
    print("Private key (must be kept secret):")
    print(priv_pem.decode("utf-8"))
    print("Asymmetric ciphertext:")
    print(a_cipher)
    print("Decrypted (asymmetric):", a_plain.decode("utf-8"))


if __name__ == "__main__":
    main()
