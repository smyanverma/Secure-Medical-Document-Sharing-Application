from cryptography.fernet import Fernet


STATIC_FERNET_KEY = b"eqR1t_d25qsmb4xRsuEnIU8tKxeRHzUC_Gl5mMEwOTA="

_fernet_instance = Fernet(STATIC_FERNET_KEY)


def encrypt_data(plain_text: str) -> str:
    if plain_text is None:
        raise ValueError("Cannot encrypt null plaintext payload.")
    encoded_plaintext = plain_text.encode("utf-8")
    encrypted_bytes = _fernet_instance.encrypt(encoded_plaintext)
    return encrypted_bytes.decode("utf-8")


def decrypt_data(cipher_text: str) -> str:
    if cipher_text is None:
        raise ValueError("Cannot decrypt null ciphertext payload.")
    encrypted_bytes = cipher_text.encode("utf-8")
    decrypted_bytes = _fernet_instance.decrypt(encrypted_bytes)
    return decrypted_bytes.decode("utf-8")
