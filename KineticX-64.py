import hashlib
import os

BLOCK_SIZE = 8  # 64-bit blocks

def pad(data: bytes) -> bytes:
    """PKCS7 padding"""
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad_len]) * pad_len

def unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len > BLOCK_SIZE:
        raise ValueError("Invalid padding")
    return data[:-pad_len]

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def round_function(right, subkey):
    """Mixing with SHA-256 for diffusion"""
    return hashlib.sha256(subkey + right).digest()[:BLOCK_SIZE]

def generate_subkeys(key: bytes, rounds=16):
    subkeys = []
    for i in range(rounds):
        subkey = hashlib.sha256(key + i.to_bytes(1, "big")).digest()[:BLOCK_SIZE]
        subkeys.append(subkey)
    return subkeys

def feistel_encrypt_block(block, subkeys):
    """Feistel encryption (left-right swap each round)"""
    left, right = block[:4], block[4:]
    for subkey in subkeys:
        new_left = right
        new_right = xor_bytes(left, round_function(right, subkey))
        left, right = new_left, new_right
    return left + right  # no final swap

def feistel_decrypt_block(block, subkeys):
    """Feistel decryption (reverse order, mirrored ops)"""
    left, right = block[:4], block[4:]
    for subkey in reversed(subkeys):
        new_right = left
        new_left = xor_bytes(right, round_function(left, subkey))
        left, right = new_left, new_right
    return left + right

def kinetic_encrypt(plaintext: str, key: str, iv=None) -> bytes:
    """Encrypt plaintext in CBC mode"""
    key_bytes = key.encode()
    subkeys = generate_subkeys(key_bytes)
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    elif len(iv) != BLOCK_SIZE:
        raise ValueError("IV must be 8 bytes")

    data = pad(plaintext.encode())
    ciphertext = b""
    prev = iv

    for i in range(0, len(data), BLOCK_SIZE):
        block = data[i:i+BLOCK_SIZE]
        xored = xor_bytes(block, prev)
        enc = feistel_encrypt_block(xored, subkeys)
        ciphertext += enc
        prev = enc

    return iv + ciphertext

def kinetic_decrypt(ciphertext: bytes, key: str) -> str:
    """Decrypt ciphertext in CBC mode"""
    key_bytes = key.encode()
    subkeys = generate_subkeys(key_bytes)
    iv = ciphertext[:BLOCK_SIZE]
    ciphertext_blocks = [ciphertext[i:i+BLOCK_SIZE] for i in range(BLOCK_SIZE, len(ciphertext), BLOCK_SIZE)]

    plaintext = b""
    prev = iv
    for block in ciphertext_blocks:
        dec = feistel_decrypt_block(block, subkeys)
        xored = xor_bytes(dec, prev)
        plaintext += xored
        prev = block

    return unpad(plaintext).decode("utf-8")

# === DEMO ===
if __name__ == "__main__":
    key = "KINETICKEY"
    plaintext = "KINETIC ENERGY FLOWS ACROSS SYSTEMS"
    ciphertext = kinetic_encrypt(plaintext, key)
    decrypted = kinetic_decrypt(ciphertext, key)
    print("Key:", key)
    print("Plaintext:", plaintext)
    print("Ciphertext (hex):", ciphertext.hex())
    print("Decrypted:", decrypted)
