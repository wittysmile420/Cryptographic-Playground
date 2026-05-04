from __future__ import annotations

import base64
import hashlib
import math
from dataclasses import dataclass

from .number_theory import factorize, gcd, generate_prime, is_probable_prime, mod_inverse, mod_pow


@dataclass
class RSAKeyPair:
    p: int
    q: int
    n: int
    phi: int
    e: int
    d: int


@dataclass
class ModularCipherKey:
    modulus: int
    a: int
    b: int
    inverse_a: int


def _chunk_size(modulus: int) -> int:
    return max(1, (modulus.bit_length() - 1) // 8)


def _bytes_to_blocks(data: bytes, modulus: int) -> list[int]:
    size = _chunk_size(modulus)
    blocks: list[int] = []
    for index in range(0, len(data), size):
        block = data[index : index + size]
        blocks.append(int.from_bytes(block, "big"))
    return blocks or [0]


def _blocks_to_bytes(blocks: list[int], modulus: int) -> bytes:
    size = _chunk_size(modulus)
    output = bytearray()
    for block in blocks:
        block_bytes = block.to_bytes(size, "big")
        output.extend(block_bytes.lstrip(b"\x00") or b"\x00")
    return bytes(output)


def generate_rsa_keypair(bit_length: int = 32, public_exponent: int = 65537) -> RSAKeyPair:
    if bit_length < 16:
        raise ValueError("RSA key size must be at least 16 bits for this lab")
    p = generate_prime(bit_length // 2)
    q = generate_prime(bit_length // 2)
    while q == p:
        q = generate_prime(bit_length // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = public_exponent
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1:
            e += 2
    d = mod_inverse(e, phi)
    return RSAKeyPair(p=p, q=q, n=n, phi=phi, e=e, d=d)


def rsa_keypair_from_parameters(parameters: dict[str, object]) -> RSAKeyPair:
    p = int(parameters.get("p", 0) or 0)
    q = int(parameters.get("q", 0) or 0)
    n = int(parameters.get("n", 0) or 0)
    phi = int(parameters.get("phi", 0) or 0)
    e = int(parameters.get("e", 65537) or 65537)
    d = int(parameters.get("d", 0) or 0)
    if p and q:
        n = n or p * q
        phi = phi or (p - 1) * (q - 1)
    if not d and phi:
        d = mod_inverse(e, phi)
    if not n or not e or not d:
        raise ValueError("RSA decryption requires n, e, and d, or factor parameters p and q")
    return RSAKeyPair(p=p, q=q, n=n, phi=phi, e=e, d=d)


def rsa_encrypt(plaintext: str, keypair: RSAKeyPair) -> str:
    data = plaintext.encode("utf-8")
    blocks = _bytes_to_blocks(data, keypair.n)
    encrypted = [mod_pow(block, keypair.e, keypair.n) for block in blocks]
    payload = ",".join(str(block) for block in encrypted).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii")


def rsa_decrypt(ciphertext: str, keypair: RSAKeyPair) -> str:
    decoded = base64.urlsafe_b64decode(ciphertext.encode("ascii")).decode("utf-8")
    blocks = [int(item) for item in decoded.split(",") if item]
    decrypted = [mod_pow(block, keypair.d, keypair.n) for block in blocks]
    return _blocks_to_bytes(decrypted, keypair.n).decode("utf-8", errors="replace")


def xor_encrypt(plaintext: str, key: str) -> str:
    data = plaintext.encode("utf-8")
    key_bytes = key.encode("utf-8") or b"\x00"
    encrypted = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(data))
    return base64.urlsafe_b64encode(encrypted).decode("ascii")


def xor_decrypt(ciphertext: str, key: str) -> str:
    data = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    key_bytes = key.encode("utf-8") or b"\x00"
    decrypted = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(data))
    return decrypted.decode("utf-8", errors="replace")


def build_modular_key(modulus: int, a: int, b: int) -> ModularCipherKey:
    if modulus < 256:
        raise ValueError("Modulus must be at least 256 so every plaintext byte can be represented")
    if gcd(a, modulus) != 1:
        raise ValueError(f"Parameter a must be coprime to the modulus; gcd({a}, {modulus}) = {gcd(a, modulus)}")
    return ModularCipherKey(modulus=modulus, a=a % modulus, b=b % modulus, inverse_a=mod_inverse(a, modulus))


def modular_encrypt(plaintext: str, key: ModularCipherKey) -> str:
    data = plaintext.encode("utf-8")
    encrypted = [(key.a * byte + key.b) % key.modulus for byte in data]
    return base64.urlsafe_b64encode(",".join(str(item) for item in encrypted).encode("utf-8")).decode("ascii")


def modular_decrypt(ciphertext: str, key: ModularCipherKey) -> str:
    decoded = base64.urlsafe_b64decode(ciphertext.encode("ascii")).decode("utf-8")
    blocks = [int(item) for item in decoded.split(",") if item]
    decrypted = [((value - key.b) * key.inverse_a) % key.modulus for value in blocks]
    return bytes(decrypted).decode("utf-8", errors="replace")


def rsa_strength_score(keypair: RSAKeyPair) -> float:
    factors = factorize(keypair.n)
    smallest_factor = min(factors) if factors else keypair.n
    size_score = min(1.0, keypair.n.bit_length() / 1024)
    structure_penalty = 0.0 if len(factors) == 2 and is_probable_prime(factors[0]) and is_probable_prime(factors[1]) else 0.35
    balance = 1.0 - min(0.7, abs(keypair.p - keypair.q) / keypair.n)
    return round(max(0.0, min(1.0, size_score * 0.6 + balance * 0.25 + (1.0 - structure_penalty) * 0.15)), 4)


def rsa_math_trace(plaintext: str, keypair: RSAKeyPair) -> dict[str, object]:
    blocks = _bytes_to_blocks(plaintext.encode("utf-8"), keypair.n)
    first_block = blocks[0]
    return {
        "p": keypair.p,
        "q": keypair.q,
        "n": keypair.n,
        "phi": keypair.phi,
        "e": keypair.e,
        "d": keypair.d,
        "block_size_bytes": _chunk_size(keypair.n),
        "first_block": first_block,
        "first_encryption_step": f"c = m^e mod n = {first_block}^{keypair.e} mod {keypair.n}",
    }
