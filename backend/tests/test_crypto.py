import pytest

from app.services.analysis import attack_ciphertext, simulate_strategy
from app.services.crypto import (
    build_modular_key,
    generate_rsa_keypair,
    modular_decrypt,
    modular_encrypt,
    rsa_decrypt,
    rsa_encrypt,
    xor_decrypt,
    xor_encrypt,
)
from app.services.number_theory import extended_gcd, gcd, mod_inverse, mod_pow, sieve_primes


def test_number_theory_primitives() -> None:
    assert gcd(54, 24) == 6
    assert extended_gcd(54, 24)[0] == 6
    assert mod_inverse(3, 11) == 4
    assert mod_pow(2, 10, 17) == 4
    assert sieve_primes(20) == [2, 3, 5, 7, 11, 13, 17, 19]


def test_rsa_roundtrip() -> None:
    keypair = generate_rsa_keypair(32)
    ciphertext = rsa_encrypt("hello", keypair)
    assert rsa_decrypt(ciphertext, keypair) == "hello"


def test_xor_roundtrip() -> None:
    ciphertext = xor_encrypt("lab", "key")
    assert xor_decrypt(ciphertext, "key") == "lab"


def test_modular_roundtrip() -> None:
    key = build_modular_key(257, 5, 19)
    ciphertext = modular_encrypt("crypto", key)
    assert modular_decrypt(ciphertext, key) == "crypto"


def test_modular_key_rejects_noninvertible_a() -> None:
    with pytest.raises(ValueError, match=r"gcd\(6, 258\) = 6"):
        build_modular_key(258, 6, 19)


def test_modular_key_requires_byte_sized_modulus() -> None:
    with pytest.raises(ValueError, match="at least 256"):
        build_modular_key(251, 5, 19)


def test_attack_and_strategy_outputs() -> None:
    result = attack_ciphertext("xor", xor_encrypt("abc", "k"), {"key_length": 1, "max_keys": 32})
    assert 0 <= result["success_probability"] <= 1
    strategy = simulate_strategy(["A", "B"], ["D1", "D2"], [[0.3, 0.8], [0.4, 0.2]])
    assert "recommendation" in strategy
