from __future__ import annotations

import base64
import hashlib
import itertools
import math
import time
from dataclasses import dataclass
from typing import Any

from .crypto import (
    RSAKeyPair,
    ModularCipherKey,
    build_modular_key,
    generate_rsa_keypair,
    modular_decrypt,
    modular_encrypt,
    rsa_decrypt,
    rsa_encrypt,
    rsa_strength_score,
    xor_decrypt,
    xor_encrypt,
)
from .number_theory import factorize, gcd, key_space_size, mod_inverse


@dataclass
class AttackResult:
    success_probability: float
    time_to_compromise: float
    attack_efficiency_score: float
    weakness_classification: str
    details: dict[str, Any]


def _printable_score(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(ch.isprintable() for ch in text)
    return printable / len(text)


def _xor_bruteforce(ciphertext: str, key_length: int = 1, max_keys: int = 256) -> tuple[str, str, float]:
    raw = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    best_plaintext = ""
    best_key = ""
    best_score = -1.0
    attempts = 0
    start = time.perf_counter()
    if key_length <= 1:
        for candidate in range(min(max_keys, 256)):
            attempts += 1
            key_byte = bytes([candidate])
            plaintext = bytes(byte ^ key_byte[index % len(key_byte)] for index, byte in enumerate(raw)).decode(
                "utf-8", errors="replace"
            )
            score = _printable_score(plaintext)
            if score > best_score:
                best_score = score
                best_plaintext = plaintext
                best_key = f"{candidate:02x}"
    else:
        alphabet = range(32, 127)
        for candidate in itertools.product(alphabet, repeat=min(key_length, 2)):
            attempts += 1
            key_bytes = bytes(candidate)
            plaintext = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(raw)).decode(
                "utf-8", errors="replace"
            )
            score = _printable_score(plaintext)
            if score > best_score:
                best_score = score
                best_plaintext = plaintext
                best_key = key_bytes.hex()
            if attempts >= max_keys:
                break
    return best_plaintext, best_key, time.perf_counter() - start


def _rsa_attack(ciphertext: str, parameters: dict[str, Any]) -> AttackResult:
    keypair = RSAKeyPair(
        p=int(parameters.get("p", 0) or 0),
        q=int(parameters.get("q", 0) or 0),
        n=int(parameters.get("n", 0) or 0),
        phi=int(parameters.get("phi", 0) or 0),
        e=int(parameters.get("e", 65537)),
        d=int(parameters.get("d", 0) or 0),
    )
    if not keypair.n and keypair.p and keypair.q:
        keypair.n = keypair.p * keypair.q
        keypair.phi = (keypair.p - 1) * (keypair.q - 1)
        if not keypair.d and keypair.e:
            keypair.d = mod_inverse(keypair.e, keypair.phi)
    start = time.perf_counter()
    factors = factorize(keypair.n) if keypair.n else []
    if len(factors) >= 2:
        p, q = factors[:2]
        phi = (p - 1) * (q - 1)
        d = mod_inverse(keypair.e, phi)
        recovered = RSAKeyPair(p=p, q=q, n=p * q, phi=phi, e=keypair.e, d=d)
        plaintext = rsa_decrypt(ciphertext, recovered)
        return AttackResult(
            success_probability=1.0,
            time_to_compromise=time.perf_counter() - start,
            attack_efficiency_score=0.98,
            weakness_classification="factorable-modulus",
            details={"plaintext": plaintext, "factors": factors, "n": keypair.n},
        )
    elapsed = time.perf_counter() - start
    return AttackResult(
        success_probability=0.1,
        time_to_compromise=elapsed,
        attack_efficiency_score=0.25,
        weakness_classification="resistant-for-current-budget",
        details={"factors": factors, "n": keypair.n},
    )


def _xor_attack(ciphertext: str, parameters: dict[str, Any]) -> AttackResult:
    key_length = int(parameters.get("key_length", 1))
    plaintext, key, elapsed = _xor_bruteforce(ciphertext, key_length=key_length, max_keys=int(parameters.get("max_keys", 256)))
    success_probability = 0.95 if plaintext else 0.15
    weakness = "key-reuse-or-short-key" if key_length <= 2 else "entropy-sensitive"
    return AttackResult(
        success_probability=success_probability,
        time_to_compromise=elapsed,
        attack_efficiency_score=round(min(1.0, success_probability + 0.2), 4),
        weakness_classification=weakness,
        details={"plaintext": plaintext, "candidate_key": key},
    )


def _modular_attack(ciphertext: str, parameters: dict[str, Any]) -> AttackResult:
    modulus = int(parameters.get("modulus", 257))
    a = int(parameters.get("a", 3))
    b = int(parameters.get("b", 7))
    start = time.perf_counter()
    key = build_modular_key(modulus=modulus, a=a, b=b)
    plaintext = modular_decrypt(ciphertext, key)
    elapsed = time.perf_counter() - start
    weakness = "linear-structure-recovered"
    return AttackResult(
        success_probability=0.78,
        time_to_compromise=elapsed,
        attack_efficiency_score=0.73,
        weakness_classification=weakness,
        details={"plaintext": plaintext, "modulus": modulus, "a": a, "b": b},
    )


def attack_ciphertext(algorithm: str, ciphertext: str, parameters: dict[str, Any]) -> dict[str, Any]:
    if algorithm == "rsa":
        result = _rsa_attack(ciphertext, parameters)
    elif algorithm == "xor":
        result = _xor_attack(ciphertext, parameters)
    else:
        result = _modular_attack(ciphertext, parameters)
    return {
        "success_probability": round(result.success_probability, 4),
        "time_to_compromise": round(result.time_to_compromise, 6),
        "attack_efficiency_score": round(result.attack_efficiency_score, 4),
        "weakness_classification": result.weakness_classification,
        "details": result.details,
    }


def analyze_ciphertext(algorithm: str, ciphertext: str, parameters: dict[str, Any]) -> dict[str, Any]:
    raw = base64.urlsafe_b64decode(ciphertext.encode("ascii")) if ciphertext else b""
    entropy = 0.0
    if raw:
        counts = [raw.count(byte) / len(raw) for byte in set(raw)]
        entropy = -sum(prob * math.log2(prob) for prob in counts)
    repeated_blocks = len(raw) - len(set(raw)) if raw else 0
    key_bits = int(parameters.get("key_bits", max(8, len(raw) * 8)))
    bit_counts = [0] * 8
    for byte in raw:
        for bit_index in range(8):
            bit_counts[bit_index] += (byte >> bit_index) & 1
    bit_bias = [
        round(abs((count / len(raw)) - 0.5), 4) if raw else 0.0
        for count in bit_counts
    ]
    leakage_score = round(min(1.0, (sum(bit_bias) / 4.0) + (repeated_blocks / max(1, len(raw))) * 0.5), 4)
    entropy_score = entropy / 8.0 if raw else 0.0
    return {
        "algorithm": algorithm,
        "entropy": round(entropy, 4),
        "repeated_byte_count": repeated_blocks,
        "bit_bias": bit_bias,
        "xor_leakage_score": leakage_score if algorithm == "xor" else 0.0,
        "key_space_size": key_space_size(key_bits),
        "modulus_risk": parameters.get("modulus", None) is not None and int(parameters.get("modulus", 0)) < 1024,
        "strength_score": round(max(0.0, min(1.0, entropy_score - leakage_score)), 4),
    }


def simulate_strategy(attacker_options: list[str], defender_options: list[str], payoff_matrix: list[list[float]]) -> dict[str, Any]:
    if not attacker_options or not defender_options or not payoff_matrix:
        raise ValueError("Attacker options, defender options, and payoff matrix are required")
    rows = len(defender_options)
    cols = len(attacker_options)
    if len(payoff_matrix) != rows or any(len(row) != cols for row in payoff_matrix):
        raise ValueError("Payoff matrix dimensions must match defender x attacker options")

    row_best: dict[int, list[int]] = {}
    col_best: dict[int, list[int]] = {}
    for row_index, row in enumerate(payoff_matrix):
        best_value = max(row)
        row_best[row_index] = [index for index, value in enumerate(row) if value == best_value]
    for col_index in range(cols):
        column = [payoff_matrix[row][col_index] for row in range(rows)]
        best_value = min(column)
        col_best[col_index] = [index for index, value in enumerate(column) if value == best_value]

    equilibria: list[dict[str, Any]] = []
    for row_index in range(rows):
        for col_index in range(cols):
            if col_index in row_best[row_index] and row_index in col_best[col_index]:
                equilibria.append(
                    {
                        "defender": defender_options[row_index],
                        "attacker": attacker_options[col_index],
                        "payoff": payoff_matrix[row_index][col_index],
                    }
                )

    if equilibria:
        recommendation = equilibria[0]
    else:
        defender_scores = [min(row) for row in payoff_matrix]
        best_defender_row = defender_scores.index(max(defender_scores))
        attacker_response = payoff_matrix[best_defender_row].index(max(payoff_matrix[best_defender_row]))
        recommendation = {
            "defender": defender_options[best_defender_row],
            "attacker": attacker_options[attacker_response],
            "payoff": payoff_matrix[best_defender_row][attacker_response],
        }

    success_probability = max(0.0, min(1.0, sum(max(row) for row in payoff_matrix) / (rows * cols or 1)))
    return {
        "payoff_matrix": payoff_matrix,
        "best_responses": {"attacker": row_best, "defender": col_best},
        "equilibria": equilibria,
        "recommendation": recommendation,
        "success_probability": round(success_probability, 4),
    }


def benchmark_algorithm(algorithm: str, payload: str, parameters: dict[str, Any]) -> dict[str, Any]:
    start = time.perf_counter()
    if algorithm == "rsa":
        keypair = generate_rsa_keypair(bit_length=int(parameters.get("key_bits", 32)))
        ciphertext = rsa_encrypt(payload, keypair)
        _ = rsa_decrypt(ciphertext, keypair)
        complexity = "O(k^3) for modular exponentiation on naive big integers, amortized by chunk size"
    elif algorithm == "xor":
        ciphertext = xor_encrypt(payload, parameters.get("key", "lab-key"))
        _ = xor_decrypt(ciphertext, parameters.get("key", "lab-key"))
        complexity = "O(n)"
    else:
        key = build_modular_key(
            modulus=int(parameters.get("modulus", 257)),
            a=int(parameters.get("a", 3)),
            b=int(parameters.get("b", 7)),
        )
        ciphertext = modular_encrypt(payload, key)
        _ = modular_decrypt(ciphertext, key)
        complexity = "O(n) with modular inverse preprocessing"
    elapsed = time.perf_counter() - start
    return {
        "algorithm": algorithm,
        "elapsed_seconds": round(elapsed, 6),
        "complexity": complexity,
        "scaling_estimate": {
            "key_bits": int(parameters.get("key_bits", 32)),
            "payload_bytes": len(payload.encode("utf-8")),
        },
    }
