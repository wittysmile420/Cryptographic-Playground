from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from math import isqrt
from random import Random

_rng = Random()


def gcd(a: int, b: int) -> int:
    a = abs(a)
    b = abs(b)
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return abs(a), 1 if a >= 0 else -1, 0
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return abs(old_r), old_s, old_t


def mod_inverse(a: int, modulus: int) -> int:
    g, x, _ = extended_gcd(a, modulus)
    if g != 1:
        raise ValueError(f"No modular inverse for {a} mod {modulus}")
    return x % modulus


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    if modulus == 1:
        return 0
    result = 1
    base %= modulus
    while exponent > 0:
        if exponent & 1:
            result = (result * base) % modulus
        exponent >>= 1
        base = (base * base) % modulus
    return result


def sieve_primes(limit: int) -> list[int]:
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for candidate in range(2, isqrt(limit) + 1):
        if sieve[candidate]:
            step = candidate
            start = candidate * candidate
            sieve[start : limit + 1 : step] = b"\x00" * (((limit - start) // step) + 1)
    return [value for value, prime in enumerate(sieve) if prime]


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    if n in small_primes:
        return True
    if any(n % prime == 0 for prime in small_primes):
        return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    def check(a: int) -> bool:
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            return True
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                return True
        return False

    witnesses = [2, 325, 9375, 28178, 450775, 9780504, 1795265022]
    return all(check(a % n) for a in witnesses if a % n)


def next_prime(start: int) -> int:
    candidate = max(2, start)
    if candidate % 2 == 0 and candidate != 2:
        candidate += 1
    while not is_probable_prime(candidate):
        candidate += 2
    return candidate


def generate_prime(bits: int) -> int:
    if bits < 4:
        raise ValueError("Prime bit length must be at least 4")
    lower = 1 << (bits - 1)
    upper = (1 << bits) - 1
    candidate = _rng.randrange(lower, upper)
    candidate |= 1
    candidate |= lower
    return next_prime(candidate)


def factorize_trial(n: int) -> list[int]:
    factors: list[int] = []
    while n % 2 == 0:
        factors.append(2)
        n //= 2
    divisor = 3
    limit = isqrt(n)
    while divisor <= limit and n > 1:
        while n % divisor == 0:
            factors.append(divisor)
            n //= divisor
            limit = isqrt(n)
        divisor += 2
    if n > 1:
        factors.append(n)
    return factors


def pollard_rho(n: int) -> int | None:
    if n % 2 == 0:
        return 2
    if is_probable_prime(n):
        return n
    x = _rng.randrange(2, n - 1)
    y = x
    c = _rng.randrange(1, n - 1)
    d = 1
    while d == 1:
        x = (mod_pow(x, 2, n) + c) % n
        y = (mod_pow(y, 2, n) + c) % n
        y = (mod_pow(y, 2, n) + c) % n
        d = gcd(abs(x - y), n)
        if d == n:
            return None
    return d


def factorize(n: int) -> list[int]:
    if n < 2:
        return []
    if is_probable_prime(n):
        return [n]
    factors: list[int] = []
    stack = [n]
    while stack:
        value = stack.pop()
        if value == 1:
            continue
        if is_probable_prime(value):
            factors.append(value)
            continue
        factor = pollard_rho(value)
        if not factor or factor == value:
            factors.extend(factorize_trial(value))
            continue
        stack.extend([factor, value // factor])
    factors.sort()
    return factors


def key_space_size(bit_length: int, alphabet_size: int = 256) -> int:
    return alphabet_size ** max(1, bit_length)
