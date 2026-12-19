"""Is a server's Diffie-Hellman prime a safe prime?

A safe prime is a prime p where (p - 1) / 2 is prime too. A TLS 1.2 server on finite-field
DHE sends its own prime, and nothing names it, so this works it out from the number.

The primes of RFC 3526 and RFC 7919 are known to be safe and are recognised by digest
(common.yaml, safe_primes). Any other is tested here, up to a size: one step of the test at
8192 bits takes over a second, and the number comes from the server, which must not decide how
long a scan runs. A bigger unknown prime is "not observed", never safe and never unsafe.
"""
from __future__ import annotations

import hashlib
import secrets
import threading

from pqc_scan import profile

# The largest prime tested. Every named group that is bigger is recognised by its digest.
MAX_TESTED_BITS = 4096
# Miller-Rabin rounds with random bases. A composite passes all of them with a probability
# below 4**-ROUNDS, whoever chose it.
ROUNDS = 10


def _probably_prime(number: int, stop: threading.Event | None = None) -> bool | None:
    if number < 4 or number % 2 == 0:
        return number in (2, 3)
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for _ in range(ROUNDS):
        if stop is not None and stop.is_set():
            return None
        value = pow(2 + secrets.randbelow(number - 3), odd, number)
        if value in (1, number - 1):
            continue
        for _ in range(twos - 1):
            value = value * value % number
            if value == number - 1:
                break
        else:
            return False
    return True


def is_safe_prime(prime: int, stop: threading.Event | None = None) -> bool | None:
    """True or False, or None for a number too big to test that is no named group's prime.

    A thread cannot be cancelled, so a caller that runs this in one sets `stop` when it no
    longer wants the answer. It is looked at before each step, and the result is then None.
    """
    if prime < 5 or prime % 2 == 0:
        return False
    digest = hashlib.sha256(prime.to_bytes((prime.bit_length() + 7) // 8, "big")).hexdigest()
    if digest in profile.safe_prime_digests():
        return True
    if prime.bit_length() > MAX_TESTED_BITS:
        return None
    if prime % 3 == 0:
        return False
    half_is_prime = _probably_prime((prime - 1) // 2, stop)
    if not half_is_prime:
        return half_is_prime
    if stop is not None and stop.is_set():
        return None
    # With q = (p - 1) / 2 prime and 3 not dividing p, one power of 2 settles p (Pocklington).
    return pow(2, prime - 1, prime) == 1
