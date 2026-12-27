
import time
import random
import hashlib

random.seed(42)  
def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_safe_prime(bits):
    while True:
        q = random.getrandbits(bits - 1) | (1 << (bits - 2)) | 1  # odd, right bit-length
        if not is_probable_prime(q):
            continue
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            return p, q




def find_generator(p, q):
    factors = (2, q)
    while True:
        g = random.randrange(2, p - 1)
        if all(pow(g, (p - 1) // r, p) != 1 for r in factors):
            return g


def generate_params(bits):
    p, q = generate_safe_prime(bits)
    g = find_generator(p, q)
    return p, g


def gen_private_key(p, bits):
    """Secret exponent, at least `bits` bits long, as required."""
    return random.getrandbits(bits) | (1 << (bits - 1))


def compute_public_value(g, private_key, p):
    return pow(g, private_key, p)


def compute_shared_secret(other_public, private_key, p):
    return pow(other_public, private_key, p)


def derive_aes_key(shared_secret, key_bits):
    digest = hashlib.sha256(shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8 or 1,
                                                     "big")).digest()
    key_bytes = key_bits // 8
    return digest[:key_bytes]


def run_trial(bits):
    t0 = time.perf_counter()
    p, g = generate_params(bits)
    t1 = time.perf_counter()

    ka = gen_private_key(p, bits)
    kb = gen_private_key(p, bits)

    t2 = time.perf_counter()
    A = compute_public_value(g, ka, p)
    t3 = time.perf_counter()
    B = compute_public_value(g, kb, p)
    t4 = time.perf_counter()

    s_alice = compute_shared_secret(B, ka, p)
    t5 = time.perf_counter()
    s_bob = compute_shared_secret(A, kb, p)
    t6 = time.perf_counter()

    assert s_alice == s_bob, "Diffie-Hellman mismatch!"

    return {
        "params_ms": (t1 - t0) * 1000,
        "A_ms": (t3 - t2) * 1000,
        "B_ms": (t4 - t3) * 1000,
        "s_ms": ((t5 - t4) + (t6 - t5)) / 2 * 1000,  
    }


def run_benchmark(key_sizes=(128, 192, 256), trials=5):
    print("Diffie-Hellman timing (average of", trials, "trials)\n")
    print(f"{'k':>5} | {'A (ms)':>12} | {'B (ms)':>12} | {'shared key s (ms)':>18}")
    print("-" * 56)
    for bits in key_sizes:
        totals = {"A_ms": 0.0, "B_ms": 0.0, "s_ms": 0.0}
        for _ in range(trials):
            r = run_trial(bits)
            totals["A_ms"] += r["A_ms"]
            totals["B_ms"] += r["B_ms"]
            totals["s_ms"] += r["s_ms"]
        avg = {k: v / trials for k, v in totals.items()}
        print(f"{bits:>5} | {avg['A_ms']:>12.4f} | {avg['B_ms']:>12.4f} | {avg['s_ms']:>18.4f}")


def demo_single_exchange(bits=128):
    p, g = generate_params(bits)
    ka = gen_private_key(p, bits)
    kb = gen_private_key(p, bits)
    A = compute_public_value(g, ka, p)
    B = compute_public_value(g, kb, p)
    s_alice = compute_shared_secret(B, ka, p)
    s_bob = compute_shared_secret(A, kb, p)
    assert s_alice == s_bob

    print(f"k = {bits} bits")
    print(f"P = {p}")
    print(f"g = {g}")
    print(f"Alice's secret Ka = {ka}")
    print(f"Bob's secret   Kb = {kb}")
    print(f"A = g^Ka mod P = {A}")
    print(f"B = g^Kb mod P = {B}")
    print(f"Shared secret s (Alice) = {s_alice}")
    print(f"Shared secret s (Bob)   = {s_bob}")
    aes_key = derive_aes_key(s_alice, bits)
    print(f"Derived {bits}-bit AES key (hex) = {aes_key.hex()}")
    print()

if __name__ == "__main__":
    demo_single_exchange(128)
    run_benchmark(key_sizes=(128, 192, 256), trials=5)
