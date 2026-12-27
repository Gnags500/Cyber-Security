
import importlib
import time

aes = importlib.import_module("2105062_aes")
from aes_helpers import Sbox, gf_mult

BLOCK_SIZE = 16
NB = 4

_PARAMS = {
    16: (4, 10),   
    24: (6, 12),   
    32: (8, 14),   
}


def normalize_key(key_bytes, size):

    if size not in _PARAMS:
        raise ValueError("size must be 16, 24, or 32 bytes (AES-128/192/256)")
    if len(key_bytes) >= size:
        return key_bytes[:size]
    return key_bytes + bytes(size - len(key_bytes))


def _extended_rcon(rounds_needed):

    rc = [0x00, 0x01]
    while len(rc) <= rounds_needed:
        rc.append(gf_mult(rc[-1], 0x02))
    return rc


def _rot_word(word):
    return word[1:] + word[:1]


def _sub_word(word):
    return bytes(Sbox[b] for b in word)


def key_expansion(key_bytes, key_size):
    nk, nr = _PARAMS[key_size]
    total_words = NB * (nr + 1)
    rcon = _extended_rcon((total_words // nk) + 1)

    w = [key_bytes[4 * i: 4 * i + 4] for i in range(nk)]
    for i in range(nk, total_words):
        temp = w[i - 1]
        if i % nk == 0:
            temp = _sub_word(_rot_word(temp))
            rcon_word = bytes([rcon[i // nk], 0, 0, 0])
            temp = bytes(a ^ b for a, b in zip(temp, rcon_word))
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        w.append(bytes(a ^ b for a, b in zip(w[i - nk], temp)))
    return w, nr


def round_key_bytes(w, round_no):
    words = w[4 * round_no: 4 * round_no + 4]
    return b"".join(words)


def encrypt_block(block16, w, nr):
    state = aes.bytes_to_state(block16)
    aes.add_round_key(state, round_key_bytes(w, 0))
    for rnd in range(1, nr):
        aes.sub_bytes(state)
        aes.shift_rows(state)
        aes.mix_columns(state)
        aes.add_round_key(state, round_key_bytes(w, rnd))
    aes.sub_bytes(state)
    aes.shift_rows(state)
    aes.add_round_key(state, round_key_bytes(w, nr))
    return aes.state_to_bytes(state)


def decrypt_block(block16, w, nr):
    state = aes.bytes_to_state(block16)
    aes.add_round_key(state, round_key_bytes(w, nr))
    for rnd in range(nr - 1, 0, -1):
        aes.inv_shift_rows(state)
        aes.inv_sub_bytes(state)
        aes.add_round_key(state, round_key_bytes(w, rnd))
        aes.inv_mix_columns(state)
    aes.inv_shift_rows(state)
    aes.inv_sub_bytes(state)
    aes.add_round_key(state, round_key_bytes(w, 0))
    return aes.state_to_bytes(state)

def cbc_encrypt(plaintext, key_bytes, key_size, iv=None):
    import os
    t0 = time.perf_counter()
    w, nr = key_expansion(key_bytes, key_size)
    t1 = time.perf_counter()
    padded = aes.pkcs7_pad(plaintext)
    iv = iv if iv is not None else os.urandom(BLOCK_SIZE)
    prev = iv
    ct = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i + BLOCK_SIZE]
        xored = bytes(a ^ b for a, b in zip(block, prev))
        enc = encrypt_block(xored, w, nr)
        ct += enc
        prev = enc
    t3 = time.perf_counter()
    times = {"key_schedule_ms": (t1 - t0) * 1000, "encrypt_ms": (t3 - t2) * 1000}
    return iv + bytes(ct), padded, times


def cbc_decrypt(iv_and_ciphertext, key_bytes, key_size):
    t0 = time.perf_counter()
    w, nr = key_expansion(key_bytes, key_size)
    t1 = time.perf_counter()
    iv = iv_and_ciphertext[:BLOCK_SIZE]
    ciphertext = iv_and_ciphertext[BLOCK_SIZE:]
    prev = iv
    pt = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        dec = decrypt_block(block, w, nr)
        xored = bytes(a ^ b for a, b in zip(dec, prev))
        pt += xored
        prev = block
    t3 = time.perf_counter()
    before_unpad = bytes(pt)
    after_unpad = aes.pkcs7_unpad(before_unpad)
    times = {"key_schedule_ms": (t1 - t0) * 1000, "decrypt_ms": (t3 - t2) * 1000}
    return after_unpad, before_unpad, times


def ecb_encrypt(plaintext, key_bytes, key_size):
    t0 = time.perf_counter()
    w, nr = key_expansion(key_bytes, key_size)
    t1 = time.perf_counter()
    padded = aes.pkcs7_pad(plaintext)
    ct = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(padded), BLOCK_SIZE):
        ct += encrypt_block(padded[i:i + BLOCK_SIZE], w, nr)
    t3 = time.perf_counter()
    times = {"key_schedule_ms": (t1 - t0) * 1000, "encrypt_ms": (t3 - t2) * 1000}
    return bytes(ct), padded, times


def ecb_decrypt(ciphertext, key_bytes, key_size):
    t0 = time.perf_counter()
    w, nr = key_expansion(key_bytes, key_size)
    t1 = time.perf_counter()
    pt = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        pt += decrypt_block(ciphertext[i:i + BLOCK_SIZE], w, nr)
    t3 = time.perf_counter()
    before_unpad = bytes(pt)
    after_unpad = aes.pkcs7_unpad(before_unpad)
    times = {"key_schedule_ms": (t1 - t0) * 1000, "decrypt_ms": (t3 - t2) * 1000}
    return after_unpad, before_unpad, times


def _round_trip_test(key_size, label):
    key = normalize_key(f"my {label} secret key material".encode("ascii"), key_size)
    plaintext = b"Testing AES with a longer key size to confirm correctness end to end."

    ct, _, t_enc = ecb_encrypt(plaintext, key, key_size)
    pt, _, t_dec = ecb_decrypt(ct, key, key_size)
    assert pt == plaintext, f"{label} ECB round-trip failed"

    ct2, _, t_enc2 = cbc_encrypt(plaintext, key, key_size)
    pt2, _, t_dec2 = cbc_decrypt(ct2, key, key_size)
    assert pt2 == plaintext, f"{label} CBC round-trip failed"

    print(f"[{label}] Nk={_PARAMS[key_size][0]}, Nr={_PARAMS[key_size][1]} "
          f"-> ECB and CBC round-trip OK. "
          f"Key-schedule: {t_enc['key_schedule_ms']:.4f} ms, "
          f"Encrypt: {t_enc['encrypt_ms']:.4f} ms, Decrypt: {t_dec['decrypt_ms']:.4f} ms "
          f"(ECB); Encrypt: {t_enc2['encrypt_ms']:.4f} ms, Decrypt: {t_dec2['decrypt_ms']:.4f} ms (CBC)")


if __name__ == "__main__":
    _round_trip_test(16, "AES-128")
    _round_trip_test(24, "AES-192")
    _round_trip_test(32, "AES-256")
