
import os
import time
from aes_helpers import Sbox, InvSbox, Rcon, Mixer, InvMixer, gf_mult

BLOCK_SIZE = 16   
NB = 4            
NK = 4            
NR = 10           

def normalize_key(key_bytes, size=16):

    if len(key_bytes) >= size:
        return key_bytes[:size]
    return key_bytes + bytes(size - len(key_bytes))


def _rot_word(word):
    return word[1:] + word[:1]


def _sub_word(word):
    return bytes(Sbox[b] for b in word)


def key_expansion(key16):
    w = [key16[4 * i: 4 * i + 4] for i in range(NK)]
    for i in range(NK, NB * (NR + 1)):
        temp = w[i - 1]
        if i % NK == 0:
            temp = _sub_word(_rot_word(temp))
            rcon_word = bytes([Rcon[i // NK], 0, 0, 0])
            temp = bytes(a ^ b for a, b in zip(temp, rcon_word))
        w.append(bytes(a ^ b for a, b in zip(w[i - NK], temp)))
    return w


def round_key_bytes(w, round_no):
    words = w[4 * round_no: 4 * round_no + 4]
    return b"".join(words)


def bytes_to_state(block16):
    state = [[0] * 4 for _ in range(4)]
    for c in range(4):
        for r in range(4):
            state[r][c] = block16[4 * c + r]
    return state


def state_to_bytes(state):
    out = bytearray(16)
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[r][c]
    return bytes(out)


def sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = Sbox[state[r][c]]


def inv_sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = InvSbox[state[r][c]]


def shift_rows(state):
    for r in range(1, 4):
        state[r] = state[r][r:] + state[r][:r]


def inv_shift_rows(state):
    for r in range(1, 4):
        state[r] = state[r][-r:] + state[r][:-r]


def mix_columns(state):
    new_state = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        for r in range(4):
            new_state[r][c] = (
                gf_mult(Mixer[r][0], col[0])
                ^ gf_mult(Mixer[r][1], col[1])
                ^ gf_mult(Mixer[r][2], col[2])
                ^ gf_mult(Mixer[r][3], col[3])
            )
    for r in range(4):
        state[r] = new_state[r]


def inv_mix_columns(state):
    new_state = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        for r in range(4):
            new_state[r][c] = (
                gf_mult(InvMixer[r][0], col[0])
                ^ gf_mult(InvMixer[r][1], col[1])
                ^ gf_mult(InvMixer[r][2], col[2])
                ^ gf_mult(InvMixer[r][3], col[3])
            )
    for r in range(4):
        state[r] = new_state[r]


def add_round_key(state, round_key16):
    rk_state = bytes_to_state(round_key16)
    for r in range(4):
        for c in range(4):
            state[r][c] ^= rk_state[r][c]


def encrypt_block(block16, w):
    state = bytes_to_state(block16)
    add_round_key(state, round_key_bytes(w, 0))
    for rnd in range(1, NR):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_key_bytes(w, rnd))
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_key_bytes(w, NR))
    return state_to_bytes(state)


def decrypt_block(block16, w):
    state = bytes_to_state(block16)
    add_round_key(state, round_key_bytes(w, NR))
    for rnd in range(NR - 1, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_key_bytes(w, rnd))
        inv_mix_columns(state)
    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_key_bytes(w, 0))
    return state_to_bytes(state)


def pkcs7_pad(data, block_size=BLOCK_SIZE):
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data, block_size=BLOCK_SIZE):
    if not data or len(data) % block_size != 0:
        raise ValueError("Padded data must be a non-zero multiple of the block size")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]


def ecb_encrypt(plaintext, key16):
    t0 = time.perf_counter()
    w = key_expansion(key16)
    t1 = time.perf_counter()
    padded = pkcs7_pad(plaintext)
    ct = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(padded), BLOCK_SIZE):
        ct += encrypt_block(padded[i:i + BLOCK_SIZE], w)
    t3 = time.perf_counter()
    times = {"key_schedule_ms": (t1 - t0) * 1000, "encrypt_ms": (t3 - t2) * 1000}
    return bytes(ct), padded, times


def ecb_decrypt(ciphertext, key16):
    t0 = time.perf_counter()
    w = key_expansion(key16)
    t1 = time.perf_counter()
    pt = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        pt += decrypt_block(ciphertext[i:i + BLOCK_SIZE], w)
    t3 = time.perf_counter()
    before_unpad = bytes(pt)
    after_unpad = pkcs7_unpad(before_unpad)
    times = {"key_schedule_ms": (t1 - t0) * 1000, "decrypt_ms": (t3 - t2) * 1000}
    return after_unpad, before_unpad, times


def cbc_encrypt(plaintext, key16, iv=None):
    t0 = time.perf_counter()
    w = key_expansion(key16)
    t1 = time.perf_counter()
    padded = pkcs7_pad(plaintext)
    iv = iv if iv is not None else os.urandom(BLOCK_SIZE)
    prev = iv
    ct = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i + BLOCK_SIZE]
        xored = bytes(a ^ b for a, b in zip(block, prev))
        enc = encrypt_block(xored, w)
        ct += enc
        prev = enc
    t3 = time.perf_counter()
    times = {"key_schedule_ms": (t1 - t0) * 1000, "encrypt_ms": (t3 - t2) * 1000}
    return iv + bytes(ct), padded, times


def cbc_decrypt(iv_and_ciphertext, key16):
    t0 = time.perf_counter()
    w = key_expansion(key16)
    t1 = time.perf_counter()
    iv = iv_and_ciphertext[:BLOCK_SIZE]
    ciphertext = iv_and_ciphertext[BLOCK_SIZE:]
    prev = iv
    pt = bytearray()
    t2 = time.perf_counter()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        dec = decrypt_block(block, w)
        xored = bytes(a ^ b for a, b in zip(dec, prev))
        pt += xored
        prev = block
    t3 = time.perf_counter()
    before_unpad = bytes(pt)
    after_unpad = pkcs7_unpad(before_unpad)
    times = {"key_schedule_ms": (t1 - t0) * 1000, "decrypt_ms": (t3 - t2) * 1000}
    return after_unpad, before_unpad, times


def to_hex(b):
    return " ".join(f"{byte:02x}" for byte in b)


def to_ascii(b):
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in b)


def print_report(mode, key_ascii, key16, plaintext, padded_pt, cipher, mode_before_unpad,
                  mode_after_unpad, times_enc, times_dec, is_cbc):
    print(f"========================= AES / {mode} =========================\n")
    print("Key:")
    print(f"In ASCII: {key_ascii}")
    print(f"In HEX: {to_hex(key16)}\n")

    print("Plain Text:")
    print(f"In ASCII: {to_ascii(plaintext)}")
    print(f"In HEX: {to_hex(plaintext)}")
    print(f"In ASCII (After Padding): {to_ascii(padded_pt)}")
    print(f"In HEX (After Padding): {to_hex(padded_pt)}\n")

    print("Ciphered Text:")
    if is_cbc:
        print("(IV is the first 16 bytes, followed by the actual ciphertext)")
    print(f"In HEX: {to_hex(cipher)}")
    print(f"In ASCII: {to_ascii(cipher)}\n")

    print("Deciphered Text:")
    print("Before Unpadding:")
    print(f"In HEX: {to_hex(mode_before_unpad)}")
    print(f"In ASCII: {to_ascii(mode_before_unpad)}")
    print("After Unpadding:")
    print(f"In ASCII: {to_ascii(mode_after_unpad)}")
    print(f"In HEX: {to_hex(mode_after_unpad)}\n")

    print("Execution Time Details:")
    print(f"Key Schedule Time: {times_enc['key_schedule_ms']} ms")
    print(f"Encryption Time: {times_enc['encrypt_ms']} ms")
    print(f"Decryption Time: {times_dec['decrypt_ms']} ms")
    print()


def run_demo(key_ascii, plaintext_ascii):
    key_raw = key_ascii.encode("ascii")
    key16 = normalize_key(key_raw, size=16)
    plaintext = plaintext_ascii.encode("ascii")
    ct, padded, t_enc = ecb_encrypt(plaintext, key16)
    recovered, before_unpad, t_dec = ecb_decrypt(ct, key16)
    assert recovered == plaintext, "ECB round-trip mismatch!"
    print_report("ECB", key_ascii, key16, plaintext, padded, ct, before_unpad,
                 recovered, t_enc, t_dec, is_cbc=False)
    ct2, padded2, t_enc2 = cbc_encrypt(plaintext, key16)
    recovered2, before_unpad2, t_dec2 = cbc_decrypt(ct2, key16)
    assert recovered2 == plaintext, "CBC round-trip mismatch!"
    print_report("CBC", key_ascii, key16, plaintext, padded2, ct2, before_unpad2,
                 recovered2, t_enc2, t_dec2, is_cbc=True)


if __name__ == "__main__":
    run_demo("BUET CSE20 Batch", "We need picnic")
