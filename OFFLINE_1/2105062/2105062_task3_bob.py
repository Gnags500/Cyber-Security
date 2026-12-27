
import socket
import time
import importlib

dh = importlib.import_module("2105062_dh")
aes = importlib.import_module("2105062_aes")

generate_params = dh.generate_params
gen_private_key = dh.gen_private_key
compute_public_value = dh.compute_public_value
compute_shared_secret = dh.compute_shared_secret
derive_aes_key = dh.derive_aes_key

cbc_encrypt = aes.cbc_encrypt
normalize_key = aes.normalize_key

HOST = "127.0.0.1"
PORT = 65432
KEY_BITS = 128           
MESSAGE = "Hello Alice, this is a secret message from Bob!"


def send_line(sock, text):
    data = text.encode("ascii")
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_line(sock):
    length = int.from_bytes(recv_exact(sock, 4), "big")
    return recv_exact(sock, length).decode("ascii")


def send_bytes(sock, data):
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before expected data was received")
        buf += chunk
    return buf


def main():
    print("[Bob] Generating Diffie-Hellman public parameters (P, g)...")
    t0 = time.perf_counter()
    p, g = generate_params(KEY_BITS)
    ka = gen_private_key(p, KEY_BITS)
    A = compute_public_value(g, ka, p)
    t1 = time.perf_counter()
    print(f"[Bob] P = {p}\n[Bob] g = {g}\n[Bob] A = g^Ka mod P = {A}")
    print(f"[Bob] Param + A generation took {(t1 - t0) * 1000:.4f} ms")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        print("[Bob] Connected to Alice.")
        send_line(s, f"{p} {g} {A}")
        print("[Bob] Sent P, g, A to Alice.")
        B = int(recv_line(s))
        print(f"[Bob] Received B = {B}")
        shared = compute_shared_secret(B, ka, p)
        aes_key = derive_aes_key(shared, KEY_BITS)
        print(f"[Bob] Shared secret s computed.")
        print(f"[Bob] Derived AES key (hex): {aes_key.hex()}")
        send_line(s, "READY")
        ack = recv_line(s)
        print(f"[Bob] Alice signalled: {ack}")

        
        
        plaintext = MESSAGE.encode("ascii")
        ciphertext, _, times = cbc_encrypt(plaintext, normalize_key(aes_key, 16))
        print(f"[Bob] Plaintext: {MESSAGE}")
        print(f"[Bob] Ciphertext (hex): {ciphertext.hex()}")
        print(f"[Bob] Encryption time: {times['encrypt_ms']:.4f} ms")

        send_bytes(s, ciphertext)
        print("[Bob] Ciphertext sent to Alice. Done.")


if __name__ == "__main__":
    main()
