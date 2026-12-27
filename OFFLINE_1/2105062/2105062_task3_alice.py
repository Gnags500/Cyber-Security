
import socket
import time
import importlib

dh = importlib.import_module("2105062_dh")
aes = importlib.import_module("2105062_aes")

gen_private_key = dh.gen_private_key
compute_public_value = dh.compute_public_value
compute_shared_secret = dh.compute_shared_secret
derive_aes_key = dh.derive_aes_key

cbc_decrypt = aes.cbc_decrypt
normalize_key = aes.normalize_key

HOST = "127.0.0.1"
PORT = 65432
KEY_BITS = 128


def send_line(conn, text):
    data = text.encode("ascii")
    conn.sendall(len(data).to_bytes(4, "big") + data)


def recv_line(conn):
    length = int.from_bytes(recv_exact(conn, 4), "big")
    return recv_exact(conn, length).decode("ascii")


def recv_bytes(conn):
    length = int.from_bytes(recv_exact(conn, 4), "big")
    return recv_exact(conn, length)


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before expected data was received")
        buf += chunk
    return buf


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(1)
        print(f"[Alice] Listening on {HOST}:{PORT} ...")

        conn, addr = srv.accept()
        with conn:
            print(f"[Alice] Connection from {addr}")
           
            p, g, A = (int(x) for x in recv_line(conn).split())
            print(f"[Alice] Received P = {p}\n[Alice] Received g = {g}\n[Alice] Received A = {A}")

            t0 = time.perf_counter()
            kb = gen_private_key(p, KEY_BITS)
            B = compute_public_value(g, kb, p)
            t1 = time.perf_counter()
            print(f"[Alice] B = g^Kb mod P = {B}  (computed in {(t1 - t0) * 1000:.4f} ms)")
            send_line(conn, str(B))

            shared = compute_shared_secret(A, kb, p)
            aes_key = derive_aes_key(shared, KEY_BITS)
            print(f"[Alice] Shared secret s computed.")
            print(f"[Alice] Derived AES key (hex): {aes_key.hex()}")

            ready = recv_line(conn)
            print(f"[Alice] Bob signalled: {ready}")
            send_line(conn, "READY")

            ciphertext = recv_bytes(conn)
            print(f"[Alice] Received ciphertext (hex): {ciphertext.hex()}")

            plaintext, _, times = cbc_decrypt(ciphertext, normalize_key(aes_key, 16))
            print(f"[Alice] Decryption time: {times['decrypt_ms']:.4f} ms")
            print(f"[Alice] Recovered plaintext: {plaintext.decode('ascii')}")


if __name__ == "__main__":
    main()
