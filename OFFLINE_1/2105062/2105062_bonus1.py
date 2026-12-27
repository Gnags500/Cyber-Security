import argparse
import importlib
import os
from PIL import Image, ImageDraw

aes = importlib.import_module("2105062_aes")

KEY_ASCII = "BUET CSE20 Batch"


def load_input_image(path, out_path="original_64x64.bmp"):
    img = Image.open(path).convert("RGB")
    img.save(out_path, format="BMP")
    return out_path


def encrypt_bmp_pixels(in_path, out_path, key16, mode):
    with open(in_path, "rb") as f:
        raw = f.read()

    header_size = 54
    header = raw[:header_size]
    pixels = raw[header_size:]

    if mode == "ECB":
        cipher, _, _ = aes.ecb_encrypt(pixels, key16)
        cipher_view = cipher[:len(pixels) - (len(pixels) % 16)] if len(pixels) % 16 else cipher[:len(pixels)]
        cipher_view = cipher_view[:len(pixels)].ljust(len(pixels), b"\x00")
    else:  
        cipher, _, _ = aes.cbc_encrypt(pixels, key16)
        cipher_body = cipher[16:]
        cipher_view = cipher_body[:len(pixels)].ljust(len(pixels), b"\x00")

    with open(out_path, "wb") as f:
        f.write(header + cipher_view)
    return out_path


def build_side_by_side(paths, labels, out_path):
    imgs = [Image.open(p).convert("RGB") for p in paths]
    w, h = imgs[0].size
    gap = 12
    canvas = Image.new("RGB", (w * len(imgs) + gap * (len(imgs) - 1), h + 24), (255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    x = 0
    for img, label in zip(imgs, labels):
        canvas.paste(img, (x, 24))
        draw.text((x + 4, 4), label, fill=(0, 0, 0))
        x += w + gap
    canvas.save(out_path)
    return out_path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Encrypt a BMP image's pixel data with AES in ECB and CBC "
                     "modes and build a side-by-side visual comparison."
    )
    parser.add_argument(
        "input_image",
        help="Path to the input image (any format Pillow can open, e.g. .bmp/.png/.jpg)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if not os.path.isfile(args.input_image):
        raise FileNotFoundError(f"Input image not found: {args.input_image}")

    key_raw = KEY_ASCII.encode("ascii")
    key16 = aes.normalize_key(key_raw, size=16)

    original = load_input_image(args.input_image, "original_64x64.bmp")
    ecb_out = encrypt_bmp_pixels(original, "encrypted_ecb.bmp", key16, "ECB")
    cbc_out = encrypt_bmp_pixels(original, "encrypted_cbc.bmp", key16, "CBC")

    comparison = build_side_by_side(
        [original, ecb_out, cbc_out],
        ["Original", "ECB", "CBC"],
        "ecb_vs_cbc_comparison.png",
    )

    print(f"Original image:        {original}")
    print(f"ECB-encrypted image:   {ecb_out}")
    print(f"CBC-encrypted image:   {cbc_out}")
    print(f"Side-by-side comparison: {comparison}")
    print()
    print("Explanation:")
    print("ECB encrypts every 16-byte block independently with the same key,")
    print("so identical plaintext blocks (e.g. the solid blue background, or")
    print("the flat interior of a shape) always map to identical ciphertext")
    print("blocks. Large uniform regions in the source image therefore stay")
    print("visibly uniform in the ECB output, so the outline of the shapes")
    print("leaks through. CBC XORs each plaintext block with the previous")
    print("ciphertext block before encrypting, so identical plaintext blocks")
    print("produce different ciphertext whenever the preceding block differs.")
    print("This breaks up the repeating pattern, so the CBC output looks like")
    print("uniform random noise with no visible structure.")


if __name__ == "__main__":
    main()