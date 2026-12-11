#!/usr/bin/env python3
"""Lab 1 Solution: Build a valid GGUF file from scratch."""
import struct

OUTPUT = "my_model.gguf"

def write_string(f, s: str):
    encoded = s.encode("utf-8")
    f.write(struct.pack("<Q", len(encoded)))
    f.write(encoded)


def main():
    with open(OUTPUT, "wb") as f:

        # Header
        f.write(b"GGUF")
        f.write(struct.pack("<I", 3))       # version
        f.write(struct.pack("<Q", 1))       # tensor_count
        f.write(struct.pack("<Q", 1))       # metadata_kv_count

        # Metadata: general.architecture = "llama"
        write_string(f, "general.architecture")
        f.write(struct.pack("<I", 8))       # type = string
        write_string(f, "llama")

        # Tensor info: token_embd.weight [32, 64] float32
        write_string(f, "token_embd.weight")
        f.write(struct.pack("<I", 2))       # n_dims
        f.write(struct.pack("<Q", 32))      # dim[0]
        f.write(struct.pack("<Q", 64))      # dim[1]
        f.write(struct.pack("<I", 0))       # dtype = float32
        f.write(struct.pack("<Q", 0))       # offset

        # Alignment padding
        current_pos = f.tell()
        padding = (32 - (current_pos % 32)) % 32
        f.write(b"\x00" * padding)

        # Tensor data (32 * 64 * 4 = 8192 bytes)
        f.write(b"\x00" * (32 * 64 * 4))

    print(f"Wrote {OUTPUT} ({32 * 64 * 4 + 200} bytes approx)")
    print(f"Validate: ggufuzz validate --file {OUTPUT}")


if __name__ == "__main__":
    main()
