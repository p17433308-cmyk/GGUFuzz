#!/usr/bin/env python3
"""Lab 1: Build a valid GGUF file from scratch.

Fill in each TODO to construct a valid GGUF v3 file with:
- 1 metadata key-value pair (general.architecture = "llama")
- 1 tensor (token_embd.weight, shape [32, 64], float32)
"""
import struct
import sys

OUTPUT = "my_model.gguf"

def write_string(f, s: str):
    """Write a GGUF string: uint64 length + UTF-8 bytes (no null terminator)."""
    encoded = s.encode("utf-8")
    # TODO: Write len(encoded) as uint64 little-endian
    # TODO: Write the encoded bytes
    pass


def main():
    with open(OUTPUT, "wb") as f:

        # ── Section 1: Header ──────────────────────────────────────
        # TODO: Write magic bytes b"GGUF"

        # TODO: Write version = 3 (uint32, little-endian)

        # TODO: Write tensor_count = 1 (uint64)

        # TODO: Write metadata_kv_count = 1 (uint64)


        # ── Section 2: Metadata KV Pairs ───────────────────────────
        # Key: "general.architecture"
        # Value type: 8 (string)
        # Value: "llama"

        # TODO: Write the key using write_string()

        # TODO: Write value type = 8 as uint32

        # TODO: Write the value "llama" using write_string()


        # ── Section 3: Tensor Info ─────────────────────────────────
        # Tensor: "token_embd.weight", 2D [32, 64], float32, offset 0

        # TODO: Write tensor name using write_string()

        # TODO: Write n_dims = 2 as uint32

        # TODO: Write dim[0] = 32 as uint64

        # TODO: Write dim[1] = 64 as uint64

        # TODO: Write dtype = 0 (float32) as uint32

        # TODO: Write offset = 0 as uint64


        # ── Section 4: Alignment + Tensor Data ─────────────────────
        current_pos = f.tell()
        alignment = 32
        padding = (alignment - (current_pos % alignment)) % alignment

        # TODO: Write padding bytes (zeros)

        # TODO: Write tensor data: 32 * 64 * 4 = 8192 bytes of zeros


    print(f"Wrote {OUTPUT}")
    print(f"Validate with: ggufuzz validate --file {OUTPUT}")


if __name__ == "__main__":
    main()
