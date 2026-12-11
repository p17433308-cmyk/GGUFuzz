#!/usr/bin/env python3
"""Lab 2: Structure-aware fuzzing harness.

Build a fuzzing loop that mutates a valid GGUF file and classifies crashes.
"""
import struct
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))


# ── Step 1: Generate a valid seed ──────────────────────────────
def create_seed():
    """Create a minimal valid GGUF file as bytes."""
    # TODO: Use GGUFBuilder to create a valid GGUF file
    # from ggufuzz.formats import GGUFBuilder
    # builder = GGUFBuilder()
    # builder.add_metadata("general.architecture", "llama", dtype="string")
    # builder.add_tensor("test.weight", shape=[8, 8], dtype=0)
    # return builder.build()
    pass


# ── Step 2: Apply mutations ───────────────────────────────────
MUTATIONS = [
    "corrupt_magic",
    "corrupt_version",
    "corrupt_tensor_count",
    "corrupt_metadata_count",
    "corrupt_tensor_dims",
    "corrupt_tensor_offset",
    "corrupt_tensor_dtype",
    "corrupt_string_length",
    "corrupt_metadata_type",
    "overlapping_tensors",
    "empty_file",
    "alignment_corruption",
]

def apply_mutation(seed_data: bytes, strategy: str) -> bytes:
    """Apply a single mutation strategy to the seed."""
    # TODO: Use GGUFMutator to apply the mutation
    # from ggufuzz.mutators import GGUFMutator
    # mutator = GGUFMutator()
    # return mutator.mutate(seed_data, strategy=strategy)
    pass


# ── Step 3: Minimal GGUF parser (simulates a C parser) ───────
def parse_gguf(data: bytes):
    """Parse GGUF header and tensor info. Intentionally vulnerable.

    This parser trusts the values in the file, just like the C parsers
    that had the CVEs. It does NO bounds checking.
    """
    if len(data) < 24:
        raise ValueError("File too short")

    offset = 0

    # Read header
    magic = data[offset:offset+4]
    offset += 4
    if magic != b"GGUF":
        raise ValueError(f"Bad magic: {magic}")

    version = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    # TODO: Read tensor_count (uint64) and metadata_kv_count (uint64)
    # tensor_count = ...
    # metadata_kv_count = ...

    # TODO: Attempt to parse metadata_kv_count entries
    # For each entry, read:
    #   - key: uint64 length + bytes
    #   - value type: uint32
    #   - value: depends on type (for string: uint64 length + bytes)
    # What happens when metadata_kv_count is 0xFFFFFFFFFFFFFFFF?

    # TODO: Attempt to parse tensor_count tensor descriptors
    # For each tensor, read:
    #   - name: uint64 length + bytes
    #   - n_dims: uint32
    #   - dims: uint64 × n_dims
    #   - dtype: uint32
    #   - offset: uint64
    # What happens when tensor_count says 999999 but only 1 exists?

    return {"version": version, "status": "parsed"}


# ── Step 4: Crash classification ──────────────────────────────
def classify_result(mutation: str, seed: bytes):
    """Run the parser on a mutated input and classify the result."""
    try:
        mutated = apply_mutation(seed, mutation)
        if mutated is None:
            return "SKIPPED", "mutation returned None"

        result = parse_gguf(mutated)
        return "NO_CRASH", f"Parsed OK: {result}"

    except MemoryError:
        return "EXPLOITABLE", "Memory allocation failure (integer overflow?)"
    except OverflowError:
        return "EXPLOITABLE", "Integer overflow"
    except (IndexError, struct.error):
        # TODO: Distinguish between OOB read (PROBABLY_EXPLOITABLE)
        # and simple bounds check (NOT_EXPLOITABLE)
        return "PROBABLY_EXPLOITABLE", "Out-of-bounds access"
    except ValueError as e:
        return "NOT_EXPLOITABLE", f"Clean rejection: {e}"
    except Exception as e:
        return "UNKNOWN", f"{type(e).__name__}: {e}"


# ── Step 5: Run all mutations ─────────────────────────────────
def main():
    seed = create_seed()
    if seed is None:
        print("ERROR: create_seed() returned None — fill in Step 1!")
        print("Hint: from ggufuzz.formats import GGUFBuilder")
        sys.exit(1)

    print(f"Seed size: {len(seed)} bytes")
    print()
    print(f"{'Mutation':<30} {'Rating':<25} {'Detail'}")
    print("-" * 85)

    stats = {"EXPLOITABLE": 0, "PROBABLY_EXPLOITABLE": 0,
             "NOT_EXPLOITABLE": 0, "NO_CRASH": 0, "UNKNOWN": 0, "SKIPPED": 0}

    for mutation in MUTATIONS:
        rating, detail = classify_result(mutation, seed)
        stats[rating] += 1
        print(f"{mutation:<30} {rating:<25} {detail[:40]}")

    print()
    print("Summary:")
    for rating, count in sorted(stats.items(), key=lambda x: -x[1]):
        if count > 0:
            print(f"  {rating}: {count}")


if __name__ == "__main__":
    main()
