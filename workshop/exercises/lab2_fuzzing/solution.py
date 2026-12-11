#!/usr/bin/env python3
"""Lab 2 Solution: Structure-aware fuzzing harness."""
import struct
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))

from ggufuzz.formats import GGUFBuilder
from ggufuzz.mutators import GGUFMutator


def create_seed():
    builder = GGUFBuilder()
    builder.add_metadata("general.architecture", "llama", dtype="string")
    builder.add_tensor("test.weight", shape=[8, 8], dtype=0)
    return builder.build()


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

mutator = GGUFMutator()


def apply_mutation(seed_data: bytes, strategy: str) -> bytes:
    return mutator.mutate(seed_data, strategy=strategy)


def read_gguf_string(data: bytes, offset: int):
    if offset + 8 > len(data):
        raise IndexError(f"String length read OOB at {offset}")
    str_len = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    if offset + str_len > len(data):
        raise IndexError(f"String data OOB: need {str_len} bytes at {offset}")
    s = data[offset:offset + str_len].decode("utf-8", errors="replace")
    return s, offset + str_len


def parse_gguf(data: bytes):
    if len(data) < 24:
        raise ValueError("File too short")

    offset = 0
    magic = data[offset:offset + 4]
    offset += 4
    if magic != b"GGUF":
        raise ValueError(f"Bad magic: {magic}")

    version = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    tensor_count = struct.unpack_from("<Q", data, offset)[0]
    offset += 8

    metadata_kv_count = struct.unpack_from("<Q", data, offset)[0]
    offset += 8

    for i in range(min(metadata_kv_count, 1000)):
        key, offset = read_gguf_string(data, offset)
        if offset + 4 > len(data):
            raise IndexError("Metadata type OOB")
        vtype = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if vtype == 8:  # string
            val, offset = read_gguf_string(data, offset)
        elif vtype in (0, 1, 2, 3):  # uint8/int8/uint16/int16
            offset += [1, 1, 2, 2][vtype]
        elif vtype in (4, 5):  # uint32/int32
            offset += 4
        elif vtype in (6, 7, 10):  # float32/bool/uint64
            offset += [4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 8][vtype]
        else:
            offset += 4

    for i in range(min(tensor_count, 1000)):
        name, offset = read_gguf_string(data, offset)
        if offset + 4 > len(data):
            raise IndexError("Tensor n_dims OOB")
        n_dims = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        for d in range(min(n_dims, 100)):
            if offset + 8 > len(data):
                raise IndexError("Tensor dim OOB")
            offset += 8
        if offset + 12 > len(data):
            raise IndexError("Tensor dtype/offset OOB")
        offset += 4 + 8  # dtype + offset

    return {"version": version, "tensors": tensor_count, "metadata": metadata_kv_count}


def classify_result(mutation, seed):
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
        return "PROBABLY_EXPLOITABLE", "Out-of-bounds access"
    except ValueError as e:
        return "NOT_EXPLOITABLE", f"Clean rejection: {e}"
    except Exception as e:
        return "UNKNOWN", f"{type(e).__name__}: {e}"


def main():
    seed = create_seed()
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
