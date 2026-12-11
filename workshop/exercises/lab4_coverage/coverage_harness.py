#!/usr/bin/env python3
"""Lab 4: Coverage-guided fuzzing harness.

Set up seed corpus, run coverage-guided fuzzing, analyze coverage growth.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))


# ── Step 1: Set up coverage fuzzer ────────────────────────────
def setup_fuzzer():
    """Initialize the coverage-guided fuzzer."""
    # TODO: Import and create CoverageFuzzer
    # from ggufuzz.coverage import CoverageFuzzer
    # fuzzer = CoverageFuzzer(
    #     format="gguf",
    #     bitmap_size=65536,
    # )
    # return fuzzer
    pass


# ── Step 2: Build diverse seed corpus ─────────────────────────
def create_seeds():
    """Create 3 diverse GGUF seed files for maximum initial coverage."""
    seeds = []

    # TODO: Seed 1 — minimal valid GGUF (1 tensor, 1 metadata)
    # from ggufuzz.formats import GGUFBuilder
    # b1 = GGUFBuilder()
    # b1.add_metadata("general.architecture", "llama", dtype="string")
    # b1.add_tensor("token_embd.weight", shape=[8, 8], dtype=0)
    # seeds.append(("minimal", b1.build()))

    # TODO: Seed 2 — multi-tensor GGUF (3 tensors, different shapes)
    # b2 = GGUFBuilder()
    # b2.add_metadata("general.architecture", "llama", dtype="string")
    # b2.add_tensor("layer.0.weight", shape=[32, 64], dtype=0)   # float32
    # b2.add_tensor("layer.1.weight", shape=[64, 64], dtype=1)   # float16
    # b2.add_tensor("output.weight", shape=[64, 32], dtype=0)    # float32
    # seeds.append(("multi_tensor", b2.build()))

    # TODO: Seed 3 — multi-metadata GGUF (5 metadata entries)
    # b3 = GGUFBuilder()
    # b3.add_metadata("general.architecture", "llama", dtype="string")
    # b3.add_metadata("general.name", "workshop-model", dtype="string")
    # b3.add_metadata("llama.context_length", 2048, dtype="uint32")
    # b3.add_metadata("llama.embedding_length", 256, dtype="uint32")
    # b3.add_metadata("general.file_type", 1, dtype="uint32")
    # b3.add_tensor("test.weight", shape=[8, 8], dtype=0)
    # seeds.append(("multi_metadata", b3.build()))

    return seeds


# ── Step 3: Run coverage-guided fuzzing ───────────────────────
def run_fuzzing(fuzzer, seeds, iterations=200):
    """Add seeds and run the coverage-guided fuzzer."""
    # TODO: Add each seed to the fuzzer
    # for name, data in seeds:
    #     fuzzer.add_seed(data)
    #     print(f"  Added seed '{name}': {len(data)} bytes")

    # TODO: Run the fuzzer
    # results = fuzzer.run(iterations=iterations)
    # return results
    pass


# ── Step 4: Analyze coverage growth ──────────────────────────
def analyze_coverage(results):
    """Print coverage statistics at different iteration checkpoints."""
    # TODO: Extract coverage data from results
    # Print coverage at iterations 1, 50, 100, 150, 200
    #
    # Example output:
    # Iteration   Coverage (bits)   Unique Crashes   Corpus Size
    # 1           42                0                3
    # 50          187               2                8
    # 100         203               3                11
    # 150         210               3                11
    # 200         212               4                12
    #
    # Questions:
    # - When does coverage plateau?
    # - Is there a correlation between coverage jumps and new crashes?
    pass


# ── Step 5: Corpus minimization ──────────────────────────────
def minimize_corpus(fuzzer):
    """Minimize the corpus: keep only inputs needed for full coverage."""
    # TODO: Run corpus minimization
    # before = fuzzer.corpus_size()
    # minimized = fuzzer.minimize_corpus()
    # after = fuzzer.corpus_size()
    # print(f"Corpus: {before} → {after} inputs")
    # print(f"Coverage maintained: {fuzzer.total_coverage()} bits")
    pass


def main():
    print("=== Lab 4: Coverage-Guided Fuzzing ===")
    print()

    fuzzer = setup_fuzzer()
    if fuzzer is None:
        print("ERROR: setup_fuzzer() returned None — fill in Step 1!")
        print("Hint: from ggufuzz.coverage import CoverageFuzzer")
        sys.exit(1)

    print("Step 2: Building seed corpus...")
    seeds = create_seeds()
    if not seeds:
        print("ERROR: create_seeds() returned empty — fill in Step 2!")
        sys.exit(1)

    for name, data in seeds:
        print(f"  Seed '{name}': {len(data)} bytes")

    print()
    print(f"Step 3: Running coverage-guided fuzzing (200 iterations)...")
    results = run_fuzzing(fuzzer, seeds, iterations=200)

    if results:
        print()
        print("Step 4: Coverage analysis")
        analyze_coverage(results)

        print()
        print("Step 5: Corpus minimization")
        minimize_corpus(fuzzer)

    print()
    print("Done! Now try the CLI:")
    print("  ggufuzz fuzz --format gguf --coverage --iterations 200 --output lab4_out/")


if __name__ == "__main__":
    main()
