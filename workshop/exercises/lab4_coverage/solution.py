#!/usr/bin/env python3
"""Lab 4 Solution: Coverage-guided fuzzing harness."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))

from ggufuzz.formats import GGUFBuilder
from ggufuzz.coverage import CoverageFuzzer


def setup_fuzzer():
    return CoverageFuzzer(format="gguf", bitmap_size=65536)


def create_seeds():
    seeds = []

    b1 = GGUFBuilder()
    b1.add_metadata("general.architecture", "llama", dtype="string")
    b1.add_tensor("token_embd.weight", shape=[8, 8], dtype=0)
    seeds.append(("minimal", b1.build()))

    b2 = GGUFBuilder()
    b2.add_metadata("general.architecture", "llama", dtype="string")
    b2.add_tensor("layer.0.weight", shape=[32, 64], dtype=0)
    b2.add_tensor("layer.1.weight", shape=[64, 64], dtype=1)
    b2.add_tensor("output.weight", shape=[64, 32], dtype=0)
    seeds.append(("multi_tensor", b2.build()))

    b3 = GGUFBuilder()
    b3.add_metadata("general.architecture", "llama", dtype="string")
    b3.add_metadata("general.name", "workshop-model", dtype="string")
    b3.add_metadata("llama.context_length", 2048, dtype="uint32")
    b3.add_metadata("llama.embedding_length", 256, dtype="uint32")
    b3.add_metadata("general.file_type", 1, dtype="uint32")
    b3.add_tensor("test.weight", shape=[8, 8], dtype=0)
    seeds.append(("multi_metadata", b3.build()))

    return seeds


def run_fuzzing(fuzzer, seeds, iterations=200):
    for name, data in seeds:
        fuzzer.add_seed(data)
        print(f"  Added seed '{name}': {len(data)} bytes")

    print()
    results = fuzzer.run(iterations=iterations)
    return results


def analyze_coverage(results):
    print(f"{'Iteration':<12} {'Coverage':<18} {'Crashes':<18} {'Corpus'}")
    print("-" * 60)

    checkpoints = results.get("checkpoints", [])
    if checkpoints:
        for cp in checkpoints:
            print(f"{cp['iteration']:<12} {cp['coverage']:<18} "
                  f"{cp['unique_crashes']:<18} {cp['corpus_size']}")
    else:
        print(f"Final: coverage={results.get('total_coverage', '?')} "
              f"crashes={results.get('unique_crashes', '?')} "
              f"corpus={results.get('corpus_size', '?')}")


def minimize_corpus(fuzzer):
    before = fuzzer.corpus_size()
    fuzzer.minimize_corpus()
    after = fuzzer.corpus_size()
    coverage = fuzzer.total_coverage()
    print(f"Corpus: {before} -> {after} inputs ({before - after} removed)")
    print(f"Coverage maintained: {coverage} bits")


def main():
    print("=== Lab 4: Coverage-Guided Fuzzing ===\n")

    fuzzer = setup_fuzzer()

    print("Building seed corpus...")
    seeds = create_seeds()
    for name, data in seeds:
        print(f"  Seed '{name}': {len(data)} bytes")

    print(f"\nRunning coverage-guided fuzzing (200 iterations)...")
    results = run_fuzzing(fuzzer, seeds, iterations=200)

    if results:
        print("\nCoverage analysis:")
        analyze_coverage(results)
        print("\nCorpus minimization:")
        minimize_corpus(fuzzer)

    print("\nDone! CLI equivalent:")
    print("  ggufuzz fuzz --format gguf --coverage --iterations 200 --output lab4_out/")


if __name__ == "__main__":
    main()
