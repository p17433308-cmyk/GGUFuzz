# Lab 4: Coverage-Guided Fuzzing

**Duration:** 20 minutes
**Goal:** Use AFL-style coverage feedback to discover new crash paths automatically.

## Background

The mutations in Lab 2 are hand-picked. What if the parser has bugs in code
paths we didn't think to target? Coverage-guided fuzzing solves this by
tracking which code paths each input exercises, then preferring inputs that
reach new paths.

GGUFuzz implements this with:

- **64KB bitmap** — Each code-path edge hashes to a byte in a shared bitmap
  (same approach as AFL). A new edge = a new bit = a new interesting input.
- **Energy scheduling** — Inputs that found new coverage get more mutation
  rounds. Inputs that keep hitting the same paths get deprioritized.
- **Corpus minimization** — Only keep the smallest input for each unique
  coverage signature. Smaller corpus = faster fuzzing.

```
                    ┌──────────┐
     Seed Corpus ──▶│  Pick    │
                    │  Input   │◀──────────────────────┐
                    └────┬─────┘                       │
                         │                             │
                    ┌────▼─────┐                       │
                    │  Mutate  │    Energy             │
                    │  (12+)   │    Scheduling         │
                    └────┬─────┘                       │
                         │                             │
                    ┌────▼─────┐    ┌──────────┐       │
                    │  Execute │───▶│  Bitmap  │───New? ┘
                    │  Target  │    │  64KB    │
                    └────┬─────┘    └──────────┘
                         │
                    ┌────▼─────┐
                    │  Crash?  │──Yes──▶ Save + Classify
                    └────┬─────┘
                         │
                         No ──▶ Continue
```

## Exercise: coverage_harness.py

### Step 1: Set up a coverage-tracked fuzzing session

```python
# TODO: Import the coverage fuzzer
# from ggufuzz.coverage import CoverageFuzzer
#
# fuzzer = CoverageFuzzer(
#     format="gguf",
#     bitmap_size=65536,    # 64KB bitmap (AFL standard)
# )
```

### Step 2: Create a seed corpus

```python
# TODO: Build 3 different valid GGUF files as seeds
# Seed 1: minimal (1 tensor, 1 metadata entry)
# Seed 2: multi-tensor (3 tensors, different shapes)
# Seed 3: multi-metadata (5 metadata entries of different types)
#
# More diverse seeds = more starting coverage = faster bug finding
```

### Step 3: Run coverage-guided fuzzing

```python
# TODO: Run the fuzzer for N iterations
# fuzzer.add_seed(seed1)
# fuzzer.add_seed(seed2)
# fuzzer.add_seed(seed3)
# results = fuzzer.run(iterations=200)
#
# Track: total_coverage (bits set in bitmap), unique_crashes, corpus_size
```

### Step 4: Analyze coverage growth

```python
# TODO: Plot or print coverage growth over time
# After iteration 1:   coverage = ???
# After iteration 50:  coverage = ???
# After iteration 100: coverage = ???
# After iteration 200: coverage = ???
#
# Does coverage plateau? When? What does that tell you?
```

### Step 5: Corpus minimization

```python
# TODO: Minimize the corpus
# minimized = fuzzer.minimize_corpus()
# How many inputs were removed?
# Did coverage decrease?
```

## Using GGUFuzz's Built-in Coverage Fuzzer

```bash
# Coverage-guided fuzzing (200 iterations, 2 workers)
ggufuzz fuzz --format gguf --coverage --iterations 200 --workers 2 \
    --output lab4_coverage_crashes/

# Check the results
ls lab4_coverage_crashes/
cat lab4_coverage_crashes/report.md
```

### Experiment: Seeds Matter

```bash
# Run 1: Single minimal seed
ggufuzz fuzz --format gguf --coverage --iterations 100 --output run1/

# Run 2: Multiple diverse seeds (use the ones you built)
# Copy your seed files to a directory, then:
ggufuzz fuzz --format gguf --coverage --iterations 100 \
    --seed-dir lab4_seeds/ --output run2/

# Compare: which run found more unique crashes?
```

## Questions to Answer

1. How does coverage-guided fuzzing compare to the fixed 12 mutations from
   Lab 2? Did it find crashes the fixed mutations missed?
2. What's the relationship between corpus size and coverage? Is bigger always
   better?
3. If you were fuzzing a real model loader (llama.cpp compiled with ASAN),
   how would you set up the bitmap tracking? (Hint: shared memory, compile-time
   instrumentation, or dynamic binary instrumentation)

## Bonus: Parallel Fuzzing

```bash
# 4 parallel workers, shared corpus
ggufuzz fuzz --format gguf --coverage --iterations 500 --workers 4 \
    --output lab4_parallel/
```

Watch how parallel workers find different paths and share discoveries.

## Key Takeaway

Coverage feedback turns fuzzing from "try random stuff" into "systematically
explore the parser's state space." The bitmap is cheap (64KB), the feedback
loop is fast, and it finds bugs that hand-crafted mutations miss.
