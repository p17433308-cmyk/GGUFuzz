# Lab 2: Structure-Aware Fuzzing

**Duration:** 25 minutes
**Goal:** Fuzz a GGUF parser with 12 mutation strategies and classify crashes.

## Background

Traditional fuzzers (AFL, libFuzzer) treat input as flat byte streams. For
binary formats like GGUF, this wastes cycles flipping bits that break the magic
bytes and get rejected in the first 4 bytes of parsing. Structure-aware fuzzing
mutates specific fields while keeping the file structurally valid enough to
reach deep parser code.

GGUFuzz has 12 GGUF-specific mutations:

| # | Mutation | What It Corrupts | Why It Matters |
|---|----------|-----------------|----------------|
| 1 | `corrupt_magic` | First 4 bytes | Baseline: does the parser reject gracefully? |
| 2 | `corrupt_version` | Version field | Triggers version-specific code paths |
| 3 | `corrupt_tensor_count` | Tensor count header | Integer overflow → heap allocation size mismatch |
| 4 | `corrupt_metadata_count` | Metadata KV count | Loop bound mismatch → OOB read |
| 5 | `corrupt_tensor_dims` | Tensor dimensions | Size calculation overflow → heap overflow |
| 6 | `corrupt_tensor_offset` | Tensor data offset | Points outside file → OOB read |
| 7 | `corrupt_tensor_dtype` | Tensor data type | Invalid enum → unexpected code path |
| 8 | `corrupt_string_length` | String length prefix | Over-read past allocation → info leak or crash |
| 9 | `corrupt_metadata_type` | Metadata value type | Type confusion → misparse subsequent data |
| 10 | `overlapping_tensors` | Multiple tensor offsets | Shared memory regions → UAF-like behavior |
| 11 | `empty_file` | Entire file | Minimum-input crash test |
| 12 | `alignment_corruption` | Padding bytes | Misaligned reads → SIGBUS on some architectures |

## Exercise: fuzz_target.py

Open `fuzz_target.py`. You'll build a fuzzing harness that:

1. Creates a valid GGUF seed file
2. Applies mutations one at a time
3. Feeds each mutant to a mock parser
4. Classifies the result (crash type, exploitability)

### Step 1: Generate a seed corpus

```python
# TODO: Use GGUFBuilder to create a valid seed file
# Hint: from ggufuzz.formats import GGUFBuilder
```

### Step 2: Apply mutations

```python
# TODO: Import GGUFMutator and apply each of the 12 mutations
# Hint: from ggufuzz.mutators import GGUFMutator
# mutator = GGUFMutator()
# mutated = mutator.mutate(seed_data, strategy="corrupt_tensor_count")
```

### Step 3: Write a minimal parser (the "target")

```python
# TODO: Write a parser that reads the GGUF header fields
# It should: read magic, version, tensor_count, metadata_count
# Then attempt to read tensor_count tensor descriptors
# This simulates what llama.cpp does (in C, with no bounds checks)
```

### Step 4: Classify crashes

```python
# TODO: For each mutation, run the parser and catch exceptions
# Classify as:
#   - EXPLOITABLE: buffer overflow, integer overflow leading to small alloc
#   - PROBABLY_EXPLOITABLE: null pointer deref, assertion failure
#   - NOT_EXPLOITABLE: clean rejection, ValueError
```

### Step 5: Run all mutations

```bash
python3 fuzz_target.py
# Should output a table of mutations → results
```

## Using GGUFuzz's Built-in Fuzzer

Now try the real thing:

```bash
# Fuzz with all 12 mutations (no target binary needed — uses built-in parser)
ggufuzz fuzz --format gguf --iterations 100 --output lab2_crashes/

# View the report
cat lab2_crashes/report.md
```

### Questions to Answer

1. Which mutations reach the deepest into the parser? (Hint: `corrupt_magic`
   gets rejected immediately — which ones don't?)
2. Which mutation is most likely to cause a heap overflow in a C parser?
3. If you were prioritizing fuzzing time, which 3 mutations would you run first?

## Bonus: Safetensors and ONNX

```bash
# Safetensors has 3 mutations
ggufuzz fuzz --format safetensors --iterations 50 --output lab2_st_crashes/

# ONNX has 6 mutations
ggufuzz fuzz --format onnx --iterations 50 --output lab2_onnx_crashes/
```

Compare the crash profiles. Which format's parser is most resilient?

## Key Takeaway

Structure-aware fuzzing finds bugs that random byte-flipping never will. The
string-length and tensor-count mutations are where the real CVEs came from —
Lab 3 maps them to the exact vulnerabilities.
