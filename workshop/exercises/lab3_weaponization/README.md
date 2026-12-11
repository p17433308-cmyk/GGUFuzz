# Lab 3: CVE Weaponization

**Duration:** 20 minutes
**Goal:** Generate weaponized model files targeting specific CVEs and understand the vulnerability mechanics.

## Background

A CVE weaponizer crafts a model file that exploits a specific, known
vulnerability. Unlike fuzzing (which finds new bugs), weaponization targets
existing bugs with surgical precision. Every CVE in GGUFuzz's database is
already patched — we're studying the mechanics, not creating 0-days.

## The CVEs We'll Weaponize

### CVE-2026-33298 — GGUF Heap Overflow (String Length)

**The bug:** llama.cpp's GGUF parser reads a `string_length` field from the
file and allocates that many bytes, then reads that many bytes from the file.
But it doesn't check if `string_length` exceeds the remaining file size.

**The exploit:** Set `string_length` to 0x7FFFFFFF (2GB). The parser allocates
a buffer, then reads past the end of the file into adjacent heap memory.

```
Normal:   string_length=5  → alloc(5) → read(5)  ✓
Exploit:  string_length=2G → alloc(2G) → read(2G) → heap overflow
```

### CVE-2026-34159 — RPC Arbitrary R/W (CVSS 9.8)

**The bug:** llama.cpp's RPC server deserializes tensor data without bounds
checking. A crafted RPC message can read/write arbitrary memory.

### CVE-2025-32444 — vLLM Pickle RCE (CVSS 10.0)

**The bug:** vLLM uses pickle deserialization for model loading, allowing
arbitrary Python code execution via a crafted model file.

## Exercise: weaponize_exercise.py

### Step 1: Understand the heap overflow

```python
# TODO: Read the GGUF spec — a metadata string is encoded as:
#   uint64 length
#   bytes[length] data
#
# A C parser does:
#   size_t len = read_uint64(file);
#   char *buf = malloc(len);        // <-- What if len > file_size?
#   fread(buf, 1, len, file);       // <-- Reads past EOF into heap
#
# Craft a GGUF file where the string length is larger than the file
```

### Step 2: Build the weaponized model

```python
# TODO: Start with a valid GGUF header (magic, version, counts)
# TODO: Write a metadata key normally
# TODO: Write value type = 8 (string)
# TODO: Write string_length = 0x7FFFFFFF (the trigger)
# TODO: Write only a few bytes of actual string data (the file ends here)
#
# When a vulnerable parser reads this:
#   1. Reads string_length = 2147483647
#   2. malloc(2147483647) — may succeed on 64-bit
#   3. fread(buf, 1, 2147483647, file) — reads past file into heap
```

### Step 3: Compare with GGUFuzz's weaponizer

```bash
# Generate the official weaponized payload
ggufuzz weaponize --cve CVE-2026-33298 --output lab3_cve33298.gguf

# Hex dump and compare with yours
xxd lab3_cve33298.gguf | head -30
xxd my_weaponized.gguf | head -30
```

### Step 4: Generate all weaponized models

```bash
ggufuzz weaponize --cve all --output lab3_payloads/
ls -la lab3_payloads/

# Each file targets a different CVE
# Compare file sizes — why are some larger than others?
```

### Step 5: Map CVEs to mutations

Fill in this table:

| CVE | Mutation That Finds It | Field Corrupted | Bug Class |
|-----|----------------------|-----------------|-----------|
| CVE-2026-33298 | ??? | ??? | Heap overflow |
| CVE-2026-27940 | ??? | ??? | Heap overflow |
| CVE-2025-49847 | ??? | ??? | Heap overflow |
| CVE-2026-43629 | ??? | ??? | Heap overflow |
| CVE-2026-21869 | ??? | ??? | OOB write |
| CVE-2026-34159 | ??? | ??? | Arbitrary R/W |
| CVE-2025-32444 | ??? | ??? | Deser RCE |

## Questions to Answer

1. Why do most GGUF CVEs involve length/count fields rather than data fields?
2. If you had one month to audit an AI model loader, which field types would
   you fuzz first?
3. What's the difference between a heap overflow from `string_length` corruption
   and one from `tensor_count` corruption?

## Key Takeaway

Weaponization is the bridge between "there's a bug" and "this is exploitable."
Understanding exactly how each field maps to a vulnerability helps prioritize
which parsers to audit first.
