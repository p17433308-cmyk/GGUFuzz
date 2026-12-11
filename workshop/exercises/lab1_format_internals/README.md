# Lab 1: GGUF Format Internals

**Duration:** 20 minutes
**Goal:** Build a valid GGUF model file from scratch, byte by byte.

## Background

GGUF (GPT-Generated Unified Format) is the binary format used by llama.cpp,
Ollama, and dozens of inference frameworks. Every model you download from
HuggingFace or Ollama is a GGUF file. Understanding its structure is the first
step to attacking its parsers.

## The Format

A GGUF file has 5 sections, in order:

```
Offset 0x00:  Magic bytes          "GGUF" (4 bytes, little-endian)
Offset 0x04:  Version              uint32 (we use 3)
Offset 0x08:  Tensor count         uint64
Offset 0x10:  Metadata KV count    uint64
Offset 0x18:  Metadata KV pairs    variable length
              Tensor info array    variable length
              Alignment padding    to 32-byte boundary
              Tensor data          raw binary
```

### Metadata Key-Value Encoding

Each KV pair:
1. Key: length (uint64) + UTF-8 string bytes
2. Value type: uint32 (0=uint8, 1=int8, 4=uint32, 6=float32, 8=string, ...)
3. Value: type-dependent encoding (strings have their own length prefix)

### Tensor Info Encoding

Each tensor descriptor:
1. Name: length (uint64) + UTF-8 string bytes
2. Number of dimensions: uint32
3. Dimensions: uint64 × n_dims
4. Data type: uint32 (0=float32, 1=float16, 2=int4, ...)
5. Offset: uint64 (from start of tensor data section)

## Exercise: build_gguf.py

Open `build_gguf.py`. It has a skeleton with TODO markers. Your job: fill in
each section to produce a valid GGUF file.

### Step 1: Write the header

```python
# TODO: Write magic bytes b"GGUF"
# TODO: Write version 3 as uint32 little-endian
# TODO: Write tensor count as uint64
# TODO: Write metadata KV count as uint64
```

### Step 2: Write a metadata key-value pair

Add one metadata entry: `general.architecture` = `"llama"` (string type = 8).

```python
# TODO: Write key length + key bytes
# TODO: Write value type (8 = string)
# TODO: Write string value length + string bytes
```

### Step 3: Write a tensor descriptor

Add one tensor: name `"token_embd.weight"`, shape `[32, 64]`, type float32, offset 0.

```python
# TODO: Write tensor name (length + bytes)
# TODO: Write n_dims = 2
# TODO: Write dimensions [32, 64] as uint64 each
# TODO: Write dtype = 0 (float32)
# TODO: Write offset = 0
```

### Step 4: Align and write tensor data

```python
# TODO: Pad to 32-byte alignment
# TODO: Write 32*64*4 = 8192 bytes of tensor data (zeros are fine)
```

### Step 5: Validate

```bash
ggufuzz validate --file my_model.gguf
# Should report: Valid GGUF file
```

### Step 6: Inspect with hex dump

```bash
xxd my_model.gguf | head -20
# You should see "GGUF" at offset 0, version 3 at offset 4
```

## Bonus Challenge

Add a second metadata key `general.name` = `"my-workshop-model"` and a second
tensor `"output.weight"` with shape `[64, 32]`. Update the counts in the header.

## Key Takeaway

Every field you just wrote is parsed by C code that trusts the values. What
happens if `tensor_count` says 999999999 but only 1 tensor follows? What if
`string_length` is larger than the file? That's Lab 2.

## Files

- `build_gguf.py` — Starter script with TODOs
- `solution.py` — Complete working solution
