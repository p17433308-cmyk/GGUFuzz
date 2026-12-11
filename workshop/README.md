# GGUFuzz Workshop — Weaponizing AI Model File Parsers

**BSidesSF 2027 | Pier 27, San Francisco | April 3-4, 2027**

Instructors: Dr Sapna V M, Prasad B Honnavalli & Prajwal Chowdary — CISFCR, PES University, Bangalore

---

## Overview

The AI ecosystem replaced pickle with "safe" binary model formats (GGUF,
Safetensors, ONNX) and stopped worrying about model-loading security. That
assumption is wrong. These parsers are C/C++ and have classic memory-corruption
bugs — 7 CVEs in 2025-2026, all on NVD.

In this hands-on workshop, you will:

1. **Reverse-engineer** the GGUF binary format field by field
2. **Build** valid and malformed model files from scratch (pure Python)
3. **Fuzz** real parser code paths with structure-aware mutations
4. **Weaponize** patched CVEs into proof-of-concept model files
5. **Simulate** an end-to-end supply-chain attack (local only — nothing leaves your machine)

You leave with a working fuzzer, an understanding of this attack surface, and
the skills to audit model-loading code in your own infrastructure.

## Prerequisites

- **Laptop** with Docker installed (Docker Desktop or Docker Engine)
- **Python 3.9+** (if running outside Docker)
- Basic comfort with a terminal and Python
- No ML/AI background required — we teach the format internals

## Schedule (2 hours)

| Time | Module | What You Do |
|------|--------|-------------|
| 0:00 | **Setup & Verify** | Pull Docker image, run `ggufuzz demo`, confirm environment |
| 0:15 | **Lab 1: Format Internals** | Build a GGUF file byte-by-byte, inspect with hex dump, understand the header/metadata/tensor layout |
| 0:35 | **Lab 2: Structure-Aware Fuzzing** | Run 12 GGUF mutations, trigger crashes, classify exploitability (ASAN parsing, signal classification) |
| 1:00 | **Lab 3: CVE Weaponization** | Generate weaponized models for specific CVEs, trace the vulnerable code path, understand heap overflow mechanics |
| 1:20 | **Lab 4: Coverage-Guided Fuzzing** | AFL-style bitmap fuzzing, corpus management, energy scheduling — find new crash paths |
| 1:40 | **Lab 5: Supply Chain Simulation** | Full 5-phase attack chain: weaponize → distribute → deliver → exploit → impact |
| 1:55 | **Wrap-Up & Take-Home Challenge** | Recap, resources, optional CTF-style challenge |

## Quick Start

### Option A: Docker (recommended)

```bash
cd workshop/
docker compose -f docker-compose.workshop.yml up -d
docker exec -it ggufuzz-workshop bash

# Inside container:
ggufuzz demo          # Verify everything works
```

### Option B: Local Install

```bash
git clone https://github.com/p17433308-cmyk/GGUFuzz.git
cd GGUFuzz
pip install -e .
ggufuzz demo          # Verify everything works
```

## Repository Layout

```
workshop/
├── README.md                          # This file
├── SETUP.md                           # Detailed setup + troubleshooting
├── INSTRUCTOR_GUIDE.md                # Timing, talking points, common issues
├── docker-compose.workshop.yml        # Workshop Docker environment
├── Dockerfile.workshop                # Pre-built image with all tools
└── exercises/
    ├── lab1_format_internals/
    │   ├── README.md                  # Instructions
    │   ├── build_gguf.py              # Starter script (fill in the blanks)
    │   └── solution.py                # Complete solution
    ├── lab2_fuzzing/
    │   ├── README.md
    │   ├── fuzz_target.py             # Starter fuzzing harness
    │   └── solution.py
    ├── lab3_weaponization/
    │   ├── README.md
    │   ├── weaponize_exercise.py      # Guided CVE weaponization
    │   └── solution.py
    ├── lab4_coverage/
    │   ├── README.md
    │   ├── coverage_harness.py        # Coverage-guided fuzzing setup
    │   └── solution.py
    └── lab5_supply_chain/
        ├── README.md
        ├── attack_chain.py            # Supply chain simulation exercise
        └── solution.py
```

## What You Need to Know

### The GGUF Format (30-second primer)

```
┌──────────────────────────────────┐
│  Magic: "GGUF" (4 bytes)         │
│  Version: 3 (uint32)             │
│  Tensor Count (uint64)           │
│  Metadata KV Count (uint64)      │
├──────────────────────────────────┤
│  Metadata Key-Value Pairs        │
│  (name, type, value) × N         │
├──────────────────────────────────┤
│  Tensor Info Array                │
│  (name, dims, dtype, offset) × N │
├──────────────────────────────────┤
│  Alignment Padding               │
├──────────────────────────────────┤
│  Tensor Data (binary blobs)      │
└──────────────────────────────────┘
```

Every field is a parser input. Every parser input is an attack surface.

### The 7 CVEs We Cover

| CVE | CVSS | Target | Bug Type |
|-----|------|--------|----------|
| CVE-2026-34159 | 9.8 | llama.cpp RPC | Arbitrary R/W |
| CVE-2025-32444 | 10.0 | vLLM | Pickle deser RCE |
| CVE-2026-43629 | High | llama.cpp | KV-cache heap overflow |
| CVE-2026-33298 | High | llama.cpp GGUF | Heap overflow (parser) |
| CVE-2026-27940 | High | llama.cpp GGUF | Heap overflow (parser) |
| CVE-2025-49847 | High | llama.cpp GGUF | Heap overflow (parser) |
| CVE-2026-21869 | High | llama.cpp | OOB write (neg n_discard) |

All patched. All public. All reproducible in this workshop.

## Responsible Use

Everything in this workshop runs **locally on your machine**. No models are
uploaded to any registry. All CVE weaponizers target already-patched
vulnerabilities. This material is for authorized security testing and education.
