# Lab 5: Supply Chain Attack Simulation

**Duration:** 15 minutes
**Goal:** Simulate a full end-to-end supply chain attack using a weaponized model file.

## Background

Finding a parser bug is step 1. The real threat model is:

1. **Weaponize** — Craft a malicious model file exploiting a known CVE
2. **Distribute** — Upload to a model registry (HuggingFace, Ollama, ModelScope)
3. **Deliver** — Victim downloads the model (via `ollama pull`, `huggingface-cli`, or CI/CD)
4. **Exploit** — Model loads in the inference engine, triggering the vulnerability
5. **Impact** — Code execution on the victim's machine/server/pipeline

```
Attacker                     Registry                    Victim
┌──────────┐    upload      ┌──────────┐    download    ┌──────────┐
│ Weaponize│───────────────▶│ Ollama / │───────────────▶│ Load     │
│ CVE-2026 │                │ HF Hub / │                │ Model    │
│ -33298   │                │ ModelScope│                │ (crash)  │
└──────────┘                └──────────┘                └──────────┘
                                                             │
                                                        ┌────▼─────┐
                                                        │ Heap     │
                                                        │ Overflow │
                                                        │ → RCE    │
                                                        └──────────┘
```

**Everything in this lab runs locally.** No models are uploaded anywhere.
GGUFuzz simulates the registry interaction.

## Exercise: attack_chain.py

### Step 1: Choose your CVE

```python
# TODO: Pick a CVE to weaponize
# Options:
#   CVE-2026-33298 — Heap overflow via string length (good for beginners)
#   CVE-2026-34159 — Arbitrary R/W via RPC (most severe, CVSS 9.8)
#   CVE-2025-32444 — Pickle RCE in vLLM (different attack class)
#
# target_cve = "CVE-2026-33298"
```

### Step 2: Weaponize

```python
# TODO: Generate the weaponized model
# from ggufuzz.weaponizer import Weaponizer
# w = Weaponizer()
# payload = w.generate(cve=target_cve)
# Save to a file
```

### Step 3: Simulate registry upload

```python
# TODO: Use GGUFuzz's supply chain simulator
# from ggufuzz.supply_chain import SupplyChainSimulator
# sim = SupplyChainSimulator()
# sim.set_payload(payload_path)
# sim.set_registry("ollama")  # or "huggingface", "modelscope"
# report = sim.run_simulation()
```

### Step 4: Analyze the attack chain report

```python
# TODO: Read and display the simulation report
# The report shows:
#   Phase 1: Weaponization — CVE details, payload size, trigger field
#   Phase 2: Distribution — Registry targeting, naming strategy
#   Phase 3: Delivery — Download simulation, file integrity
#   Phase 4: Exploitation — Parser behavior, crash/vuln trigger
#   Phase 5: Impact — What the attacker gains (RCE, info leak, DoS)
```

### Step 5: Defense analysis

```python
# TODO: For each phase, identify a defensive control:
#
# Phase 1 (Weaponization): Can we detect the malformed fields?
#   → Model validation: check string lengths < file size
#
# Phase 2 (Distribution): Can registries scan uploads?
#   → Static analysis of GGUF structure before publishing
#
# Phase 3 (Delivery): Can we verify integrity?
#   → Content-hash verification, signing
#
# Phase 4 (Exploitation): Can we harden the parser?
#   → Bounds checking, ASAN in test, sandboxed loading
#
# Phase 5 (Impact): Can we limit blast radius?
#   → Run inference in containers, least-privilege, seccomp
```

## Using GGUFuzz's Built-in Simulator

```bash
# Full supply chain simulation
ggufuzz supply-chain --cve CVE-2026-33298 --registry ollama \
    --output lab5_simulation/

# View the reports
cat lab5_simulation/supply_chain_report.md
cat lab5_simulation/supply_chain_report.json
```

### Try different registries

```bash
# Ollama (most popular for local LLMs)
ggufuzz supply-chain --cve CVE-2026-33298 --registry ollama --output lab5_ollama/

# HuggingFace (largest model hub)
ggufuzz supply-chain --cve CVE-2026-33298 --registry huggingface --output lab5_hf/

# ModelScope (popular in Asia-Pacific)
ggufuzz supply-chain --cve CVE-2026-33298 --registry modelscope --output lab5_ms/
```

## Questions to Answer

1. Which phase of the attack chain is easiest to defend? Which is hardest?
2. If you could add ONE security check to Ollama's model loading pipeline,
   what would it be?
3. The supply chain attack works because model files are trusted by default.
   How is this similar to the trust model for npm packages or Docker images?
4. What's the difference between a weaponized model file and a backdoored
   model (adversarial ML)? Why do defenders need to worry about both?

## Bonus: Write a Detection Rule

Write a Python function that validates a GGUF file before loading:

```python
def validate_model(filepath):
    """Return True if safe, False if suspicious."""
    # Check 1: string lengths < file size
    # Check 2: tensor count matches actual tensor descriptors
    # Check 3: tensor offsets fall within file bounds
    # Check 4: metadata count matches actual entries
    # Check 5: no overlapping tensor data regions
    pass
```

Test it against GGUFuzz's weaponized models — does it catch them all?

## Key Takeaway

The parser bug is just the entry point. The real risk is the supply chain:
millions of developers run `ollama pull` and trust the result. Model file
validation should be as standard as container image scanning.
