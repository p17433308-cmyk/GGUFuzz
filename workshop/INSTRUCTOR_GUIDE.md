# Instructor Guide — GGUFuzz Workshop

**BSidesSF 2027 | Pier 27, San Francisco**

Instructors: Dr Sapna V M, Prasad B Honnavalli & Prajwal Chowdary

---

## Pre-Workshop Preparation

### 1 Week Before
- [ ] Test Docker image on macOS, Linux, and Windows (WSL2)
- [ ] Run all 5 labs end-to-end, including solutions
- [ ] Verify `ggufuzz demo` completes without errors
- [ ] Prepare USB drives with Docker image tarball (backup for bad WiFi)
- [ ] Print attendee handout (1-page cheat sheet with commands)

### Day Before
- [ ] Check venue WiFi bandwidth (50+ concurrent Docker pulls)
- [ ] Pre-stage Docker image on a local registry if WiFi is weak
- [ ] Test projector with terminal at 24pt+ font size
- [ ] Prepare fallback: `pip install -e .` instructions if Docker fails

### On the Day
- [ ] Arrive 30 min early, test A/V
- [ ] Write WiFi password + Docker pull command on the board
- [ ] Have USB drives ready at the front table

## Timing Guide (2 hours)

| Time | Duration | Module | Instructor Action |
|------|----------|--------|------------------|
| 0:00 | 15 min | **Setup** | Help stragglers with Docker. Run `ggufuzz demo` on projector. |
| 0:15 | 20 min | **Lab 1: Format Internals** | Live-code the first 2 TODOs on projector, let them finish. Walk around. |
| 0:35 | 25 min | **Lab 2: Fuzzing** | Demo one mutation on projector. Key moment: show `corrupt_tensor_count` crashing. |
| 1:00 | 20 min | **Lab 3: Weaponization** | Walk through CVE-2026-33298 mechanics on whiteboard. The hex dump comparison is the "aha" moment. |
| 1:20 | 20 min | **Lab 4: Coverage** | Show coverage growth live. Key insight: when the bitmap stops growing, you've exhausted the parser's reachable state. |
| 1:40 | 15 min | **Lab 5: Supply Chain** | This is the "so what" lab. Tie it back to the opening: the model file IS the attack vector. |
| 1:55 | 5 min | **Wrap-Up** | Recap, hand out challenge, point to GitHub repo. |

### Buffer Time
Labs 1-3 have natural stopping points. If behind schedule:
- Lab 1: Skip the bonus challenge (second tensor)
- Lab 2: Skip Safetensors/ONNX comparison
- Lab 4: Reduce to 10 min, skip parallel fuzzing
- Lab 5: Can be shortened to just the CLI demo

If ahead of schedule:
- Extend Lab 2 with live crash triage discussion
- Add impromptu CTF: "find the hidden 8th mutation strategy"
- Open floor for parser auditing war stories

## Talking Points by Lab

### Lab 1: Format Internals
- **Hook:** "Every field you're writing will be parsed by C code that trusts the values."
- **Key insight:** The GGUF format is elegant but parser-hostile. Length-prefixed strings with no max bound. Tensor counts with no cross-validation.
- **Common mistake:** Students forget little-endian packing. Watch for `struct.pack(">I", ...)`.
- **Discussion prompt:** "How many of you have run `ollama pull` this week? That GGUF file had these same fields."

### Lab 2: Fuzzing
- **Hook:** "12 mutations. 12 different ways to crash a parser. And these are just the ones we know about."
- **Key insight:** `corrupt_magic` gets rejected immediately (good!). `corrupt_string_length` reaches deep (bad!). That difference is the attack surface.
- **Common mistake:** Students may not understand why a `NO_CRASH` result for some mutations is interesting (the parser silently accepted bad input).
- **Discussion prompt:** "Which mutation would you run first if you had one hour to audit llama.cpp?"

### Lab 3: Weaponization
- **Hook:** "This is the difference between 'there's a bug' and 'here's a shell'."
- **Key insight:** The hex dump comparison between a valid GGUF and a weaponized one — often just 8 bytes different. That's how close normal is to malicious.
- **Common mistake:** Students conflate fuzzing (finding bugs) with weaponization (exploiting known bugs). Clarify: fuzzing discovers, weaponization targets.
- **Whiteboard moment:** Draw the memory layout: `malloc(huge) → fread(huge) → heap overflow → controlled write`.

### Lab 4: Coverage
- **Hook:** "What if the parser has bugs in code paths we haven't thought of?"
- **Key insight:** Coverage plateaus. When it stops growing, you've exhausted the reachable state space with your current seed corpus. Time for new seeds or new mutation strategies.
- **Common mistake:** Students expect more iterations = more bugs. Reality: coverage-guided fuzzing has diminishing returns without seed diversity.
- **Discussion prompt:** "AFL found thousands of bugs by running for days. How long would you fuzz a model loader in production CI/CD?"

### Lab 5: Supply Chain
- **Hook:** "The parser bug is the bullet. The supply chain is the gun."
- **Key insight:** Model registries have no equivalent of `npm audit` or Docker image scanning. No SBOM, no signing, no structural validation. The gap is massive.
- **Common mistake:** Students focus on the exploit and miss the delivery — the fact that `ollama pull untrusted-model` is considered normal workflow.
- **Call to action:** "Go back to your orgs and audit your model loading pipeline. How many models are you pulling from public registries without validation?"

## Common Issues and Fixes

| Issue | Fix |
|-------|-----|
| Docker `permission denied` | `sudo usermod -aG docker $USER` + re-login |
| `ggufuzz: command not found` | `pip install -e .` from repo root, not workshop/ |
| Python 3.8 (macOS default) | `brew install python@3.11` or use Docker |
| Slow Docker pull (venue WiFi) | Use USB drive with pre-built image |
| Windows without WSL2 | Direct Python install works fine |
| M1/M2 Mac Docker issues | `--platform linux/amd64` flag in Dockerfile |

## Take-Home Challenge

Give this at the end for motivated attendees:

> **Challenge:** Write a GGUF validator that catches all 7 CVE payloads generated
> by `ggufuzz weaponize --cve all`. Your validator must:
> 1. Accept all valid GGUF files from HuggingFace's top 10 models
> 2. Reject all 7 weaponized payloads
> 3. Run in under 1 second per file
> 4. Have zero false positives on the test corpus
>
> Submit your validator as a PR to the GGUFuzz repo. Best submissions get
> credited in the README.

## Post-Workshop

- [ ] Share slides and recording (if recorded) on the repo wiki
- [ ] Monitor GitHub Issues for attendee questions
- [ ] Collect feedback (BSidesSF feedback form or custom survey)
- [ ] Update exercises based on attendee friction points
