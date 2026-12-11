# Workshop Setup Guide

## System Requirements

- **OS:** macOS, Linux, or Windows (with WSL2 for Docker)
- **RAM:** 4 GB minimum (8 GB recommended)
- **Disk:** 2 GB free space
- **Software:** Docker Desktop or Python 3.9+

## Option A: Docker (Recommended)

Docker gives everyone an identical environment. No dependency issues.

### 1. Pull the workshop image

```bash
cd GGUFuzz/workshop/
docker compose -f docker-compose.workshop.yml build
docker compose -f docker-compose.workshop.yml up -d
```

### 2. Enter the container

```bash
docker exec -it ggufuzz-workshop bash
```

### 3. Verify

```bash
ggufuzz demo
# Should output: building valid models, running mutations, generating weaponized payloads
# Final line: "Demo complete!"

ggufuzz list-cves
# Should list 7 CVEs

python3 -c "from ggufuzz.formats import GGUFBuilder; print('OK')"
# Should print: OK
```

### 4. Access exercise files

Inside the container, exercises are at `/workshop/exercises/`.

## Option B: Local Python Install

### 1. Clone and install

```bash
git clone https://github.com/p17433308-cmyk/GGUFuzz.git
cd GGUFuzz
python3 -m venv .venv
source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e .
```

### 2. Verify

```bash
ggufuzz demo
ggufuzz list-cves
pytest tests/
```

### 3. Access exercises

Exercises are in `workshop/exercises/`.

## Troubleshooting

### "Docker daemon not running"
Start Docker Desktop (macOS/Windows) or `sudo systemctl start docker` (Linux).

### "Permission denied" on Docker
Add your user to the docker group: `sudo usermod -aG docker $USER`, then log out and back in.

### "Module not found: ggufuzz"
Make sure you ran `pip install -e .` from the GGUFuzz root directory, not from `workshop/`.

### Python version too old
GGUFuzz requires Python 3.9+. Check with `python3 --version`.

### Tests fail
Run `pytest tests/ -v` for verbose output and share the error with an instructor.

## Pre-Workshop Checklist

- [ ] Docker or Python 3.9+ installed
- [ ] `ggufuzz demo` runs successfully
- [ ] `ggufuzz list-cves` shows 7 CVEs
- [ ] Exercises directory accessible
- [ ] Terminal with at least 120 columns (for readable output)
