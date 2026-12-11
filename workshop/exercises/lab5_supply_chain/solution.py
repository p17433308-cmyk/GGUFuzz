#!/usr/bin/env python3
"""Lab 5 Solution: End-to-end supply chain attack simulation."""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))

from ggufuzz.weaponizer import Weaponizer
from ggufuzz.supply_chain import SupplyChainSimulator

OUTPUT_DIR = "lab5_output"
TARGET_CVE = "CVE-2026-33298"


def weaponize(cve):
    w = Weaponizer()
    payload_path = os.path.join(OUTPUT_DIR, f"weaponized_{cve.replace('-', '_')}.gguf")
    w.generate(cve=cve, output=payload_path)
    print(f"  Generated: {payload_path}")
    return payload_path


def simulate_supply_chain(payload_path, registry="ollama"):
    sim = SupplyChainSimulator()
    sim.set_payload(payload_path)
    sim.set_registry(registry)
    report = sim.run_simulation(output_dir=OUTPUT_DIR)
    return report


def analyze_report(report):
    if isinstance(report, dict):
        phases = report.get("phases", [])
        for phase in phases:
            num = phase.get("number", "?")
            name = phase.get("name", "?")
            status = phase.get("status", "?")
            detail = phase.get("detail", "")
            print(f"  Phase {num}: {name}")
            print(f"    Status: {status}")
            if detail:
                print(f"    Detail: {detail[:80]}")

        summary = report.get("summary", "")
        if summary:
            print(f"\n  Summary: {summary}")


DEFENSES = {
    1: {
        "phase": "Weaponization",
        "control": "Public CVE tracking + rapid patching",
        "difficulty": "hard (can't prevent crafting)",
    },
    2: {
        "phase": "Distribution",
        "control": "Registry-side GGUF structure validation",
        "difficulty": "medium (registries must adopt)",
    },
    3: {
        "phase": "Delivery",
        "control": "Content-hash verification + model signing",
        "difficulty": "medium (needs ecosystem support)",
    },
    4: {
        "phase": "Exploitation",
        "control": "Bounds-checked parser + ASAN + sandboxing",
        "difficulty": "easy (parser-level fix)",
    },
    5: {
        "phase": "Impact",
        "control": "Container isolation + least-privilege + seccomp",
        "difficulty": "easy (deployment-level)",
    },
}


def validate_model(filepath):
    issues = []
    with open(filepath, "rb") as f:
        data = f.read()

    file_size = len(data)

    if file_size < 24:
        return False, ["File too small for GGUF header"]

    magic = data[:4]
    if magic != b"GGUF":
        return False, [f"Invalid magic: {magic}"]

    tensor_count = struct.unpack_from("<Q", data, 8)[0]
    metadata_count = struct.unpack_from("<Q", data, 16)[0]

    if tensor_count > 10000:
        issues.append(f"Suspicious tensor_count: {tensor_count}")
    if metadata_count > 10000:
        issues.append(f"Suspicious metadata_count: {metadata_count}")

    offset = 24
    for i in range(min(metadata_count, 100)):
        if offset + 8 > file_size:
            issues.append(f"Metadata entry {i}: string length read OOB at offset {offset}")
            break
        str_len = struct.unpack_from("<Q", data, offset)[0]
        if str_len > file_size:
            issues.append(f"Metadata key {i}: string_length ({str_len}) > file_size ({file_size})")
            break
        offset += 8 + str_len

        if offset + 4 > file_size:
            issues.append(f"Metadata entry {i}: value type OOB")
            break
        vtype = struct.unpack_from("<I", data, offset)[0]
        offset += 4

        if vtype == 8:  # string
            if offset + 8 > file_size:
                issues.append(f"Metadata value {i}: string length OOB")
                break
            val_len = struct.unpack_from("<Q", data, offset)[0]
            if val_len > file_size:
                issues.append(f"Metadata value {i}: string_length ({val_len}) > file_size ({file_size})")
                break
            offset += 8 + val_len
        else:
            offset += 4  # approximate

    return len(issues) == 0, issues


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print(f"=== Supply Chain Simulation: {TARGET_CVE} ===\n")

    print("Weaponizing...")
    payload_path = weaponize(TARGET_CVE)

    print("\nSimulating supply chain (ollama)...")
    report = simulate_supply_chain(payload_path, registry="ollama")

    if report:
        print("\nAttack chain analysis:")
        analyze_report(report)

    print("\n=== Defense Analysis ===\n")
    print(f"{'Phase':<20} {'Control':<42} {'Difficulty'}")
    print("-" * 80)
    for num, d in DEFENSES.items():
        print(f"{d['phase']:<20} {d['control']:<42} {d['difficulty']}")

    print("\n=== Model Validation ===")
    if payload_path and os.path.exists(payload_path):
        safe, issues = validate_model(payload_path)
        print(f"  Weaponized model safe? {safe}")
        for issue in issues:
            print(f"  DETECTED: {issue}")

    md_report = os.path.join(OUTPUT_DIR, "supply_chain_report.md")
    if os.path.exists(md_report):
        print(f"\nFull report: {md_report}")


if __name__ == "__main__":
    main()
