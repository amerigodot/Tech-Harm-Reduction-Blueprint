#!/usr/bin/env python3
# Copyright (c) 2026 Amerigo Di Maria
# Licensed under the MIT License. See LICENSE in the project root for details.

"""
🧪 Secrets Shield Integration Simulator
Simulates and measures five integration postures for the Secrets Shield.
Evaluates developer friction, latency, security protection rate, and cognitive agency.
"""

import time
import sys

# Terminal colors
COLOR_HEADER = "\033[95m"
COLOR_BLUE = "\033[94m"
COLOR_SUCCESS = "\033[92m"
COLOR_WARNING = "\033[93m"
COLOR_FAIL = "\033[91m"
COLOR_END = "\033[0m"
COLOR_BOLD = "\033[1m"

# Define the five postures
POSTURES = {
    "1. Pre-Commit (Block)": {
        "trigger": "Triggered automatically on `git commit` before the commit object is created. Scans staged diffs.",
        "friction_index": 8,  # Scale of 1-10 (10 = highest friction/disruption)
        "preservation_of_agency": 2,  # Scale of 1-10 (10 = total developer sovereignty)
        "security_protection": 0.99,  # Protection rate (0.0 to 1.0)
        "mode": "blocking"
    },
    "2. Pre-Commit (Warn)": {
        "trigger": "Triggered automatically on `git commit`. Scans staged diffs, warns of toxicity, but allows completion.",
        "friction_index": 4,
        "preservation_of_agency": 7,
        "security_protection": 0.60,  # Relies on developer reading and acting on the warning
        "mode": "warning"
    },
    "3. Pre-Push (Block)": {
        "trigger": "Triggered automatically on `git push` before sending refs to the remote server. Scans new commit diffs.",
        "friction_index": 5,
        "preservation_of_agency": 6,
        "security_protection": 0.95,  # Prevents remote leaks, but allows toxic local history
        "mode": "blocking"
    },
    "4. Commit-Msg (Check)": {
        "trigger": "Triggered on commit message generation. Checks message metadata / GPG signs. Code contents are not scanned.",
        "friction_index": 3,
        "preservation_of_agency": 8,
        "security_protection": 0.10,  # Only protects against metadata leaks, not raw code secrets
        "mode": "blocking"
    },
    "5. Manual Scan (Ritual)": {
        "trigger": "Triggered manually by the developer (e.g. `python3 scripts/secrets_shield.py`) as a deliberate OpSec ritual.",
        "friction_index": 1,  # User controls when the friction occurs
        "preservation_of_agency": 10,
        "security_protection": 0.75,  # High if integrated into habit, low if forgotten
        "mode": "manual"
    }
}

def simulate_scan(is_toxic, delay=0.15):
    """Mocks scanning execution time and returns finding."""
    time.sleep(delay)  # Simulate file systems scanning latency
    return "TOXIC: Leaked EVM Private Key detected!" if is_toxic else "CLEAN: No secrets found."

def run_simulation():
    print(f"{COLOR_HEADER}{COLOR_BOLD}🧪 SECRETS SHIELD INTEGRATION SIMULATOR{COLOR_END}")
    print("Testing the developer loop under different Git postures and commit types.\n")
    
    scenarios = [
        ("Clean Commit", False),
        ("Toxic Commit (Contains simulated Private Key)", True)
    ]
    
    for scenario_name, is_toxic in scenarios:
        print(f"{COLOR_BLUE}{COLOR_BOLD}=== Scenario: {scenario_name} ==={COLOR_END}")
        
        for name, data in POSTURES.items():
            print(f"\n{COLOR_BOLD}{name}{COLOR_END}")
            print(f"  Trigger: {data['trigger']}")
            
            # Start timer to measure simulated latency
            start_time = time.time()
            
            # Behavioral execution flow
            if data["mode"] == "manual":
                # Manual scan happens outside the commit loop
                scan_res = simulate_scan(is_toxic)
                commit_allowed = True
                print(f"  [Ritual Scan] {scan_res}")
                print(f"  [Git Commit] Completed directly.")
            else:
                # Hook intercepts commit loop
                if "Pre-Push" in name:
                    # Pre-Push allows the local commit to succeed first
                    print("  [Git Commit] Completed locally.")
                    print("  [Git Push] Triggered. Running scanner on refs...")
                    scan_res = simulate_scan(is_toxic)
                    print(f"  [Push Hook] {scan_res}")
                    commit_allowed = not (is_toxic and data["mode"] == "blocking")
                elif "Commit-Msg" in name:
                    # Checks message only
                    print("  [Git Commit] Running metadata hook...")
                    # Simulating fast regex search on small commit msg string
                    time.sleep(0.02)
                    scan_res = "CLEAN: Commit message structure valid."
                    print(f"  [Msg Hook] {scan_res}")
                    commit_allowed = True
                else:
                    # Pre-Commit hooks
                    print("  [Git Commit] Triggered. Running pre-commit hook scanner...")
                    scan_res = simulate_scan(is_toxic)
                    print(f"  [Commit Hook] {scan_res}")
                    if is_toxic:
                        if data["mode"] == "blocking":
                            commit_allowed = False
                        else:
                            print(f"  {COLOR_WARNING}[WARN-ONLY] Permitting commit despite toxicity.{COLOR_END}")
                            commit_allowed = True
                    else:
                        commit_allowed = True
            
            elapsed = (time.time() - start_time) * 1000
            
            # UI outcome representation
            if commit_allowed:
                status = f"{COLOR_SUCCESS}SUCCESS (Changes written){COLOR_END}"
            else:
                status = f"{COLOR_FAIL}ABORTED (Commit/Push rejected){COLOR_END}"
                
            print(f"  Duration: {elapsed:.2f}ms")
            print(f"  UX Flow Status: {status}")
            print(f"  Metrics:")
            print(f"    - Friction Index: {data['friction_index']}/10")
            print(f"    - Agency Preservation: {data['preservation_of_agency']}/10")
            print(f"    - Security Protection Rate: {data['security_protection'] * 100}%")

        print("\n" + "="*50 + "\n")

if __name__ == "__main__":
    run_simulation()
