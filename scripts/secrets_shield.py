#!/usr/bin/env python3
"""
🧪 Secrets Shield: Reagent Purity Testing for Code
Checks files recursively for leaked secrets, keys, and credentials.
Acting as a chemical reagent test, this script halts execution if "adulterants" (secrets) are found.
"""

import os
import re
import sys
import math
import fnmatch

# Color palette for modern, visually descriptive terminal feedback
COLOR_HEADER = "\033[95m"
COLOR_BLUE = "\033[94m"
COLOR_SUCCESS = "\033[92m"
COLOR_WARNING = "\033[93m"
COLOR_FAIL = "\033[91m"
COLOR_END = "\033[0m"
COLOR_BOLD = "\033[1m"

# Regular expressions for common secret signatures
PATTERNS = {
    "EVM Private Key": re.compile(r"\b(0x)?[a-fA-F0-9]{64}\b"),
    "Generic API Key": re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z-_]{35}\b"),
    "SSH / PGP Private Key Header": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Slack Webhook URL": re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9_]+/B[A-Z0-9_]+/[A-Za-z0-9_]+"),
    "AWS Access Key ID": re.compile(r"\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|APKA|ASCA|ASIA)[A-Z0-9]{16}\b")
}

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build"}
IGNORED_FILES = {".gitignore", "secrets_shield.py", "README.md"}

def parse_gitignore():
    """Reads gitignore patterns from the workspace root."""
    patterns = []
    if os.path.exists(".gitignore"):
        with open(".gitignore", "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    # Normalize pattern: remove trailing slash if present
                    is_dir_only = line.endswith("/")
                    clean_pat = line[:-1] if is_dir_only else line
                    patterns.append((clean_pat, is_dir_only))
    return patterns

def is_ignored(path, gitignore_patterns):
    """Checks if a path is ignored by gitignore or standard folders using fnmatch."""
    parts = path.split(os.sep)
    # Check if path contains any standard ignored directory
    if any(ignored in parts for ignored in IGNORED_DIRS):
        return True
    
    # Check if filename is in ignored files list
    filename = os.path.basename(path)
    if filename in IGNORED_FILES:
        return True
    
    # Check gitignore patterns
    for pat, is_dir_only in gitignore_patterns:
        # Check against the full path or components
        if fnmatch.fnmatch(filename, pat) or fnmatch.fnmatch(path, pat):
            return True
        # Check if any parent directory matches the pattern
        for part in parts[:-1]:
            if fnmatch.fnmatch(part, pat):
                return True
                
    return False

def calculate_entropy(s):
    """Calculates Shannon entropy to detect high-entropy strings (e.g. raw keys)."""
    if not s:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(s.count(chr(x)))/len(s)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def detect_mnemonic(text):
    """Heuristic check for potential 12/24 word mnemonics (common space-separated words)."""
    # Look for sequences of 12 or 24 space-separated lowercase alphabetic words of length 3-8
    words = text.split()
    if len(words) < 12:
        return None
    
    for i in range(len(words) - 11):
        slice_12 = words[i:i+12]
        if all(w.islower() and w.isalpha() and 3 <= len(w) <= 8 for w in slice_12):
            return " ".join(slice_12)
        if i + 24 <= len(words):
            slice_24 = words[i:i+24]
            if all(w.islower() and w.isalpha() and 3 <= len(w) <= 8 for w in slice_24):
                return " ".join(slice_24)
    return None

def scan_file(filepath):
    """Scans a single file for secret patterns and high entropy lines."""
    violations = []
    
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, line in enumerate(f, 1):
                clean_line = line.strip()
                if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
                    continue
                
                # 1. Regex checks
                for name, pat in PATTERNS.items():
                    match = pat.search(clean_line)
                    if match:
                        violations.append({
                            "line": line_no,
                            "type": name,
                            "trigger": match.group(0)
                        })
                
                # 2. Mnemonic check
                mnemonic_match = detect_mnemonic(clean_line)
                if mnemonic_match:
                    violations.append({
                        "line": line_no,
                        "type": "Potential BIP-39 Mnemonic",
                        "trigger": "..." + mnemonic_match[-15:]
                    })
                
                # 3. Shannon Entropy check for long assignments
                # If a string assignment looks like a key (e.g. key = "xyz...")
                assignment = re.search(r"['\"]([a-zA-Z0-9+=/]{32,})['\"]", clean_line)
                if assignment:
                    val = assignment.group(1)
                    entropy = calculate_entropy(val)
                    # A high-entropy base64/hex key typically has entropy > 4.5
                    if entropy > 4.6 and len(val) >= 32:
                        # Exclude common false positives
                        if not val.startswith("sha256-"):
                            violations.append({
                                "line": line_no,
                                "type": f"High Entropy String (E: {entropy:.2f})",
                                "trigger": val[:10] + "..." + val[-6:]
                            })
    except Exception as e:
        # Silently skip file if it cannot be read
        pass
        
    return violations

def main():
    print(f"{COLOR_HEADER}{COLOR_BOLD}🧪 REAGENT PURITY TEST: Scanning Workspace Secrets...{COLOR_END}\n")
    
    gitignore_patterns = parse_gitignore()
    files_scanned = 0
    total_violations = 0
    
    for root, dirs, files in os.walk("."):
        # Prune dirs in place
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        
        for file in files:
            filepath = os.path.join(root, file)
            # Remove leading './' for clean paths
            if filepath.startswith("./"):
                filepath = filepath[2:]
                
            if is_ignored(filepath, gitignore_patterns):
                continue
                
            files_scanned += 1
            violations = scan_file(filepath)
            
            if violations:
                total_violations += len(violations)
                print(f"{COLOR_FAIL}✖ TOXICITY DETECTED in [{filepath}]:{COLOR_END}")
                for v in violations:
                    print(f"  {COLOR_WARNING}Line {v['line']}:{COLOR_END} {v['type']} -> Found: {COLOR_BOLD}{v['trigger']}{COLOR_END}")
                print()
                
    if total_violations > 0:
        print(f"{COLOR_FAIL}{COLOR_BOLD}❌ PURITY TEST FAILED: {total_violations} leaked secrets/adulterants found across {files_scanned} files.{COLOR_END}")
        print(f"{COLOR_WARNING}Action Required: Remove keys from Git staging before committing! Use environment variables (.env).{COLOR_END}")
        sys.exit(1)
    else:
        print(f"{COLOR_SUCCESS}{COLOR_BOLD}✅ PURITY TEST PASSED: No toxic secrets found across {files_scanned} source files.{COLOR_END}")
        sys.exit(0)

if __name__ == "__main__":
    main()
