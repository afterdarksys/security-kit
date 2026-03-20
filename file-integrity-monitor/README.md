# File Integrity Monitor (FIM)

Monitors files and directories for unauthorized changes using cryptographic hashes (SHA-256).

## Features

- Create cryptographic hash baselines of directories
- Detect modified, added, and deleted files
- Recursive directory scanning
- Support for hidden files
- JSON-based baseline storage
- Detailed change reporting

## Usage

Create a baseline:
```bash
./fim.py --create /path/to/monitor
```

Check integrity:
```bash
./fim.py --check
```

Use custom baseline file:
```bash
./fim.py --create /path/to/monitor --baseline /custom/baseline.json
./fim.py --check --baseline /custom/baseline.json
```

Include hidden files:
```bash
./fim.py --create /path/to/monitor --hidden
```

Non-recursive scan:
```bash
./fim.py --create /path/to/monitor --non-recursive
```

## Example Output

```
Creating baseline for: /etc/config
Recursive: True, Include hidden: False

Baseline created: 147 files
Saved to: .fim_baseline.json

# Later, check for changes:

Checking integrity against baseline...
Baseline created: 2026-01-19T19:45:00
Baseline files: 147
Directory: /etc/config

============================================================
INTEGRITY CHECK RESULTS
============================================================
Modified: 2
Added: 1
Deleted: 0
Total changes: 3

------------------------------------------------------------
MODIFIED FILES:
------------------------------------------------------------

[!] settings.conf
    Old hash: abc123...
    New hash: def456...
    Size: 1024 -> 1156 bytes

------------------------------------------------------------
ADDED FILES:
------------------------------------------------------------

[+] new_config.ini
    Hash: 789xyz...
    Size: 512 bytes
```

## Use Cases

- Monitor system configuration files
- Detect unauthorized changes to web server content
- Track changes in critical application directories
- Security auditing and compliance
- Malware detection

## How It Works

1. **Baseline Creation**: Scans directory and calculates SHA-256 hash for each file
2. **Storage**: Saves hashes and metadata to JSON file
3. **Integrity Check**: Rescans directory and compares current hashes with baseline
4. **Reporting**: Reports modified, added, and deleted files

## Security Note

Store baseline files in a secure location. An attacker with access to the baseline file could manipulate it to hide changes.
