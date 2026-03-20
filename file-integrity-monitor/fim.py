#!/usr/bin/env python3
"""
File Integrity Monitor (FIM)
Monitors files and directories for unauthorized changes using cryptographic hashes.
"""

import argparse
import hashlib
import json
import os
import time
import fnmatch
import subprocess
import platform
import concurrent.futures
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional

class FileIntegrityMonitor:
    """Monitors file integrity using cryptographic hashes."""
    
    def __init__(self, baseline_file='.fim_baseline.json', ignore_file='.fimignore', threads=4):
        self.baseline_file = baseline_file
        self.ignore_file = ignore_file
        self.threads = threads
        self.baseline = {}
        self.ignore_patterns = self.load_ignore_patterns()

    def load_ignore_patterns(self) -> List[str]:
        """Load ignore patterns from .fimignore file."""
        patterns = []
        if os.path.exists(self.ignore_file):
            try:
                with open(self.ignore_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            patterns.append(line)
            except Exception as e:
                print(f"⚠ Error loading ignore file: {e}")
        # Default ignores
        patterns.extend(['.git/*', '.DS_Store', '*.pyc', '__pycache__/*', '.fim_baseline.json'])
        return patterns

    def is_ignored(self, filepath: Path) -> bool:
        """Check if file matches ignore patterns."""
        name = filepath.name
        path_str = str(filepath)
        for pattern in self.ignore_patterns:
            if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(path_str, pattern):
                return True
        return False

    def send_notification(self, title, message):
        """Send desktop notification (macOS only)."""
        if platform.system() == 'Darwin':
            try:
                script = f'display notification "{message}" with title "{title}" sound name "Ping"'
                subprocess.run(['osascript', '-e', script])
            except Exception:
                pass
        
    def calculate_hash(self, filepath, algorithm='sha256'):
        """Calculate cryptographic hash of a file."""
        hash_func = hashlib.new(algorithm)
        
        try:
            with open(filepath, 'rb') as f:
                while chunk := f.read(8192):
                    hash_func.update(chunk)
            return hash_func.hexdigest()
        except (IOError, PermissionError) as e:
            return None
            
    def get_file_metadata(self, filepath):
        """Get file metadata."""
        try:
            stat = os.stat(filepath)
            return {
                'size': stat.st_size,
                'mtime': stat.st_mtime,
                'mode': stat.st_mode,
                'uid': stat.st_uid,
                'gid': stat.st_gid
            }
        except (IOError, PermissionError):
            return None
            
    def scan_directory(self, directory, recursive=True, include_hidden=False):
        """Scan directory and generate file inventory (parallelized)."""
        inventory = {}
        path = Path(directory)
        
        if not path.exists():
            print(f"Error: Directory {directory} does not exist")
            return inventory
            
        pattern = '**/*' if recursive else '*'
        files_to_scan = []
        
        # First pass: collect files (fast)
        for item in path.glob(pattern):
            if item.is_file():
                # Skip hidden files unless requested
                if not include_hidden and item.name.startswith('.'):
                    continue
                
                if self.is_ignored(item):
                    continue
                    
                files_to_scan.append(item)
        
        # Second pass: hash in parallel
        print(f"Scanning {len(files_to_scan)} files using {self.threads} threads...")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Create a map of future -> file_path
            future_to_file = {
                executor.submit(self.process_file, item, path): item 
                for item in files_to_scan
            }
            
            completed = 0
            total = len(files_to_scan)
            
            for future in concurrent.futures.as_completed(future_to_file):
                result = future.result()
                if result:
                    rel_path, data = result
                    inventory[rel_path] = data
                
                completed += 1
                if completed % 100 == 0 or completed == total:
                    print(f"\rProgress: {completed}/{total}", end="", flush=True)
                    
        print() # Newline
        return inventory

    def process_file(self, item, base_path):
        """Helper to process a single file (hash + metadata)."""
        try:
            relative_path = str(item.relative_to(base_path))
            file_hash = self.calculate_hash(item)
            metadata = self.get_file_metadata(item)
            
            if file_hash and metadata:
                return relative_path, {
                    'hash': file_hash,
                    'size': metadata['size'],
                    'mtime': metadata['mtime'],
                    'mode': metadata['mode']
                }
        except Exception:
            return None
        return None
        return inventory
        
    def create_baseline(self, directory, recursive=True, include_hidden=False):
        """Create integrity baseline."""
        print(f"Creating baseline for: {directory}")
        print(f"Recursive: {recursive}, Include hidden: {include_hidden}\n")
        
        inventory = self.scan_directory(directory, recursive, include_hidden)
        
        self.baseline = {
            'directory': str(Path(directory).resolve()),
            'created': datetime.now().isoformat(),
            'file_count': len(inventory),
            'files': inventory
        }
        
        # Save baseline
        with open(self.baseline_file, 'w') as f:
            json.dump(self.baseline, f, indent=2)
            
        print(f"Baseline created: {len(inventory)} files")
        print(f"Saved to: {self.baseline_file}")
        
    def load_baseline(self):
        """Load existing baseline."""
        try:
            with open(self.baseline_file, 'r') as f:
                self.baseline = json.load(f)
            return True
        except FileNotFoundError:
            print(f"Error: Baseline file '{self.baseline_file}' not found")
            print("Create a baseline first using --create")
            return False
        except json.JSONDecodeError:
            print(f"Error: Baseline file '{self.baseline_file}' is corrupted")
            return False
            
    def check_integrity(self, directory=None):
        """Check file integrity against baseline."""
        if not self.load_baseline():
            return
            
        baseline_dir = self.baseline.get('directory')
        check_dir = directory or baseline_dir
        
        print(f"Checking integrity against baseline...")
        print(f"Baseline created: {self.baseline.get('created')}")
        print(f"Baseline files: {self.baseline.get('file_count')}")
        print(f"Directory: {check_dir}\n")
        
        # Get current state
        current = self.scan_directory(check_dir, recursive=True, include_hidden=False)
        baseline_files = self.baseline.get('files', {})
        
        # Track changes
        modified = []
        added = []
        deleted = []
        
        # Check for modifications and additions
        for filepath, info in current.items():
            if filepath in baseline_files:
                baseline_info = baseline_files[filepath]
                if info['hash'] != baseline_info['hash']:
                    modified.append({
                        'file': filepath,
                        'old_hash': baseline_info['hash'],
                        'new_hash': info['hash'],
                        'old_size': baseline_info['size'],
                        'new_size': info['size']
                    })
            else:
                added.append({
                    'file': filepath,
                    'hash': info['hash'],
                    'size': info['size']
                })
                
        # Check for deletions
        for filepath in baseline_files:
            if filepath not in current:
                deleted.append({
                    'file': filepath,
                    'hash': baseline_files[filepath]['hash']
                })
                
        # Print results
        self.print_results(modified, added, deleted)
        
        changes_detected = len(modified) + len(added) + len(deleted) > 0
        if changes_detected:
            msg = f"Detected {len(modified)} mods, {len(added)} adds, {len(deleted)} dels"
            self.send_notification("File Integrity Alert", msg)
        
        return not changes_detected
        
    def print_results(self, modified, added, deleted):
        """Print integrity check results."""
        total_changes = len(modified) + len(added) + len(deleted)
        
        print("="*60)
        print("INTEGRITY CHECK RESULTS")
        print("="*60)
        print(f"Modified: {len(modified)}")
        print(f"Added: {len(added)}")
        print(f"Deleted: {len(deleted)}")
        print(f"Total changes: {total_changes}\n")
        
        if modified:
            print("-"*60)
            print("MODIFIED FILES:")
            print("-"*60)
            for item in modified:
                print(f"\n[!] {item['file']}")
                print(f"    Old hash: {item['old_hash']}")
                print(f"    New hash: {item['new_hash']}")
                print(f"    Size: {item['old_size']} -> {item['new_size']} bytes")
                
        if added:
            print("\n" + "-"*60)
            print("ADDED FILES:")
            print("-"*60)
            for item in added:
                print(f"\n[+] {item['file']}")
                print(f"    Hash: {item['hash']}")
                print(f"    Size: {item['size']} bytes")
                
        if deleted:
            print("\n" + "-"*60)
            print("DELETED FILES:")
            print("-"*60)
            for item in deleted:
                print(f"\n[-] {item['file']}")
                print(f"    Hash: {item['hash']}")
                
        if total_changes == 0:
            print("✓ No changes detected - integrity verified")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='File Integrity Monitor - Detect unauthorized file changes',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create baseline
  %(prog)s --create /path/to/monitor
  
  # Check integrity
  %(prog)s --check
  
  # Check with custom baseline file
  %(prog)s --check --baseline /path/to/baseline.json
  
  # Create baseline with hidden files
  %(prog)s --create /path/to/monitor --hidden
        """
    )
    
    parser.add_argument(
        '--create',
        metavar='DIRECTORY',
        help='Create integrity baseline for directory'
    )
    
    parser.add_argument(
        '--check',
        action='store_true',
        help='Check integrity against baseline'
    )
    
    parser.add_argument(
        '--baseline',
        default='.fim_baseline.json',
        help='Baseline file path (default: .fim_baseline.json)'
    )
    
    parser.add_argument(
        '--directory',
        help='Directory to check (defaults to baseline directory)'
    )
    
    parser.add_argument(
        '--hidden',
        action='store_true',
        help='Include hidden files in baseline'
    )
    
    parser.add_argument(
        '--threads',
        type=int,
        default=4,
        help='Number of threads for hashing (default: 4)'
    )
    
    args = parser.parse_args()
    
    fim = FileIntegrityMonitor(baseline_file=args.baseline, threads=args.threads)
    
    if args.create:
        fim.create_baseline(
            args.create,
            recursive=not args.non_recursive,
            include_hidden=args.hidden
        )
    elif args.check:
        fim.check_integrity(directory=args.directory)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
