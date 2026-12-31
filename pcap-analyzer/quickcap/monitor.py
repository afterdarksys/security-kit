"""macOS link and reachability sampling. No packet capture required."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

TARGETS = ('1.1.1.1', '8.8.8.8')


def command(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, timeout=3, env=dict(os.environ, LC_ALL='C'))


def route():
    try:
        result = command('/sbin/route', '-n', 'get', 'default')
    except subprocess.TimeoutExpired:
        return None, None
    fields = dict(re.findall(r'^\s*(gateway|interface):\s+(\S+)', result.stdout, re.M))
    try:
        gateway = str(IPv4Address(fields.get('gateway', '')))
    except ValueError:
        gateway = None
    return fields.get('interface'), gateway


def ping(target):
    """Return milliseconds, 'miss' for no reply, or None for unavailable."""
    if not target:
        return None
    try:
        result = command('/sbin/ping', '-n', '-c', '1', '-W', '1000', target)
    except subprocess.TimeoutExpired:
        return None
    match = re.search(r'time[=<]([0-9.]+)\s*ms', result.stdout)
    if match:
        return float(match.group(1))
    if result.returncode == 2 or '100.0% packet loss' in result.stdout:
        return 'miss'
    return None


def collect(helper, pool, interval):
    sample = dict(timestamp=datetime.now().astimezone().isoformat(timespec='seconds'),
                  interval=interval, wifi='unknown')
    try:
        result = command(str(helper))
        if result.returncode == 0:
            sample.update(json.loads(result.stdout))
    except (subprocess.TimeoutExpired, ValueError):
        pass
    interface, gateway = route()
    sample['route'] = interface
    router, *external = pool.map(ping, (gateway, *TARGETS))
    sample['router'] = router
    sample['external'] = external
    return sample


def status(sample):
    if sample['wifi'] == 'off':
        return 'Wi-Fi off'
    if sample['wifi'] == 'no channel':
        return 'No Wi-Fi channel observed'
    if not sample['route']:
        return 'Default route unavailable'
    if sample['route'] != sample.get('interface'):
        return 'Wi-Fi route unverified'
    router = sample['router']
    external = sample['external']
    if any(isinstance(r, (int, float)) for r in external):
        if router == 'miss':
            return 'External reachable, router silent'
        if 'miss' in external:
            return 'One external target missed'
        return 'External reachable'
    if None in external:
        return 'External probes unavailable'
    if router == 'miss':
        return 'Router and external probes missed'
    if router is None:
        return 'External probes missed, router unknown'
    return 'Router reachable, external probes missed'


def latency(value):
    if value is None:
        return '?'
    return value if value == 'miss' else f'{value:.1f}ms'


class History:
    def __init__(self):
        self.previous = None
        self.counts = Counter()
        self.totals = Counter()
        self.missed = Counter()
        self.signals = self.signal_sum = self.samples = 0
        self.events = Counter()

    def add(self, row, live=False):
        stamp = row['timestamp']
        now = datetime.fromisoformat(stamp)
        previous = self.previous
        label = status(row)
        changes = []
        if previous:
            elapsed = (now - datetime.fromisoformat(previous['timestamp'])).total_seconds()
            if elapsed > 2 * row['interval'] + 5 or elapsed < 0:
                changes.append('Sampling gap')
                previous = None
        if previous:
            if previous['wifi'] == 'associated' and row['wifi'] in ('off', 'no channel'):
                changes.append('Wi-Fi channel lost')
            if previous['wifi'] in ('off', 'no channel') and row['wifi'] == 'associated':
                changes.append('Wi-Fi channel restored')
            if previous.get('channel') and row.get('channel') and (
                    previous['channel'], previous.get('band')) != (row['channel'], row.get('band')):
                changes.append('Channel changed')
            if row.get('ap_changed'):
                changes.append('Access point changed')
            both_missed = row['external'] == ['miss', 'miss']
            previously_missed = previous['external'] == ['miss', 'miss']
            if both_missed and not previously_missed:
                changes.append('Both external targets stopped replying')
            if previously_missed and any(isinstance(v, (int, float)) for v in row['external']):
                changes.append('External reply resumed')
        self.events.update(changes)
        self.samples += 1
        self.counts[label] += 1
        if 'signal' in row:
            self.signal_sum += row['signal']
            self.signals += 1
        for name, result in zip(('Router', *TARGETS), [row['router'], *row['external']]):
            if result is not None:
                self.totals[name] += 1
                self.missed[name] += result == 'miss'
        if live and self.samples == 1 and row.get('ap_changed') is None and not row.get('ap_visible'):
            print('Access point identity unavailable. Channel changes are still recorded.')
        if live or changes or not previous or label != status(previous):
            radio = (f"{row.get('band', '?')}GHz ch{row.get('channel', '?')} "
                     f"signal/noise {row.get('signal', '?')}/{row.get('noise', '?')} dBm")
            probes = ' / '.join(map(latency, [row['router'], *row['external']]))
            print(f"{stamp}  {radio}  {probes}  " + ' | '.join(changes + [label]), flush=True)
        self.previous = row

    def summary(self):
        print(f"\nConnection health over {self.samples} samples")
        if self.signals:
            print(f"Average signal  {self.signal_sum / self.signals:.1f} dBm")
        for name in ('Router', *TARGETS):
            total = self.totals[name]
            loss = self.missed[name]
            ratio = f'{loss}/{total} missed ({loss / total:.1%})' if total else 'no measurements'
            print(f"{name}  {ratio}")
        for label, count in self.counts.items():
            print(f"{label}  {count} sample{'s' if count != 1 else ''}")
        for label, count in self.events.items():
            print(f"{label}  {count}×")


def report(path):
    history = History()
    print('Ping order: router / 1.1.1.1 / 8.8.8.8')
    with open(path, encoding='utf-8') as source:
        for number, line in enumerate(source, 1):
            try:
                history.add(json.loads(line))
            except (ValueError, KeyError, TypeError, IndexError) as exc:
                raise ValueError(f"Invalid QuickCap record at line {number}") from exc
    history.summary()


def monitor(path, interval, samples):
    if sys.platform != 'darwin':
        raise ValueError('Live monitoring requires macOS')
    if path is None:
        folder = Path.home() / 'Library' / 'Logs' / 'QuickCap'
        folder.mkdir(exist_ok=True, parents=True, mode=0o700)
        path = folder / datetime.now().strftime('health-%Y%m%d-%H%M%S.jsonl')
    history = History()
    last_ap = None
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=3) as pool:
        helper = Path(tmp) / 'wifi'
        build = subprocess.run(['/usr/bin/swiftc', '-module-cache-path', tmp,
                                str(Path(__file__).with_name('wifi.swift')), '-o', str(helper)])
        if build.returncode:
            raise ValueError('Cannot build the Wi-Fi reader. Check Xcode Command Line Tools.')
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as log:
            print(f"Recording to {path}\nPing order: router / 1.1.1.1 / 8.8.8.8. Ctrl-C stops recording.",
                  flush=True)
            try:
                while True:
                    start = time.monotonic()
                    row = collect(helper, pool, interval)
                    ap = row.pop('bssid', None)
                    row['ap_visible'] = bool(ap)
                    row['ap_changed'] = ap != last_ap if ap and last_ap else None
                    last_ap = ap
                    print(json.dumps(row), file=log, flush=True)
                    history.add(row, live=True)
                    if samples and history.samples >= samples:
                        break
                    time.sleep(max(0, interval - (time.monotonic() - start)))
            except KeyboardInterrupt:
                pass
    history.summary()
