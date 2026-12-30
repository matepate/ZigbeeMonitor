#!/usr/bin/env python3
"""
Single-source Zigbee capture supervisor.

Runs whsniff through sudo by default (or directly with --no-sudo), pipes
its PCAP stream into TShark, and saves the same raw stream to a session PCAP
file. Python and TShark run unprivileged.

Normalized TShark events can be written as JSON Lines to stdout and/or
--events-file. Full EK is an explicitly sensitive diagnostic option. No third-party Python packages are required.
"""
from __future__ import annotations

import argparse
import datetime as dt
from contextlib import contextmanager, ExitStack
import fcntl
import queue
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

if __package__:
    from .retention import load_policy, prune_pcaps, prune_database, PcapRecorder, check_free, page_usage, MIB
    from .analyzer import DeviceResolver, StatsStore, normalize_packet
    from .battery_decoders import DecoderRegistry, load_definitions
    from .zigbee_keys import create_tshark_key_config, load_network_keys, key_redactor
else:
    from retention import load_policy, prune_pcaps, prune_database, PcapRecorder, check_free, page_usage, MIB
    from analyzer import DeviceResolver, StatsStore, normalize_packet
    from battery_decoders import DecoderRegistry, load_definitions
    from zigbee_keys import create_tshark_key_config, load_network_keys, key_redactor

STOP = threading.Event()


def log(message: str) -> None:
    now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    print(f"[{now}] {message}", file=sys.stderr, flush=True)


def stop_handler(signum, _frame) -> None:
    if STOP.is_set():
        return
    log(f"Received signal {signum}; stopping capture...")
    STOP.set()
    raise KeyboardInterrupt


def first_value(value: Any) -> Any:
    """TShark EK fields are commonly represented as arrays."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def field(layers: dict, *names: str) -> Any:
    for name in names:
        if name in layers:
            return first_value(layers[name])
    return None


def packet_summary(packet: dict) -> dict | None:
    """Extract stable, useful fields while retaining full EK JSON separately."""
    layers = packet.get("layers")
    if layers is None:
        layers = packet.get("_source", {}).get("layers")
    if not isinstance(layers, dict):
        return None

    frame_no = field(layers, "frame.number", "frame_frame_number")
    timestamp = field(layers, "frame.time_epoch", "frame_frame_time_epoch")
    length = field(layers, "frame.len", "frame_frame_len")
    protocols = field(layers, "frame.protocols", "frame_frame_protocols")

    return {
        "timestamp": timestamp,
        "frame_number": frame_no,
        "frame_length": length,
        "protocols": protocols,
        "wpan_src_pan": field(layers, "wpan.src_pan", "wpan_wpan_src_pan"),
        "wpan_dst_pan": field(layers, "wpan.dst_pan", "wpan_wpan_dst_pan"),
        "wpan_src16": field(layers, "wpan.src16", "wpan_wpan_src16"),
        "wpan_dst16": field(layers, "wpan.dst16", "wpan_wpan_dst16"),
        "nwk_src": field(layers, "zbee_nwk.src", "zbee_nwk_zbee_nwk_src"),
        "nwk_dst": field(layers, "zbee_nwk.dst", "zbee_nwk_zbee_nwk_dst"),
        "nwk_frame_type": field(layers, "zbee_nwk.fc.type", "zbee_nwk_zbee_nwk_fc_type"),
        "aps_cluster": field(layers, "zbee_aps.cluster", "zbee_aps_zbee_aps_cluster"),
        "zcl_cluster": field(layers, "zbee_zcl.cluster", "zbee_zcl_zbee_zcl_cluster"),
    }


def check_program(program: str, label: str) -> str:
    found = shutil.which(program)
    if not found:
        raise RuntimeError(
            f"{label} executable '{program}' was not found in PATH. "
            "Install the Wireshark command-line tools / Nordic sniffer tools "
            "or pass the executable path explicitly."
        )
    return found


def authenticate_sudo() -> None:
    """Ask for sudo credentials in the user's terminal, not inside a pipe."""
    log("Checking sudo access for whsniff (you may be prompted for your password)...")
    result = subprocess.run(["sudo", "-v"], check=False)
    if result.returncode != 0:
        raise RuntimeError("sudo authentication failed; whsniff was not started.")


@contextmanager
def capture_lock(database: Path):
    """Only one upgraded supervisor may own a capture database at a time."""
    path = database.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never unlink the inode: another supervisor may be waiting on it.
    with path.with_name(path.name + ".capture.lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(f"Another capture supervisor owns {path}") from exc
        yield


def stop_process(process: subprocess.Popen, timeout: float = 3) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run(args: argparse.Namespace) -> int:
    STOP.clear()
    if not 11 <= args.channel <= 26:
        raise RuntimeError("Zigbee channel must be between 11 and 26.")
    if args.stats_interval <= 0:
        raise RuntimeError("Statistics interval must be positive.")
    policy = load_policy(args.retention_config, required=args.retention_config != Path("config/retention.json"))
    recording = policy["pcap"]["enabled"] and not args.no_pcap
    if args.pcap_file and not recording:
        raise ValueError("--pcap-file cannot be used when PCAP recording is disabled")
    if args.pcap_file and policy["enabled"]:
        raise ValueError("--pcap-file is unmanaged; use --output-dir for automatic rotation/retention")
    with ExitStack() as locks:
        locks.enter_context(capture_lock(args.database))
        # One owner per managed capture directory, even with separate DBs.
        managed_dir = (recording and not args.pcap_file) or (policy["enabled"] and args.output_dir.is_dir())
        if managed_dir:
            locks.enter_context(capture_lock(args.output_dir / ".pcap-retention"))
        return run_locked(args, policy, recording, managed_dir)


def run_locked(args: argparse.Namespace, policy: dict, recording: bool, managed_dir: bool) -> int:
    tshark = check_program(args.tshark, "TShark")
    whsniff = check_program(args.whsniff, "whsniff")
    if not args.no_sudo and not args.sudo_noninteractive:
        authenticate_sudo()

    timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    pcap_path = (args.pcap_file or (args.output_dir / f"zigbee_{timestamp}_ch{args.channel}.pcap")) if recording else None
    if pcap_path is not None:
        pcap_path.parent.mkdir(parents=True, exist_ok=True)
    device_map = args.device_map if args.device_map.is_file() else None
    if not device_map:
        log(f"WARNING: Device map not found at {args.device_map}; device names will not be resolved.")
    resolver = DeviceResolver(device_map)
    decoder_registry = DecoderRegistry(load_definitions(getattr(args,"battery_decoders",Path("config/battery_decoders.json"))))
    log(f"Battery decoder registry: {len(decoder_registry.definitions)} custom definitions loaded.")
    if device_map:
        type_map = Path(str(device_map) + ".types.tsv")
        if type_map.is_file():
            matched = sum(1 for epid, pan, _ in resolver.device_types if resolver.networks_by_pan[pan] == {epid})
            log(f"Device types: {matched} uniquely scoped address entries loaded from {type_map}.")
        else:
            log("Device types: no companion map found; using passive routing and descriptor evidence.")

    relay_error: list[str] = []
    packet_count = 0
    interrupted = False
    last_report = last_flush = time.monotonic()
    key_records = []
    tshark_env = os.environ.copy()
    # Do not let a startup error leak a process, a key file or an open session.
    with ExitStack() as stack:
        if args.keys_file.is_file():
            key_records = load_network_keys(args.keys_file)
            key_config = create_tshark_key_config(key_records)
            if key_config is not None:
                stack.callback(key_config.cleanup)
                tshark_env["WIRESHARK_CONFIG_DIR"] = key_config.name
            log(f"Zigbee decryption: loaded {len(key_records)} unique key(s); key values hidden.")
        else:
            log(f"Zigbee decryption disabled: key file not found at {args.keys_file}.")
        redact_key_values = key_redactor(key_records)

        # Refuse to overwrite any existing capture. Both captures and event
        # logs can contain private network information.
        pcap = PcapRecorder(pcap_path, policy["pcap"], log, rotate=policy["enabled"]) if pcap_path else None
        if pcap:
            stack.callback(pcap.close)
        if policy["enabled"]:
            log(f"Retention enabled (interval {policy['check_interval_seconds']} s; PCAP recording {'on' if recording else 'off'})")
        else:
            log("Automatic retention disabled; enable config/retention.json to enforce limits.")
        event_handle = None
        if args.events_file:
            args.events_file.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(args.events_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            event_handle = stack.enter_context(os.fdopen(fd, "a", encoding="utf-8"))
            os.fchmod(event_handle.fileno(), 0o600)
        if args.include_sensitive_ek:
            log("WARNING: Full TShark EK output may contain keys or decrypted payloads.")

        whsniff_cmd = ([] if args.no_sudo else ["sudo", "-n"]) + [whsniff, "-c", str(args.channel)]
        tshark_cmd = [tshark, "-n", "-l", "-r", "-", "-T", "ek"]
        if decoder_registry.requires_raw_ek:
            # Required for legacy Xiaomi binary attributes and Tuya EF00 PDU fallback.
            # Raw EK stays in-process unless sensitive diagnostics are enabled.
            tshark_cmd.append("-x")
        log("Starting capture pipeline:")
        log("  " + " ".join(whsniff_cmd))
        log("  " + " ".join(tshark_cmd))
        log(f"Saving raw capture to: {pcap_path}" if pcap_path else "PCAP recording disabled; live TShark decoding continues.")
        store = StatsStore(args.database, args.channel, pcap_path, device_map, resolver,
                           recover_abandoned=True, retention_settings={**policy, "pcap": {**policy["pcap"], "enabled": recording}})
        stack.callback(store.close)
        log(f"SQLite statistics database: {args.database}")

        def maintain_storage():
            if not policy["enabled"]:
                return
            store.flush()
            if pcap:
                pcap.prune()
            elif managed_dir:
                n, size = prune_pcaps(args.output_dir, policy["pcap"])
                if n:
                    log(f"Retention: removed {n} closed PCAP(s), {size/MIB:.2f} MiB")
            n, sessions = prune_database(store.db, policy["database"])
            if n or sessions:
                used, physical, _ = page_usage(store.db)
                log(f"Retention: removed {n} packet(s), {sessions} empty session(s); DB {used/MIB:.1f} MiB in use, {physical/MIB:.1f} MiB allocated.")
            paths=[args.database.parent]
            if pcap_path:
                paths.append(pcap_path.parent)
            if args.events_file:
                paths.append(args.events_file.parent)
            check_free(paths, policy["minimum_free_mib"])

        maintain_storage()
        last_maintenance = time.monotonic()
        sniffer = subprocess.Popen(whsniff_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        stack.callback(stop_process, sniffer)
        dissector = subprocess.Popen(tshark_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=tshark_env)
        stack.callback(stop_process, dissector)
        def relay_capture():
            try:
                while not STOP.is_set():
                    chunk = sniffer.stdout.read(65536)
                    if not chunk:
                        break
                    if pcap:
                        pcap.write(chunk)
                    dissector.stdin.write(chunk)
                    dissector.stdin.flush()
            except Exception as exc:
                if not STOP.is_set():
                    relay_error.append(f"Capture relay failed: {exc}")
            finally:
                try:
                    dissector.stdin.close()
                except OSError:
                    pass

        def drain_stderr(stream, prefix):
            for line in iter(stream.readline, b""):
                line = line.decode("utf-8", errors="replace").rstrip()
                if line:
                    log(f"{prefix}: {redact_key_values(line) if prefix == 'tshark' else line}")

        # Read in a bounded queue so a quiet radio cannot prevent timed
        # transaction flushes; all SQLite writes stay in the main thread.
        decoded = queue.Queue(maxsize=1024)
        def enqueue(item):
            while not STOP.is_set():
                try:
                    decoded.put(item, timeout=.2)
                    return
                except queue.Full:
                    continue

        def read_decoded():
            try:
                for raw_line in dissector.stdout:
                    if STOP.is_set():
                        break
                    enqueue(raw_line)
            except OSError as exc:
                if not STOP.is_set():
                    relay_error.append(f"TShark read failed: {exc}")
            finally:
                enqueue(None)

        threads = [
            threading.Thread(target=relay_capture, name="capture-relay", daemon=True),
            threading.Thread(target=drain_stderr, args=(sniffer.stderr, "whsniff"), daemon=True),
            threading.Thread(target=drain_stderr, args=(dissector.stderr, "tshark"), daemon=True),
            threading.Thread(target=read_decoded, name="decoded-reader", daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            while not STOP.is_set():
                try:
                    raw_line = decoded.get(timeout=.5)
                except queue.Empty:
                    raw_line = b""
                if raw_line is None:
                    break
                if raw_line:
                    try:
                        item = json.loads(raw_line)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        item = {}
                    normalized = normalize_packet(item, args.channel, resolver, decoder_registry) if isinstance(item, dict) else None
                    if normalized is not None:
                        resolved = resolver.resolve_packet(normalized)
                        store.add(normalized, resolved)
                        packet_count += 1
                        if event_handle or args.print_events:
                            event = {"type": "packet", **normalized, "resolution": resolved}
                            encoded = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
                            if event_handle:
                                disk_event = json.dumps({**event, "tshark": item}, separators=(",", ":"), ensure_ascii=False) if args.include_sensitive_ek else encoded
                                event_handle.write(disk_event + "\n")
                                event_handle.flush()
                            if args.print_events:
                                print(encoded, flush=True)
                now = time.monotonic()
                if policy["enabled"] and now-last_maintenance >= policy["check_interval_seconds"]:
                    maintain_storage()
                    last_maintenance = time.monotonic()
                # A frequent guard is independent of the larger prune interval.
                if now - last_flush >= min(2, args.stats_interval):
                    store.flush()
                    if policy["enabled"]:
                        check_free([args.database.parent, *( [pcap_path.parent] if pcap_path else []),
                                    *( [args.events_file.parent] if args.events_file else [])], policy["minimum_free_mib"])
                    last_flush = now
                if now - last_report >= args.stats_interval:
                    snap = store.snapshot()
                    status, coverage = snap["endpoint_status"], snap["coverage"]
                    log(f"Decoded packets: {packet_count} | endpoint resolutions: "
                        f"known={status.get('known', 0)} unknown={status.get('unknown_device', 0)} "
                        f"foreign={status.get('foreign', 0)} ambiguous-network={status.get('ambiguous_network', 0)} "
                        f"unresolved={status.get('unresolved', 0)} | PAN={coverage['with_pan_id']} "
                        f"NWK(src/dst)={coverage['with_source_nwk']}/{coverage['with_destination_nwk']} "
                        f"frame-no/len={coverage['with_frame_number']}/{coverage['with_frame_length']}")
                    last_report = now
        except KeyboardInterrupt:
            interrupted = True
        finally:
            STOP.set()
            stop_process(sniffer)
            threads[0].join(timeout=3)
            stop_process(dissector)
            for thread in threads:
                thread.join(timeout=2)
            for process in (sniffer, dissector):
                for stream in (process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()

        log(f"Capture stopped. Decoded packets: {packet_count}")
        log(f"First PCAP file: {pcap_path}" if pcap_path else "No PCAP file was created.")
        for message in relay_error:
            log("ERROR: " + message)
        if not interrupted:
            log(f"ERROR: Capture pipeline ended unexpectedly (whsniff={sniffer.returncode}, TShark={dissector.returncode}).")
        return 0 if interrupted and not relay_error else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture Zigbee traffic with whsniff and decode it using TShark."
    )
    parser.add_argument("--channel", type=int, default=11, help="Zigbee channel (11-26; default: 11)")
    permission = parser.add_mutually_exclusive_group()
    permission.add_argument("--no-sudo", action="store_true", help="Run whsniff directly (requires device access)")
    permission.add_argument("--sudo-noninteractive", action="store_true", help="Run sudo -n without a password prompt; requires pre-authorized sudo")
    parser.add_argument("--whsniff", default="whsniff", help="Path/name of whsniff executable")
    parser.add_argument("--tshark", default="tshark", help="Path/name of TShark executable")
    parser.add_argument("--output-dir", type=Path, default=Path("data/captures"))
    parser.add_argument("--pcap-file", type=Path, help="Explicit unmanaged PCAP output path (requires retention disabled)")
    parser.add_argument("--no-pcap", action="store_true", help="Never write PCAP to disk; keep TShark/SQLite live")
    parser.add_argument("--retention-config", type=Path, default=Path("config/retention.json"), help="JSON storage policy")
    parser.add_argument("--events-file", type=Path, help="Append decoded packet events as JSONL")
    parser.add_argument("--print-events", action="store_true", help="Print normalized packet JSONL to stdout")
    parser.add_argument("--include-sensitive-ek", action="store_true", help="Include full raw TShark output in the private events file; may contain keys or decrypted payloads")
    parser.add_argument("--stats-interval", type=float, default=5.0, help="Terminal packet count interval")
    parser.add_argument("--device-map", type=Path, default=Path("data/zigbee_devices.tsv"), help="EPID/PAN/NWK TSV exported by export_zigbee_epid.py")
    parser.add_argument("--database", type=Path, default=Path("data/zigbee_monitor.sqlite3"), help="SQLite statistics database")
    parser.add_argument("--battery-decoders", type=Path, default=Path("config/battery_decoders.json"), help="Validated optional fingerprint decoder definitions")
    parser.add_argument("--keys-file", type=Path, default=Path("config/zigbee_keys.json"), help="Per-network Zigbee NWK/link keys JSON file (optional)")
    return parser


def main() -> int:
    os.umask(0o077)
    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)
    parser = build_parser()
    args = parser.parse_args()
    if args.include_sensitive_ek and not args.events_file:
        parser.error("--include-sensitive-ek requires --events-file")
    try:
        return run(args)
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, OSError, ValueError) as exc:
        log(f"ERROR: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
