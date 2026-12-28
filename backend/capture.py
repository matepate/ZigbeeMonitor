#!/usr/bin/env python3
"""
Single-source Zigbee capture supervisor.

Runs whsniff through sudo, pipes its PCAP stream into TShark, and saves the
same raw stream to a session PCAP file. Python and TShark run unprivileged.

Normalized TShark events can be written as JSON Lines to stdout and/or
--events-file. Full EK is an explicitly sensitive diagnostic option. No third-party Python packages are required.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import tempfile
from pathlib import Path
from typing import Any

from analyzer import DeviceResolver, StatsStore, normalize_packet
from zigbee_keys import create_tshark_key_config, load_network_keys, key_redactor

STOP = threading.Event()


def log(message: str) -> None:
    now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    print(f"[{now}] {message}", file=sys.stderr, flush=True)


def stop_handler(signum, _frame) -> None:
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


def run(args: argparse.Namespace) -> int:
    tshark = check_program(args.tshark, "TShark")
    whsniff = check_program(args.whsniff, "whsniff")

    if not (1 <= args.channel <= 26):
        raise RuntimeError("Zigbee channel must be between 11 and 26.")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    pcap_path = args.pcap_file or (args.output_dir / f"zigbee_{timestamp}_ch{args.channel}.pcap")
    pcap_path.parent.mkdir(parents=True, exist_ok=True)

    if args.events_file:
        args.events_file.parent.mkdir(parents=True, exist_ok=True)

    device_map = args.device_map if args.device_map.is_file() else None
    if not device_map:
        log(f"WARNING: Device map not found at {args.device_map}; device names will not be resolved.")
    resolver = DeviceResolver(device_map)
    if device_map:
        type_map = Path(str(device_map) + ".types.tsv")
        if type_map.is_file():
            matched = sum(1 for epid, pan, _ in resolver.device_types if resolver.networks_by_pan[pan] == {epid})
            log(f"Device types: {matched} uniquely scoped address entries loaded from {type_map}.")
        else:
            log("Device types: no companion map found; using passive routing and descriptor evidence.")
    key_records = []
    key_config = None
    tshark_env = os.environ.copy()
    if args.keys_file.is_file():
        key_records = load_network_keys(args.keys_file)
        key_config = create_tshark_key_config(key_records)
        if key_config is not None:
            tshark_env["WIRESHARK_CONFIG_DIR"] = key_config.name
            log(f"Zigbee decryption: loaded {len(key_records)} unique key(s) for configured network(s); key values hidden.")
        else:
            log(f"Zigbee decryption: no keys configured in {args.keys_file}.")
    else:
        log(f"Zigbee decryption disabled: key file not found at {args.keys_file}.")
    redact_key_values = key_redactor(key_records)
    store = StatsStore(args.database, args.channel, pcap_path, device_map, resolver)
    log(f"SQLite statistics database: {args.database}")
    authenticate_sudo()

    whsniff_cmd = ["sudo", "-n", whsniff, "-c", str(args.channel)]
    tshark_cmd = [
        tshark, "-n", "-l", "-r", "-", "-T", "ek",
    ]

    log("Starting capture pipeline:")
    log("  " + " ".join(whsniff_cmd))
    log("  " + " ".join(tshark_cmd))
    log(f"Saving raw capture to: {pcap_path}")
    if args.events_file:
        log(f"Saving decoded events to: {args.events_file}")

    sniffer = subprocess.Popen(
        whsniff_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    assert sniffer.stdout is not None

    dissector = subprocess.Popen(
        tshark_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=tshark_env,
    )
    assert dissector.stdin is not None
    assert dissector.stdout is not None
    assert dissector.stderr is not None

    relay_error: list[str] = []
    packet_count = 0
    last_report = time.monotonic()

    def relay_capture() -> None:
        """Fan out the raw PCAP stream to disk and TShark."""
        try:
            with pcap_path.open("wb") as pcap:
                while not STOP.is_set():
                    chunk = sniffer.stdout.read(65536)
                    if not chunk:
                        break
                    pcap.write(chunk)
                    pcap.flush()
                    try:
                        dissector.stdin.write(chunk)
                        dissector.stdin.flush()
                    except (BrokenPipeError, OSError) as exc:
                        relay_error.append(f"Could not feed TShark: {exc}")
                        break
        except Exception as exc:
            relay_error.append(f"Capture relay failed: {exc}")
        finally:
            try:
                dissector.stdin.close()
            except Exception:
                pass

    def drain_stderr(stream, prefix: str) -> None:
        for line in iter(stream.readline, b""):
            line = line.decode("utf-8", errors="replace").rstrip()
            if line:
                log(f"{prefix}: {redact_key_values(line) if prefix == 'tshark' else line}")

    relay_thread = threading.Thread(target=relay_capture, name="capture-relay", daemon=True)
    sniffer_err_thread = threading.Thread(
        target=drain_stderr, args=(sniffer.stderr, "whsniff"), daemon=True
    )
    tshark_err_thread = threading.Thread(
        target=drain_stderr, args=(dissector.stderr, "tshark"), daemon=True
    )
    relay_thread.start()
    sniffer_err_thread.start()
    tshark_err_thread.start()

    event_handle = None
    if args.events_file:
        # Decrypted traffic can contain transported keys and sensitive payloads.
        fd = os.open(args.events_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.fchmod(fd, 0o600)
        event_handle = os.fdopen(fd, "a", encoding="utf-8")
    if args.include_sensitive_ek:
        log("WARNING: Full TShark EK output may contain keys or decrypted payloads. Treat the event file as secret.")

    try:
        for raw_line in dissector.stdout:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            # EK emits an index record followed by a packet record.
            normalized = normalize_packet(item, args.channel)
            if normalized is None:
                continue

            resolved = resolver.resolve_packet(normalized)
            store.add(normalized, resolved)
            packet_count += 1
            event = {
                "type": "packet",
                **normalized,
                "resolution": resolved,
            }
            encoded = json.dumps(event, separators=(",", ":"), ensure_ascii=False)

            if event_handle:
                disk_event = json.dumps({**event, "tshark": item}, separators=(",", ":"), ensure_ascii=False) if args.include_sensitive_ek else encoded
                event_handle.write(disk_event + "\n")
                event_handle.flush()

            if args.print_events:
                print(encoded, flush=True)

            now = time.monotonic()
            if now - last_report >= args.stats_interval:
                store.flush()
                snap = store.snapshot()
                status = snap["endpoint_status"]
                coverage = snap["coverage"]
                log(
                    f"Decoded packets: {packet_count} | endpoint resolutions: "
                    f"known={status.get('known', 0)} "
                    f"unknown={status.get('unknown_device', 0)} "
                    f"foreign={status.get('foreign', 0)} "
                    f"ambiguous-network={status.get('ambiguous_network', 0)} "
                    f"unresolved={status.get('unresolved', 0)} | "
                    f"PAN={coverage['with_pan_id']} "
                    f"NWK(src/dst)={coverage['with_source_nwk']}/{coverage['with_destination_nwk']} "
                    f"frame-no/len={coverage['with_frame_number']}/{coverage['with_frame_length']}"
                )
                last_report = now

    except KeyboardInterrupt:
        STOP.set()
    finally:
        STOP.set()
        if event_handle:
            event_handle.close()
        store.close()

        # Terminate the sniffer first so the pipe reaches EOF.
        if sniffer.poll() is None:
            sniffer.terminate()
        try:
            sniffer.wait(timeout=3)
        except subprocess.TimeoutExpired:
            sniffer.kill()
            sniffer.wait()

        relay_thread.join(timeout=5)

        if dissector.poll() is None:
            try:
                dissector.wait(timeout=5)
            except subprocess.TimeoutExpired:
                dissector.terminate()
                try:
                    dissector.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    dissector.kill()
                    dissector.wait()

        sniffer_err_thread.join(timeout=1)
        tshark_err_thread.join(timeout=1)
        if key_config is not None:
            key_config.cleanup()

    log(f"Capture stopped. Decoded packets: {packet_count}")
    log(f"PCAP file: {pcap_path}")
    if relay_error:
        for message in relay_error:
            log("ERROR: " + message)

    if sniffer.returncode not in (0, -15, 143, None):
        log(f"whsniff exited with status {sniffer.returncode}")
    if dissector.returncode not in (0, -15, None):
        log(f"TShark exited with status {dissector.returncode}")

    return 0 if not relay_error else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture Zigbee traffic with whsniff and decode it using TShark."
    )
    parser.add_argument("--channel", type=int, default=11, help="Zigbee channel (11-26; default: 11)")
    parser.add_argument("--whsniff", default="whsniff", help="Path/name of whsniff executable")
    parser.add_argument("--tshark", default="tshark", help="Path/name of TShark executable")
    parser.add_argument("--output-dir", type=Path, default=Path("data/captures"))
    parser.add_argument("--pcap-file", type=Path, help="Explicit PCAP output path")
    parser.add_argument("--events-file", type=Path, help="Append decoded packet events as JSONL")
    parser.add_argument("--print-events", action="store_true", help="Print normalized packet JSONL to stdout")
    parser.add_argument("--include-sensitive-ek", action="store_true", help="Include full raw TShark output in the private events file; may contain keys or decrypted payloads")
    parser.add_argument("--stats-interval", type=float, default=5.0, help="Terminal packet count interval")
    parser.add_argument("--device-map", type=Path, default=Path("data/zigbee_devices.tsv"), help="EPID/PAN/NWK TSV exported by export_zigbee_epid.py")
    parser.add_argument("--database", type=Path, default=Path("data/zigbee_monitor.sqlite3"), help="SQLite statistics database")
    parser.add_argument("--keys-file", type=Path, default=Path("config/zigbee_keys.json"), help="Per-network Zigbee NWK/link keys JSON file (optional)")
    return parser


def main() -> int:
    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)
    parser = build_parser()
    args = parser.parse_args()
    if args.include_sensitive_ek and not args.events_file:
        parser.error("--include-sensitive-ek requires --events-file")
    try:
        return run(args)
    except (RuntimeError, OSError, ValueError) as exc:
        log(f"ERROR: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
