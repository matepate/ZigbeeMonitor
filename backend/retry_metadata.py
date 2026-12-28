"""Small MAC header metadata for passive retransmission estimates.

No payload, network key, decrypted content, or imaginary retry flag is saved.
"""
from __future__ import annotations

if __package__:
    from .message_types import Fields, number
else:
    from message_types import Fields, number

RETRY_COLUMNS = {"mac_seq": "INTEGER", "mac_frame_type": "INTEGER",
                 "mac_ack_request": "INTEGER", "mac_fcs": "TEXT"}
RETRY_WINDOW_SECONDS = 1.0


def extract_retry_metadata(layers):
    f = Fields(layers)

    def integer(name, maximum):
        values = {number(v) for v in f.values(name)}
        if len(values) != 1:
            return None
        val = next(iter(values))
        return val if val is not None and 0 <= val <= maximum else None

    def flag(name):
        values = set()
        for v in f.values(name):
            n = str(v).strip().lower()
            val=number(v)
            values.add(1 if n in ("true", "yes") or val==1 else
                       0 if n in ("false", "no") or val==0 else None)
        return next(iter(values)) if len(values)==1 else None

    seq = integer("wpan.seq_no",255)
    if flag("wpan.seqno_suppression") == 1:
        seq = None
    # Require the dissector's explicit FCS-valid evidence. A reported checksum
    # with unavailable validity is not a suitable strong frame fingerprint.
    fcs = None
    if flag("wpan.fcs_ok") == 1:
        short = integer("wpan.fcs",65535)
        long = integer("wpan.fcs32",0xffffffff)
        if short is not None and long is None:
            fcs=f"16:{short:04x}"
        elif long is not None and short is None:
            fcs=f"32:{long:08x}"
    return {"mac_seq":seq, "mac_frame_type":integer("wpan.frame_type",7),
            "mac_ack_request":flag("wpan.ack_request"), "mac_fcs":fcs}


def retry_signature(row):
    """Eligible acknowledged-request MAC data/command, not ACK itself.

    The caller checks valid unicast addresses and network scope. A matching
    CRC+DSN+length is a candidate for a repeat, not proof of a missed ACK.
    """
    if (row["mac_frame_type"] not in (1,3) or row["mac_ack_request"] != 1
        or not isinstance(row["mac_seq"],int) or not 0 <= row["mac_seq"] <= 255
        or not row["mac_fcs"] or not isinstance(row["frame_length"],int)
        or row["frame_length"] <= 0):
        return None
    return (row["dst_mac16"],row["mac_frame_type"],row["mac_seq"],row["frame_length"],row["mac_fcs"])
