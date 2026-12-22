"""Builds small captures: tshark -T json frames, and the same packets as a real .pcap."""

import struct

FLAGS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16}


class Conversation:
    """One TCP connection, written packet by packet. Times are milliseconds."""

    def __init__(self, stream, client=("10.20.0.15", 51000), server=("10.20.0.80", 80), start=0):
        self.ends = {"c": (client[0], client[1] + stream), "s": server}
        self.stream, self.t = stream, start
        self.seq = {"c": 0, "s": 0}
        self.packets = []

    def add(self, side, flags="A", data=b"", wait=0, seq=None, **extra):
        """Send one packet. seq repeats or skips ahead without moving the sender on."""
        other = "s" if side == "c" else "c"
        self.t += wait
        at = self.seq[side] if seq is None else seq
        self.packets.append({"t": self.t, "src": self.ends[side], "dst": self.ends[other], "stream": self.stream,
                             "flags": flags, "seq": at, "ack": self.seq[other] if "A" in flags else 0, "data": data, **extra})
        if seq is None:
            self.seq[side] = at + len(data) + ("S" in flags) + ("F" in flags)
        return self

    def open(self, rtt=12):
        return self.add("c", "S").add("s", "SA", wait=rtt).add("c", "A", wait=1)


def tshark(conversations):
    packets = sorted((p for c in conversations for p in c.packets), key=lambda p: p["t"])
    return [_frame(n, p) for n, p in enumerate(packets, 1)]


def _frame(number, p):
    bits = sum(FLAGS[f] for f in p["flags"])
    tcp = {
        "tcp.srcport": str(p["src"][1]), "tcp.dstport": str(p["dst"][1]), "tcp.stream": str(p["stream"]),
        "tcp.len": str(len(p["data"])), "tcp.seq": str(p["seq"]), "tcp.ack": str(p["ack"]),
        "tcp.flags": f"0x{bits:04x}",
        "tcp.flags_tree": {f"tcp.flags.{name}": str(int(bool(bits & bit))) for name, bit in
                           (("ack", 16), ("push", 8), ("reset", 4), ("syn", 2), ("fin", 1))},
    }
    if p["data"]:
        tcp["tcp.payload"] = p["data"].hex(":")
    if p.get("analysis"):
        tcp["tcp.analysis"] = {"tcp.analysis.flags": {f"tcp.analysis.{p['analysis']}": ""}}
    layers = {
        "frame": {"frame.time_relative": f"{p['t'] / 1000:.9f}", "frame.number": str(number), "frame.len": str(54 + len(p["data"]))},
        "ip": {"ip.src": p["src"][0], "ip.dst": p["dst"][0]},
        "tcp": tcp,
    }
    layers.update(p.get("layers") or {})
    return {"_index": "packets", "_score": None, "_source": {"layers": layers}}


def _sum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def pcap(conversations):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for p in sorted((p for c in conversations for p in c.packets), key=lambda p: p["t"]):
        src, dst = (bytes(map(int, end[0].split("."))) for end in (p["src"], p["dst"]))
        seq, ack = (1000 + p["seq"]) & 0xFFFFFFFF, (1000 + p["ack"]) & 0xFFFFFFFF if "A" in p["flags"] else 0
        head = [p["src"][1], p["dst"][1], seq, ack, 5 << 4, sum(FLAGS[f] for f in p["flags"]), 65535, 0, 0]
        tcp = struct.pack("!HHIIBBHHH", *head) + p["data"]
        head[7] = _sum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
        tcp = struct.pack("!HHIIBBHHH", *head) + p["data"]
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0) + src + dst
        ip = ip[:10] + struct.pack("!H", _sum(ip)) + ip[12:]
        frame = b"\2\0\0\0\0\1\2\0\0\0\0\2\x08\0" + ip + tcp
        out += struct.pack("<IIII", p["t"] // 1000, p["t"] % 1000 * 1000, len(frame), len(frame)) + frame
    return out
