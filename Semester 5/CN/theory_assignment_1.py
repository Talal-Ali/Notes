import random
import socket
import struct
import sys

PORT = 53
TIMEOUT = 3
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 28: "AAAA"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DNSError(Exception):
    pass


def encode_name(domain):
    labels = domain.strip().rstrip(".").split(".")
    if not domain.strip() or len(domain) > 253:
        raise DNSError("Invalid domain name")
    out = b""
    for label in labels:
        if not (0 < len(label) <= 63) or label[0] == "-" or label[-1] == "-" or \
                not all(c.isascii() and (c.isalnum() or c in "-_") for c in label):
            raise DNSError("Invalid domain name")
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def build_query(domain):
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!6H", tid, 0x0100, 1, 0, 0, 0)
    return tid, header + encode_name(domain) + struct.pack("!2H", 1, 1)


def read_name(data, pos):
    labels, end, jumps = [], None, 0
    while True:
        if pos >= len(data):
            raise DNSError("Malformed response")
        n = data[pos]
        if n >= 0xC0:
            if pos + 1 >= len(data) or jumps > 20:
                raise DNSError("Malformed response")
            end = end or pos + 2
            pos, jumps = ((n & 0x3F) << 8) | data[pos + 1], jumps + 1
        elif n == 0:
            return ".".join(labels) or ".", end or pos + 1
        else:
            if n > 63 or pos + 1 + n > len(data):
                raise DNSError("Malformed response")
            labels.append(data[pos + 1:pos + 1 + n].decode(errors="replace"))
            pos += 1 + n


def read_record(data, pos):
    name, pos = read_name(data, pos)
    if pos + 10 > len(data):
        raise DNSError("Malformed response")
    rtype, _, ttl, length = struct.unpack("!2HIH", data[pos:pos + 10])
    pos += 10
    rdata = data[pos:pos + length]
    if len(rdata) != length:
        raise DNSError("Malformed response")
    if rtype == 1 and length == 4:
        value = ".".join(map(str, rdata))
    elif rtype in (2, 5, 6):
        value = read_name(data, pos)[0]
    else:
        value = rdata.hex()
    return {"name": name, "type": TYPES.get(rtype, rtype), "ttl": ttl, "value": value}, pos + length


def parse_response(data):
    if len(data) < 12:
        raise DNSError("Malformed response")
    tid, flags, qd, an, ns, _ = struct.unpack("!6H", data[:12])
    qname, pos = read_name(data, 12)
    if pos + 4 > len(data):
        raise DNSError("Malformed response")
    qtype = struct.unpack("!H", data[pos:pos + 2])[0]
    pos += 4
    records = []
    for _ in range(an + ns):
        rec, pos = read_record(data, pos)
        records.append(rec)
    return tid, flags, qname, qtype, records[:an]


def query(domain, server):
    tid, packet = build_query(domain)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendto(packet, (server, PORT))
        try:
            while True:
                data, addr = sock.recvfrom(4096)
                if addr[0] == server and data[:2] == packet[:2]:
                    return parse_response(data)
        except socket.timeout:
            raise DNSError("Request timed out")


def show(domain, server, result):
    tid, flags, qname, qtype, answers = result
    rcode = flags & 0xF
    print(f"\nServer: {server}:{PORT}")
    print(f"Transaction ID: 0x{tid:04X}")
    print(f"Query: {qname} ({TYPES.get(qtype, qtype)})")
    print(f"Flags: 0x{flags:04X} (QR={flags >> 15 & 1}, AA={flags >> 10 & 1}, "
          f"RD={flags >> 8 & 1}, RA={flags >> 7 & 1})")
    print(f"Status: {RCODES.get(rcode, rcode)}")
    if rcode:
        print("Lookup failed" if rcode != 3 else "Domain does not exist")
        return
    if not answers:
        print("No answer records")
        return
    print("Answers:")
    for r in answers:
        print(f"  {r['name']}  {r['type']}  {r['value']}  TTL={r['ttl']}s")
    ips = [r for r in answers if r["type"] == "A"]
    if ips:
        print(f"IPv4: {ips[0]['value']}")
        print(f"TTL: {ips[0]['ttl']}s")


def main():
    server = sys.argv[1] if len(sys.argv) > 1 else input("DNS server IP: ").strip()
    try:
        socket.inet_aton(server)
    except OSError:
        sys.exit("Invalid server IP")
    while True:
        try:
            domain = input("\nDomain (q to quit): ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if domain.lower() == "q":
            break
        if not domain:
            continue
        try:
            show(domain, server, query(domain, server))
        except DNSError as e:
            print(f"Error: {e}")
        except OSError as e:
            print(f"Network error: {e}")


if __name__ == "__main__":
    main()