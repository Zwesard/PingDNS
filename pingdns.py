"""PingDNS — «ping» для DNS-серверов: шлёт настоящий DNS-запрос и меряет время ответа."""
import argparse, random, socket, statistics, struct, sys, time

__version__ = "1.0.0"


def build_query(name, qtype=1, qid=None):
    """Собирает DNS-запрос (A по умолчанию). Возвращает (id, bytes)."""
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode("idna") for p in name.strip(".").split(".")) + b"\x00"
    return qid, header + q + struct.pack(">HH", qtype, 1)


def parse_response(data, qid):
    """Возвращает (rcode, число ответов) или None, если пакет не наш."""
    if len(data) < 12:
        return None
    rid, flags, _, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rid != qid or not flags & 0x8000:
        return None
    return flags & 0xF, an


def ping_once(server, name, timeout=2.0, port=53):
    """Один запрос. Возвращает (мс, rcode, ответов) или None при таймауте."""
    qid, pkt = build_query(name)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            s.sendto(pkt, (server, port))
            while True:
                data, _ = s.recvfrom(4096)
                r = parse_response(data, qid)
                if r:
                    return (time.perf_counter() - t0) * 1000, r[0], r[1]
        except socket.timeout:
            return None


def main(argv=None):
    p = argparse.ArgumentParser(prog="pingdns", description=__doc__)
    p.add_argument("server", help="адрес DNS-сервера")
    p.add_argument("-c", "--count", type=int, default=4, help="сколько запросов (0 — без конца)")
    p.add_argument("-t", "--timeout", type=float, default=2.0, help="таймаут, сек")
    p.add_argument("-q", "--query", default="example.com", help="имя для запроса")
    p.add_argument("-i", "--interval", type=float, default=1.0, help="пауза между запросами, сек")
    p.add_argument("-p", "--port", type=int, default=53)
    a = p.parse_args(argv)

    print(f"PINGDNS {a.server}:{a.port} запрос {a.query}")
    times, sent = [], 0
    try:
        while a.count == 0 or sent < a.count:
            sent += 1
            r = ping_once(a.server, a.query, a.timeout, a.port)
            if r is None:
                print(f"seq={sent} таймаут")
            else:
                ms, rcode, an = r
                times.append(ms)
                print(f"seq={sent} ответ от {a.server}: время={ms:.1f} мс rcode={rcode} записей={an}")
            if a.count == 0 or sent < a.count:
                time.sleep(a.interval)
    except KeyboardInterrupt:
        pass
    print(f"\n--- {a.server}: отправлено {sent}, получено {len(times)}, потеряно {100 * (sent - len(times)) // max(sent, 1)}% ---")
    if times:
        print(f"min/avg/max = {min(times):.1f}/{statistics.mean(times):.1f}/{max(times):.1f} мс")
    return 0 if times else 1


if __name__ == "__main__":
    sys.exit(main())
