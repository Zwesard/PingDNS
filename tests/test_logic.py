import os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pingdns as m


def test_build_query():
    qid, pkt = m.build_query("example.com", qid=0x1234)
    assert pkt[:2] == b"\x12\x34"
    assert b"\x07example\x03com\x00" in pkt
    assert pkt[-4:] == struct.pack(">HH", 1, 1)


def test_parse_response():
    ok = struct.pack(">HHHHHH", 7, 0x8180, 1, 2, 0, 0)
    assert m.parse_response(ok, 7) == (0, 2)
    assert m.parse_response(ok, 8) is None            # чужой id
    assert m.parse_response(b"\x00" * 5, 7) is None   # обрезанный пакет
    assert m.parse_response(struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0), 7) is None  # не ответ


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f()
            print("ok", n)
