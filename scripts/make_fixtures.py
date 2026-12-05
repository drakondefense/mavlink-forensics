#!/usr/bin/env python3
"""Generate testdata/*.tlog with pymavlink (the reference implementation),
so the Go analyser is tested against independently produced frames.

The signing key is a published TEST passphrase, never used on a real vehicle:
    drakon-test-passphrase   (key = SHA-256 of it, as MAVProxy derives it)
"""
import hashlib, os, struct
os.environ["MAVLINK20"] = "1"
from pymavlink.dialects.v20 import ardupilotmega as m
from pymavlink.dialects.v10 import ardupilotmega as m1

PASS = b"drakon-test-passphrase"
KEY = hashlib.sha256(PASS).digest()
EVIL = hashlib.sha256(b"attacker").digest()
T0 = 1796400000.0            # 2026-12-04T16:00:00Z, fixed so output is reproducible
EPOCH = 1420070400           # MAVLink signing epoch, 2015-01-01

class Sink:
    def __init__(self): self.buf = b""
    def write(self, b): self.buf += b

def link(sysid, compid, key=None, link_id=0):
    s = Sink(); mav = m.MAVLink(s, srcSystem=sysid, srcComponent=compid)
    if key:
        mav.signing.secret_key = key; mav.signing.link_id = link_id; mav.signing.sign_outgoing = True
    return s, mav

def ts_of(t): return int((t - EPOCH) * 100000)

class Tlog:
    def __init__(self): self.out = b""
    def add(self, t, pkt): self.out += struct.pack(">Q", int(t * 1e6)) + pkt
    def send(self, t, sink, mav, fn, *args):
        if mav.signing.sign_outgoing: mav.signing.timestamp = max(mav.signing.timestamp, ts_of(t))
        sink.buf = b""; getattr(mav, fn)(*args); self.add(t, sink.buf); return sink.buf

def flight(attack):
    log = Tlog()
    vs, veh = link(1, 1, KEY)
    gs, gcs = link(255, 190, KEY, link_id=1)
    replay = None
    for i in range(60):
        t = T0 + i
        log.send(t, vs, veh, "heartbeat_send", 2, 3, 81, 4, 4)
        log.send(t + .2, vs, veh, "attitude_send", i * 1000, .01, .02, .03, 0, 0, 0)
        log.send(t + .5, gs, gcs, "heartbeat_send", 6, 8, 0, 0, 4)
        if i == 5:
            log.send(t + .6, gs, gcs, "command_long_send", 1, 1, 400, 0, 1, 0, 0, 0, 0, 0, 0)  # ARM
        if i == 6:
            replay = log.send(t + .7, gs, gcs, "set_mode_send", 1, 1, 4)                         # GUIDED
        if attack and i == 30:
            es, evil = link(255, 190)                                    # unsigned injection
            log.send(t + .8, es, evil, "command_long_send", 1, 1, 21, 0, 0, 0, 0, 0, 0, 0, 0)  # NAV_LAND
            log.send(t + .85, es, evil, "param_set_send", 1, 1, b"FENCE_ENABLE", 0, 9)
            fs, forge = link(255, 190, EVIL, link_id=1)                  # forged signature
            log.send(t + .9, fs, forge, "command_long_send", 1, 1, 20, 0, 0, 0, 0, 0, 0, 0, 0)  # RTL
            log.add(t + .95, replay)                                     # replay of SET_MODE
            rs, rogue = link(42, 1)                                      # an unknown system
            log.send(t + .97, rs, rogue, "heartbeat_send", 2, 3, 0, 0, 4)
        if attack and i == 40:
            ds, down = link(1, 1)                                        # vehicle id, unsigned: downgrade
            log.send(t + .3, ds, down, "heartbeat_send", 2, 3, 81, 4, 4)
            log.add(t + .4, b"\x00\x13\x37")                              # junk on the wire
    return log.out

def unsigned_flight():
    log = Tlog()
    s = Sink(); v1 = m1.MAVLink(s, srcSystem=1, srcComponent=1)
    for i in range(20):
        s.buf = b""; v1.heartbeat_send(2, 3, 81, 4, 4); log.add(T0 + i, s.buf)
    gs, gcs = link(255, 190)
    log.send(T0 + 21, gs, gcs, "command_long_send", 1, 1, 400, 0, 1, 0, 0, 0, 0, 0, 0)
    return log.out

def bench_setup():
    log = Tlog()
    gs, gcs = link(255, 190)
    log.send(T0, gs, gcs, "setup_signing_send", 1, 1, KEY, ts_of(T0))
    vs, veh = link(1, 1, KEY)
    log.send(T0 + 1, vs, veh, "heartbeat_send", 2, 3, 81, 4, 4)
    return log.out

os.makedirs("testdata", exist_ok=True)
for name, data in [("clean.tlog", flight(False)), ("attacked.tlog", flight(True)),
                   ("unsigned.tlog", unsigned_flight()), ("setup-signing.tlog", bench_setup())]:
    open(os.path.join("testdata", name), "wb").write(data)
    print(name, len(data))
open("testdata/test-passphrase.txt", "wb").write(PASS + b"\n")
