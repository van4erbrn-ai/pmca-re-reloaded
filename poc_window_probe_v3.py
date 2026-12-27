#!/usr/bin/env python3
"""
poc_window_probe_v3.py — Plan A v3: pFunc probes in the KICK->promotion window,
with JSONL telemetry, monotonic timing, EIO confirmation, and corrected probes.

Changes vs v2:
  - probes: 4 instead of 6. 0xFF03 (memdump) removed — not registered in
    pFunc_level_A/B/C (see A7V_SENSER_PFUNC_TABLES.txt). Remaining: 0x40 (v0/v1),
    0x10 (v0/v1). Order: 0x40 first (registered in all levels, checks
    resource_t::lock), then 0x10 (level-sensitive, A/B only).
  - read window: default 35 s (--read-window). HostCommunicationCommand::DoExecute
    does poll(fd_res, 1, 30000) — waits up to 30 s for /var/fifo/sen_host_res.
    500 ms from v2 was not enough.
  - JSONL log for every event; final summary written to the same file.
  - time.monotonic() for all intervals.
  - drain() returns data and logs; does not swallow errors.
  - get_eps() fails explicitly if ep_out is None.
  - EIO confirmation: after errno==5, usb.core.find(...) and log device_gone.
  - CSW from any IN EP (loop over ep_ins).
  - finally cleanup: dispose_resources, close log.
  - os.urandom(32) for host_nonce, nonce logged.
  - hypothesis flag for each probe.
  - --blob / msc_write_0x7a and StartSenser / wait GONE kept as in v2, with JSONL.
  - Final summary: counts by EP, event, error, device_gone transitions.
"""

import argparse, hashlib, json, os, struct, sys, time
import usb.core
import usb.util
import usb.backend.libusb1 as _libusb1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

_LIBUSB_DLL = r"C:\Users\1\AppData\Local\Programs\Python\Python310\libusb-1.0.dll"
_LIBUSB = _libusb1.get_backend(find_library=lambda x: _LIBUSB_DLL)
if _LIBUSB is None:
    print(f"[warn] libusb backend not found at {_LIBUSB_DLL}", file=sys.stderr)

MSC_PID    = 0x0F4F
SENSER_PID = 0x0336
SETTLE_MAX_S = 30.0

# ---------------------------------------------------------------- JSONL logger

class JsonlLog:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "w", encoding="utf-8")
        self.t0_mono = time.monotonic()
        self.t0_wall = time.time()
        self.counts = {
            "events": {},
            "errors": {},
            "eps": {},
            "device_gone_transitions": 0,
        }
        self.device_gone = False

    def _ts(self):
        return {
            "ts_mono": round(time.monotonic() - self.t0_mono, 6),
            "ts_wall": round(time.time(), 6),
        }

    def event(self, event, **kw):
        rec = {"event": event}
        rec.update(self._ts())
        rec.update(kw)
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.f.flush()
        self.counts["events"][event] = self.counts["events"].get(event, 0) + 1
        if "ep" in kw:
            ep = kw["ep"]
            self.counts["eps"][ep] = self.counts["eps"].get(ep, 0) + 1
        if "errno" in kw and kw["errno"] is not None:
            e = str(kw["errno"])
            self.counts["errors"][e] = self.counts["errors"].get(e, 0) + 1
        if event == "device_gone" and not self.device_gone:
            self.device_gone = True
            self.counts["device_gone_transitions"] += 1
        if event == "device_back" and self.device_gone:
            self.device_gone = False
            self.counts["device_gone_transitions"] += 1

    def summary(self, **kw):
        rec = {"event": "summary"}
        rec.update(self._ts())
        rec.update(kw)
        rec["counts"] = self.counts
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.f.flush()

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass

# ---------------------------------------------------------------- SenserPacket

def sph(size, pfunc, seq, version=0, micon=0, offset_type=0, response=0):
    return struct.pack('<IHHBBBB', size, pfunc, seq,
                       version, micon, offset_type, response)

def pkt_memdump(base, size, seq, version=0):
    return (sph(16, 0xFF03, seq, version=version)
            + struct.pack('<II', base, size) + b'\x00' * 8)

def pkt_productinfo(seq, version=0):
    return sph(4, 0x10, seq, version=version) + struct.pack('<HH', 0, 0)

def pkt_adjctl(cat, cmd, seq, version=0):
    return sph(4, 0x40, seq, version=version) + struct.pack('<HH', cat, cmd)

# ---------------------------------------------------------------- AuthPacket

def auth_pkt(cmd, data=b''):
    return struct.pack('>hH', ~cmd, 0) + bytes(data[:512]).ljust(512, b'\x00')

def decode_auth_ret(resp):
    if len(resp) < 4:
        return None, b''
    cmd_raw = struct.unpack('>h', resp[:2])[0]
    return (~cmd_raw) & 0xFFFF, resp[4:516]

# ---------------------------------------------------------------- USB helpers

def find_stable(dev_pids, settle=2.0, max_wait=SETTLE_MAX_S, log=None):
    t0 = time.monotonic()
    last_pid, last_change = None, t0
    while time.monotonic() - t0 < max_wait:
        dev = None
        for pid in dev_pids:
            dev = usb.core.find(idVendor=0x054C, idProduct=pid, backend=_LIBUSB)
            if dev is not None:
                break
        if dev is None:
            last_pid = None
            time.sleep(0.3)
            continue
        cur = dev.idProduct
        if cur != last_pid:
            last_pid, last_change = cur, time.monotonic()
            if log:
                log.event("find_pid", pid=f"0x{cur:04x}",
                          dt=round(time.monotonic() - t0, 3))
        elif time.monotonic() - last_change >= settle:
            if log:
                log.event("find_settled", pid=f"0x{cur:04x}",
                          dt=round(time.monotonic() - t0, 3))
            return dev
        time.sleep(0.3)
    return None

def claim(dev, log):
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
            log.event("detach_kernel_driver")
    except Exception as e:
        log.event("detach_kernel_driver_exc", exc=str(e))
    try:
        usb.util.claim_interface(dev, 0)
    except usb.core.USBError as e:
        log.event("claim_retry", exc=str(e), errno=getattr(e, "errno", None))
        usb.util.dispose_resources(dev)
        usb.util.claim_interface(dev, 0)

def get_eps(dev, log):
    cfg = dev.get_active_configuration()
    intf = cfg[(0, 0)]
    ep_out, ep_ins = None, []
    for ep in intf:
        a = ep.bEndpointAddress
        if (a & 0x80) == 0 and ep_out is None:
            ep_out = ep
        elif (a & 0x80) != 0:
            ep_ins.append(ep)
    ep_ins.sort(key=lambda e: e.bEndpointAddress)
    if ep_out is None:
        log.event("no_out_ep", n_in=len(ep_ins))
        raise RuntimeError("no OUT endpoint")
    if not ep_ins:
        log.event("no_in_ep")
        raise RuntimeError("no IN endpoints")
    log.event("eps", ep_out=f"0x{ep_out.bEndpointAddress:02x}",
              ep_ins=[f"0x{e.bEndpointAddress:02x}" for e in ep_ins])
    return ep_out, ep_ins

def drain(ep, log, tmo_ms=10, max_reads=4):
    """Return list of (len, hex, dt) read; log every read/exception."""
    out = []
    for _ in range(max_reads):
        try:
            d = bytes(ep.read(512, tmo_ms))
            if not d:
                break
            out.append((len(d), d.hex()[:256]))
            log.event("drain_read", ep=f"0x{ep.bEndpointAddress:02x}",
                      len=len(d), hex=d.hex()[:256])
        except usb.core.USBTimeoutError:
            break
        except usb.core.USBError as e:
            log.event("drain_err", ep=f"0x{ep.bEndpointAddress:02x}",
                      errno=getattr(e, "errno", None), exc=str(e))
            break
        except Exception as e:
            log.event("drain_exc", ep=f"0x{ep.bEndpointAddress:02x}", exc=str(e))
            break
    return out

# ---------------------------------------------------------------- MSC 0x7A

def msc_write_0x7a(ep_out, ep_in, addr, body, log, tag=1):
    blob  = struct.pack('<IHH', 16 + len(body), 0x04F0, 0x0001)
    blob += b'\x00' * 8
    blob += struct.pack('<QQ', addr, len(body))
    blob += body

    cdb = bytes([0x7A, 0x01]) + b'\x00' * 10
    cbw = (struct.pack('<IIIBBB', 0x43425355, tag, len(blob), 0x00, 0, 12)
           + cdb + b'\x00' * 4)

    log.event("msc_cbw_write", len=len(cbw), tag=tag, addr=f"0x{addr:08x}",
              body_len=len(body))
    ep_out.write(cbw,  2000)
    ep_out.write(blob, 4000)

    csw = bytes(ep_in.read(13, 2000))
    if len(csw) != 13:
        log.event("msc_csw_short", len=len(csw), hex=csw.hex())
        return None
    sig, ctag, residue, status = struct.unpack('<IIIB', csw)
    log.event("msc_csw", sig=f"0x{sig:08x}", ctag=ctag,
              residue=residue, status=status)
    if sig != 0x53425355:
        return None
    return {'tag': ctag, 'residue': residue, 'status': status}

# ---------------------------------------------------------------- StartSenser

def start_senser(dev, log):
    try:
        dev.ctrl_transfer(0x40, 0x43, 0x37FF, 0xD7AA, None, 2000)
        log.event("start_senser_sent")
    except usb.core.USBError as e:
        log.event("start_senser_exc", errno=getattr(e, "errno", None),
                  exc=str(e))

# ---------------------------------------------------------------- window probe v3

def probe_window_v3(ep_out, ep_ins, t_ref, log,
                    tmo_write=50, tmo_read=25, read_window=35.0):
    """
    v3: 4 probes (0x40 v0, 0x10 v0, 0x40 v1, 0x10 v1), back-to-back OUT,
    then read-burst with read_window (default 35 s).
    EIO (errno 5) = confirmed via usb.core.find; logged as device_gone.
    """
    candidates = [
        ("adjctl  s4 v0",   pkt_adjctl(0x0603, 1, seq=2, version=0),
         {"pfunc": "0x40", "version": 0, "hypothesis": True,
          "note": "registered A/B/C; requires resource_t::lock"}),
        ("product s4 v0",   pkt_productinfo(seq=1, version=0),
         {"pfunc": "0x10", "version": 0, "hypothesis": True,
          "note": "registered A/B only; depends on libpro%02X.so"}),
        ("adjctl  s4 v1",   pkt_adjctl(0x0603, 1, seq=4, version=1),
         {"pfunc": "0x40", "version": 1, "hypothesis": True,
          "note": "registered A/B/C; requires resource_t::lock"}),
        ("product s4 v1",   pkt_productinfo(seq=3, version=1),
         {"pfunc": "0x10", "version": 1, "hypothesis": True,
          "note": "registered A/B only; depends on libpro%02X.so"}),
    ]

    # 1) drain both IN EPs before start
    for ep in ep_ins:
        drain(ep, log, tmo_ms=10, max_reads=4)

    # 2) all OUT back-to-back
    sent = []
    for name, pkt, meta in candidates:
        try:
            ep_out.write(pkt, tmo_write)
            sent.append((name, pkt, meta))
            log.event("out_ok", name=name, len=len(pkt),
                      dt=round(time.monotonic() - t_ref, 3), **meta)
        except usb.core.USBTimeoutError as e:
            log.event("out_tmo", name=name,
                      dt=round(time.monotonic() - t_ref, 3),
                      errno=getattr(e, "errno", None), exc=str(e), **meta)
            break
        except usb.core.USBError as e:
            eno = getattr(e, "errno", None)
            log.event("out_err", name=name,
                      dt=round(time.monotonic() - t_ref, 3),
                      errno=eno, exc=str(e), **meta)
            if eno == 5:
                gone = usb.core.find(idVendor=0x054C, idProduct=MSC_PID,
                                     backend=_LIBUSB) is None
                log.event("device_gone" if gone else "device_present",
                          after="out_err", pid=f"0x{MSC_PID:04x}")
            break
        except Exception as e:
            log.event("out_exc", name=name,
                      dt=round(time.monotonic() - t_ref, 3), exc=str(e), **meta)
            break

    # 3) read-burst for read_window seconds
    hits = []
    deadline = time.monotonic() + read_window
    while time.monotonic() < deadline:
        got_any = False
        for ep in ep_ins:
            try:
                d = bytes(ep.read(512, tmo_read))
                if d:
                    dt = time.monotonic() - t_ref
                    log.event("resp", ep=f"0x{ep.bEndpointAddress:02x}",
                              dt=round(dt, 3), len=len(d), hex=d.hex()[:256])
                    hits.append((ep.bEndpointAddress, d, dt))
                    got_any = True
            except usb.core.USBTimeoutError:
                pass
            except usb.core.USBError as e:
                eno = getattr(e, "errno", None)
                if eno == 5:
                    gone = usb.core.find(idVendor=0x054C, idProduct=MSC_PID,
                                         backend=_LIBUSB) is None
                    log.event("eio", ep=f"0x{ep.bEndpointAddress:02x}",
                              dt=round(time.monotonic() - t_ref, 3),
                              device_gone=gone)
                    log.event("device_gone" if gone else "device_present",
                              after="eio", pid=f"0x{MSC_PID:04x}")
                    return hits
                log.event("in_err", ep=f"0x{ep.bEndpointAddress:02x}",
                          dt=round(time.monotonic() - t_ref, 3),
                          errno=eno, exc=str(e))
            except Exception as e:
                log.event("in_exc", ep=f"0x{ep.bEndpointAddress:02x}",
                          dt=round(time.monotonic() - t_ref, 3), exc=str(e))
        if not got_any:
            # small sleep to avoid busy loop; read already blocks tmo_read
            pass
    return hits

# ---------------------------------------------------------------- auth chain

def do_auth_chain(ep_out, ep_in, key_path, log):
    priv = serialization.load_pem_private_key(
        open(key_path, 'rb').read(), password=None)

    ep_out.write(auth_pkt(1, b'C'), 2000)
    resp = bytes(ep_in.read(516, 2000))
    ret, data = decode_auth_ret(resp)
    log.event("auth_hop", ret=ret, data20=data[:20].hex())
    if ret != 9:
        return False, None, f"HOP ret={ret}"
    key_id    = struct.unpack('<I', data[0x11:0x15])[0]
    cam_nonce = data[0x15:0x35]
    log.event("auth_hop_ok", keyId=key_id, camNonce=cam_nonce.hex())

    host_nonce = os.urandom(32)
    log.event("host_nonce", hex=host_nonce.hex())
    step_data = struct.pack('<HI', 0x0006, 512) + host_nonce
    ep_out.write(auth_pkt(0x0A, step_data), 2000)
    resp = bytes(ep_in.read(516, 2000))
    ret, _ = decode_auth_ret(resp)
    log.event("auth_step", ret=ret)
    if ret != 0x0B:
        return False, None, f"STEP ret={ret}"

    sig = priv.sign(host_nonce + cam_nonce,
                    padding.PKCS1v15(), hashes.SHA256())
    assert len(sig) == 512
    ep_out.write(auth_pkt(0x0C, sig), 2000)
    resp = bytes(ep_in.read(516, 2000))
    ret, _ = decode_auth_ret(resp)
    log.event("auth_jump", ret=ret)
    if ret != 4:
        return False, None, f"JUMP ret={ret}"

    ep_out.write(auth_pkt(7, b'\xff' + b'\x00' * 0x1FF), 2000)
    resp = bytes(ep_in.read(516, 2000))
    t_kick = time.monotonic()
    ret, data = decode_auth_ret(resp)
    log.event("auth_kick", ret=ret, data8=data[:8].hex())
    if ret != 6 or data[0] != 1:
        return False, t_kick, f"KICK ret={ret} data0={data[0] if data else None}"
    return True, t_kick, {'cam_nonce': cam_nonce, 'host_nonce': host_nonce,
                          'key_id': key_id}

# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--key', required=True)
    ap.add_argument('--blob')
    ap.add_argument('--blob-va', type=lambda x: int(x, 0), default=0x0C00AB80)
    ap.add_argument('--skip-start', action='store_true')
    ap.add_argument('--skip-wait',  action='store_true')
    ap.add_argument('--tmo-read', type=int, default=25)
    ap.add_argument('--read-window', type=float, default=35.0)
    ap.add_argument('--log', default=None)
    args = ap.parse_args()

    log_path = args.log or f"C:\\1\\poc_v3_{time.strftime('%Y%m%d_%H%M%S')}.jsonl"
    log = JsonlLog(log_path)
    log.event("start", argv=sys.argv, pid=os.getpid())

    rc = 0
    dev = None
    ep_out = None
    ep_ins = []
    try:
        print("=" * 70)
        print("Plan A v3: pFunc probe in KICK->promotion window (hybrid)")
        print("=" * 70)
        print(f"log: {log_path}")

        dev = find_stable((MSC_PID, SENSER_PID), settle=2.0, log=log)
        if dev is None:
            print("no camera")
            log.event("no_camera")
            rc = 1
            return rc
        print(f"device PID=0x{dev.idProduct:04x}")
        log.event("device", pid=f"0x{dev.idProduct:04x}")

        claim(dev, log)
        ep_out, ep_ins = get_eps(dev, log)
        print(f"EP_OUT=0x{ep_out.bEndpointAddress:02x} "
              f"EP_INs={[hex(e.bEndpointAddress) for e in ep_ins]}")

        if args.blob:
            body = open(args.blob, 'rb').read()
            print(f"blob write: {len(body)}B @0x{args.blob_va:08x}")
            try:
                r = msc_write_0x7a(ep_out, ep_ins[0], args.blob_va, body, log)
            except Exception as e:
                log.event("blob_exc", exc=str(e))
                print(f"blob write exception: {e}")
                rc = 2
                return rc
            print(f"CSW: {r}")
            if r is None or r['status'] != 0:
                print("blob write failed (door wedged?)")
                rc = 2
                return rc

        if not args.skip_start:
            print("StartSenser ...")
            start_senser(dev, log)
            try:
                usb.util.dispose_resources(dev)
                log.event("dispose_after_start")
            except Exception as e:
                log.event("dispose_after_start_exc", exc=str(e))
            if not args.skip_wait:
                print("waiting for GONE ...")
                t0, gone = time.monotonic(), False
                while time.monotonic() - t0 < 20.0:
                    if usb.core.find(idVendor=0x054C, idProduct=MSC_PID,
                                     backend=_LIBUSB) is None:
                        gone = True
                        log.event("gone", dt=round(time.monotonic() - t0, 1))
                        print(f"GONE @+{time.monotonic()-t0:.1f}s")
                        break
                    time.sleep(0.3)
                if not gone:
                    log.event("no_gone")
                    print("no GONE (service may already be up)")
            dev = find_stable((MSC_PID,), settle=2.0, log=log)
            if dev is None:
                print("no camera after cycle")
                log.event("no_camera_after_cycle")
                rc = 3
                return rc
            print(f"settled PID=0x{dev.idProduct:04x}")
            claim(dev, log)
            ep_out, ep_ins = get_eps(dev, log)
            print(f"EP_OUT=0x{ep_out.bEndpointAddress:02x} "
                  f"EP_INs={[hex(e.bEndpointAddress) for e in ep_ins]}")

        print("auth chain ...")
        ok, t_kick, info = do_auth_chain(ep_out, ep_ins[0], args.key, log)
        if not ok:
            print(f"AUTH FAILED: {info}")
            log.event("auth_failed", info=str(info))
            rc = 4
            return rc
        print(f"AUTH OK t_kick={t_kick:.3f}")
        log.event("auth_ok", t_kick_mono=round(t_kick, 6))

        print(f"probing window v3 (read_window={args.read_window}s) ...")
        hits = probe_window_v3(ep_out, ep_ins, t_kick, log,
                               tmo_read=args.tmo_read,
                               read_window=args.read_window)

        if hits:
            print(f"=== {len(hits)} HITS ===")
            for ep_addr, data, dt in hits:
                print(f"  0x{ep_addr:02x} @+{dt:.3f}s: {data.hex()[:200]}")
        else:
            print("no hits in window")
            log.event("no_hits")

        log.summary(rc=0, hits=len(hits),
                    read_window=args.read_window,
                    ep_out=f"0x{ep_out.bEndpointAddress:02x}",
                    ep_ins=[f"0x{e.bEndpointAddress:02x}" for e in ep_ins])
        print("done")
        return 0
    except Exception as e:
        log.event("fatal", exc=str(e))
        print(f"fatal: {e}")
        rc = 99
        return rc
    finally:
        try:
            if dev is not None:
                usb.util.dispose_resources(dev)
                log.event("dispose_resources")
        except Exception as e:
            log.event("dispose_exc", exc=str(e))
        try:
            log.summary(rc=rc)
        except Exception:
            pass
        log.close()

if __name__ == '__main__':
    sys.exit(main())