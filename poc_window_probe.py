#!/usr/bin/env python3
"""
poc_window_probe.py — Plan A: pFunc probes in the KICK->promotion window.

Flow:
  1. (optional) 4124 B endgame blob write @0x0C00AB80 via MSC 0x7A
  2. StartSenser -> wait GONE -> settle MSC 0x0F4F
  3. HOP -> STEP -> JUMP -> KICK on the SAME MSC handle
  4. IMMEDIATELY after KICK r=6 data0=1: probe pFuncs in the window
     BEFORE the USB stack re-enumerates to 0x336

Correct framing:
  - memdump:  size==16, payload {base u32, size u32, pad u64}
  - generic:  size==4,  payload {cat u16, cmd u16}
  - flag lives in header byte[8] (version), NOT byte[11] (response)

StartSenser (PROVEN FORM):
  bmRequestType=0x43, bRequest=1, wValue=0x37FF, wIndex=0xD7AA.
  WRONG form (0x40, 0x43, ...) -> EP0 STALL, service NEVER starts.

Windows: libusb-1.0.dll must be loadable. We point PyUSB at an explicit
path (default: next to python.exe) via usb.backend.libusb1.get_backend.

Usage:
  python poc_window_probe.py --key analysis\\keys\\our_senser_private.pem
  python poc_window_probe.py --key ... --blob blob_4124.bin --blob-va 0x0C00AB80
  python poc_window_probe.py --key ... --one-shot
"""

import argparse, hashlib, os, struct, sys, time
import usb.core
import usb.util
import usb.backend.libusb1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

MSC_PID    = 0x0F4F
SENSER_PID = 0x0336
SETTLE_MAX_S = 30.0

SENSE_HINTS = {
    (0x05, 0x20): "INVALID COMMAND OPERATION CODE -> 0x7A not supported here (normal MSC, not service)",
    (0x05, 0x24): "INVALID FIELD IN CDB -> CDB wrong (byte1 dst etc.)",
    (0x05, 0x26): "INVALID FIELD IN PARAMETER LIST -> blob header wrong (dsize/cmd/dir/addr)",
    (0x02, 0x04): "NOT READY (format in progress) -> door not armed",
    (0x02, 0x3A): "MEDIUM NOT PRESENT -> no media",
    (0x06, 0x29): "POWER-ON/RESET occurred -> retry on fresh door",
    (0x0B, 0x00): "ABORTED COMMAND -> state/transport",
}

# ---------------------------------------------------------------- libusb backend
def _load_backend():
    candidates = []
    env = os.environ.get("LIBUSB1_DLL")
    if env:
        candidates.append(env)
    candidates.append(os.path.join(os.path.dirname(sys.executable), "libusb-1.0.dll"))
    candidates.append(os.path.join(os.getcwd(), "libusb-1.0.dll"))
    for p in candidates:
        if p and os.path.isfile(p):
            be = usb.backend.libusb1.get_backend(find_library=lambda _: p)
            if be is not None:
                print(f"[usb] backend ok: {p}")
                return be
    be = usb.backend.libusb1.get_backend()
    if be is not None:
        print("[usb] backend ok: auto")
    else:
        print("[usb] WARNING: libusb backend is None")
    return be

_BACKEND = _load_backend()

def usb_find(**kw):
    return usb.core.find(backend=_BACKEND, **kw)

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
    salt = struct.unpack('>H', resp[2:4])[0]
    return ((~cmd_raw) & 0xFFFF) - salt, resp[4:516]

# ---------------------------------------------------------------- USB helpers
def find_stable(dev_pids, settle=2.0, max_wait=SETTLE_MAX_S, quiet=False):
    t0 = time.time()
    last_pid, last_change = None, t0
    while time.time() - t0 < max_wait:
        dev = None
        for pid in dev_pids:
            dev = usb_find(idVendor=0x054C, idProduct=pid)
            if dev is not None:
                break
        if dev is None:
            last_pid = None
            time.sleep(0.3)
            continue
        cur = dev.idProduct
        if cur != last_pid:
            last_pid, last_change = cur, time.time()
            if not quiet:
                print(f"[find] PID=0x{cur:04x} @+{time.time()-t0:.1f}s")
        elif time.time() - last_change >= settle:
            if not quiet:
                print(f"[find] settled PID=0x{cur:04x}")
            return dev
        time.sleep(0.3)
    return None

def claim(dev):
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    try:
        usb.util.claim_interface(dev, 0)
    except usb.core.USBError:
        usb.util.dispose_resources(dev)
        usb.util.claim_interface(dev, 0)

def get_eps(dev):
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
    return ep_out, ep_ins

def drain(ep, tmo_ms=10, max_reads=4):
    n = 0
    while n < max_reads:
        try:
            d = bytes(ep.read(512, tmo_ms))
            if not d:
                break
            n += 1
        except usb.core.USBError:
            break

# ---------------------------------------------------------------- timeout / STALL
def _is_timeout(e):
    if isinstance(e, usb.core.USBTimeoutError):
        return True
    if getattr(e, 'backend_error_code', None) == -7:
        return True
    if getattr(e, 'errno', None) in (10060, 110, 60):
        return True
    return False

def _try_clear(dev, addr):
    try:
        dev.clear_halt(addr)
    except Exception as ce:
        print(f"[clear_halt] 0x{addr:02x}: {ce}")

def clear_halts(dev, ep_out, ep_ins):
    for ep in [ep_out] + list(ep_ins):
        if ep is None:
            continue
        try:
            dev.clear_halt(ep.bEndpointAddress)
            print(f"[clear_halt] EP 0x{ep.bEndpointAddress:02x} ok")
        except Exception as e:
            print(f"[clear_halt] EP 0x{ep.bEndpointAddress:02x}: {e}")

def bot_reset(dev):
    try:
        dev.ctrl_transfer(0x21, 0xFF, 0, 0, None, 2000)
        print("[BOT] reset OK")
        return True
    except usb.core.USBError as e:
        print(f"[BOT] reset failed: {e} (errno={e.errno})")
        return False

def bwrite(dev, ep, data, tmo=2000, retries=1):
    for attempt in range(retries + 1):
        try:
            return ep.write(data, tmo)
        except usb.core.USBError as e:
            if _is_timeout(e):
                raise
            if e.errno == 32 and attempt < retries:
                print(f"[stall] OUT 0x{ep.bEndpointAddress:02x} -> clear_halt+retry")
                _try_clear(dev, ep.bEndpointAddress)
                continue
            raise

def bread(dev, ep, size, tmo=2000, retries=1):
    for attempt in range(retries + 1):
        try:
            return bytes(ep.read(size, tmo))
        except usb.core.USBError as e:
            if _is_timeout(e):
                raise
            if e.errno == 32 and attempt < retries:
                print(f"[stall] IN 0x{ep.bEndpointAddress:02x} -> clear_halt+retry")
                _try_clear(dev, ep.bEndpointAddress)
                continue
            raise

# ---------------------------------------------------------------- MSC generic
def msc_cmd(dev, ep_out, ep_in, cdb, dlen, flags, tag, tmo=2000):
    cbw = (struct.pack('<IIIBBB', 0x43425355, tag, dlen, flags, 0, len(cdb))
           + cdb.ljust(16, b'\x00'))
    bwrite(dev, ep_out, cbw, tmo, retries=1)
    data = b''
    if dlen and (flags & 0x80):
        try:
            data = bread(dev, ep_in, dlen, tmo, retries=1)
        except usb.core.USBError as e:
            if not _is_timeout(e):
                raise
    try:
        csw = bread(dev, ep_in, 13, tmo, retries=1)
    except usb.core.USBError as e:
        if _is_timeout(e):
            return None, data
        raise
    if len(csw) != 13:
        return None, data
    sig, ctag, residue, status = struct.unpack('<IIIB', csw)
    if sig != 0x53425355:
        return None, data
    return {'status': status, 'residue': residue}, data

def msc_sense(dev, ep_out, ep_in, tag=200):
    st, sense = msc_cmd(dev, ep_out, ep_in, bytes([0x03,0,0,0,18,0]), 18, 0x80, tag=tag)
    if sense and len(sense) >= 14:
        key, asc, ascq = sense[2] & 0x0F, sense[12], sense[13]
        print(f"[sense] key=0x{key:02x} ASC=0x{asc:02x} ASCQ=0x{ascq:02x} raw={sense.hex()}")
        hint = SENSE_HINTS.get((key, asc))
        if hint:
            print(f"[sense] => {hint}")
        return key, asc, ascq
    print(f"[sense] raw={sense.hex() if sense else '(none)'}")
    return None

def msc_mount(dev, ep_out, ep_in):
    st, inq = msc_cmd(dev, ep_out, ep_in, bytes([0x12,0,0,0,36,0]), 36, 0x80, tag=100)
    print(f"[mount] INQUIRY {st} data={inq[:16].hex() if inq else ''}")
    st = None
    for i in range(5):
        st, _ = msc_cmd(dev, ep_out, ep_in, bytes([0,0,0,0,0,0]), 0, 0x00, tag=101+i)
        if st and st['status'] == 0:
            break
        st2, sense = msc_cmd(dev, ep_out, ep_in, bytes([0x03,0,0,0,18,0]), 18, 0x80, tag=110+i)
        if sense:
            print(f"[mount] TUR#{i} not ready, sense={sense.hex()}")
        time.sleep(0.2)
    print(f"[mount] TUR {st}")
    blklen = 512
    st, cap = msc_cmd(dev, ep_out, ep_in, bytes([0x25,0,0,0,0,0,0,0,0,0]), 8, 0x80, tag=120)
    if cap and len(cap) >= 8:
        last_lba, blklen = struct.unpack('>II', cap)
        print(f"[mount] READ CAPACITY last_lba={last_lba} blklen={blklen}")
    else:
        print(f"[mount] READ CAPACITY {st} (no data)")
    cdb = bytes([0x28,0,0,0,0,0,0,0,1,0])
    st, blk = msc_cmd(dev, ep_out, ep_in, cdb, blklen, 0x80, tag=121)
    print(f"[mount] READ(10) blk0 {st} len={len(blk)}")

# ---------------------------------------------------------------- MSC 0x7A
def msc_write_0x7a(dev, ep_out, ep_in, addr, body, tag=1):
    blob  = struct.pack('<IHH', 16 + len(body), 0x04F0, 0x0001)
    blob += b'\x00' * 8
    blob += struct.pack('<QQ', addr, len(body))
    blob += body
    cdb = bytes([0x7A, 0x01]) + b'\x00' * 6
    cbw = (struct.pack('<IIIBBB', 0x43425355, tag, len(blob), 0x00, 0, 8)
           + cdb + b'\x00' * 8)
    t0 = time.time()
    try:
        bwrite(dev, ep_out, cbw, 2000, retries=1)
    except usb.core.USBError as e:
        return {'phase': 'cbw', 'error': str(e), 'errno': e.errno, 'timeout': _is_timeout(e)}
    print(f"[0x7A] CBW sent @+{time.time()-t0:.3f}s")
    try:
        bwrite(dev, ep_out, blob, 4000, retries=0)
    except usb.core.USBError as e:
        return {'phase': 'data', 'error': str(e), 'errno': e.errno, 'timeout': _is_timeout(e)}
    print(f"[0x7A] data sent ({len(blob)}B) @+{time.time()-t0:.3f}s")
    try:
        csw = bread(dev, ep_in, 13, 5000, retries=1)
    except usb.core.USBError as e:
        if _is_timeout(e):
            print(f"[0x7A] CSW timeout @+{time.time()-t0:.3f}s (body likely landed)")
            return {'tag': tag, 'residue': None, 'status': None, 'csw_timeout': True, 'phase': 'csw'}
        return {'phase': 'csw', 'error': str(e), 'errno': e.errno, 'timeout': False}
    if len(csw) != 13:
        return None
    sig, ctag, residue, status = struct.unpack('<IIIB', csw)
    if sig != 0x53425355:
        return None
    return {'tag': ctag, 'residue': residue, 'status': status, 'phase': 'done'}

# ---------------------------------------------------------------- StartSenser
def start_senser(dev):
    """Vendor StartSenser — PROVEN FORM: bmRequestType=0x43, bRequest=1,
    wValue=0x37FF, wIndex=0xD7AA.
    Returns 'ok' | 'stall' (refused) | 'gone' (re-enumeration mid-xfer)."""
    try:
        dev.ctrl_transfer(0x43, 1, 0x37FF, 0xD7AA, None, 2000)
        print("[StartSenser] ctrl OK")
        return 'ok'
    except usb.core.USBError as e:
        if e.errno == 32:
            print(f"[StartSenser] control STALL (errno 32) -> REQUEST REFUSED "
                  f"(NOT promotion; wedged/wrong state)")
            return 'stall'
        print(f"[StartSenser] {e} (errno={e.errno}) — likely re-enumeration")
        return 'gone'

# ---------------------------------------------------------------- HOP diagnostic
def hop_probe(dev, ep_out, ep_ins):
    print("[hop-probe] single HOP after clear_halt ...")
    try:
        bwrite(dev, ep_out, auth_pkt(1, b'C'), 2000)
        resp = bread(dev, ep_ins[0], 516, 2000)
        ret, data = decode_auth_ret(resp)
        print(f"[hop-probe] HOP ret={ret} data[:20]={data[:20].hex()}")
        if ret == 9:
            print("[hop-probe] verdict: service ALIVE (door not needed for auth)")
        else:
            print(f"[hop-probe] verdict: unexpected ret={ret}")
    except usb.core.USBError as e:
        print(f"[hop-probe] USB error: {e} (errno={e.errno})")
        if e.errno == 32:
            print("[hop-probe] verdict: bulk STALL persists => smode DARK / door wedged")
        else:
            print("[hop-probe] verdict: no response => smode DARK")
    return 0

# ---------------------------------------------------------------- window probe
def probe_window(ep_out, ep_ins, t_ref, tmo_read=25, one_shot=False, log=print):
    candidates = [
        ("product s4 v0",   pkt_productinfo(seq=1, version=0)),
        ("memdump s16 v0",  pkt_memdump(0x0C017EB0, 0x20, seq=1, version=0)),
        ("adjctl  s4 v0",   pkt_adjctl(0x0603, 1, seq=2, version=0)),
        ("product s4 v1",   pkt_productinfo(seq=3, version=1)),
        ("memdump s16 v1",  pkt_memdump(0x0C017EB0, 0x20, seq=3, version=1)),
        ("adjctl  s4 v1",   pkt_adjctl(0x0603, 1, seq=4, version=1)),
    ]
    if one_shot:
        candidates = candidates[:1]

    hits, alive = [], True
    if not one_shot:
        for ep in ep_ins:
            drain(ep, tmo_ms=10, max_reads=4)

    for name, pkt in candidates:
        if not alive:
            break
        try:
            ep_out.write(pkt, 150)
            dt_w = time.time() - t_ref
        except usb.core.USBError as e:
            log(f"[window] {name}: OUT err {e} @+{time.time()-t_ref:.3f}s -> closed")
            alive = False
            break
        got = False
        deadline = time.time() + tmo_read / 1000.0
        for ep in ep_ins:
            remaining_ms = max(1, int((deadline - time.time()) * 1000))
            if remaining_ms <= 1 and got:
                break
            try:
                d = bytes(ep.read(512, remaining_ms))
                if d:
                    dt_r = time.time() - t_ref
                    log(f"[window] *** RESP 0x{ep.bEndpointAddress:02x} <- {name} "
                        f"@+{dt_r:.3f}s len={len(d)}: {d.hex()[:120]}")
                    hits.append({'name': name, 'ep': ep.bEndpointAddress,
                                 'data': d, 'dt': dt_r})
                    got = True
                    break
            except usb.core.USBError as e:
                if _is_timeout(e):
                    pass
                else:
                    log(f"[window] {name} IN 0x{ep.bEndpointAddress:02x}: {e}")
                    alive = False
                    break
        if not got and alive:
            log(f"[window] {name}: NO resp (w @+{dt_w:.3f}s, r @+{time.time()-t_ref:.3f}s)")
    return hits

# ---------------------------------------------------------------- auth chain
def do_auth_chain(dev, ep_out, ep_in, key_path):
    priv = serialization.load_pem_private_key(
        open(key_path, 'rb').read(), password=None)

    bwrite(dev, ep_out, auth_pkt(1, b'C'), 2000)
    resp = bread(dev, ep_in, 516, 2000)
    ret, data = decode_auth_ret(resp)
    print(f"[auth] HOP ret={ret} data[:20]={data[:20].hex()}")
    if ret != 9:
        return False, None, f"HOP ret={ret}"
    key_id    = struct.unpack('<I', data[0x11:0x15])[0]
    cam_nonce = data[0x15:0x35]
    print(f"[auth] keyId={key_id} camNonce={cam_nonce.hex()}")

    host_nonce = hashlib.sha256(
        b'poc' + time.time_ns().to_bytes(8, 'little')).digest()
    step_data = struct.pack('<HI', 0x0006, 512) + host_nonce
    bwrite(dev, ep_out, auth_pkt(0x0A, step_data), 2000)
    resp = bread(dev, ep_in, 516, 2000)
    ret, _ = decode_auth_ret(resp)
    print(f"[auth] STEP ret={ret} (expect 11)")
    if ret != 0x0B:
        return False, None, f"STEP ret={ret}"

    sig = priv.sign(host_nonce + cam_nonce,
                    padding.PKCS1v15(), hashes.SHA256())
    assert len(sig) == 512, f"sig len={len(sig)} != 512"
    bwrite(dev, ep_out, auth_pkt(0x0C, sig), 2000)
    resp = bread(dev, ep_in, 516, 2000)
    ret, _ = decode_auth_ret(resp)
    print(f"[auth] JUMP ret={ret} (expect 4)")
    if ret != 4:
        return False, None, f"JUMP ret={ret}"

    bwrite(dev, ep_out, auth_pkt(7, b'\xff' + b'\x00' * 0x1FF), 2000)
    resp = bread(dev, ep_in, 516, 2000)
    t_kick = time.time()
    ret, data = decode_auth_ret(resp)
    print(f"[auth] KICK ret={ret} data[:8]={data[:8].hex()}")
    if ret != 6 or data[0] != 1:
        return False, t_kick, f"KICK ret={ret} data0={data[0] if data else None}"

    return True, t_kick, {'cam_nonce': cam_nonce, 'host_nonce': host_nonce,
                          'key_id': key_id,
                          'hop_ret': 9, 'step_ret': 0x0B,
                          'jump_ret': 4, 'kick_ret': 6}

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--key', required=True, help='RSA-4096 private key PEM')
    ap.add_argument('--blob', help='optional 4124 B endgame blob to write first')
    ap.add_argument('--blob-va', type=lambda x: int(x, 0), default=0x0C00AB80)
    ap.add_argument('--skip-start', action='store_true')
    ap.add_argument('--skip-wait',  action='store_true')
    ap.add_argument('--bot-reset',  action='store_true')
    ap.add_argument('--msc-init',   action='store_true')
    ap.add_argument('--hop-only',   action='store_true')
    ap.add_argument('--tmo-read', type=int, default=25)
    ap.add_argument('--one-shot', action='store_true')
    args = ap.parse_args()

    print("=" * 70)
    print("Plan A: pFunc probe in KICK->promotion window")
    print("=" * 70)

    if _BACKEND is None:
        print("libusb backend is None — check libusb-1.0.dll")
        return 10

    dev = find_stable((MSC_PID, SENSER_PID), settle=2.0)
    if dev is None:
        print("no camera")
        return 1
    print(f"device PID=0x{dev.idProduct:04x}")
    claim(dev)
    ep_out, ep_ins = get_eps(dev)
    if not ep_ins or ep_out is None:
        print("no bulk endpoints")
        return 5
    print(f"EP_OUT=0x{ep_out.bEndpointAddress:02x} "
          f"EP_INs={[hex(e.bEndpointAddress) for e in ep_ins]}")

    if args.bot_reset:
        bot_reset(dev)
    clear_halts(dev, ep_out, ep_ins)

    if args.hop_only:
        return hop_probe(dev, ep_out, ep_ins)

    if args.blob:
        if args.msc_init:
            print("MSC mount (INQUIRY/TUR/CAPACITY/READ10) ...")
            msc_mount(dev, ep_out, ep_ins[0])
        body = open(args.blob, 'rb').read()
        print(f"blob write: {len(body)}B @0x{args.blob_va:08x}")
        try:
            r = msc_write_0x7a(dev, ep_out, ep_ins[0], args.blob_va, body)
        except Exception as e:
            print(f"blob write exception: {e}")
            return 2
        print(f"CSW: {r}")
        if r is None:
            print("blob write failed (no CSW / bad signature)")
            return 2
        if r.get('csw_timeout'):
            print("CSW timeout — write-only door: body likely LANDED, continuing")
        elif r.get('error'):
            ph = r.get('phase')
            if r.get('timeout') and ph in ('cbw', 'data'):
                print(f"WRITE timeout in '{ph}' — device NAKing OUT: LUN not ready / door not fresh")
            else:
                print(f"WRITE error in '{ph}': {r['error']}")
            return 2
        elif r.get('status') != 0:
            print(f"blob FAILED status={r['status']} residue={r['residue']} => handler rejected")
            msc_sense(dev, ep_out, ep_ins[0])
            return 2
        else:
            print("blob write OK (CSW status=0, fresh door consumed)")

    if not args.skip_start:
        print("StartSenser ...")
        st = start_senser(dev)
        try:
            usb.util.dispose_resources(dev)
        except Exception:
            pass
        if not args.skip_wait:
            print("waiting for GONE ...")
            t0, gone = time.time(), False
            while time.time() - t0 < 20.0:
                if usb_find(idVendor=0x054C, idProduct=MSC_PID) is None:
                    gone = True
                    print(f"GONE @+{time.time()-t0:.1f}s")
                    break
                time.sleep(0.3)
            if not gone:
                if st == 'stall':
                    print("StartSenser REFUSED + no GONE => wedged/wrong state. "
                          "Power-cycle: USB unplug + battery out 30-60s (VBUS keeps domain alive).")
                else:
                    print("no GONE (service may already be up)")
            dev = find_stable((MSC_PID,), settle=2.0)
            if dev is None:
                print("no camera after cycle")
                return 3
            print(f"settled PID=0x{dev.idProduct:04x}")
            claim(dev)
            ep_out, ep_ins = get_eps(dev)
            print(f"EP_OUT=0x{ep_out.bEndpointAddress:02x} "
                  f"EP_INs={[hex(e.bEndpointAddress) for e in ep_ins]}")
            if args.bot_reset:
                bot_reset(dev)
            clear_halts(dev, ep_out, ep_ins)

    print("auth chain ...")
    try:
        ok, t_kick, info = do_auth_chain(dev, ep_out, ep_ins[0], args.key)
    except usb.core.USBError as e:
        print(f"AUTH USB error: {e} (errno={e.errno})")
        if e.errno == 32:
            print("-> bulk STALL after clear_halt => smode DARK / door wedged")
        else:
            print("-> no response / transfer error => smode DARK")
        return 4

    if not ok:
        print(f"AUTH FAILED: {info}")
        return 4
    print(f"AUTH OK t_kick={t_kick:.3f}")

    print("probing window (same handle) ...")
    hits = probe_window(ep_out, ep_ins, t_kick,
                        tmo_read=args.tmo_read, one_shot=args.one_shot)
    if hits:
        print(f"=== {len(hits)} HITS ===")
        for h in hits:
            print(f"  {h['name']} @0x{h['ep']:02x} @+{h['dt']:.3f}s: "
                  f"{h['data'].hex()[:200]}")
    else:
        print("no hits in window")

    report = {'auth': info if ok else None, 'hits': hits}
    print(f"[report] {report}")
    print("done")
    return 0

if __name__ == '__main__':
    sys.exit(main())