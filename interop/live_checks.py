#!/usr/bin/env python3
"""Live interoperability checks for the Blood tsnet node against the Go testnet.

Usage: python3 interop/live_checks.py [check-name-substring ...]
Builds the Go testnet and the Blood live driver, starts the Go control/DERP/STUN
servers plus a Go tsnet peer, and runs each live check. Prints PASS/FAIL per
check and exits non-zero if any check fails.
"""
import base64
import fcntl
import hashlib
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INTEROP = os.path.join(ROOT, "interop")
AUTH_KEY = "tskey-auth-test-key-123"
ENV = os.environ.copy()
ENV["PATH"] = os.path.expanduser("~/.blood/toolchains/v0.0.23") + ":" + ENV.get("PATH", "")
ENV["TS_NO_LOGS_NO_SUPPORT"] = "1"


def log(msg):
    print(msg, flush=True)


def _read_line(proc, buf, timeout):
    """Reads one line from proc.stdout without mixing select() with TextIOWrapper buffering."""
    deadline = time.time() + timeout
    while True:
        data = buf[0]
        nl = data.find(b"\n")
        if nl >= 0:
            line = data[:nl]
            buf[0] = data[nl + 1:]
            return line.decode("utf-8", "replace")
        left = deadline - time.time()
        if left <= 0:
            return None
        r, _, _ = select.select([proc.stdout], [], [], min(1.0, left))
        if not r:
            if proc.poll() is not None:
                try:
                    chunk = os.read(proc.stdout.fileno(), 65536)
                except Exception:
                    chunk = b""
                if chunk:
                    buf[0] += chunk
                    continue
                return None
            continue
        try:
            chunk = os.read(proc.stdout.fileno(), 65536)
        except Exception:
            chunk = b""
        if not chunk:
            if buf[0]:
                line = buf[0]
                buf[0] = b""
                return line.decode("utf-8", "replace")
            return None
        buf[0] += chunk


class Testnet:
    def __init__(self, extra=(), auth_key=AUTH_KEY):
        self.bin = None
        self.proc = None
        self.ready = None
        self.extra = list(extra)
        self.auth_key = auth_key
        self._buf = [b""]

    def start(self, tmpdir):
        self.bin = os.path.join(tmpdir, "testnet")
        subprocess.run(
            ["go", "build", "-o", self.bin, "./cmd/testnet"],
            cwd=INTEROP, env=ENV, check=True,
        )
        args = [self.bin]
        if self.auth_key:
            args.append("--require-auth-key=" + self.auth_key)
        args += self.extra
        self.proc = subprocess.Popen(
            args,
            cwd=INTEROP, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1, env=ENV,
        )
        deadline = time.time() + 120
        while time.time() < deadline:
            raw = _read_line(self.proc, self._buf, max(0.1, deadline - time.time()))
            if raw is None:
                break
            line = raw.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if obj.get("event") == "ready":
                self.ready = obj
                return
        err = self.proc.stderr.read() if self.proc else ""
        raise RuntimeError("testnet not ready: " + err[-2000:])

    def cmd(self, line, timeout=30):
        if self.proc.poll() is not None:
            raise RuntimeError("testnet exited")
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = _read_line(self.proc, self._buf, max(0.1, deadline - time.time()))
            if raw is None:
                break
            out = raw.strip()
            if not out.startswith("{"):
                continue
            try:
                return json.loads(out)
            except Exception:
                continue
        raise TimeoutError("testnet command timed out: " + line)

    def close(self):
        if not self.proc:
            return
        try:
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def _blood_build_lock():
    """Serialize Blood builds across check scripts sharing this checkout."""
    tag = hashlib.sha256(ROOT.encode()).hexdigest()[:16]
    path = os.path.join(tempfile.gettempdir(), "tailvein-blood-build-%s.lock" % tag)
    fh = open(path, "w")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


def build_live(tmpdir, release=True):
    out = os.path.join(tmpdir, "live")
    args = ["blood", "build", "interop/live", "-o", out]
    if release:
        args.append("--release")
    lock = _blood_build_lock()
    try:
        subprocess.run(args, cwd=ROOT, env=ENV, check=True)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return out


class Blood:
    """One Blood node process (live driver)."""

    def __init__(self, live_bin, ready, state_dir, mode="serve", extra=(), ephemeral=False, auth_key=AUTH_KEY, wait_ready=True, env_extra=None):
        ca = ready.get("ca_pem_path") or ""
        args = [
            live_bin, ready["control_url"], ca, state_dir, auth_key, mode,
            "1" if ephemeral else "0",
        ] + list(extra)
        proc_env = ENV.copy()
        if env_extra:
            proc_env.update(env_extra)
        self.proc = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1, env=proc_env,
        )
        self.ready_line = None
        self.ip4 = ""
        self.ip6 = ""
        self._buf = [b""]
        if not wait_ready:
            return
        deadline = time.time() + 45
        while time.time() < deadline:
            raw = _read_line(self.proc, self._buf, max(0.1, deadline - time.time()))
            if raw is None:
                break
            line = raw.strip()
            if line.startswith("READY "):
                self.ready_line = line
                for tok in line.split():
                    if tok.startswith("ip4="):
                        self.ip4 = tok[4:]
                    if tok.startswith("ip6="):
                        self.ip6 = tok[4:]
                return
            self.stderr_tail = line
        returncode = self.proc.poll()
        err = ""
        try:
            if self.proc.stderr:
                err = self.proc.stderr.read()
        except Exception:
            pass
        try:
            out_tail = ""
            if self.proc.stdout:
                out_tail = self.proc.stdout.read()
        except Exception:
            out_tail = ""
        raise RuntimeError(
            "blood node not ready: exit=%r stdout=%r extra_stdout=%r stderr=%s" % (
                returncode, self.ready_line, out_tail[-1000:], err[-4000:]))

    def line(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = _read_line(self.proc, self._buf, max(0.1, deadline - time.time()))
            if raw is None:
                return None
            out = raw.strip()
            if out:
                return out
        return None

    def stop(self, timeout=15):
        # communicate() closes stdin (EOF for the live driver) without touching a
        # pre-closed file object, which Python 3.12 rejects.
        try:
            out, err = self.proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            out, err = self.proc.communicate()
        return self.proc.returncode, out, err


def one_shot(live_bin, ready, state_dir, mode, extra=(), ephemeral=False, timeout=45, env_extra=None):
    b = Blood(live_bin, ready, state_dir, mode=mode, extra=extra, ephemeral=ephemeral, env_extra=env_extra)
    lines = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = b.line(timeout=1)
        if line is None:
            if b.proc.poll() is not None:
                break
            continue
        lines.append(line)
        if b.proc.poll() is not None:
            break
    if b.proc.poll() is None:
        try:
            b.proc.wait(timeout=5)
        except Exception:
            pass
    err = b.proc.stderr.read() if b.proc.stderr else ""
    return b.proc.returncode, lines, err, b


def hexs(s):
    return s.encode().hex()


def wait_go_peer_known(t, ip, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = t.cmd("status")
        for p in r.get("peers", []):
            if ip in (p.get("tailscale_ips") or []):
                return True
        time.sleep(0.25)
    return False


def check_item1(t, live_bin, ready, tmp):
    """Go peer dials Blood Server.listen: echo, 50 concurrent, half-close, refused."""
    results = []
    state = os.path.join(tmp, "state-item1")
    os.makedirs(state, exist_ok=True)
    b = Blood(live_bin, ready, state, mode="serve")
    try:
        serve_line = b.line(timeout=10)
        assert serve_line == "SERVE ok", "serve not ready: %r" % (serve_line,)
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        # single dial echo (Go peer -> Blood listener), with half-close on Go side.
        payload = "hello-blood"
        r = t.cmd("dial %s 7 %s" % (ip, payload))
        ok = bool(r.get("ok")) and r.get("reply") == payload and r.get("reply_len") == len(payload)
        results.append(("item1 single echo half-close", ok, json.dumps(r)))

        # 50 concurrent dials.
        n = 50
        payload = "concurrent-payload-0123456789"
        started = time.time()
        r = t.cmd("dial-many %s 7 %d %s" % (ip, n, payload), timeout=60)
        elapsed = time.time() - started
        ok = bool(r.get("ok")) and r.get("count") == n and r.get("ok_count") == n
        results.append(("item1 50 concurrent echoes", ok, "elapsed=%.2fs %s" % (elapsed, json.dumps(r)[:300])))

        # Go -> Blood refused port (fast).
        started = time.time()
        r = t.cmd("dial %s 12345 x" % ip, timeout=20)
        elapsed = time.time() - started
        err = (r.get("error") or "").lower()
        ok = (not r.get("ok")) and ("refused" in err or "reset" in err) and elapsed < 5.0
        results.append(("item1 Go->Blood refused port is fast", ok,
                        "elapsed=%.2fs %s" % (elapsed, json.dumps(r)[:300])))

        # Blood -> Go refused port (fast).
        started = time.time()
        code, lines, errout, ob = one_shot(
            live_bin, ready, os.path.join(tmp, "state-item1b"),
            "dial", ["100.64.0.1:1", "x"], timeout=20)
        elapsed = time.time() - started
        joined = " ".join(lines)
        ok = code != 0 and "ConnectionRefused" in joined and elapsed < 5.0
        results.append(("item1 Blood->Go refused port is fast", ok,
                        "elapsed=%.2fs code=%d out=%s" % (elapsed, code, joined[:200])))
    finally:
        b.stop()
    return results


def find_line(lines, prefix):
    for l in lines:
        if l.startswith(prefix):
            return l
    return ""


def kv(line):
    out = {}
    for tok in line.split(" "):
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def check_item2(t, live_bin, ready, tmp):
    """UDP both ways and ping both ways."""
    results = []
    state = os.path.join(tmp, "state-item2")
    os.makedirs(state, exist_ok=True)
    b = Blood(live_bin, ready, state, mode="serve")
    try:
        assert b.line(timeout=10) == "SERVE ok"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        # Go -> Blood UDP echo.
        payload = "udp-go-to-blood"
        r = t.cmd("udp %s 7 %s" % (ip, payload))
        ok = bool(r.get("ok")) and r.get("reply") == payload
        results.append(("item2 UDP Go->Blood echo", ok, json.dumps(r)[:300]))

        # Blood -> Go UDP echo.
        payload = "udp-blood-to-go"
        code, lines, err, _ = one_shot(
            live_bin, ready, os.path.join(tmp, "state-item2b"), "udp",
            ["100.64.0.1:7", payload], timeout=30)
        line = find_line(lines, "UDP ok")
        fields = kv(line)
        ok = code == 0 and fields.get("reply_hex") == hexs(payload)
        results.append(("item2 UDP Blood->Go echo", ok, "code=%d %r err=%s" % (code, line, err[-200:])))

        # Go -> Blood ping: disco and TSMP.
        r = t.cmd("ping %s" % ip, timeout=40)
        disco = r.get("disco") or {}
        tsmp = r.get("tsmp") or {}
        ok = bool(r.get("ok")) and bool(disco.get("ok")) and bool(tsmp.get("ok"))
        results.append(("item2 ping Go->Blood (disco+TSMP)", ok,
                        "disco=%s tsmp=%s" % (json.dumps(disco)[:200], json.dumps(tsmp)[:200])))

        # Blood -> Go ping (TSMP ping, Go peer answers pong).
        code, lines, err, _ = one_shot(
            live_bin, ready, os.path.join(tmp, "state-item2c"), "ping",
            ["100.64.0.1"], timeout=30)
        line = find_line(lines, "PING ok")
        ok = code == 0 and line != ""
        results.append(("item2 ping Blood->Go (TSMP)", ok,
                        "code=%d %r err=%s" % (code, line, err[-200:])))
    finally:
        b.stop()
    return results


def peer_status(t, ip):
    r = t.cmd("status")
    for p in r.get("peers", []):
        if ip in (p.get("tailscale_ips") or []):
            return p
    return {}


def wait_path(t, ip, want_direct, timeout=25.0, traffic=None):
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        last = peer_status(t, ip)
        cur = last.get("cur_addr") or ""
        if want_direct and cur:
            return True, last
        if (not want_direct) and cur == "":
            return True, last
        if traffic:
            traffic()
        time.sleep(0.4)
    return False, last


def check_item3(t, live_bin, ready, tmp):
    """block-udp on forces DERP; off returns to a direct path (proved from status)."""
    results = []
    state = os.path.join(tmp, "state-item3")
    os.makedirs(state, exist_ok=True)
    b = Blood(live_bin, ready, state, mode="serve")
    try:
        assert b.line(timeout=10) == "SERVE ok"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        echo = lambda: t.cmd("dial %s 7 path-probe" % ip)
        r = echo()
        ok = bool(r.get("ok")) and r.get("reply") == "path-probe"
        results.append(("item3 initial TCP echo", ok, json.dumps(r)[:200]))
        ok, p = wait_path(t, ip, True, timeout=15, traffic=echo)
        results.append(("item3 direct path before block-udp (cur_addr non-empty)", ok,
                        "cur_addr=%r relay=%r" % (p.get("cur_addr"), p.get("relay"))))

        # Force UDP off on the Go peer.
        t.cmd("block-udp on")
        ok, p = wait_path(t, ip, False, timeout=20, traffic=echo)
        results.append(("item3 block-udp on: status cur_addr empty (DERP)",
                        ok and p.get("relay") == "test",
                        "cur_addr=%r relay=%r" % (p.get("cur_addr"), p.get("relay"))))

        # Traffic still works over DERP: TCP, UDP and TSMP ping.
        r = echo()
        ok_tcp = bool(r.get("ok")) and r.get("reply") == "path-probe"
        results.append(("item3 TCP echo over DERP", ok_tcp, json.dumps(r)[:200]))
        r = t.cmd("udp %s 7 over-derp-udp" % ip)
        ok_udp = bool(r.get("ok")) and r.get("reply") == "over-derp-udp"
        results.append(("item3 UDP echo over DERP", ok_udp, json.dumps(r)[:200]))
        r = t.cmd("ping %s" % ip, timeout=40)
        d = r.get("disco") or {}
        ts = r.get("tsmp") or {}
        ok_ping = bool(r.get("ok")) and bool(d.get("ok")) and bool(ts.get("ok"))
        results.append(("item3 ping over DERP (disco+TSMP)", ok_ping,
                        "disco=%s tsmp=%s" % (json.dumps(d)[:160], json.dumps(ts)[:160])))
        p = peer_status(t, ip)
        results.append(("item3 status stays DERP during traffic",
                        (p.get("cur_addr") or "") == "" and p.get("relay") == "test",
                        "cur_addr=%r relay=%r" % (p.get("cur_addr"), p.get("relay"))))

        # Allow UDP again; path must return to direct.
        t.cmd("block-udp off")
        time.sleep(1.0)
        def direct_traffic():
            try:
                echo()
            except Exception:
                pass
        ok, p = wait_path(t, ip, True, timeout=40, traffic=direct_traffic)
        results.append(("item3 block-udp off returns to direct (cur_addr non-empty)", ok,
                        "cur_addr=%r relay=%r" % (p.get("cur_addr"), p.get("relay"))))
        r = echo()
        results.append(("item3 TCP echo after returning direct",
                        bool(r.get("ok")) and r.get("reply") == "path-probe",
                        json.dumps(r)[:200]))
    finally:
        b.stop()
    return results


def nodes_with_ip(t, ip):
    r = t.cmd("nodes")
    out = []
    for n in r.get("nodes", []):
        for addr in n.get("addresses") or []:
            if addr == ip or addr == ip + "/32" or addr == ip + "/128":
                out.append(n)
                break
    return out


def nodes_by_ip(t, ip):
    ns = nodes_with_ip(t, ip)
    return ns[0] if ns else {}


def wait_node_key_ip(t, ip, old_key, timeout=45.0, traffic=None):
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        for n in nodes_with_ip(t, ip):
            last = n
            if n.get("node_key") and n.get("node_key") != old_key:
                return True, n
        if traffic:
            try:
                traffic()
            except Exception:
                pass
        time.sleep(0.5)
    return False, last


def read_prefs_node_key(state_dir):
    """Reads Config.PrivateNodeKey from the Go FileStore JSON profile prefs."""
    for fn in sorted(os.listdir(state_dir)):
        if fn != "tailscaled.state":
            continue
        try:
            raw = json.load(open(os.path.join(state_dir, fn)))
            for v in raw.values():
                dec = base64.b64decode(v)
                try:
                    obj = json.loads(dec.decode("utf-8"))
                except Exception:
                    continue
                cfg = obj.get("Config")
                if isinstance(cfg, dict) and "PrivateNodeKey" in cfg:
                    return cfg["PrivateNodeKey"]
        except Exception:
            return ""
    return ""


def retry_dial_echo(t, ip, payload, attempts=3):
    last = {}
    for _ in range(attempts):
        last = t.cmd("dial %s 7 %s" % (ip, payload), timeout=30)
        if last.get("ok") and last.get("reply") == payload:
            return True, last
        time.sleep(0.5)
    return False, last


def retry_ping(t, ip, attempts=3):
    last = {}
    for _ in range(attempts):
        last = t.cmd("ping %s" % ip, timeout=40)
        d = last.get("disco") or {}
        ts = last.get("tsmp") or {}
        if last.get("ok") and d.get("ok") and ts.get("ok"):
            return True, last
        time.sleep(0.5)
    return False, last


def check_item4(t, live_bin, ready, tmp):
    """NodeKeyChanged: persist key first; wg/magicsock/DERP move to it; traffic works; restart uses it."""
    results = []
    state = os.path.join(tmp, "state-item4")
    os.makedirs(state, exist_ok=True)
    b = Blood(live_bin, ready, state, mode="serve")
    try:
        assert b.line(timeout=10) == "SERVE ok"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        r = t.cmd("dial %s 7 before-rotate" % ip)
        results.append(("item4 traffic before rotation",
                        bool(r.get("ok")) and r.get("reply") == "before-rotate", json.dumps(r)[:200]))
        blood0 = nodes_by_ip(t, ip)
        key0 = blood0.get("node_key", "")
        count0 = len(nodes_by_ip(t, "0.0.0.0")) or len(t.cmd("nodes").get("nodes", []))
        pre_key0 = read_prefs_node_key(state)
        results.append(("item4 node registered at control with persisted prefs",
                        key0 != "" and pre_key0.startswith("privkey:") and count0 >= 2,
                        "key0=%s prefs=%s nodes=%d" % (key0[:24], pre_key0[:16], count0)))

        # Expire all node keys (Go peer also rotates); turn the flag off so the
        # re-registration with the new key is accepted.
        t.cmd("expire on")
        time.sleep(0.6)
        t.cmd("expire off")
        probe = lambda: t.cmd("dial %s 7 probe" % ip, timeout=10)
        ok, blood1 = wait_node_key_ip(t, ip, key0, timeout=45, traffic=probe)
        key1 = blood1.get("node_key", "")
        count1 = len(t.cmd("nodes").get("nodes", []))
        results.append(("item4 node key rotated at control", ok and key1 != key0,
                        "key0=%s key1=%s" % (key0[:24], key1[:24])))

        # Traffic works after the rotation (TCP and TSMP ping). Control map updates to both
        # nodes are asynchronous, so allow a couple of retries for convergence.
        ok_d, r = retry_dial_echo(t, ip, "after-rotate")
        results.append(("item4 TCP echo after rotation", ok_d, json.dumps(r)[:200]))
        ok_p, rp = retry_ping(t, ip)
        d = rp.get("disco") or {}
        ts = rp.get("tsmp") or {}
        results.append(("item4 ping after rotation (disco+TSMP)", ok_p,
                        "disco=%s tsmp=%s" % (json.dumps(d)[:120], json.dumps(ts)[:120])))
    finally:
        b.stop()

    pre_key1 = read_prefs_node_key(state)
    results.append(("item4 persisted private key changed before switch",
                    pre_key1.startswith("privkey:") and pre_key1 != pre_key0,
                    "pre0=%s pre1=%s" % (pre_key0[:16], pre_key1[:16])))

    # Restart with the same state dir: same (rotated) node key, no new node.
    b2 = Blood(live_bin, ready, state, mode="serve", extra=[ip])
    try:
        assert b2.line(timeout=10) == "SERVE ok"
        ip2 = b2.ip4
        r = t.cmd("dial %s 7 after-restart" % ip2)
        results.append(("item4 TCP echo after restart with rotated key",
                        bool(r.get("ok")) and r.get("reply") == "after-restart" and ip2 == ip,
                        "ip=%s/%s %s" % (ip, ip2, json.dumps(r)[:200])))
        has_key1 = any(n.get("node_key") == key1 for n in nodes_with_ip(t, ip))
        count2 = len(t.cmd("nodes").get("nodes", []))
        results.append(("item4 restart reuses rotated key and no new node",
                        has_key1 and count2 == count1,
                        "key1=%s key2=%s nodes=%d/%d" % (key1[:24], key1[:24], count2, count1)))
        pre_key2 = read_prefs_node_key(state)
        results.append(("item4 restart keeps persisted rotated key",
                        pre_key2 == pre_key1 and pre_key2.startswith("privkey:"),
                        "pre1=%s pre2=%s" % (pre_key1[:16], pre_key2[:16])))
    finally:
        b2.stop()
    return results


def check_item5(t, live_bin, ready, tmp):
    """Restart with same state dir keeps node key/IP and adds no node; ephemeral node is removed."""
    results = []
    state = os.path.join(tmp, "state-item5")
    os.makedirs(state, exist_ok=True)
    ip = ""
    key0 = ""
    machine0 = ""
    count0 = 0
    b = Blood(live_bin, ready, state, mode="serve")
    try:
        assert b.line(timeout=10) == "SERVE ok"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        r = t.cmd("dial %s 7 before-restart" % ip)
        results.append(("item5 traffic before restart",
                        bool(r.get("ok")) and r.get("reply") == "before-restart", json.dumps(r)[:200]))
        n0 = nodes_by_ip(t, ip)
        key0 = n0.get("node_key", "")
        machine0 = n0.get("machine_key", "")
        count0 = len(t.cmd("nodes").get("nodes", []))
        results.append(("item5 node registered", key0 != "" and machine0 != "" and count0 >= 2,
                        "key=%s machine=%s nodes=%d" % (key0[:24], machine0[:24], count0)))
    finally:
        b.stop()

    b2 = Blood(live_bin, ready, state, mode="serve", extra=[ip])
    try:
        assert b2.line(timeout=10) == "SERVE ok"
        ip2 = b2.ip4
        assert wait_go_peer_known(t, ip2), "go-peer did not learn restarted blood-node"
        r = t.cmd("dial %s 7 after-restart" % ip2)
        results.append(("item5 traffic after restart",
                        bool(r.get("ok")) and r.get("reply") == "after-restart" and ip2 == ip,
                        "ip=%s/%s %s" % (ip, ip2, json.dumps(r)[:200])))
        n2 = nodes_by_ip(t, ip)
        key2 = n2.get("node_key", "")
        machine2 = n2.get("machine_key", "")
        count2 = len(t.cmd("nodes").get("nodes", []))
        results.append(("item5 restart keeps node key, IP, machine and adds no node",
                        key2 == key0 and machine2 == machine0 and count2 == count0,
                        "key=%s/%s machine=%s/%s nodes=%d/%d" % (
                            key0[:24], key2[:24], machine0[:24], machine2[:24], count0, count2)))
    finally:
        b2.stop()

    # Ephemeral node: must be gone from control after close (logout).
    eph_state = os.path.join(tmp, "state-item5-eph")
    os.makedirs(eph_state, exist_ok=True)
    eb = Blood(live_bin, ready, eph_state, mode="serve", ephemeral=True)
    eph_ip = ""
    try:
        assert eb.line(timeout=10) == "SERVE ok"
        eph_ip = eb.ip4
        assert wait_go_peer_known(t, eph_ip), "go-peer did not learn ephemeral blood-node"
        n = nodes_by_ip(t, eph_ip)
        r = t.cmd("dial %s 7 ephemeral-echo" % eph_ip)
        results.append(("item5 ephemeral node registered and reachable",
                        n.get("node_key", "") != "" and bool(r.get("ok")) and r.get("reply") == "ephemeral-echo",
                        "key=%s %s" % (n.get("node_key", "")[:24], json.dumps(r)[:160])))
    finally:
        code, out, err = eb.stop()
    results.append(("item5 ephemeral node stopped cleanly", code == 0, "code=%d out=%r" % (code, out[-120:])))
    gone = False
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if not nodes_by_ip(t, eph_ip):
            gone = True
            break
        time.sleep(0.25)
    remaining = [n.get("hostname") for n in t.cmd("nodes").get("nodes", [])]
    results.append(("item5 ephemeral node gone from control after close", gone,
                    "ip=%s remaining=%s" % (eph_ip, remaining)))
    return results


def check_item6(t, live_bin, ready, tmp):
    """Server.dial and whois by MagicDNS short name and FQDN from the netmap."""
    results = []
    short = "go-peer"
    fqdn = "go-peer.tail-scale.ts.net"
    for label, name in (("short name", short), ("FQDN", fqdn), ("FQDN trailing dot", fqdn + ".")):
        addr = name + ":7"
        code, lines, err, _ = one_shot(
            live_bin, ready, os.path.join(tmp, "state-item6-dial-" + str(abs(hash(name)))),
            "dial", [addr, "dns-dial"],
            timeout=40)
        line = find_line(lines, "DIAL ok")
        fields = kv(line)
        ok = code == 0 and fields.get("reply_hex") == hexs("dns-dial")
        results.append(("item6 dial go-peer by MagicDNS %s" % label, ok,
                        "code=%d line=%r err=%s" % (code, line, err[-200:])))
    for label, name in (("short name", short), ("FQDN", fqdn)):
        code, lines, err, _ = one_shot(
            live_bin, ready, os.path.join(tmp, "state-item6-whois-" + str(abs(hash(name)))),
            "whois-name", [name],
            timeout=40)
        line = find_line(lines, "WHOIS ok")
        ok = code == 0 and "name=" in line and "100.64.0.1" in line and "user=user-1@fake-control.example.net" in line
        results.append(("item6 whois by MagicDNS %s" % label, ok,
                        "code=%d line=%r err=%s" % (code, line, err[-200:])))
    return results


def run_throughput(live_bin, ready, state_dir, mode, addr, nbytes, timeout=180):
    """Runs one throughput transfer; after it exits, samples the Go-peer path for the Blood node."""
    b = Blood(live_bin, ready, state_dir, mode=mode, extra=[str(nbytes), addr])
    ip = b.ip4
    try:
        rc = b.proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        b.proc.kill()
        rc = b.proc.wait()
    out = ""
    err = ""
    try:
        out = b.proc.stdout.read()
    except Exception:
        pass
    try:
        err = b.proc.stderr.read() if b.proc.stderr else ""
    except Exception:
        pass
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    tp = None
    for l in lines:
        if l.startswith("TP "):
            tp = kv(l)
    observed = []
    time.sleep(0.15)
    try:
        p = peer_status(t_global[0], ip)
        if p:
            observed.append(p)
    except Exception:
        pass
    return {
        "rc": rc,
        "lines": lines,
        "stderr": err,
        "tp": tp or {},
        "observed": observed,
        "ip": ip,
    }


t_global = [None]


def check_item7(t, live_bin, ready, tmp):
    """100 MB each direction with SHA-256 checksum, release build, direct and DERP."""
    t_global[0] = t
    results = []
    nbytes = 100 * 1024 * 1024
    min_rate = 20.0
    phases = [
        ("direct", False, lambda: t.cmd("block-udp off")),
        ("DERP", True, lambda: t.cmd("block-udp on")),
    ]
    directions = [
        ("down", "throughput-down", "100.64.0.1:9", "go-peer->blood"),
        ("up", "throughput-up", "100.64.0.1:10", "blood->go-peer"),
    ]
    for phase_name, want_derp, set_block in phases:
        set_block()
        time.sleep(1.2)
        for dir_name, mode, addr, flow in directions:
            state = os.path.join(tmp, "state-item7-%s-%s" % (phase_name, dir_name))
            os.makedirs(state, exist_ok=True)
            r = run_throughput(live_bin, ready, state, mode, addr, nbytes, timeout=240)
            tp = r["tp"]
            ok_bytes = tp.get("sha_ok") == "true" and tp.get("total") == str(nbytes) and r["rc"] == 0
            try:
                ms = int(tp.get("ms", "0"))
                mbps = (nbytes / (ms / 1000.0) / 1e6) if ms > 0 else 0.0
            except Exception:
                ms = 0
                mbps = 0.0
            observed = r["observed"]
            if want_derp:
                saw_derp = any((p.get("cur_addr") or "") == "" and p.get("relay") == "test" for p in observed)
                saw_direct = any((p.get("cur_addr") or "") != "" for p in observed)
                path_ok = saw_derp and not saw_direct
                path_detail = "observed=%d derp=%s direct=%s" % (len(observed), saw_derp, saw_direct)
            else:
                saw_direct = any((p.get("cur_addr") or "") != "" for p in observed)
                path_ok = saw_direct
                path_detail = "observed=%d direct=%s" % (len(observed), saw_direct)
            rate_ok = mbps >= min_rate
            ok = ok_bytes and path_ok and rate_ok
            results.append((
                "item7 100MB %s %s sha256 + path + rate>=%.0fMB/s" % (phase_name, dir_name, min_rate),
                ok,
                "%s mb/s=%.1f ms=%d sha_ok=%s rate_ok=%s path[%s] %s%s" % (
                    flow, mbps, ms, tp.get("sha_ok"), rate_ok, path_detail,
                    json.dumps(tp)[:160],
                    (" err=" + r["stderr"][-200:]) if r["stderr"] else ""),
            ))
    return results


def check_item8(t, live_bin, ready, tmp):
    """Interactive login with testcontrol RequireAuth and no auth key: AuthURL in Status and on
    stderr (repeated), CompleteAuth makes the node Running, restart has no prompt, wrong auth key
    fails fast with a typed error."""
    results = []
    tn = Testnet(auth_key="")
    try:
        tn.start(tmp)
        tn_ready = tn.ready
        ra = tn.cmd("require-auth on")
        results.append(("item8 testnet requires interactive auth",
                        bool(ra.get("ok")) and bool(ra.get("require_auth")), json.dumps(ra)[:200]))

        state = os.path.join(tmp, "state-item8")
        os.makedirs(state, exist_ok=True)
        b = Blood(live_bin, tn_ready, state, mode="login", auth_key="", wait_ready=False)
        url = ""
        auth_line = ""
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                line = b.line(timeout=2)
                if line is None:
                    if b.proc.poll() is not None:
                        break
                    continue
                if line.startswith("AUTH "):
                    auth_line = line
                    for tok in line.split():
                        if tok.startswith("url="):
                            url = tok[4:]
                    break
                if line.startswith("READY "):
                    break
            results.append(("item8 login URL appears in Status",
                            url.startswith("http") and "/auth/" in url, auth_line[:240]))
            # Let the 5 s prompt timer repeat while still waiting for the login.
            time.sleep(5.6)
            ca = tn.cmd("complete-auth " + url, timeout=15) if url else {"ok": False}
            results.append(("item8 testnet completes auth", bool(ca.get("ok")), json.dumps(ca)[:200]))
            login_line = ""
            ready_line = ""
            ip = ""
            deadline = time.time() + 30
            while time.time() < deadline:
                line = b.line(timeout=2)
                if line is None:
                    if b.proc.poll() is not None:
                        break
                    continue
                if line.startswith("LOGIN "):
                    login_line = line
                if line.startswith("READY "):
                    ready_line = line
                    for tok in line.split():
                        if tok.startswith("ip4="):
                            ip = tok[4:]
                    break
            results.append(("item8 node becomes Running after auth",
                            ready_line != "" and "state=Running" in ready_line
                            and login_line != "" and "auth_url_empty=true" in login_line,
                            (ready_line + " " + login_line)[:260]))
            servo = b.line(timeout=10)
            while servo is not None and servo != "SERVE ok" and time.time() < deadline:
                servo = b.line(timeout=1)
            echo_ok = False
            echo_detail = ""
            if ip:
                for _ in range(20):
                    r = tn.cmd("dial %s 7 item8-echo" % ip, timeout=15)
                    echo_detail = json.dumps(r)[:200]
                    if r.get("ok") and r.get("reply") == "item8-echo":
                        echo_ok = True
                        break
                    time.sleep(0.3)
            results.append(("item8 TCP echo after login", echo_ok, echo_detail))
        finally:
            rc, out, err = b.stop()
        prompt = "To start this tsnet server, restart with TS_AUTHKEY set, or go to: " + url
        n_prompt = err.count("To start this tsnet server")
        results.append(("item8 login URL printed on stderr and repeated",
                        url != "" and prompt in err and n_prompt >= 2,
                        "count=%d stderr=%r" % (n_prompt, err[-1200:])))

        # Restart with the same state: no prompt and traffic works right away.
        b2 = Blood(live_bin, tn_ready, state, mode="serve", auth_key="")
        try:
            sv = b2.line(timeout=10)
            while sv is not None and sv != "SERVE ok" and time.time() < deadline:
                sv = b2.line(timeout=1)
            ip2 = b2.ip4
            ok_dial = False
            r2 = {}
            if ip2 and sv == "SERVE ok":
                wait_go_peer_known(tn, ip2, timeout=20.0)
                ok_dial, r2 = retry_dial_echo(tn, ip2, "item8-restart")
            results.append(("item8 restart with same state works without prompt",
                            sv == "SERVE ok" and ok_dial,
                            json.dumps(r2)[:200]))
        finally:
            rc2, out2, err2 = b2.stop()
        results.append(("item8 restart stderr has no login prompt",
                        "To start this tsnet server" not in err2, repr(err2[-400:])))

        # Expiry with no auth key: the same prompt must appear again.
        b3 = Blood(live_bin, tn_ready, state, mode="serve", auth_key="")
        try:
            sv3 = b3.line(timeout=10)
            while sv3 is not None and sv3 != "SERVE ok" and time.time() < deadline:
                sv3 = b3.line(timeout=1)
            tcmd = tn.cmd("expire on")
            results.append(("item8 expire on", bool(tcmd.get("ok")), json.dumps(tcmd)[:120]))
            time.sleep(0.6)
            tn.cmd("expire off")
            time.sleep(4.0)
        finally:
            rc3, out3, err3 = b3.stop()
        results.append(("item8 key expiry with no auth key prompts again",
                        "To start this tsnet server, restart with TS_AUTHKEY set, or go to: " in err3,
                        repr(err3[-900:])))
    finally:
        tn.close()

    # Wrong auth key against the main testnet (RequireAuthKey=AUTH_KEY): fast typed LoginFailed.
    state_bad = os.path.join(tmp, "state-item8-bad")
    os.makedirs(state_bad, exist_ok=True)
    t0 = time.time()
    bad = Blood(live_bin, ready, state_bad, mode="status", auth_key="tskey-auth-wrong-key", wait_ready=False)
    try:
        try:
            bad.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            bad.proc.kill()
            bad.proc.wait()
        elapsed = time.time() - t0
        bad_err = bad.proc.stderr.read() if bad.proc.stderr else ""
        bad_out = bad.proc.stdout.read() if bad.proc.stdout else ""
        results.append(("item8 wrong auth key fails fast with typed LoginFailed",
                        bad.proc.returncode != 0 and elapsed < 5.0
                        and "UP err=Error.LoginFailed" in bad_err and "invalid authkey" in bad_err,
                        "code=%r elapsed=%.2fs err=%r out=%r" % (
                            bad.proc.returncode, elapsed, bad_err[-300:], bad_out[-120:])))
    finally:
        try:
            bad.proc.stdin.close()
        except Exception:
            pass
        try:
            bad.proc.kill()
        except Exception:
            pass
    return results


def check_item9(t, live_bin, ready, tmp):
    """ListenTLS: ACME DNS-01 issuance against the local test CA, TLS 1.3 echo, persistence, renewal."""
    results = []
    state = os.path.join(tmp, "state-item9")
    os.makedirs(state, exist_ok=True)
    domain = "blood-node.tail-scale.ts.net"
    env_extra = {
        "TS_DEBUG_ACME_DIRECTORY_URL": ready.get("acme_directory_url") or "",
        "TS_DEBUG_ACME_DNS_SETTLE": "0",
        # The fake CA issues 24h leaves (NotAfter = now+24h); renew 3s after issue.
        "TS_DEBUG_ACME_RENEW_BEFORE_MS": "86397000",
    }
    if not env_extra["TS_DEBUG_ACME_DIRECTORY_URL"]:
        results.append(("item9 testnet reports ACME directory URL", False, repr(ready)))
        return results
    b = Blood(live_bin, ready, state, mode="tls-serve", env_extra=env_extra)
    try:
        line = b.line(timeout=30)
        ok = line == "TLS ok"
        results.append(("item9 ListenTLS reports ready", ok, repr(line)))
        if not ok:
            return results
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        root = ready.get("acme_root_pem_path") or ""
        payload = "tls-hello-item9"

        def dial():
            return t.cmd("tls-dial %s 443 %s %s %s" % (ip, domain, root, payload), timeout=45)

        first = dial()
        serial1 = first.get("serial") or ""
        ok1 = (bool(first.get("ok"))
               and first.get("version") == "TLS 1.3"
               and first.get("reply") == payload
               and first.get("server_name") == domain
               and serial1 != "")
        results.append(("item9 TLS 1.3 echo with ACME cert", ok1, json.dumps(first)[:500]))

        cert_path = os.path.join(state, "certs", domain + ".crt")
        key_path = os.path.join(state, "certs", domain + ".key")
        acct_path = os.path.join(state, "certs", "acme-account.key.pem")
        persisted = (os.path.isfile(cert_path) and os.path.getsize(cert_path) > 0
                     and os.path.isfile(key_path) and os.path.getsize(key_path) > 0
                     and os.path.isfile(acct_path) and os.path.getsize(acct_path) > 0)
        results.append(("item9 cert, key and ACME account key persisted", persisted,
                        "cert=%s key=%s acct=%s" % (
                            os.path.isfile(cert_path), os.path.isfile(key_path), os.path.isfile(acct_path))))
        key_mode = oct(os.stat(key_path).st_mode & 0o777) if os.path.isfile(key_path) else "missing"
        results.append(("item9 certificate key file is 0600", key_mode == "0o600", key_mode))

        # Renewal: wait for a new certificate serial to be issued and served.
        serial2 = ""
        r2 = {}
        deadline = time.time() + 30
        while time.time() < deadline:
            r2 = dial()
            serial2 = r2.get("serial") or ""
            if serial2 and serial2 != serial1:
                break
            time.sleep(0.5)
        ok2 = (serial2 != "" and serial2 != serial1
               and bool(r2.get("ok")) and r2.get("version") == "TLS 1.3"
               and r2.get("reply") == payload)
        results.append(("item9 ACME certificate renewed and served", ok2,
                        "serial1=%s serial2=%s resp=%s" % (serial1[:16], serial2[:16], json.dumps(r2)[:300])))
    finally:
        b.stop()

    # Restart with the same state dir and the default renewal margin (about 1/3 of lifetime):
    # the renewed certificate must load from disk and be served without a new issuance.
    env_persist = {"TS_DEBUG_ACME_DIRECTORY_URL": env_extra["TS_DEBUG_ACME_DIRECTORY_URL"], "TS_DEBUG_ACME_DNS_SETTLE": "0"}
    b2 = Blood(live_bin, ready, state, mode="tls-serve", env_extra=env_persist)
    try:
        line2 = b2.line(timeout=30)
        ok_r = line2 == "TLS ok"
        results.append(("item9 restart with persisted cert reports ready", ok_r, repr(line2)))
        serial3 = ""
        r3 = {}
        if ok_r:
            if not wait_go_peer_known(t, b2.ip4):
                pass
            for _ in range(10):
                r3 = t.cmd("tls-dial %s 443 %s %s %s" % (b2.ip4, domain, root, payload), timeout=45)
                serial3 = r3.get("serial") or ""
                if serial3:
                    break
                time.sleep(0.5)
        ok3 = (serial3 != "" and serial3 == serial2
               and bool(r3.get("ok")) and r3.get("version") == "TLS 1.3"
               and r3.get("reply") == payload)
        results.append(("item9 restart serves persisted certificate without reissue", ok3,
                        "serial2=%s serial3=%s resp=%s" % (serial2[:16], serial3[:16], json.dumps(r3)[:300])))
    finally:
        b2.stop()
    return results


def tka_state_keys(state_dir):
    """Returns state store keys belonging to the persisted Tailnet Lock chonk."""
    path = os.path.join(state_dir, "tailscaled.state")
    try:
        raw = json.load(open(path))
    except Exception:
        return []
    return [k for k in raw.keys() if k.startswith("tka-profiles/")]


def check_item10(t, live_bin, ready, tmp):
    """Tailnet Lock: control sync, chonk persistence, fail-closed peer filtering and restart."""
    results = []
    state = os.path.join(tmp, "state-item10")
    os.makedirs(state, exist_ok=True)
    b = Blood(live_bin, ready, state, mode="serve")
    ip = ""
    try:
        assert b.line(timeout=10) == "SERVE ok"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        ok_d, r = retry_dial_echo(t, ip, "pre-tka")
        results.append(("item10 TCP echo before Tailnet Lock", ok_d, json.dumps(r)[:200]))

        init = t.cmd("tka-init", timeout=60)
        results.append(("item10 Go peer initializes Tailnet Lock",
                        bool(init.get("ok")) and bool(init.get("enabled")) and bool(init.get("node_key_signed")),
                        json.dumps(init)[:240]))

        keys = []
        deadline = time.time() + 15
        while time.time() < deadline:
            keys = tka_state_keys(state)
            if len(keys) >= 1:
                break
            time.sleep(0.25)
        results.append(("item10 Blood persists TKA chonk in state store",
                        len(keys) >= 1 and any("/aum/" in k for k in keys),
                        "keys=%s" % (keys[:4],)))

        ok_d, r = retry_dial_echo(t, ip, "locked-echo", attempts=5)
        results.append(("item10 TCP echo in locked tailnet", ok_d, json.dumps(r)[:200]))

        inv = t.cmd("tka-invalidate-go-peer")
        time.sleep(1.0)
        r_fail = t.cmd("dial %s 7 should-drop" % ip, timeout=25)
        results.append(("item10 Blood drops unsigned Go peer (dial fails)",
                        bool(inv.get("ok")) and not r_fail.get("ok"),
                        json.dumps(r_fail)[:240]))

        rest = t.cmd("tka-restore-go-peer")
        results.append(("item10 Go peer re-signs node key", bool(rest.get("ok")), json.dumps(rest)[:200]))
        ok_d2, r2 = retry_dial_echo(t, ip, "restored-echo", attempts=12)
        results.append(("item10 traffic recovers after re-sign", ok_d2, json.dumps(r2)[:200]))

        mod = t.cmd("tka-modify", timeout=40)
        n_aums = 0
        deadline = time.time() + 20
        while time.time() < deadline:
            keys_now = tka_state_keys(state)
            n_aums = len([k for k in keys_now if "/aum/" in k])
            if n_aums >= 2:
                break
            time.sleep(0.25)
        ok_d3, r3 = retry_dial_echo(t, ip, "after-aum", attempts=8)
        results.append(("item10 Blood syncs a new authority AUM and persists it",
                        bool(mod.get("ok")) and n_aums >= 2 and ok_d3,
                        "aums=%d mod=%s echo=%s" % (n_aums, json.dumps(mod)[:160], json.dumps(r3)[:160])))
    finally:
        b.stop()

    # Restart with the same state: persisted TKA chonk loads, no second bootstrap, traffic works.
    b2 = Blood(live_bin, ready, state, mode="serve")
    try:
        sv = b2.line(timeout=15)
        ip2 = b2.ip4
        assert sv == "SERVE ok", "restart not ready: %r" % (sv,)
        wait_go_peer_known(t, ip2, timeout=20.0)
        ok_r, r_r = retry_dial_echo(t, ip2, "restart-locked", attempts=12)
        results.append(("item10 restart with persisted TKA state works",
                        ok_r and ip2 == ip, "ip=%s/%s %s" % (ip, ip2, json.dumps(r_r)[:200])))
    finally:
        b2.stop()
    return results



def wait_peer_protocol(t, ip, want_proto, timeout=15.0):
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        last = peer_status(t, ip)
        if last.get("protocol") == want_proto or last.get("last_protocol") == want_proto:
            return True, last
        time.sleep(0.2)
    return False, last


def check_item11_hybrid(t, live_bin, ready, tmp):
    """Blood <-> Go establish a hybrid ML-KEM-768 WireGuard session (wg-v1-ts-pqh-v1)."""
    results = []
    want = "wg-v1-ts-pqh-v1"
    state = os.path.join(tmp, "state-item11-serve")
    os.makedirs(state, exist_ok=True)
    b = Blood(live_bin, ready, state, mode="serve")
    try:
        assert b.line(timeout=10) == "SERVE ok"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"
        n = nodes_by_ip(t, ip)
        results.append(("item11 node advertises cap 152", n.get("cap") == 152, "cap=%r" % (n.get("cap"),)))

        # Go initiator -> Blood responder (direct).
        r = t.cmd("dial %s 7 hybrid-go-to-blood" % ip)
        ok_echo = bool(r.get("ok")) and r.get("reply") == "hybrid-go-to-blood"
        ok_proto, p = wait_peer_protocol(t, ip, want)
        results.append(("item11 Go->Blood direct echo uses hybrid PQ",
                        ok_echo and ok_proto,
                        "echo=%s protocol=%r last_protocol=%r" % (
                            ok_echo, p.get("protocol"), p.get("last_protocol"))))
    finally:
        b.stop()

    # Blood initiator -> Go responder (direct).
    code, lines, err, ob = one_shot(
        live_bin, ready, os.path.join(tmp, "state-item11-dial"),
        "dial", ["100.64.0.1:7", "hybrid-blood-to-go"], timeout=30)
    line = find_line(lines, "DIAL ok")
    fields = kv(line)
    ok_b_echo = code == 0 and fields.get("reply_hex") == hexs("hybrid-blood-to-go")
    ok_b_proto, pb = wait_peer_protocol(t, ob.ip4, want)
    results.append(("item11 Blood->Go direct echo uses hybrid PQ",
                    ok_b_echo and ok_b_proto,
                    "echo=%s code=%d protocol=%r last_protocol=%r err=%s" % (
                        ok_b_echo, code, pb.get("protocol"), pb.get("last_protocol"), err[-200:])))

    # Hybrid handshake over DERP.
    t.cmd("block-udp on")
    try:
        state_derp = os.path.join(tmp, "state-item11-derp")
        os.makedirs(state_derp, exist_ok=True)
        bd = Blood(live_bin, ready, state_derp, mode="serve")
        try:
            assert bd.line(timeout=10) == "SERVE ok"
            ipd = bd.ip4
            assert wait_go_peer_known(t, ipd), "go-peer did not learn DERP blood-node in time"
            rd = t.cmd("dial %s 7 hybrid-over-derp" % ipd)
            ok_d_echo = bool(rd.get("ok")) and rd.get("reply") == "hybrid-over-derp"
            ok_d_proto, pd = wait_peer_protocol(t, ipd, want)
            results.append(("item11 Go->Blood DERP echo uses hybrid PQ",
                            ok_d_echo and ok_d_proto and (pd.get("cur_addr") or "") == "",
                            "echo=%s protocol=%r last_protocol=%r cur_addr=%r relay=%r" % (
                                ok_d_echo, pd.get("protocol"), pd.get("last_protocol"),
                                pd.get("cur_addr"), pd.get("relay"))))
        finally:
            bd.stop()
    finally:
        t.cmd("block-udp off")
    return results


def check_item12(t, live_bin, ready, tmp):
    """ListenSSH: Go x/crypto/ssh client connects over the tailnet with none auth against the
    netmap SSHPolicy; host key persists (0600) and is advertised in Hostinfo; stalled peers do
    not block good peers; deny/check/expired/empty policies fail closed."""
    results = []
    state = os.path.join(tmp, "state-item9")
    os.makedirs(state, exist_ok=True)
    key_path = os.path.join(state, "ssh", "ssh_host_ed25519_key")
    key_line = ""
    b = Blood(live_bin, ready, state, mode="ssh-serve")
    try:
        assert b.line(timeout=10) == "SSH ok", "ssh listener not ready"
        ip = b.ip4
        assert wait_go_peer_known(t, ip), "go-peer did not learn blood-node in time"

        # Host key file exists with 0600 (directory 0700) and Go can parse the OpenSSH PEM.
        try:
            mode = os.stat(key_path).st_mode & 0o777
            dmode = os.stat(os.path.dirname(key_path)).st_mode & 0o777
            kp = t.cmd("ssh-key-parse " + key_path)
            key_line = kp.get("key") or ""
            ok_key = (mode == 0o600 and dmode == 0o700 and bool(kp.get("ok"))
                      and kp.get("type") == "ssh-ed25519"
                      and key_line.startswith("ssh-ed25519 "))
            detail = "mode=%o dmode=%o key=%s parse=%s" % (
                mode, dmode, key_line[:32], json.dumps(kp)[:240])
        except Exception as e:
            ok_key = False
            detail = "error=%r" % (e,)
        results.append(("item12 host key file 0600 and Go-parseable", ok_key, detail))

        # Hostinfo advertises the same SSH host key.
        node = nodes_by_ip(t, ip)
        advertised = node.get("ssh_host_keys") or []
        results.append(("item12 Hostinfo advertises host key",
                        advertised == [key_line] and key_line != "",
                        "advertised=%r key=%r" % (advertised, key_line[:40])))

        def set_policy(mode):
            r = t.cmd("ssh-policy " + mode)
            assert bool(r.get("ok")), "ssh-policy %s failed: %r" % (mode, r)
            time.sleep(0.8)

        def ssh_try(user, cmd, ipaddr=None):
            target = ipaddr or ip
            return t.cmd("ssh %s 22 %s %s" % (target, user, cmd), timeout=30)

        # allow-any accepts an exec session with none auth.
        set_policy("allow-any")
        r = ssh_try("test", "test-whoami")
        outp = r.get("output") or ""
        ok = (bool(r.get("ok")) and r.get("exit_status") == 0
              and "cmd=test-whoami" in outp and "user=test" in outp
              and "login=user-1@fake-control.example.net" in outp)
        results.append(("item12 ListenSSH allow-any exec session", ok, json.dumps(r)[:400]))

        # A second session on the same listener works.
        r2 = ssh_try("test", "second-command")
        outp2 = r2.get("output") or ""
        results.append(("item12 second ListenSSH session",
                        bool(r2.get("ok")) and "cmd=second-command" in outp2,
                        json.dumps(r2)[:300]))

        # Non-zero exit status reaches the Go client as ExitError.
        rex = ssh_try("test", "exit-7")
        results.append(("item12 exit status 7 reaches Go client",
                        bool(rex.get("ok")) and rex.get("exit_status") == 7,
                        json.dumps(rex)[:240]))

        # Large stdout exercises channel windows and WINDOW_ADJUST in both directions.
        big_n = 3 * 1024 * 1024 + 12345
        rbig = ssh_try("test", "big:%d" % big_n)
        want = bytes((i * 131 + 17) & 0xFF for i in range(big_n))
        want_sha = hashlib.sha256(want).hexdigest()
        ok_big = (bool(rbig.get("ok")) and rbig.get("output_len") == big_n
                  and rbig.get("output_sha256") == want_sha)
        results.append(("item12 3MiB output with window flow control",
                        ok_big,
                        "len=%r sha=%r want=%s err=%r" % (
                            rbig.get("output_len"), rbig.get("output_sha256"),
                            want_sha, rbig.get("error"))))

        # 20 silent connections from one peer: the per-peer cap admits only a few handshakes
        # (the rest close immediately) and the allowed ones stay pending until client close.
        stalls = t.cmd("ssh-grace-many %s 22 20 1500" % ip, timeout=15)
        results.append(("item12 20 silent conns from one peer are per-peer capped",
                        bool(stalls.get("ok")) and stalls.get("closed") == 16
                        and stalls.get("timeouts") == 4,
                        json.dumps(stalls)[:300]))
        time.sleep(0.6)
        started = time.time()
        rgood = ssh_try("test", "good-after-stall-cap")
        elapsed = time.time() - started
        results.append(("item12 good session after capped stalls",
                        bool(rgood.get("ok"))
                        and "cmd=good-after-stall-cap" in (rgood.get("output") or "")
                        and elapsed < 5.0,
                        "elapsed=%.2fs ssherr=%r" % (elapsed, rgood.get("error"))))

        # deny, check (HoldAndDelegate), expired and empty policies all fail closed.
        for mode in ("deny", "check", "expired", "empty"):
            set_policy(mode)
            r = ssh_try("test", "must-not-run")
            err = (r.get("error") or "").lower()
            ok = (not r.get("ok")) and r.get("stage") == "handshake" and (
                "unable to authenticate" in err or "handshake" in err or "eof" in err)
            results.append(("item12 ListenSSH %s policy refuses" % mode, ok, json.dumps(r)[:300]))

        # Let the listener recover and accept again after refusals.
        set_policy("allow-any")
        r3 = ssh_try("test", "after-refusals")
        results.append(("item12 ListenSSH accepts after refused handshakes",
                        bool(r3.get("ok")) and "cmd=after-refusals" in (r3.get("output") or ""),
                        json.dumps(r3)[:300]))
    finally:
        b.stop()

    # Login grace starts at accept and queued silent connections are closed within grace.
    grace_state = os.path.join(tmp, "state-item9-grace")
    os.makedirs(grace_state, exist_ok=True)
    gb = Blood(live_bin, ready, grace_state, mode="ssh-serve",
               env_extra={"TS_SSH_LOGIN_GRACE_TIME": "1"})
    try:
        assert gb.line(timeout=10) == "SSH ok", "grace listener not ready"
        gip = gb.ip4
        assert wait_go_peer_known(t, gip), "go-peer did not learn grace blood-node"
        t.cmd("ssh-policy allow-any")
        time.sleep(0.6)
        gr = t.cmd("ssh-grace-many %s 22 20 6000" % gip, timeout=15)
        results.append(("item12 20 silent conns close within 1s login grace",
                        bool(gr.get("ok")) and gr.get("closed") == 20
                        and gr.get("timeouts") == 0 and gr.get("max_ms", 99999) < 4000,
                        json.dumps(gr)[:300]))
    finally:
        gb.stop()

    # Restart with the same state dir: same persisted host key, still advertised and usable.
    b2 = Blood(live_bin, ready, state, mode="ssh-serve")
    try:
        assert b2.line(timeout=10) == "SSH ok", "restarted ssh listener not ready"
        ip2 = b2.ip4
        kp2 = t.cmd("ssh-key-parse " + key_path)
        key_line2 = kp2.get("key") or ""
        results.append(("item12 host key reused across restart",
                        bool(kp2.get("ok")) and key_line2 == key_line and key_line != "",
                        "key1=%s key2=%s" % (key_line[:32], key_line2[:32])))
        if ip2:
            node2 = nodes_by_ip(t, ip2)
            adv2 = node2.get("ssh_host_keys") or []
            results.append(("item12 restart advertises same host key",
                            adv2 == [key_line],
                            "advertised=%r key=%r" % (adv2, key_line[:40])))
        t.cmd("ssh-policy allow-any")
        time.sleep(0.8)
        r4 = t.cmd("ssh %s 22 test after-restart" % ip2, timeout=30)
        results.append(("item12 SSH session works after restart",
                        bool(r4.get("ok")) and "cmd=after-restart" in (r4.get("output") or ""),
                        json.dumps(r4)[:300]))
    finally:
        b2.stop()
    return results



def disco_short_for_ip(t, ip, timeout=15.0):
    """Returns Go-form short disco key (d:<first 8 bytes hex>) for a control node IP."""
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        r = t.cmd("nodes")
        for n in r.get("nodes", []):
            addrs = n.get("addresses") or []
            hit = any(a == ip or a.startswith(ip + "/") for a in addrs)
            if not hit:
                continue
            dk = n.get("disco_key") or ""
            last = dk
            if dk:
                hexpart = dk.split(":", 1)[-1]
                if len(hexpart) >= 16:
                    return "d:" + hexpart[:16]
        time.sleep(0.2)
    return ""


def relay_session_between(t, disco_a, disco_b):
    """Returns (session, response) for the relay session matching both disco shorts."""
    r = t.cmd("relay-sessions")
    want = {disco_a, disco_b}
    for sess in r.get("sessions") or []:
        c1 = sess.get("client1") or {}
        c2 = sess.get("client2") or {}
        if {c1.get("short_disco"), c2.get("short_disco")} == want:
            return sess, r
    return None, r


def wait_relay_session(t, disco_a, disco_b, timeout=40.0, traffic=None, min_packets=1):
    deadline = time.time() + timeout
    sess = None
    resp = {}
    while time.time() < deadline:
        sess, resp = relay_session_between(t, disco_a, disco_b)
        if sess is not None:
            c1 = sess.get("client1") or {}
            c2 = sess.get("client2") or {}
            if (c1.get("packets_tx") or 0) >= min_packets and (c2.get("packets_tx") or 0) >= min_packets:
                return sess, resp
        if traffic:
            try:
                traffic()
            except Exception:
                pass
        time.sleep(0.4)
    return sess, resp


def wait_peer_relay(t, ip, timeout=40.0, traffic=None):
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        last = peer_status(t, ip)
        if last.get("peer_relay"):
            return True, last
        if traffic:
            try:
                traffic()
            except Exception:
                pass
        time.sleep(0.4)
    return False, last


def check_item13_relay(t, live_bin, ready, tmp):
    """Blood<->Go and Blood<->Blood echo byte-exact over a Go peer relay, then DERP fallback."""
    results = []
    go_ip = ready.get("go_peer_ipv4") or ""
    relay_en = t.cmd("relay-enable", timeout=60)
    results.append(("item13 Go relay server starts with relay grants",
                    bool(relay_en.get("ok")) and int(relay_en.get("port") or 0) > 0,
                    json.dumps(relay_en)))
    t.cmd("never-direct-udp on")
    t.cmd("block-udp off")
    never_direct = {"TS_DEBUG_NEVER_DIRECT_UDP": "1"}
    procs = []
    try:
        # --- Go <-> Blood through the Go relay server ---
        state_a = os.path.join(tmp, "state-item13-a")
        os.makedirs(state_a, exist_ok=True)
        a = Blood(live_bin, ready, state_a, mode="serve", env_extra=never_direct)
        procs.append(a)
        assert a.line(timeout=15) == "SERVE ok"
        a_ip = a.ip4
        assert wait_go_peer_known(t, a_ip, timeout=30.0), "go-peer did not learn item13 Blood A"
        disco_a = disco_short_for_ip(t, a_ip)
        disco_go = disco_short_for_ip(t, go_ip)
        payload_ga = "relay-go-to-blood-" * 80
        r = t.cmd("dial %s 7 %s" % (a_ip, payload_ga), timeout=30)
        ok_echo = bool(r.get("ok")) and r.get("reply") == payload_ga and r.get("reply_len") == len(payload_ga)
        ok_pr, st = wait_peer_relay(t, a_ip, timeout=45.0,
                                    traffic=lambda: t.cmd("dial %s 7 %s" % (a_ip, payload_ga), timeout=20))
        sess_ga, _ = wait_relay_session(t, disco_a, disco_go, timeout=20.0,
                                        traffic=lambda: t.cmd("dial %s 7 %s" % (a_ip, payload_ga), timeout=20))
        # Confirm byte-exact echo after the relay path is active.
        r2 = t.cmd("dial %s 7 %s" % (a_ip, payload_ga), timeout=30)
        ok_echo_after = bool(r2.get("ok")) and r2.get("reply") == payload_ga
        results.append(("item13 Go<->Blood echo through peer relay is byte exact",
                        bool(relay_en.get("ok")) and ok_echo and ok_pr and sess_ga is not None and ok_echo_after,
                        "echo=%s ok_pr=%s peer_relay=%r session=%s r2=%s" % (
                            ok_echo, ok_pr, st.get("peer_relay"), bool(sess_ga), json.dumps(r2)[:160])))

        # --- Blood initiator -> Go through the same Go relay server ---
        state_b = os.path.join(tmp, "state-item13-b")
        os.makedirs(state_b, exist_ok=True)
        payload_bg = "relay-blood-to-go-" * 80
        b = Blood(live_bin, ready, state_b, mode="dial-loop",
                  extra=[go_ip + ":7", payload_bg, "80"], env_extra=never_direct)
        procs.append(b)
        assert wait_go_peer_known(t, b.ip4, timeout=30.0), "go-peer did not learn item13 Blood B"
        disco_b = disco_short_for_ip(t, b.ip4)
        ok_pr_b, st_b = wait_peer_relay(t, b.ip4, timeout=45.0)
        sess_bg, _ = wait_relay_session(t, disco_b, disco_go, timeout=20.0)
        ok_lines = 0
        done_line = ""
        while True:
            line = b.line(timeout=15)
            if line is None:
                break
            if line.startswith("ECHO ok=true"):
                ok_lines += 1
            if line.startswith("ECHO done"):
                done_line = line
                break
        results.append(("item13 Blood->Go echo through peer relay is byte exact",
                        ok_pr_b and sess_bg is not None and ok_lines > 0 and "ok_count=80" in done_line,
                        "ok_pr=%s peer_relay=%r session=%s ok_lines=%d done=%r" % (
                            ok_pr_b, st_b.get("peer_relay"), bool(sess_bg), ok_lines, done_line)))

        # --- Blood <-> Blood through the Go relay server ---
        state_c = os.path.join(tmp, "state-item13-c")
        state_d = os.path.join(tmp, "state-item13-d")
        os.makedirs(state_c, exist_ok=True)
        os.makedirs(state_d, exist_ok=True)
        c = Blood(live_bin, ready, state_c, mode="serve", env_extra=never_direct)
        procs.append(c)
        assert c.line(timeout=15) == "SERVE ok"
        c_ip = c.ip4
        assert wait_go_peer_known(t, c_ip, timeout=30.0), "go-peer did not learn item13 Blood C"
        payload_cd = "relay-blood-to-blood-" * 80
        d = Blood(live_bin, ready, state_d, mode="dial-loop",
                  extra=[c_ip + ":7", payload_cd, "80"], env_extra=never_direct)
        procs.append(d)
        wait_go_peer_known(t, d.ip4, timeout=30.0)
        disco_c = disco_short_for_ip(t, c_ip)
        disco_d = disco_short_for_ip(t, d.ip4)
        sess_cd, _ = wait_relay_session(t, disco_c, disco_d, timeout=45.0)
        ok_cd = sess_cd is not None
        if ok_cd:
            c1 = sess_cd.get("client1") or {}
            c2 = sess_cd.get("client2") or {}
            before = (c1.get("packets_tx") or 0) + (c2.get("packets_tx") or 0)
            time.sleep(1.0)
            sess_cd2, _ = relay_session_between(t, disco_c, disco_d)
            after = 0
            if sess_cd2 is not None:
                after = ((sess_cd2.get("client1") or {}).get("packets_tx") or 0) +                         ((sess_cd2.get("client2") or {}).get("packets_tx") or 0)
            ok_cd = after > before
        ok_lines_cd = 0
        done_cd = ""
        while True:
            line = d.line(timeout=15)
            if line is None:
                break
            if line.startswith("ECHO ok=true"):
                ok_lines_cd += 1
            if line.startswith("ECHO done"):
                done_cd = line
                break
        results.append(("item13 Blood<->Blood echo through peer relay is byte exact",
                        ok_cd and ok_lines_cd > 0 and "ok_count=80" in done_cd,
                        "session=%s ok_lines=%d done=%r" % (bool(sess_cd), ok_lines_cd, done_cd)))

        # --- Kill the relay; traffic falls back to DERP, still byte exact ---
        dis = t.cmd("relay-disable", timeout=45)
        results.append(("item13 Go relay server stops",
                        bool(dis.get("ok")), json.dumps(dis)[:200]))
        # Wait for Go peer to leave the relay path for Blood A.
        deadline = time.time() + 30.0
        st_fb = {}
        while time.time() < deadline:
            st_fb = peer_status(t, a_ip)
            if not st_fb.get("peer_relay") and (st_fb.get("cur_addr") or "") == "" and st_fb.get("relay") == "test":
                break
            time.sleep(0.4)
        rfb = t.cmd("dial %s 7 %s" % (a_ip, payload_ga), timeout=30)
        ok_fb_go = bool(rfb.get("ok")) and rfb.get("reply") == payload_ga and not st_fb.get("peer_relay") and st_fb.get("relay") == "test"
        results.append(("item13 Go<->Blood falls back to DERP after relay dies, byte exact",
                        ok_fb_go,
                        "cur_addr=%r relay=%r peer_relay=%r dial=%s" % (
                            st_fb.get("cur_addr"), st_fb.get("relay"),
                            st_fb.get("peer_relay"), json.dumps(rfb)[:160])))
        state_e = os.path.join(tmp, "state-item13-e")
        os.makedirs(state_e, exist_ok=True)
        code, lines, err, _ = one_shot(
            live_bin, ready, state_e, "dial", [c_ip + ":7", payload_cd], timeout=45,
            env_extra=never_direct)
        line = find_line(lines, "DIAL ok")
        fields = kv(line)
        ok_fb_blood = code == 0 and fields.get("reply_hex") == hexs(payload_cd)
        results.append(("item13 Blood<->Blood falls back to DERP after relay dies, byte exact",
                        ok_fb_blood,
                        "code=%r line=%r err=%s" % (code, line[:160], err[-160:])))
        sess_after, sess_resp = relay_session_between(t, disco_c, disco_d)
        results.append(("item13 dead relay reports no active sessions",
                        sess_after is None and int(sess_resp.get("udp_port") or 0) == 0,
                        json.dumps(sess_resp)[:200]))
    finally:
        for p in procs:
            try:
                p.stop(timeout=5)
            except Exception:
                try:
                    p.proc.kill()
                except Exception:
                    pass
        try:
            t.cmd("never-direct-udp off", timeout=10)
        except Exception:
            pass
        try:
            t.cmd("block-udp off", timeout=10)
        except Exception:
            pass
        try:
            t.cmd("relay-disable", timeout=20)
        except Exception:
            pass
    return results


CHECKS = [
    ("item1", check_item1),
    ("item2", check_item2),
    ("item3", check_item3),
    ("item4", check_item4),
    ("item5", check_item5),
    ("item6", check_item6),
    ("item7", check_item7),
    ("item8", check_item8),
    ("item9", check_item9),
    # Hybrid and ListenSSH both run before TKA: item10 locks the shared testnet, after which
    # the Go peer drops unsigned nodes.
    ("item11", check_item11_hybrid),
    ("item12", check_item12),
    ("item13", check_item13_relay),
    ("item10", check_item10),
]


def main():
    wanted = sys.argv[1:]
    selected = [(name, fn) for name, fn in CHECKS if not wanted or any(w in name for w in wanted)]
    tmp = tempfile.mkdtemp(prefix="tsnet-live-")
    t = Testnet()
    all_ok = True
    try:
        started = time.time()
        t.start(tmp)
        live_bin = build_live(tmp)
        log("testnet ready in %.1fs; live binary at %s" % (time.time() - started, live_bin))
        for name, fn in selected:
            try:
                results = fn(t, live_bin, t.ready, tmp)
            except Exception as e:
                log("FAIL %s: exception: %r" % (name, e))
                all_ok = False
                continue
            for label, ok, detail in results:
                show_detail = (not ok) or label.startswith("item7")
                log("%s %s%s" % ("PASS" if ok else "FAIL", label, (" :: " + str(detail)) if show_detail else ""))
                if not ok:
                    all_ok = False
    finally:
        t.close()
        shutil.rmtree(tmp, ignore_errors=True)
    log("ALL PASS" if all_ok else "FAILURES")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
