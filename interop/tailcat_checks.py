#!/usr/bin/env python3
"""Live interoperability checks for tailcat (Go and Blood) over a local DERP relay.

Usage:
  python3 interop/tailcat_checks.py [--server go|blood] [--client go|blood]
                                    [--only CHECK] [--timeout SECONDS] [--list]

The defaults run every combination of Go and Blood server and client. Each
check prints PASS or FAIL. On FAIL the stderr of every tailcat process started
by that check is printed. The exit code is non-zero if any check fails.

Nothing here talks to a public relay or to the internet. The Go tailcat
binary is built from the pinned module version in interop/go.mod, and the
Go DERP helper and STUN server bind only to 127.0.0.1. A fixed HOME per run
isolates the saved-key and DERP-map cache directories.
"""
import argparse
import atexit
import fcntl
import hashlib
import http.server
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INTEROP = os.path.join(ROOT, "interop")
TOOLCHAIN = os.path.expanduser("~/.blood/toolchains/v0.0.23")

BLOOD_ENV = os.environ.copy()
BLOOD_ENV["PATH"] = TOOLCHAIN + os.pathsep + BLOOD_ENV.get("PATH", "")

# Builds must not reach the network: only the populated Go module cache may be
# used. Run `go mod download` in interop/ once on a new machine if needed.
GO_BUILD_ENV = os.environ.copy()
GO_BUILD_ENV["GOPROXY"] = "off"

SERVER_ADDR_RE = re.compile(rb"Server listening[^\n]*: (tc[A-Za-z0-9_-]+)")
FORWARD_RE = re.compile(rb"# forwarding (\S+) -> remote ")

DERP_ONLY_ENV = {
    "TS_DEBUG_ALWAYS_USE_DERP": "1",
    "TS_DEBUG_NEVER_DIRECT_UDP": "1",
}

KIB = 1024
MIB = 1024 * 1024
BULK_BYTES = 100 * MIB
DUPLEX_BYTES = 16 * MIB


# ---------------------------------------------------------------------------
# Test backends (local TCP / Unix servers on the server side)
# ---------------------------------------------------------------------------

def _pattern_block(a, b):
    return bytes(((i * a + b) & 0xFF) for i in range(256))


UP_BLOCK = _pattern_block(131, 17)      # client -> server
DOWN_BLOCK = _pattern_block(73, 5)      # server -> client
DUPLEX_C2S_BLOCK = _pattern_block(131, 17)
DUPLEX_S2C_BLOCK = _pattern_block(73, 5)

_expected_sha_cache = {}


def expected_sha(block, n):
    key = (block, n)
    cached = _expected_sha_cache.get(key)
    if cached is not None:
        return cached
    h = hashlib.sha256()
    chunk = block * 4096  # 1 MiB
    full, rem = divmod(n, len(chunk))
    for _ in range(full):
        h.update(chunk)
    if rem:
        h.update(block * (rem // len(block)))
    digest = h.digest()
    _expected_sha_cache[key] = digest
    return digest


def send_pattern(proc, block, n, chunk_size=MIB):
    chunk = block * (chunk_size // len(block))
    remaining = n
    while remaining:
        k = min(len(chunk), remaining)
        proc.write(chunk[:k])
        remaining -= k


class EchoBackend:
    """TCP or Unix echo server. Sends greeting first if set, then echoes."""

    def __init__(self, port=0, unix_path=None, greeting=b""):
        self.greeting = greeting
        self.stopflag = False
        self.conns = []
        self.lock = threading.Lock()
        if unix_path:
            self.unix_path = unix_path
            try:
                os.unlink(unix_path)
            except FileNotFoundError:
                pass
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(unix_path)
            self.port = None
        else:
            self.unix_path = None
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", port))
            self.port = self.sock.getsockname()[1]
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stopflag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conns.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            if self.greeting:
                conn.sendall(self.greeting)
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stopflag = True
        try:
            self.sock.close()
        except OSError:
            pass
        with self.lock:
            for c in self.conns:
                try:
                    c.close()
                except OSError:
                    pass
            self.conns.clear()
        if self.unix_path:
            try:
                os.unlink(self.unix_path)
            except FileNotFoundError:
                pass


class StreamBackend:
    """Checksum upload/download/full-duplex server.

    Header is 1 opcode byte plus big-endian uint64 length.
      U: read N bytes, reply with 32-byte SHA-256.
      D: write N bytes of DOWN_BLOCK, close.
      F: simultaneously write N bytes of DUPLEX_S2C_BLOCK and read N bytes of
         DUPLEX_C2S_BLOCK; reply with b"K" if the received digest matches,
         else b"E".
    """

    def __init__(self):
        self.stopflag = False
        self.conns = []
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stopflag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conns.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            hdr = recv_exact_py(conn, 9)
            op = hdr[0:1]
            n = struct.unpack(">Q", hdr[1:9])[0]
            if op == b"U":
                h = hashlib.sha256()
                remaining = n
                while remaining:
                    data = conn.recv(min(65536, remaining))
                    if not data:
                        return
                    h.update(data)
                    remaining -= len(data)
                conn.sendall(h.digest())
            elif op == b"D":
                chunk = DOWN_BLOCK * 4096
                remaining = n
                while remaining:
                    k = min(len(chunk), remaining)
                    conn.sendall(chunk[:k])
                    remaining -= k
            elif op == b"F":
                werr = []

                def send_side():
                    try:
                        chunk = DUPLEX_S2C_BLOCK * 4096
                        remaining = n
                        while remaining:
                            k = min(len(chunk), remaining)
                            conn.sendall(chunk[:k])
                            remaining -= k
                    except OSError as e:
                        werr.append(e)

                wt = threading.Thread(target=send_side, daemon=True)
                wt.start()
                h = hashlib.sha256()
                remaining = n
                while remaining:
                    data = conn.recv(min(65536, remaining))
                    if not data:
                        break
                    h.update(data)
                    remaining -= len(data)
                wt.join()
                ok = (
                    remaining == 0
                    and not werr
                    and h.digest() == expected_sha(DUPLEX_C2S_BLOCK, n)
                )
                conn.sendall(b"K" if ok else b"E")
            else:
                conn.sendall(b"E")
        except OSError:
            pass
        finally:
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stopflag = True
        try:
            self.sock.close()
        except OSError:
            pass
        with self.lock:
            for c in self.conns:
                try:
                    c.close()
                except OSError:
                    pass
            self.conns.clear()


def recv_exact_py(conn, n):
    buf = bytearray()
    while len(buf) < n:
        data = conn.recv(n - len(buf))
        if not data:
            raise OSError("short read")
        buf.extend(data)
    return bytes(buf)


# ---------------------------------------------------------------------------
# Process management
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Delayed DERP proxy and custom DERP-map server (for the end-to-end drain check)
# ---------------------------------------------------------------------------

class DelayProxy:
    """TCP proxy that adds a fixed delay to every chunk in both directions."""

    def __init__(self, host, port, delay_s):
        self.target = (host, port)
        self.delay_s = delay_s
        self.closed = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while not self.closed:
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            u = socket.create_connection(self.target, timeout=5)
        except OSError:
            try:
                c.close()
            except OSError:
                pass
            return
        c.settimeout(0.2)
        u.settimeout(0.2)

        def pump(src, dst):
            try:
                while not self.closed:
                    try:
                        data = src.recv(16384)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    if self.delay_s:
                        time.sleep(self.delay_s)
                    try:
                        dst.sendall(data)
                    except OSError:
                        break
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            finally:
                pass

        t1 = threading.Thread(target=pump, args=(c, u), daemon=True)
        t2 = threading.Thread(target=pump, args=(u, c), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        for sock in (c, u):
            try:
                sock.close()
            except OSError:
                pass

    def close(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


class MapServer:
    """Tiny HTTP server for one modified DERP map body."""

    def __init__(self, body):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/derpmap.json" % self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class CheckFailed(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise CheckFailed(msg)


ALL_PROCS = []
PROCS_LOCK = threading.Lock()


class Proc:
    def __init__(self, label, argv, env=None, cwd=None, stdin=subprocess.PIPE):
        self.label = label
        self.argv = list(argv)
        self.p = subprocess.Popen(
            self.argv,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=env,
            cwd=cwd,
        )
        self.out = bytearray()
        self.err = bytearray()
        self.cv = threading.Condition()
        self.eof_out = False
        self.eof_err = False
        self.rt_out = threading.Thread(target=self._reader, args=(self.p.stdout, self.out, True), daemon=True)
        self.rt_err = threading.Thread(target=self._reader, args=(self.p.stderr, self.err, False), daemon=True)
        self.rt_out.start()
        self.rt_err.start()

    def _reader(self, pipe, buf, is_out):
        fd = pipe.fileno()
        try:
            while True:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                with self.cv:
                    buf.extend(chunk)
                    self.cv.notify_all()
        finally:
            with self.cv:
                if is_out:
                    self.eof_out = True
                else:
                    self.eof_err = True
                self.cv.notify_all()
            try:
                pipe.close()
            except Exception:
                pass

    def _cmd_text(self):
        return " ".join(self.argv)

    def alive(self):
        return self.p.poll() is None

    def status(self):
        return self.p.poll()

    def write(self, data):
        fd = self.p.stdin.fileno()
        view = memoryview(data)
        while view:
            try:
                n = os.write(fd, view)
            except BrokenPipeError:
                raise CheckFailed(
                    "%s stdin closed while writing; stderr tail: %r"
                    % (self.label, self.err_tail())
                )
            except OSError as e:
                raise CheckFailed("%s stdin write failed: %s; stderr tail: %r" % (self.label, e, self.err_tail()))
            view = view[n:]

    def close_stdin(self):
        try:
            if self.p.stdin:
                self.p.stdin.close()
        except Exception:
            pass

    def signal(self, sig):
        try:
            self.p.send_signal(sig)
        except ProcessLookupError:
            pass

    def terminate_quiet(self):
        try:
            self.p.terminate()
        except ProcessLookupError:
            pass

    def kill_quiet(self):
        try:
            self.p.kill()
        except ProcessLookupError:
            pass

    def wait_exit(self, timeout):
        try:
            rc = self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise CheckFailed(
                "%s did not exit within %.1fs: %s; stderr tail: %r"
                % (self.label, timeout, self._cmd_text(), self.err_tail())
            )
        self.rt_out.join(1.0)
        self.rt_err.join(1.0)
        return rc

    def wait_quiet(self, timeout):
        if self.p.poll() is not None:
            return self.p.poll()
        try:
            rc = self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        self.rt_out.join(0.5)
        self.rt_err.join(0.5)
        return rc

    def wait_buf(self, which, pred, timeout):
        end = time.time() + timeout
        buf = self.out if which == "stdout" else self.err
        eof_attr = "eof_out" if which == "stdout" else "eof_err"
        with self.cv:
            while True:
                data = bytes(buf)
                if pred(data):
                    return data
                if getattr(self, eof_attr):
                    return None
                rem = end - time.time()
                if rem <= 0:
                    return None
                self.cv.wait(min(rem, 0.05))

    def wait_stderr_re(self, regex, timeout):
        end = time.time() + timeout
        with self.cv:
            while True:
                m = regex.search(bytes(self.err))
                if m:
                    return m
                if self.eof_err:
                    return None
                rem = end - time.time()
                if rem <= 0:
                    return None
                self.cv.wait(min(rem, 0.05))

    def read_exact(self, n, timeout):
        end = time.time() + timeout
        with self.cv:
            while True:
                if len(self.out) >= n:
                    data = bytes(self.out[:n])
                    del self.out[:n]
                    return data
                if self.eof_out:
                    raise CheckFailed(
                        "%s stdout reached EOF after %d of %d bytes; stderr tail: %r"
                        % (self.label, len(self.out), n, self.err_tail())
                    )
                rem = end - time.time()
                if rem <= 0:
                    raise CheckFailed(
                        "%s timed out after %.1fs reading %d bytes from stdout (got %d); stderr tail: %r"
                        % (self.label, timeout, n, len(self.out), self.err_tail())
                    )
                self.cv.wait(min(rem, 0.05))

    def read_up_to(self, n, timeout):
        end = time.time() + timeout
        with self.cv:
            while True:
                if self.out:
                    k = min(n, len(self.out))
                    data = bytes(self.out[:k])
                    del self.out[:k]
                    return data
                if self.eof_out:
                    return b""
                rem = end - time.time()
                if rem <= 0:
                    raise CheckFailed(
                        "%s timed out after %.1fs reading from stdout; stderr tail: %r"
                        % (self.label, timeout, self.err_tail())
                    )
                self.cv.wait(min(rem, 0.05))

    def read_stdout_to_eof(self, timeout):
        end = time.time() + timeout
        with self.cv:
            while not self.eof_out:
                rem = end - time.time()
                if rem <= 0:
                    raise CheckFailed(
                        "%s stdout did not reach EOF within %.1fs (got %d bytes); stderr tail: %r"
                        % (self.label, timeout, len(self.out), self.err_tail())
                    )
                self.cv.wait(min(rem, 0.05))
            data = bytes(self.out)
            self.out.clear()
            return data

    def stdout_bytes(self):
        with self.cv:
            return bytes(self.out)

    def stderr_bytes(self):
        with self.cv:
            return bytes(self.err)

    def err_tail(self, limit=3000):
        data = self.stderr_bytes()
        if len(data) > limit:
            data = data[-limit:]
        return data.decode("utf-8", "replace")

    def out_tail(self, limit=2000):
        data = self.stdout_bytes()
        if len(data) > limit:
            data = data[-limit:]
        return data.decode("utf-8", "replace")


def spawn(label, argv, env=None, cwd=None, stdin=subprocess.PIPE):
    p = Proc(label, argv, env=env, cwd=cwd, stdin=stdin)
    with PROCS_LOCK:
        ALL_PROCS.append(p)
    return p


def procs_since(mark):
    with PROCS_LOCK:
        return list(ALL_PROCS[mark:])


def stop_procs(procs):
    for p in procs:
        if p.alive():
            p.close_stdin()
    for p in procs:
        if p.alive():
            p.terminate_quiet()
    deadline = time.time() + 2.0
    while time.time() < deadline and any(p.alive() for p in procs):
        time.sleep(0.02)
    for p in procs:
        if p.alive():
            p.kill_quiet()
    deadline = time.time() + 1.0
    while time.time() < deadline and any(p.alive() for p in procs):
        time.sleep(0.02)
    for p in procs:
        if p.alive():
            try:
                p.p.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
        p.rt_out.join(0.2)
        p.rt_err.join(0.2)


def dump_procs(procs):
    for p in procs:
        print("    --- %s stderr (%s) ---" % (p.label, p._cmd_text()))
        err = p.err_tail(4000)
        if err.strip():
            for line in err.rstrip("\n").splitlines():
                print("    " + line)
        else:
            print("    (empty)")
        out = p.out_tail(1000)
        if out.strip():
            print("    --- %s stdout (tail) ---" % p.label)
            for line in out.rstrip("\n").splitlines()[-10:]:
                print("    " + line)
    sys.stdout.flush()


def cleanup_all():
    with PROCS_LOCK:
        procs = list(ALL_PROCS)
    stop_procs(procs)


atexit.register(cleanup_all)


# ---------------------------------------------------------------------------
# Combo: one (server kind, client kind) pair
# ---------------------------------------------------------------------------

class Combo:
    def __init__(self, server_kind, client_kind, server_bin, client_bin, derphelper_bin, root):
        self.server_kind = server_kind
        self.client_kind = client_kind
        self.tag = "%s/%s" % (server_kind, client_kind)
        self.server_bin = server_bin
        self.client_bin = client_bin
        self.derphelper_bin = derphelper_bin
        self.root = root
        self.home = os.path.join(root, "home")
        os.makedirs(self.home, exist_ok=True)
        self.helper = None
        self.helper_info = None
        self.nostun = None
        self.nostun_info = None
        self._backends = []
        self._sock_seq = 0

    # -- helpers ----------------------------------------------------------

    def start_helpers(self):
        self.helper, self.helper_info = self._start_helper([])
        self.nostun, self.nostun_info = self._start_helper(["--no-stun"])

    def _start_helper(self, extra_args):
        p = spawn("derphelper", [self.derphelper_bin] + extra_args, env=os.environ.copy())
        data = p.wait_buf("stdout", lambda b: b"\n" in b, 15)
        if not data:
            raise CheckFailed(
                "derphelper did not become ready: %r" % p.err_tail()
            )
        try:
            info = json.loads(data.split(b"\n", 1)[0].decode())
        except Exception as e:
            raise CheckFailed("derphelper ready line invalid: %s: %r" % (e, data[:500]))
        return p, info

    def stop_helpers(self):
        stop_procs([p for p in (self.helper, self.nostun) if p is not None])
        self.helper = None
        self.nostun = None
        self.helper_info = None
        self.nostun_info = None

    def env(self, info=None, extra=None):
        if info is None:
            info = self.helper_info
        e = os.environ.copy()
        for k in list(e):
            if (
                k.startswith("TS_DEBUG_")
                or k in (
                    "TAILCAT_DERPMAP_URL",
                    "TAILCAT_ADDR_FILE",
                    "SSL_CERT_FILE",
                    "SSL_CERT_DIR",
                    "TS_NO_LOGS_NO_SUPPORT",
                )
            ):
                del e[k]
        e["HOME"] = self.home
        e["SSL_CERT_FILE"] = info["ca_pem_path"]
        e["TS_NO_LOGS_NO_SUPPORT"] = "1"
        if extra:
            e.update(extra)
        return e

    def fresh_dir(self, check):
        d = os.path.join(self.root, "checks", check)
        os.makedirs(d, exist_ok=True)
        return d

    def socket_path(self, tag):
        self._sock_seq += 1
        return os.path.join(self.root, "u%d-%s.sock" % (self._sock_seq, tag))

    # -- backends ---------------------------------------------------------

    def new_echo(self, port=0, greeting=b"", unix_path=None):
        b = EchoBackend(port=port, greeting=greeting, unix_path=unix_path)
        self._backends.append(b)
        return b

    def new_stream(self):
        b = StreamBackend()
        self._backends.append(b)
        return b

    def new_echo_range(self, n):
        start = 20000 + (os.getpid() * 131) % 30000
        for base in range(start, 60000 - n):
            made = []
            try:
                for i in range(n):
                    made.append(EchoBackend(port=base + i))
            except OSError:
                for b in made:
                    b.close()
                continue
            self._backends.extend(made)
            return base
        raise CheckFailed("no free consecutive TCP ports")

    def close_backends(self):
        for b in self._backends:
            try:
                b.close()
            except Exception:
                pass
        self._backends = []

    # -- tailcat commands -------------------------------------------------

    def genkey(self, check, name, client=False, binary=None, extra=(), info=None):
        if info is None:
            info = self.helper_info
        if binary is None:
            binary = self.client_bin if client else self.server_bin
        path = os.path.join(self.fresh_dir(check), name + ".private.json")
        args = [binary, "genkey", "--key=" + path, "--derpmap-url=" + info["derpmap_url"]]
        if client:
            args.append("--client")
        else:
            args.append("--region=1")
        args += list(extra)
        p = spawn("genkey", args, env=self.env(info))
        rc = p.wait_exit(20)
        out = p.stdout_bytes().decode("utf-8", "replace").strip()
        err = p.stderr_bytes().decode("utf-8", "replace")
        need(rc == 0, "genkey exit code %r: stderr=%r" % (rc, err))
        need("# wrote file to" in err, "genkey stderr missing write note: %r" % err)
        if client:
            need(out.startswith("nodekey:"), "genkey --client output %r is not a nodekey" % out)
        else:
            need(out.startswith("tc"), "genkey output %r is not a tailcat address" % out[:40])
        return path, out, p

    def start_server(self, check, key, spec, flags=(), info=None, env_extra=None, full=True):
        if info is None:
            info = self.helper_info
        args = [self.server_bin, "serve", "--key=" + key, "--derpmap-url=" + info["derpmap_url"]]
        if full:
            args.append("--full-address")
        args += list(flags)
        if spec is not None:
            args.append(spec)
        p = spawn("server", args, env=self.env(info, env_extra))
        m = p.wait_stderr_re(SERVER_ADDR_RE, 20)
        if m is None:
            raise CheckFailed(
                "server did not print its listening address; stderr tail: %r" % p.err_tail()
            )
        return p, m.group(1).decode()

    def client_argv(self, addr, port=None, key=None, info=None):
        if info is None:
            info = self.helper_info
        args = [self.client_bin, "--derpmap-url=" + info["derpmap_url"]]
        if key:
            args.append("--key=" + key)
        args.append(addr)
        if port is not None:
            args.append(str(port))
        return args

    def start_client(self, addr, port=None, key=None, info=None, env_extra=None):
        args = self.client_argv(addr, port=port, key=key, info=info)
        return spawn("client", args, env=self.env(info, env_extra))

    def run_client(self, addr, port=None, data=b"", key=None, info=None, env_extra=None, timeout=60):
        p = self.start_client(addr, port=port, key=key, info=info, env_extra=env_extra)
        if data:
            p.write(data)
        p.close_stdin()
        rc = p.wait_exit(timeout)
        return rc, p.stdout_bytes(), p.stderr_bytes(), p

    def ping(self, addr, until_direct=False, timeout_s=None, key=None, info=None, env_extra=None, binary=None):
        if info is None:
            info = self.helper_info
        args = [binary or self.client_bin, "--derpmap-url=" + info["derpmap_url"]]
        if key:
            args.append("--key=" + key)
        args.append("ping")
        if until_direct:
            args.append("--until-direct")
        if timeout_s is not None:
            args.append("--timeout=%ds" % timeout_s)
        args.append(addr)
        p = spawn("ping", args, env=self.env(info, env_extra))
        rc = p.wait_exit((timeout_s or 10) + 25)
        return (
            rc,
            p.stdout_bytes().decode("utf-8", "replace"),
            p.stderr_bytes().decode("utf-8", "replace"),
            p,
        )

    def run_once(self, argv, timeout=20, info=None, env_extra=None, filter_env=True):
        env = self.env(info, env_extra) if filter_env else os.environ.copy()
        p = spawn("cmd", argv, env=env)
        rc = p.wait_exit(timeout)
        return rc, p.stdout_bytes(), p.stderr_bytes(), p


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_small_text(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo(greeting=b"hello from server\n")
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    p = h.start_client(addr, 18080)
    greet = b"hello from server\n"
    got = p.read_exact(len(greet), timeout=25)
    need(got == greet, "server->client greeting %r, want %r" % (got, greet))
    msg = b"small text from client\n"
    p.write(msg)
    echo = p.read_exact(len(msg), timeout=25)
    need(echo == msg, "client->server echo %r, want %r" % (echo, msg))
    p.close_stdin()
    rc = p.wait_exit(25)
    need(rc == 0, "client exit code %r: stderr=%r" % (rc, p.stderr_bytes()))
    need(p.stdout_bytes() == b"", "unexpected extra stdout %r" % p.stdout_bytes())
    need(p.stderr_bytes() == b"", "unexpected client stderr %r" % p.stderr_bytes())


def check_empty_input(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    rc, out, err, p = h.run_client(addr, 18080, b"", timeout=30)
    need(rc == 0, "client exit code %r: stderr=%r" % (rc, err))
    need(out == b"", "client stdout %r, want empty" % out)
    need(err == b"", "client stderr %r, want empty" % err)


def check_bulk_100mb(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_stream()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)

    # Upload: client -> server 100 MiB, server replies with SHA-256.
    t0 = time.time()
    p = h.start_client(addr, 18080)
    p.write(b"U" + struct.pack(">Q", BULK_BYTES))
    send_pattern(p, UP_BLOCK, BULK_BYTES)
    p.close_stdin()
    digest = p.read_exact(32, timeout=180)
    rc = p.wait_exit(180)
    up_dt = time.time() - t0
    need(rc == 0, "upload client exit code %r: stderr=%r" % (rc, p.stderr_bytes()))
    need(
        digest == expected_sha(UP_BLOCK, BULK_BYTES),
        "upload checksum mismatch: got %s want %s"
        % (digest.hex(), expected_sha(UP_BLOCK, BULK_BYTES).hex()),
    )
    need(p.stdout_bytes() == b"", "upload extra stdout %r" % p.stdout_bytes())
    need(p.stderr_bytes() == b"", "upload client stderr %r" % p.stderr_bytes())

    # Download: server -> client 100 MiB.
    t0 = time.time()
    p = h.start_client(addr, 18080)
    p.write(b"D" + struct.pack(">Q", BULK_BYTES))
    p.close_stdin()
    hasher = hashlib.sha256()
    got = 0
    while got < BULK_BYTES:
        chunk = p.read_up_to(min(MIB, BULK_BYTES - got), timeout=180)
        need(chunk != b"", "download EOF after %d of %d bytes: stderr=%r" % (got, BULK_BYTES, p.stderr_bytes()))
        hasher.update(chunk)
        got += len(chunk)
    rc = p.wait_exit(180)
    down_dt = time.time() - t0
    need(rc == 0, "download client exit code %r: stderr=%r" % (rc, p.stderr_bytes()))
    need(
        hasher.digest() == expected_sha(DOWN_BLOCK, BULK_BYTES),
        "download checksum mismatch: got %s want %s"
        % (hasher.digest().hex(), expected_sha(DOWN_BLOCK, BULK_BYTES).hex()),
    )
    need(p.stdout_bytes() == b"", "download extra stdout %r" % p.stdout_bytes())
    need(p.stderr_bytes() == b"", "download client stderr %r" % p.stderr_bytes())
    return "upload %.1fs, download %.1fs" % (up_dt, down_dt)


def check_full_duplex(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_stream()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    p = h.start_client(addr, 18080)

    writer_err = []

    def writer():
        try:
            p.write(b"F" + struct.pack(">Q", DUPLEX_BYTES))
            send_pattern(p, DUPLEX_C2S_BLOCK, DUPLEX_BYTES)
            p.close_stdin()
        except BaseException as e:
            writer_err.append(e)

    wt = threading.Thread(target=writer, daemon=True)
    wt.start()

    hasher = hashlib.sha256()
    got = 0
    while got < DUPLEX_BYTES:
        chunk = p.read_up_to(min(MIB, DUPLEX_BYTES - got), timeout=120)
        need(chunk != b"", "duplex EOF after %d of %d bytes: stderr=%r" % (got, DUPLEX_BYTES, p.stderr_bytes()))
        hasher.update(chunk)
        got += len(chunk)
    need(
        hasher.digest() == expected_sha(DUPLEX_S2C_BLOCK, DUPLEX_BYTES),
        "server->client duplex checksum mismatch",
    )
    status = p.read_exact(1, timeout=30)
    need(status == b"K", "server rejected client->server duplex data: status=%r" % status)
    wt.join(10)
    need(not wt.is_alive(), "client writer thread did not finish")
    need(not writer_err, "client writer failed: %r" % writer_err)
    rc = p.wait_exit(60)
    need(rc == 0, "duplex client exit code %r: stderr=%r" % (rc, p.stderr_bytes()))
    need(p.stdout_bytes() == b"", "duplex extra stdout %r" % p.stdout_bytes())
    need(p.stderr_bytes() == b"", "duplex client stderr %r" % p.stderr_bytes())


def check_half_close(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    payload = b"half close payload\n"
    p = h.start_client(addr, 18080)
    p.write(payload)
    p.close_stdin()
    out = p.read_stdout_to_eof(25)
    rc = p.wait_exit(25)
    need(rc == 0, "half-close client exit code %r: stderr=%r" % (rc, p.stderr_bytes()))
    need(out == payload, "half-close client got %r, want %r" % (out, payload))
    need(p.stderr_bytes() == b"", "half-close client stderr %r" % p.stderr_bytes())

    # One-shot server mode: tailcat serve (no ports) copies one connection to
    # stdout and exits 0.
    key2, _, _ = h.genkey(name, "server2")
    srv2, addr2 = h.start_server(name, key2, None)
    data = b"one shot payload\n"
    rc, out, err, _ = h.run_client(addr2, None, data, timeout=30)
    need(rc == 0, "one-shot client exit code %r: stderr=%r" % (rc, err))
    need(out == b"", "one-shot client stdout %r, want empty" % out)
    need(err == b"", "one-shot client stderr %r" % err)
    src = srv2.wait_exit(15)
    need(src == 0, "one-shot server exit code %r: stderr=%r" % (src, srv2.stderr_bytes()))
    need(srv2.stdout_bytes() == data, "one-shot server stdout %r, want %r" % (srv2.stdout_bytes(), data))


def check_serve_targets(h, name):
    base = h.new_echo_range(3)
    eport_be = h.new_echo()
    sock = h.socket_path("targets")
    unix_be = h.new_echo(unix_path=sock)
    key, _, _ = h.genkey(name, "server")
    spec = "%d, %d-%d, %d:127.0.0.1:%d, %d:%s" % (
        base,
        base + 1,
        base + 2,
        base + 3,
        eport_be.port,
        base + 4,
        sock,
    )
    srv, addr = h.start_server(name, key, spec)
    for port, label in (
        (base, "single port"),
        (base + 1, "first port of range"),
        (base + 2, "last port of range"),
        (base + 3, "host:port mapping"),
        (base + 4, "mapped unix socket"),
    ):
        msg = ("serve %s" % label).encode()
        rc, out, err, _ = h.run_client(addr, port, msg, timeout=25)
        need(
            rc == 0 and out == msg and err == b"",
            "%s (port %d): rc=%r out=%r err=%r" % (label, port, rc, out, err),
        )
    # Catch-all Unix socket target: tailcat serve <socket path>.
    key2, _, _ = h.genkey(name, "server2")
    srv2, addr2 = h.start_server(name, key2, sock)
    msg = b"serve catch-all unix"
    rc, out, err, _ = h.run_client(addr2, None, msg, timeout=25)
    need(
        rc == 0 and out == msg and err == b"",
        "catch-all unix socket (default port): rc=%r out=%r err=%r" % (rc, out, err),
    )


def check_client_port(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "1:127.0.0.1:%d, 18080:127.0.0.1:%d" % (be.port, be.port))
    msg = b"explicit port"
    rc, out, err, _ = h.run_client(addr, 18080, msg, timeout=25)
    need(rc == 0 and out == msg and err == b"", "explicit port: rc=%r out=%r err=%r" % (rc, out, err))
    msg = b"default port one"
    rc, out, err, _ = h.run_client(addr, None, msg, timeout=25)
    need(rc == 0 and out == msg and err == b"", "default port 1: rc=%r out=%r err=%r" % (rc, out, err))


def check_forward(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    args = [
        h.client_bin,
        "--derpmap-url=" + h.helper_info["derpmap_url"],
        "forward",
        "--bind=127.0.0.1",
        addr,
        "0:18080",
    ]
    fwd = spawn("forward", args, env=h.env())
    m = fwd.wait_stderr_re(FORWARD_RE, 20)
    need(m is not None, "forward did not print its listening line: stderr=%r" % fwd.err_tail())
    local = m.group(1).decode()
    need(local.startswith("127.0.0.1:"), "forward listen addr %r, want 127.0.0.1:port" % local)
    need(
        b"-> remote localhost:18080" in fwd.stderr_bytes(),
        "forward line missing remote: %r" % fwd.stderr_bytes(),
    )
    host, port = local.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=15)
    s.settimeout(15)
    try:
        msg = b"hello forward"
        s.sendall(msg)
        got = recv_exact_py(s, len(msg))
        need(got == msg, "forward echo %r, want %r" % (got, msg))
    finally:
        s.close()
    fwd.signal(signal.SIGINT)
    rc = fwd.wait_exit(10)
    need(rc == 0, "forward exit code %r on SIGINT, want 0: stderr=%r" % (rc, fwd.stderr_bytes()))
    need(fwd.stderr_bytes().rstrip().endswith(b"-> remote localhost:18080"), "unexpected forward stderr %r" % fwd.stderr_bytes())


def check_ping(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    rc, out, err, _ = h.ping(addr)
    need(rc == 0, "plain ping exit code %r: out=%r err=%r" % (rc, out, err))
    lines = [l for l in out.splitlines() if l]
    need(
        lines and re.match(r"^pong in .+ via .+$", lines[-1]),
        "plain ping output %r does not match 'pong in <dur> via <path>'" % out,
    )
    need(err == "", "plain ping stderr %r, want empty" % err)

    rc, out, err, _ = h.ping(addr, until_direct=True, timeout_s=20)
    lines = [l for l in out.splitlines() if l]
    need(rc == 0, "--until-direct ping exit code %r: out=%r err=%r" % (rc, out, err))
    need(lines, "--until-direct ping produced no pong: err=%r" % err)
    need(
        "via DERP(" not in lines[-1] and re.search(r" via \S+:\d+$", lines[-1]),
        "last --until-direct pong is not a direct endpoint: %r" % out,
    )
    need(err == "", "--until-direct ping stderr %r, want empty" % err)


def check_persistent_key(h, name):
    key, short_addr, _ = h.genkey(name, "server")
    need(short_addr.startswith("tc"), "genkey address %r" % short_addr)
    rc, out, err, _ = h.run_once(
        [
            h.server_bin,
            "genkey",
            "--key=" + key,
            "--region=1",
            "--derpmap-url=" + h.helper_info["derpmap_url"],
        ],
        timeout=20,
    )
    need(
        rc == 1 and out == b"" and b"already exists; use --force to overwrite" in err,
        "second genkey on existing key: rc=%r out=%r err=%r" % (rc, out, err),
    )

    key2, embed_addr, _ = h.genkey(name, "server2", extra=["--embed-derp-map"])
    be = h.new_echo()
    srv1, addr1 = h.start_server(name, key2, "18080:127.0.0.1:%d" % be.port)
    need(addr1 == embed_addr, "serve --full-address %r != genkey --embed-derp-map %r" % (addr1, embed_addr))
    srv1.signal(signal.SIGINT)
    rc1 = srv1.wait_exit(10)
    need(rc1 == -signal.SIGINT, "server exit code %r on SIGINT, want SIGINT" % rc1)
    srv2, addr2 = h.start_server(name, key2, "18080:127.0.0.1:%d" % be.port)
    need(addr2 == addr1, "address changed after restart: %r != %r" % (addr2, addr1))
    msg = b"persistent key restart"
    rc, out, err, _ = h.run_client(addr2, 18080, msg, timeout=25)
    need(rc == 0 and out == msg and err == b"", "client after restart: rc=%r out=%r err=%r" % (rc, out, err))


def check_psk_wrong(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    with open(key) as f:
        conf = json.load(f)
    wrong_hex = "22" * 32
    if conf["Public"]["PresharedKey"] == "psk:" + wrong_hex:
        wrong_hex = "33" * 32
    conf["Public"]["PresharedKey"] = "psk:" + wrong_hex
    wrong_key = os.path.join(h.fresh_dir(name), "wrong.private.json")
    with open(wrong_key, "w") as f:
        json.dump(conf, f)

    # Address with the same server identity but a different PSK.
    modsrv, wrong_addr = h.start_server(name, wrong_key, "18090:127.0.0.1:%d" % be.port)
    modsrv.signal(signal.SIGINT)
    modsrv.wait_exit(10)

    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    need(wrong_addr != addr, "wrong-PSK address equals the real address")
    t0 = time.time()
    rc, out, err, p = h.run_client(wrong_addr, 18080, b"wrong psk", timeout=30)
    dt = time.time() - t0
    need(rc == 1, "wrong PSK client exit code %r, want 1: out=%r err=%r" % (rc, out, err))
    need(out == b"", "wrong PSK client stdout %r, want empty" % out)
    need(
        b"Dial:" in err and b"context deadline exceeded" in err,
        "wrong PSK client stderr %r, want 'Dial: context deadline exceeded'" % err,
    )
    need(8.0 <= dt <= 20.0, "wrong PSK failure took %.1fs, Go takes about 10s" % dt)


def check_allow_list(h, name):
    key, _, _ = h.genkey(name, "server")
    allowed_path, allowed_pub, _ = h.genkey(name, "allowed", client=True)
    refused_path, refused_pub, _ = h.genkey(name, "refused", client=True)
    be = h.new_echo()
    srv, addr = h.start_server(
        name,
        key,
        "18080:127.0.0.1:%d" % be.port,
        flags=["--allow=" + allowed_pub, "--log"],
    )
    msg = b"allowed client data"
    rc, out, err, _ = h.run_client(addr, 18080, msg, key=allowed_path, timeout=25)
    need(rc == 0 and out == msg and err == b"", "allowed client: rc=%r out=%r err=%r" % (rc, out, err))
    m = srv.wait_stderr_re(re.compile(rb"\[peer\] allowed key=" + re.escape(allowed_pub.encode())), 10)
    need(m is not None, "server log has no allowed line for %s: stderr=%r" % (allowed_pub, srv.err_tail()))

    t0 = time.time()
    rc, out, err, _ = h.run_client(addr, 18080, b"refused client data", key=refused_path, timeout=30)
    dt = time.time() - t0
    need(rc == 1, "refused client exit code %r, want 1: out=%r err=%r" % (rc, out, err))
    need(out == b"", "refused client stdout %r, want empty" % out)
    need(
        b"tailcat Ping:" in err and b"context deadline exceeded" in err,
        "refused client stderr %r, want 'tailcat Ping: context deadline exceeded'" % err,
    )
    need(8.0 <= dt <= 20.0, "refused client took %.1fs, Go takes about 10s" % dt)
    m = srv.wait_stderr_re(
        re.compile(
            rb"\[peer\] refused key="
            + re.escape(refused_pub.encode())
            + rb" reason=not-in-allow"
        ),
        10,
    )
    need(m is not None, "server log has no refused line for %s: stderr=%r" % (refused_pub, srv.err_tail()))


def check_direct_path(h, name):
    key, _, _ = h.genkey(name, "server")
    ckey, _, _ = h.genkey(name, "client", client=True)
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port, flags=["--log"])
    rc, out, err, _ = h.ping(addr, until_direct=True, timeout_s=20, key=ckey)
    need(rc == 0, "ping --until-direct exit code %r: out=%r err=%r" % (rc, out, err))
    lines = [l for l in out.splitlines() if l]
    need(lines and "via DERP(" not in lines[-1], "ping did not reach a direct path: %r" % out)
    msg = b"direct path data"
    rc, out, err, _ = h.run_client(addr, 18080, msg, key=ckey, timeout=25)
    need(rc == 0 and out == msg and err == b"", "client data: rc=%r out=%r err=%r" % (rc, out, err))
    m = srv.wait_stderr_re(
        re.compile(rb"\[conn\] open peer=nodekey:\S+ proto=tcp port=18080 service=forward via=direct:\S+"),
        10,
    )
    need(m is not None, "server log has no direct-path connection: stderr=%r" % srv.err_tail())


def check_derp_only(h, name):
    info = h.nostun_info
    need(info is not None, "no no-stun helper")
    need(info.get("no_stun") is True and info.get("stun_port") == 0, "no-stun helper has STUN: %r" % info)
    key, _, _ = h.genkey(name, "server", info=info)
    be = h.new_echo()
    srv, addr = h.start_server(
        name,
        key,
        "18080:127.0.0.1:%d" % be.port,
        flags=["--log"],
        info=info,
        env_extra=DERP_ONLY_ENV,
    )
    rc, out, err, _ = h.ping(addr, info=info, env_extra=DERP_ONLY_ENV)
    need(rc == 0, "DERP-only ping exit code %r: out=%r err=%r" % (rc, out, err))
    need("via DERP(" in out, "DERP-only ping output has no DERP path: %r" % out)

    t0 = time.time()
    rc, out, err, _ = h.ping(addr, until_direct=True, timeout_s=2, info=info, env_extra=DERP_ONLY_ENV)
    dt = time.time() - t0
    need(rc == 1, "DERP-only --until-direct exit code %r, want 1: out=%r err=%r" % (rc, out, err))
    need("via DERP(" in out, "DERP-only --until-direct printed a non-DERP pong: %r" % out)
    need(
        "no direct path to the server after 2s" in err,
        "DERP-only --until-direct stderr %r, want 'no direct path to the server after 2s'" % err,
    )
    need(1.5 <= dt <= 10.0, "DERP-only --until-direct took %.1fs, Go takes about 2s" % dt)

    msg = b"derp only data"
    rc, out, err, _ = h.run_client(addr, 18080, msg, info=info, env_extra=DERP_ONLY_ENV, timeout=30)
    need(rc == 0 and out == msg and err == b"", "DERP-only data: rc=%r out=%r err=%r" % (rc, out, err))
    m = srv.wait_stderr_re(re.compile(rb"\[conn\] close .*duration="), 10)
    need(m is not None, "DERP-only server log has no closed connection: stderr=%r" % srv.err_tail())
    need(b"via=direct:" not in srv.stderr_bytes(), "DERP-only server logged a direct path: %r" % srv.err_tail())


def check_two_clients(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    p1 = h.start_client(addr, 18080)
    p2 = h.start_client(addr, 18080)
    m1 = b"client one text\n"
    m2 = b"client two text\n"
    p1.write(m1)
    p2.write(m2)
    e1 = p1.read_exact(len(m1), timeout=25)
    e2 = p2.read_exact(len(m2), timeout=25)
    need(e1 == m1, "client 1 echo %r, want %r" % (e1, m1))
    need(e2 == m2, "client 2 echo %r, want %r" % (e2, m2))
    p1.close_stdin()
    p2.close_stdin()
    rc1 = p1.wait_exit(25)
    rc2 = p2.wait_exit(25)
    need(rc1 == 0 and rc2 == 0, "client exit codes %r, %r: stderr=%r / %r" % (rc1, rc2, p1.stderr_bytes(), p2.stderr_bytes()))
    need(p1.stdout_bytes() == b"" and p2.stdout_bytes() == b"", "unexpected extra stdout")


def check_client_restart(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    p1 = h.start_client(addr, 18080)
    p1.write(b"first")
    got = p1.read_exact(5, timeout=25)
    need(got == b"first", "first client echo %r" % got)
    p1.signal(signal.SIGKILL)
    rc1 = p1.wait_exit(10)
    need(rc1 == -signal.SIGKILL, "killed client exit code %r, want SIGKILL" % rc1)
    need(srv.alive(), "server exited after client was killed")
    msg = b"second"
    rc, out, err, _ = h.run_client(addr, 18080, msg, timeout=25)
    need(rc == 0 and out == msg and err == b"", "restarted client: rc=%r out=%r err=%r" % (rc, out, err))


def check_server_killed(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)

    # A connected client: Go does NOT end when the server dies. The client's
    # userspace netstack never sees a FIN or RST, so it stays blocked forever
    # (measured >170s). Blood must match that.
    p = h.start_client(addr, 18080)
    p.write(b"live")
    got = p.read_exact(4, timeout=25)
    need(got == b"live", "client echo before server kill %r" % got)
    srv.signal(signal.SIGKILL)
    rc = srv.wait_exit(10)
    need(rc == -signal.SIGKILL, "killed server exit code %r, want SIGKILL" % rc)
    time.sleep(2.0)
    need(p.alive(), "connected client exited within 2s of server kill; Go keeps it running")
    p.signal(signal.SIGKILL)
    rc = p.wait_exit(10)
    need(rc == -signal.SIGKILL, "connected client exit code %r, want SIGKILL" % rc)

    # A client started after the server is dead ends on Go's 10s Ping timeout.
    t0 = time.time()
    rc, out, err, _ = h.run_client(addr, 18080, b"after kill", timeout=30)
    dt = time.time() - t0
    need(rc == 1, "client after server kill exit code %r, want 1: out=%r err=%r" % (rc, out, err))
    need(out == b"", "client after server kill stdout %r, want empty" % out)
    need(
        b"tailcat Ping:" in err and b"context deadline exceeded" in err,
        "client after server kill stderr %r, want 'tailcat Ping: context deadline exceeded'" % err,
    )
    need(8.0 <= dt <= 20.0, "client after server kill took %.1fs, Go takes about 10s" % dt)


def check_addr_errors(h, name):
    key, valid_addr, _ = h.genkey(name, "server")
    dm = h.helper_info["derpmap_url"]
    c = h.client_bin
    cases = [
        (
            "parse not-an-address",
            [c, "parse", "not-an-address"],
            [b'tailcat address doesn\'t start with "tc"'],
        ),
        (
            "parse missing argument",
            [c, "parse"],
            [b"parse requires one <tc-addr> argument"],
        ),
        ("parse bad payload", [c, "parse", "tcAAAA"], []),
        (
            "resolve not-an-address",
            [c, "--derpmap-url=" + dm, "resolve", "not-an-address"],
            [b'argument "not-an-address" is neither a valid tailcat address nor a DNS name'],
        ),
        (
            "resolve address with dotted suffix",
            [c, "--derpmap-url=" + dm, "resolve", valid_addr + "."],
            [b"argument contains a valid tailcat address as a DNS label; refusing DNS lookup"],
        ),
        (
            "client not-an-address",
            [c, "--derpmap-url=" + dm, "not-an-address"],
            [b'argument "not-an-address" is neither a valid tailcat address nor a DNS name'],
        ),
        (
            "client invalid DNS character",
            [c, "--derpmap-url=" + dm, "server_name.example"],
            [b'invalid DNS name "server_name.example"', b"invalid character '_'"],
        ),
        (
            "client empty DNS label",
            [c, "--derpmap-url=" + dm, "server..example"],
            [b'invalid DNS name "server..example"', b"empty label"],
        ),
        (
            "client invalid port",
            [c, "--derpmap-url=" + dm, valid_addr, "99999"],
            [b'invalid port number "99999"'],
        ),
        (
            "client invalid IP:port",
            [c, "--derpmap-url=" + dm, valid_addr, "1.2.3:80"],
            [b'invalid IP:port "1.2.3:80"'],
        ),
        (
            "client too many arguments",
            [c, "--derpmap-url=" + dm, valid_addr, "80", "extra"],
            [b"too many arguments; client mode takes <tc-addr> [<port>]"],
        ),
        (
            "ping missing argument",
            [c, "--derpmap-url=" + dm, "ping"],
            [b"ping requires one <tc-addr> argument"],
        ),
        (
            "genkey client with region",
            [
                c,
                "genkey",
                "--client",
                "--region=1",
                "--derpmap-url=" + dm,
                "--key=" + os.path.join(h.fresh_dir(name), "badclient.private.json"),
            ],
            [b"genkey --client does not take --region; client keys have no DERP region"],
        ),
    ]
    for label, argv, needles in cases:
        rc, out, err, p = h.run_once(argv, timeout=20)
        need(rc == 1, "%s: exit code %r, want 1; stderr tail: %r" % (label, rc, p.err_tail()))
        need(out == b"", "%s: stdout %r, want empty" % (label, out))
        need(err != b"", "%s: stderr is empty" % label)
        for needle in needles:
            need(needle in err, "%s: stderr %r does not contain %r" % (label, p.err_tail(), needle))

    rc, out, err, _ = h.run_once([c, "parse", valid_addr], timeout=20)
    need(rc == 0 and err == b"", "parse valid address: rc=%r err=%r" % (rc, err))
    need(b'"ServerPublic": "nodekey:' in out, "parse valid address stdout %r" % out[:300])




def _start_region_helpers(h, name, delays_ms, names):
    """Start one local DERP helper per region and serve one merged DERP map."""
    procs = []
    merged = {"Regions": {}}
    info0 = None
    stun_ports = []
    try:
        for i, delay in enumerate(delays_ms):
            rid = i + 1
            rname = names[i]
            p, info = h._start_helper([
                "--region-id=%d" % rid,
                "--region-code=%s" % rname,
                "--region-name=%s" % rname,
                "--stun-delay-ms=%d" % delay,
            ])
            procs.append(p)
            if info0 is None:
                info0 = info
            stun_ports.append(info["stun_port"])
            body = urllib.request.urlopen(info["derpmap_url"], timeout=10).read()
            dm = json.loads(body)
            merged["Regions"].update(dm.get("Regions", {}))
        maps = MapServer(json.dumps(merged).encode())
        info_out = dict(info0)
        info_out["derpmap_url"] = maps.url
        info_out["region_stun_ports"] = stun_ports
        return procs, maps, info_out
    except BaseException:
        stop_procs(procs)
        raise


def _genkey_auto(h, name, info):
    key = os.path.join(h.fresh_dir(name), "auto.private.json")
    rc, out, err, p = h.run_once(
        [h.server_bin, "genkey", "--key=" + key, "--region=auto", "--derpmap-url=" + info["derpmap_url"]],
        timeout=20,
        info=info,
    )
    need(rc == 0, "genkey --region=auto failed: rc=%r err=%r" % (rc, p.err_tail()))
    return key, out.decode("utf-8", "replace").strip()


def check_region_delayed_stun(h, name):
    procs, maps, info = _start_region_helpers(h, name, [0, 80, 150], ["fast", "mid", "slow"])
    try:
        key, auto_addr = _genkey_auto(h, name, info)
        picks = []
        times = []
        for i in range(10):
            t0 = time.time()
            srv, addr = h.start_server(name, key, None, info=info)
            dt = time.time() - t0
            m = srv.wait_stderr_re(re.compile(rb"# Selected bootstrap relay region (\d+), ([^\n]+)"), 5)
            need(m is not None, "run %d: no selected-region line; stderr=%r" % (i, srv.err_tail()))
            picks.append((m.group(1).decode(), m.group(2).decode().strip()))
            times.append(dt)
            srv.kill_quiet()
            srv.wait_exit(5)
        need(
            all(p == ("1", "fast") for p in picks),
            "delayed STUN: selected regions over 10 runs %r, want 1 fast each time" % picks,
        )
        # genkey --fixed-region runs netcheck during key generation.
        fkey = os.path.join(h.fresh_dir(name), "fixed.private.json")
        rc, out, err, p = h.run_once(
            [h.server_bin, "genkey", "--key=" + fkey, "--fixed-region", "--derpmap-url=" + info["derpmap_url"]],
            timeout=20,
            info=info,
        )
        need(rc == 0, "genkey --fixed-region failed: rc=%r err=%r" % (rc, p.err_tail()))
        with open(fkey) as f:
            conf = json.load(f)
        need(
            conf["Public"]["RegionID"] == 1,
            "genkey --fixed-region chose RegionID %r, want 1" % conf["Public"].get("RegionID"),
        )
        # resolve on a RegionID=-1 auto address runs netcheck and embeds the fast region.
        rc, out, err, p = h.run_once(
            [h.server_bin, "--derpmap-url=" + info["derpmap_url"], "resolve", auto_addr],
            timeout=20,
            info=info,
        )
        need(rc == 0, "resolve auto address failed: rc=%r err=%r" % (rc, p.err_tail()))
        resolved = out.decode("utf-8", "replace").strip()
        need(resolved != auto_addr, "resolve did not expand the auto address")
        rc, out, err, p = h.run_once([h.server_bin, "parse", resolved], timeout=20, info=info)
        need(rc == 0, "parse resolved failed: rc=%r err=%r" % (rc, p.err_tail()))
        parsed = json.loads(out.decode("utf-8"))
        regions = parsed.get("Region") or []
        fast_port = info["region_stun_ports"][0]
        nodes = regions[0].get("Nodes", []) if regions else []
        need(
            nodes and nodes[0].get("STUNPort") == fast_port,
            "resolve embedded region STUN port %r, want fast region port %r"
            % (nodes[0].get("STUNPort") if nodes else None, fast_port),
        )
        # A client using the RegionID=-1 address also runs netcheck in Expand and reaches
        # the server through the fast region.
        be = h.new_echo()
        srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port, info=info)
        m = srv.wait_stderr_re(re.compile(rb"# Selected bootstrap relay region (\d+), ([^\n]+)"), 5)
        need(m is not None and m.group(1) == b"1", "client-path server did not pick fast region")
        rc, out, err, _ = h.ping(auto_addr, info=info)
        need(rc == 0, "ping auto address through netcheck: rc=%r out=%r err=%r" % (rc, out, err))
        srv.kill_quiet()
        srv.wait_exit(5)
        return "10/10 picked 1 fast; genkey --fixed-region, resolve and client ping too; start avg %.0f ms, max %.0f ms" % (
            sum(times) * 1000.0 / len(times),
            max(times) * 1000.0,
        )
    finally:
        maps.close()
        stop_procs(procs)


def check_region_no_stun(h, name):
    procs, maps, info = _start_region_helpers(h, name, [8000, 8000, 8000], ["r1", "r2", "r3"])
    try:
        key, _auto_addr = _genkey_auto(h, name, info)
        t0 = time.time()
        srv, addr = h.start_server(name, key, None, info=info)
        dt = time.time() - t0
        m = srv.wait_stderr_re(re.compile(rb"# Selected bootstrap relay region (\d+), ([^\n]+)"), 5)
        need(m is not None, "no-STUN: no selected-region line; stderr=%r" % srv.err_tail())
        rid = m.group(1).decode()
        need(rid in ("1", "2", "3"), "no-STUN fallback selected invalid region %r" % rid)
        srv.kill_quiet()
        srv.wait_exit(5)
        need(dt <= 8.0, "no-STUN fallback took %.1fs, want bounded <= 8s" % dt)
        return "no STUN: fell back to region %s in %.2fs" % (rid, dt)
    finally:
        maps.close()
        stop_procs(procs)


def check_ctrl_c_connecting(h, name):
    # A valid server address whose server is not running: the client stays in connect.
    _, stopped_addr, _ = h.genkey(name, "stopped")
    for signame, sig in (("SIGINT", signal.SIGINT), ("SIGTERM", signal.SIGTERM)):
        p = h.start_client(stopped_addr, None)
        time.sleep(2.0)
        t0 = time.time()
        p.signal(sig)
        rc = p.wait_quiet(5)
        dt = time.time() - t0
        if rc is None:
            p.kill_quiet()
            p.wait_quiet(2)
            raise CheckFailed("%s did not exit within 5s while connecting" % signame)
        need(rc == -sig, "%s connecting exit code %r, want %r; stderr=%r" % (signame, rc, -sig, p.stderr_bytes()))
        need(dt <= 1.0, "%s connecting took %.2fs, want <= 1s" % (signame, dt))
    return "SIGINT/SIGTERM exit by signal in <1s while connecting"


def check_closed_stdout(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)
    argv = [h.client_bin, "--derpmap-url=" + h.helper_info["derpmap_url"], addr, "18080"]
    p = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=h.env(),
    )
    try:
        p.stdout.close()
        try:
            p.stdin.write(b"closed stdout\n")
            p.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        try:
            rc = p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            raise CheckFailed("client did not exit after closed stdout")
        err = p.stderr.read()
        if h.client_kind == "go":
            need(rc == -signal.SIGPIPE, "closed-stdout exit code %r, want -SIGPIPE; stderr=%r" % (rc, err[-400:]))
            need(err == b"", "closed-stdout stderr %r, want empty" % err)
            return "died by SIGPIPE"
        need(rc == 1, "closed-stdout exit code %r, want 1; stderr=%r" % (rc, err[-400:]))
        need(b"Broken pipe" in err, "closed-stdout stderr %r, want Broken pipe" % err[-400:])
        return "exited 1 with EPIPE"
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        for f in (p.stdin, p.stderr):
            try:
                if f:
                    f.close()
            except Exception:
                pass


def check_drain_delay(h, name):
    orig = h.helper_info
    delay_s = 0.025
    proxy = DelayProxy("127.0.0.1", orig["derp_port"], delay_s)
    maps = None
    try:
        body = urllib.request.urlopen(orig["derpmap_url"], timeout=10).read()
        dm = json.loads(body)
        for reg in dm.get("Regions", {}).values():
            for node in reg.get("Nodes", []):
                node["DERPPort"] = proxy.port
        maps = MapServer(json.dumps(dm).encode())
        info = dict(orig)
        info["derpmap_url"] = maps.url
        key, _, _ = h.genkey(name, "server", info=info)
        # One-shot server mode exercises both drain hooks: the server drains before
        # exiting after its stdout copy, and the client drains before exiting on EOF.
        srv, addr = h.start_server(name, key, None, info=info, env_extra=DERP_ONLY_ENV)
        payload = bytes(((i * 131 + 17) & 0xFF) for i in range(64 * 1024))
        p = h.start_client(addr, None, info=info, env_extra=DERP_ONLY_ENV)
        p.write(payload)
        p.close_stdin()
        rc = p.wait_exit(60)
        need(rc == 0, "drain-delay client exit %r: stderr=%r" % (rc, p.stderr_bytes()))
        src = srv.wait_exit(30)
        need(src == 0, "drain-delay one-shot server exit %r: stderr=%r" % (src, srv.stderr_bytes()))
        need(p.stdout_bytes() == b"", "drain-delay client stdout %r, want empty" % p.stdout_bytes()[:100])
        got = srv.stdout_bytes()
        need(
            got == payload,
            "drain-delay lost or changed last bytes: got %d of %d bytes" % (len(got), len(payload)),
        )
        return "64KiB with +%dms DERP delay in both directions" % int(delay_s * 1000)
    finally:
        if maps is not None:
            maps.close()
        proxy.close()


def check_ctrl_c(h, name):
    key, _, _ = h.genkey(name, "server")
    be = h.new_echo()
    srv, addr = h.start_server(name, key, "18080:127.0.0.1:%d" % be.port)

    # Client with a live connection: SIGINT closes it and exits 1.
    p = h.start_client(addr, 18080)
    p.write(b"hi")
    got = p.read_exact(2, timeout=25)
    need(got == b"hi", "client echo %r" % got)
    p.signal(signal.SIGINT)
    rc = p.wait_exit(10)
    need(rc == 1, "client SIGINT exit code %r, want 1: stderr=%r" % (rc, p.stderr_bytes()))
    need(p.stdout_bytes() == b"", "client SIGINT extra stdout %r" % p.stdout_bytes())
    need(p.stderr_bytes() == b"", "client SIGINT stderr %r" % p.stderr_bytes())

    # Server: Go installs no SIGINT handler, so the process dies from SIGINT.
    srv.signal(signal.SIGINT)
    rc = srv.wait_exit(10)
    need(rc == -signal.SIGINT, "server SIGINT exit code %r, want -SIGINT" % rc)

    # Forward: SIGINT cancels the context and the process exits 0.
    be2 = h.new_echo()
    srv2, addr2 = h.start_server(name, key, "18080:127.0.0.1:%d" % be2.port)
    fwd = spawn(
        "forward",
        [
            h.client_bin,
            "--derpmap-url=" + h.helper_info["derpmap_url"],
            "forward",
            addr2,
            "0:18080",
        ],
        env=h.env(),
    )
    m = fwd.wait_stderr_re(FORWARD_RE, 20)
    need(m is not None, "forward did not listen: stderr=%r" % fwd.err_tail())
    fwd.signal(signal.SIGINT)
    rc = fwd.wait_exit(10)
    need(rc == 0, "forward SIGINT exit code %r, want 0: stderr=%r" % (rc, fwd.stderr_bytes()))


CHECKS = [
    ("small-text", check_small_text),
    ("empty-input", check_empty_input),
    ("half-close", check_half_close),
    ("client-port", check_client_port),
    ("serve-targets", check_serve_targets),
    ("forward", check_forward),
    ("ping", check_ping),
    ("persistent-key", check_persistent_key),
    ("psk-wrong", check_psk_wrong),
    ("allow-list", check_allow_list),
    ("direct-path", check_direct_path),
    ("derp-only", check_derp_only),
    ("two-clients", check_two_clients),
    ("client-restart", check_client_restart),
    ("server-killed", check_server_killed),
    ("addr-errors", check_addr_errors),
    ("ctrl-c", check_ctrl_c),
    ("ctrl-c-connecting", check_ctrl_c_connecting),
    ("closed-stdout", check_closed_stdout),
    ("region-delayed-stun", check_region_delayed_stun),
    ("region-no-stun", check_region_no_stun),
    ("drain-delay", check_drain_delay),
    ("bulk-100mb", check_bulk_100mb),
    ("full-duplex", check_full_duplex),
]


# ---------------------------------------------------------------------------
# Build and run
# ---------------------------------------------------------------------------

def build_go_tailcat(tmp):
    out = os.path.join(tmp, "tailcat-go")
    r = subprocess.run(
        ["go", "build", "-o", out, "github.com/tailscale/tailcat/cmd/tailcat"],
        cwd=INTEROP,
        env=GO_BUILD_ENV,
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError("build Go tailcat failed:\n%s\n%s" % (r.stdout, r.stderr))
    return out


def build_derphelper(tmp):
    out = os.path.join(tmp, "derphelper")
    r = subprocess.run(
        ["go", "build", "-o", out, "./cmd/derphelper"],
        cwd=INTEROP,
        env=GO_BUILD_ENV,
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError("build derphelper failed:\n%s\n%s" % (r.stdout, r.stderr))
    return out


def _blood_build_lock():
    """Serialize Blood builds across check scripts sharing this checkout."""
    tag = hashlib.sha256(ROOT.encode()).hexdigest()[:16]
    path = os.path.join(tempfile.gettempdir(), "tailvein-blood-build-%s.lock" % tag)
    fh = open(path, "w")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


def build_blood_tailcat(tmp):
    out = os.path.join(tmp, "tailcat-blood")
    lock = _blood_build_lock()
    try:
        r = subprocess.run(
            ["blood", "build", "cmd/tailcat", "-o", out],
            cwd=ROOT,
            env=BLOOD_ENV,
            capture_output=True,
            text=True,
        )
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    if r.returncode != 0:
        raise RuntimeError("build Blood tailcat failed:\n%s\n%s" % (r.stdout, r.stderr))
    return out


def run_check(combo, name, fn, timeout):
    mark = len(ALL_PROCS)
    box = {}
    start = time.time()

    def target():
        try:
            box["info"] = fn(combo, name)
        except BaseException as e:
            box["exc"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        box["exc"] = CheckFailed("check timed out after %.0fs" % timeout)
        stop_procs(procs_since(mark))
        t.join(2.0)
    procs = procs_since(mark)
    stop_procs(procs)
    combo.close_backends()
    elapsed = time.time() - start
    exc = box.get("exc")
    if exc is None:
        info = box.get("info")
        suffix = " [%s]" % info if info else ""
        print("PASS [%s] %s (%.2fs)%s" % (combo.tag, name, elapsed, suffix), flush=True)
        return True
    if isinstance(exc, CheckFailed):
        msg = str(exc)
    else:
        msg = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)).strip()
    print("FAIL [%s] %s (%.2fs): %s" % (combo.tag, name, elapsed, msg), flush=True)
    dump_procs(procs)
    sys.stdout.flush()
    return False


def main():
    parser = argparse.ArgumentParser(description="Live tailcat interop checks (Go and Blood).")
    parser.add_argument("--server", choices=["go", "blood"], action="append", help="server kind to test (repeatable; default: all)")
    parser.add_argument("--client", choices=["go", "blood"], action="append", help="client kind to test (repeatable; default: all)")
    parser.add_argument("--only", action="append", default=[], metavar="CHECK", help="run only checks whose name contains CHECK (repeatable)")
    parser.add_argument("--timeout", type=float, default=240.0, help="timeout in seconds per check (default: 240)")
    parser.add_argument("--list", action="store_true", help="list check names and exit")
    parser.add_argument("--keep-tmp", action="store_true", help="keep the temporary directory")
    args = parser.parse_args()

    selected = []
    for name, fn in CHECKS:
        if not args.only or any(w == name or w in name for w in args.only):
            selected.append((name, fn))
    if args.list:
        for name, _ in CHECKS:
            print(name)
        return 0
    if not selected:
        print("no checks match %r" % args.only, file=sys.stderr)
        return 2

    servers = args.server or ["go", "blood"]
    clients = args.client or ["go", "blood"]
    combos = [(s, c) for s in servers for c in clients]

    tmp = tempfile.mkdtemp(prefix="tc-")
    if args.keep_tmp:
        print("tmp: %s" % tmp, flush=True)
    all_ok = True
    try:
        derphelper_bin = build_derphelper(tmp)
        go_bin = None
        blood_bin = None
        if any("go" in combo for combo in combos):
            go_bin = build_go_tailcat(tmp)
        if any("blood" in combo for combo in combos):
            blood_bin = build_blood_tailcat(tmp)
        bins = {"go": go_bin, "blood": blood_bin}

        for server_kind, client_kind in combos:
            combo = Combo(
                server_kind,
                client_kind,
                bins[server_kind],
                bins[client_kind],
                derphelper_bin,
                os.path.join(tmp, "%s-%s" % (server_kind, client_kind)),
            )
            os.makedirs(combo.root, exist_ok=True)
            combo.start_helpers()
            passed = 0
            failed = 0
            try:
                for name, fn in selected:
                    if fn is None:
                        print("FAIL [%s] %s: check not implemented" % (combo.tag, name), flush=True)
                        failed += 1
                        continue
                    if run_check(combo, name, fn, args.timeout):
                        passed += 1
                    else:
                        failed += 1
            finally:
                combo.close_backends()
                combo.stop_helpers()
            print("[%s] %d passed, %d failed" % (combo.tag, passed, failed), flush=True)
            if failed:
                all_ok = False
    finally:
        cleanup_all()
        left = [p for p in ALL_PROCS if p.alive()]
        if left:
            print("WARNING: processes left behind: %s" % ", ".join(p._cmd_text() for p in left), file=sys.stderr)
            all_ok = False
        if args.keep_tmp:
            print("tmp: %s (kept)" % tmp, flush=True)
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
