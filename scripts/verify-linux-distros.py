#!/usr/bin/env python3
"""Verify a static Linux fwdi binary across 7 target Linux distributions in Docker.

Checks on every distribution:
1. `fwdi version` starts cleanly and prints the expected version.
2. Live DNS lookup + public HTTPS TLS handshake via `fwdi doctor` (api.fwdi.ai, bff.fwdi.ai, auth.fwdi.ai)
   and `fwdi models list` against `https://api.fwdi.ai` (verifying real HTTPS response, not TLS/DNS error).
3. Corporate HTTP CONNECT proxy + custom CA certificate (`HTTPS_PROXY` + `SSL_CERT_FILE`):
   - Negative check: without `SSL_CERT_FILE`, TLS verification MUST fail.
   - Positive check: with `SSL_CERT_FILE`, `fwdi auth login --client-id ... --client-secret ...`
     and `fwdi models list` MUST succeed end-to-end through the HTTP CONNECT proxy.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

DISTROS = (
    ("Ubuntu 24.04", "ubuntu:24.04"),
    ("Debian 13", "debian:trixie-slim"),
    ("Ubuntu 22.04", "ubuntu:22.04"),
    ("Debian 12", "debian:bookworm-slim"),
    ("Amazon Linux 2023", "amazonlinux:2023"),
    ("Red Hat UBI 9", "registry.access.redhat.com/ubi9/ubi-minimal:latest"),
    ("Alpine 3.21", "alpine:3.21"),
)

CORP_HOST = "api.corp.internal"
EXPECTED_TOKEN = "tok_corp_proxy_verified_01"
EXPECTED_MODEL = "corp-proxy-verified-model"


def generate_ephemeral_pki(pki_dir: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral corporate Root CA and a leaf cert for api.corp.internal."""
    ca_key = pki_dir / "ca.key"
    ca_crt = pki_dir / "ca.pem"
    srv_key = pki_dir / "server.key"
    srv_csr = pki_dir / "server.csr"
    srv_crt = pki_dir / "server.pem"
    ext_cfg = pki_dir / "server.ext"

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "1",
            "-subj",
            "/CN=FWDI Ephemeral Corp Proxy CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            f"/CN={CORP_HOST}",
        ],
        check=True,
        capture_output=True,
    )
    ext_cfg.write_text(
        f"subjectAltName=DNS:{CORP_HOST},DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(ca_crt, 0o644)
    return ca_crt, srv_crt, srv_key


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _CorpUpstreamHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if (
            self.path == "/v1/oauth/token"
            and body.get("grant_type") == "client_credentials"
            and body.get("client_id") == "svc_corp_test"
            and body.get("client_secret") == "sec_corp_test"
        ):
            self._send_json(
                200,
                {
                    "access_token": EXPECTED_TOKEN,
                    "token_type": "Bearer",
                    "expires_in": 900,
                },
            )
            return
        self._send_json(401, {"code": "AUTH_REQUIRED", "message": "Invalid credentials"})

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/v1/models":
            if self.headers.get("Authorization") == f"Bearer {EXPECTED_TOKEN}":
                self._send_json(
                    200,
                    {
                        "object": "list",
                        "data": [
                            {
                                "id": EXPECTED_MODEL,
                                "object": "model",
                                "owned_by": "forward",
                            }
                        ],
                    },
                )
                return
            self._send_json(401, {"code": "AUTH_REQUIRED", "message": "Missing token"})
            return
        self._send_json(404, {"code": "NOT_FOUND", "message": "Not found"})


class _ConnectProxyServer:
    """Minimal HTTP CONNECT proxy forwarding api.corp.internal -> 127.0.0.1."""

    def __init__(self, upstream_port: int) -> None:
        self.upstream_port = upstream_port
        self.connect_count = 0
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(32)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 8192:
                chunk = client.recv(4096)
                if not chunk:
                    return
                req += chunk
            first_line = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first_line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            host_port = parts[1]
            host, _, port_str = host_port.partition(":")
            port = int(port_str or "443")
            target_host = "127.0.0.1" if host == CORP_HOST else host
            target_port = self.upstream_port if host == CORP_HOST else port
            upstream = socket.create_connection((target_host, target_port), timeout=5)
            with self._lock:
                self.connect_count += 1
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            sockets = [client, upstream]
            while True:
                readable, _, _ = select.select(sockets, [], [], 10.0)
                if not readable:
                    break
                for src in readable:
                    dst = upstream if src is client else client
                    data = src.recv(65536)
                    if not data:
                        return
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (upstream, client):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


def run_docker(
    image: str,
    binary: Path,
    ca_crt: Path,
    env: dict[str, str],
    cmd: list[str],
    *,
    config_dir: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    docker_cmd = [
        "docker",
        "run",
        "--rm",
        "--network=host",
        f"--add-host={CORP_HOST}:127.0.0.1",
        "-v",
        f"{binary.resolve()}:/usr/local/bin/fwdi:ro",
        "-v",
        f"{ca_crt.resolve()}:/etc/fwdi-test-ca.pem:ro",
    ]
    if config_dir is not None:
        docker_cmd += ["-v", f"{config_dir.resolve()}:/tmp/fwdi-cfg"]
    for k, v in env.items():
        docker_cmd += ["-e", f"{k}={v}"]
    docker_cmd += [image, "/usr/local/bin/fwdi", *cmd]
    return subprocess.run(docker_cmd, capture_output=True, text=True, timeout=60)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Path to static Linux fwdi binary")
    parser.add_argument(
        "--expected-version",
        required=True,
        help="Expected fwdi semantic version (without leading v)",
    )
    parser.add_argument(
        "--skip-live-dns",
        action="store_true",
        help="Skip live internet DNS/TLS checks against api.fwdi.ai",
    )
    args = parser.parse_args()

    binary: Path = args.binary.resolve()
    if not binary.is_file():
        print(f"ERROR: binary not found: {binary}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="fwdi-linux-compat-") as tmp:
        tmp_path = Path(tmp)
        ca_crt, srv_crt, srv_key = generate_ephemeral_pki(tmp_path)

        upstream = _ThreadingHTTPServer(("127.0.0.1", 0), _CorpUpstreamHandler)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
        upstream.socket = ssl_ctx.wrap_socket(upstream.socket, server_side=True)
        upstream_port = upstream.server_address[1]
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()

        proxy = _ConnectProxyServer(upstream_port)
        proxy.start()
        proxy_url = f"http://127.0.0.1:{proxy.port}"
        corp_url = f"https://{CORP_HOST}:{upstream_port}"

        try:
            for label, image in DISTROS:
                print(f"=== Verifying {label} ({image}) ===", flush=True)
                cfg_dir = tmp_path / image.replace("/", "_").replace(":", "_")
                cfg_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(cfg_dir, 0o777)

                # 1. `fwdi version`
                res = run_docker(image, binary, ca_crt, {}, ["version"])
                if res.returncode != 0:
                    print(f"FAIL [{label}] fwdi version rc={res.returncode}: {res.stderr}", file=sys.stderr)
                    return 1
                ver_doc = json.loads(res.stdout)
                if ver_doc.get("version") != args.expected_version:
                    print(
                        f"FAIL [{label}] expected version {args.expected_version}, got {ver_doc}",
                        file=sys.stderr,
                    )
                    return 1

                # 2. Live DNS + HTTPS against public api.fwdi.ai / bff.fwdi.ai / auth.fwdi.ai
                if not args.skip_live_dns:
                    doc = run_docker(image, binary, ca_crt, {}, ["doctor"])
                    if doc.returncode != 0:
                        print(f"FAIL [{label}] fwdi doctor rc={doc.returncode}: {doc.stderr}", file=sys.stderr)
                        return 1
                    doc_json = json.loads(doc.stdout)
                    if doc_json.get("status") != "ok":
                        print(f"FAIL [{label}] fwdi doctor degraded: {doc.stdout}", file=sys.stderr)
                        return 1

                    live_models = run_docker(
                        image,
                        binary,
                        ca_crt,
                        {"FWDI_API_KEY": "fwdi_compat_probe_invalid"},
                        ["models", "list"],
                    )
                    # Live gateway rejects invalid API key with structured HTTP 401/403 JSON + requestId,
                    # proving musl DNS resolution, TLS verification, and HTTP/2 round-trip all succeeded.
                    if live_models.returncode != 0:
                        try:
                            err_doc = json.loads(live_models.stderr or live_models.stdout)
                        except json.JSONDecodeError:
                            err_doc = {}
                        detail = err_doc.get("errorDetail") if isinstance(err_doc, dict) else None
                        http_status = detail.get("httpStatus") if isinstance(detail, dict) else None
                        req_id = detail.get("requestId") if isinstance(detail, dict) else None
                        if http_status not in (401, 403) or not req_id:
                            print(
                                f"FAIL [{label}] live `fwdi models list` failed before reaching gateway: "
                                f"{live_models.stdout}\n{live_models.stderr}",
                                file=sys.stderr,
                            )
                            return 1

                # 3a. Corporate proxy + custom CA NEGATIVE check (without SSL_CERT_FILE -> MUST fail TLS)
                neg = run_docker(
                    image,
                    binary,
                    ca_crt,
                    {
                        "HTTPS_PROXY": proxy_url,
                        "FWDI_API_KEY": "fwdi_probe",
                        "FWDI_BASE_URL": corp_url,
                    },
                    ["models", "list"],
                )
                if neg.returncode == 0:
                    print(
                        f"FAIL [{label}] custom CA succeeded WITHOUT SSL_CERT_FILE (TLS verification bypassed!)",
                        file=sys.stderr,
                    )
                    return 1

                # 3b. Corporate proxy + custom CA POSITIVE check (sign-in + models list via HTTPS_PROXY + SSL_CERT_FILE)
                before_connects = proxy.connect_count
                proxy_env = {
                    "HTTPS_PROXY": proxy_url,
                    "SSL_CERT_FILE": "/etc/fwdi-test-ca.pem",
                    "FWDI_CONFIG_PATH": "/tmp/fwdi-cfg/profile.json",
                    "FWDI_BASE_URL": corp_url,
                    "FWDI_AUTH_URL": corp_url,
                }
                login = run_docker(
                    image,
                    binary,
                    ca_crt,
                    proxy_env,
                    [
                        "auth",
                        "login",
                        "--client-id",
                        "svc_corp_test",
                        "--client-secret",
                        "sec_corp_test",
                    ],
                    config_dir=cfg_dir,
                )
                if login.returncode != 0:
                    print(f"FAIL [{label}] proxy auth login rc={login.returncode}: {login.stderr}", file=sys.stderr)
                    return 1

                models = run_docker(
                    image,
                    binary,
                    ca_crt,
                    proxy_env,
                    ["models", "list"],
                    config_dir=cfg_dir,
                )
                if models.returncode != 0:
                    print(
                        f"FAIL [{label}] proxy models list rc={models.returncode}: {models.stderr}",
                        file=sys.stderr,
                    )
                    return 1
                models_doc = json.loads(models.stdout)
                ids = [m.get("id") for m in models_doc.get("data", [])]
                if EXPECTED_MODEL not in ids:
                    print(f"FAIL [{label}] unexpected models response: {models.stdout}", file=sys.stderr)
                    return 1
                if proxy.connect_count <= before_connects:
                    print(f"FAIL [{label}] request did not traverse HTTPS_PROXY!", file=sys.stderr)
                    return 1

                print(f"PASS [{label}]: version={args.expected_version}, live DNS/HTTPS=ok, proxy+custom-CA sign-in & models list=ok", flush=True)
        finally:
            proxy.stop()
            upstream.shutdown()
            upstream.server_close()

    print(f"ALL {len(DISTROS)} Linux distributions passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
