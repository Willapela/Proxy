#!/usr/bin/env python3
"""
openproto-server.py - Servidor proxy aberto (alternativa ao DTProto Server)

Funcionalidades (equivalentes às do menu/servidor DTProto, sem licença/token):
  - Proxy HTTP/HTTPS (CONNECT) nas portas do config (proxy.listen, ex.: 80 e 443/ssl)
  - Proxy HTTP absoluto (GET http://...) para navegação
  - Resposta HTTP simples com a mensagem configurada (proxy.response ou
    proxy.listen[].response/message, padrão "DTunnel")
  - Modo raw/SSH: conexão não-HTTP é encaminhada para 127.0.0.1:<ssh_port da porta
    ou server.ssh_port>
  - Flags compatíveis com o binário original (--config/--token/--validate/
    --version/--listen/--proxy/--ssh-port/--buffer-size/--response/--cert/
    --auth-system/--auth-file/--auth-url/--stats-file/--log-level etc.);
    --token é ignorado (não há licença neste servidor aberto)
  - Autenticação de usuários:
      server.auth.system == true      -> usuários do Linux (shadow/PAM, roda como root)
      server.auth.file == caminho     -> arquivo JSON de credenciais
      server.auth.url  == https://... -> POST JSON {username,password} p/ API externa
  - Estatísticas em server.stats_file (stats.json, formato do original:
    {"online": N, "users": {...}, ...})
  - Sem --token/licença: a validação comercial do binário original NÃO é reproduzida.

Uso:
  openproto-server.py --config /etc/openproto/config.json
"""
import argparse
import base64
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error

CONFIG = {}
STATS_FILE = "/etc/openproto/stats.json"
SSH_PORT = 22
RESPONSE_MSG = "DTunnel"
ONLINE = set()
ONLINE_LOCK = threading.Lock()
TOTAL = {"connections": 0}
STATS_LOCK = threading.Lock()
# Contexto da porta atual (mensagem/SSH por listener, como no menu original)
_CTX = threading.local()


def ctx_response():
    return getattr(_CTX, "response", None) or RESPONSE_MSG


def ctx_ssh_port():
    return int(getattr(_CTX, "ssh_port", None) or SSH_PORT)


def log(level, msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} {level:5s} [Server] {msg}", flush=True)


def load_config(path):
    global CONFIG, STATS_FILE, SSH_PORT, RESPONSE_MSG
    with open(path, "r", encoding="utf-8") as f:
        CONFIG = json.load(f)
    server = CONFIG.get("server", {})
    STATS_FILE = server.get("stats_file", STATS_FILE)
    SSH_PORT = int(server.get("ssh_port", 22) or 22)
    RESPONSE_MSG = str(CONFIG.get("proxy", {}).get("response", RESPONSE_MSG))
    return CONFIG


def save_stats():
    with STATS_LOCK:
        users = {u: {"online_since": int(time.time())} for u in sorted(ONLINE)}
        data = {
            "online": len(ONLINE),
            "users": users,
            "users_online": sorted(ONLINE),
            "total_connections": TOTAL["connections"],
            "updated_at": int(time.time()),
        }
    try:
        os.makedirs(os.path.dirname(STATS_FILE) or ".", exist_ok=True)
        tmp = STATS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, STATS_FILE)
    except OSError:
        pass


# ---------------------------------------------------------------- autenticação
def auth_system(username, password):
    """Usuário do sistema Linux. O serviço roda como root (systemd), então
    validamos contra /etc/shadow (mesma base do PAM pam_unix)."""
    try:
        import spwd
        import crypt
    except ImportError:
        log("WARN", "módulo spwd/crypt indisponível; auth system negada")
        return False
    try:
        entry = spwd.getspnam(username)
    except Exception as e:
        # KeyError = usuário inexistente; PermissionError = sem root (teste local)
        if not isinstance(e, KeyError):
            log("WARN", f"auth system: não foi possível ler /etc/shadow ({e}); rode o serviço como root")
        return False
    hashed = entry.sp_pwdp
    if not hashed or hashed in ("!", "*", "x", ""):
        return False
    if hashed.startswith("!"):
        return False
    try:
        return crypt.crypt(password, hashed) == hashed
    except Exception:
        return False


def load_file_credentials(path):
    """Aceita: {"user":"pass"} | {"users":{...}} | [{"username":..,"password":..}]"""
    creds = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        log("WARN", f"não foi possível ler credenciais {path}: {e}")
        return creds
    if isinstance(data, dict) and isinstance(data.get("users"), dict):
        data = data["users"]
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, str):
                creds[str(k)] = v
            elif isinstance(v, dict) and "password" in v:
                creds[str(k)] = str(v["password"])
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and "username" in item:
                creds[str(item["username"])] = str(item.get("password", ""))
    return creds


def auth_file(username, password, path):
    creds = load_file_credentials(path)
    return username in creds and creds[username] == password


def auth_url(username, password, url):
    body = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status == 200:
                text = resp.read(4096).decode("utf-8", "ignore").lower()
                # 200 com corpo dizendo explicitamente inválido = nega
                if any(w in text for w in ("invalid", "denied", "false")) and "valid" not in text:
                    return False
                return True
            return False
    except urllib.error.HTTPError as e:
        return e.code == 200
    except Exception as e:
        log("WARN", f"auth url falhou: {e}")
        return False


def authenticate(username, password):
    auth = CONFIG.get("server", {}).get("auth", {})
    if not auth:
        return True
    if auth.get("system") is True:
        return auth_system(username, password)
    if auth.get("file"):
        return auth_file(username, password, str(auth["file"]))
    if auth.get("url"):
        return auth_url(username, password, str(auth["url"]))
    return True


def parse_basic(headers):
    raw = headers.get("proxy-authorization") or headers.get("authorization") or ""
    if raw.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(raw[6:].strip()).decode("utf-8", "ignore")
            if ":" in decoded:
                user, pw = decoded.split(":", 1)
                return user, pw
        except Exception:
            pass
    return "", ""


# --------------------------------------------------------------------- relay
def relay(client, upstream):
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t = threading.Thread(target=pump, args=(client, upstream), daemon=True)
    t.start()
    pump(upstream, client)
    t.join(timeout=2)


def send_http(client, code, reason, body=b"", extra=""):
    resp = (
        f"HTTP/1.1 {code} {reason}\r\n"
        f"Server: {ctx_response()}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n{extra}\r\n"
    ).encode() + body
    try:
        client.sendall(resp)
    except OSError:
        pass


# ------------------------------------------------------------------ handlers
def handle_raw(client, addr):
    """Conexão não-HTTP: encaminha para o SSH local (ssh_port)."""
    port = ctx_ssh_port()
    log("INFO", f"raw/SSH {addr} -> 127.0.0.1:{port}")
    try:
        upstream = socket.create_connection(("127.0.0.1", port), timeout=10)
    except OSError as e:
        log("WARN", f"upstream SSH indisponível: {e}")
        client.close()
        return
    with client, upstream:
        relay(client, upstream)


def handle_http(client, addr, first_chunk):
    # Lê headers completos (first_chunk já lido + resto até \r\n\r\n)
    buf = first_chunk
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        chunk = client.recv(8192)
        if not chunk:
            return
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "ignore").split("\r\n")
    if not lines:
        return
    parts = lines[0].split()
    if len(parts) < 2:
        send_http(client, 400, "Bad Request", b"Bad Request")
        return
    method, target = parts[0].upper(), parts[1]

    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    username, password = parse_basic(headers)
    auth_cfg = CONFIG.get("server", {}).get("auth", {})
    if auth_cfg and not authenticate(username, password):
        send_http(
            client, 407, "Proxy Authentication Required", b"Authentication required",
            extra='Proxy-Authenticate: Basic realm="DTunnel"\r\n',
        )
        log("WARN", f"auth negada de {addr} user={username!r} method={method}")
        return

    if username:
        with ONLINE_LOCK:
            ONLINE.add(username)
        save_stats()
    try:
        if method == "CONNECT":
            host, _, port_s = target.rpartition(":")
            host = host.strip("[]")
            port = int(port_s) if port_s.isdigit() else 443
            try:
                upstream = socket.create_connection((host, port), timeout=15)
            except OSError as e:
                send_http(client, 502, "Bad Gateway", f"upstream error: {e}".encode())
                return
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            log("INFO", f"CONNECT {username or '-'} {addr} -> {host}:{port}")
            with client, upstream:
                if rest:
                    upstream.sendall(rest)
                relay(client, upstream)
            return

        # Proxy HTTP absoluto: GET http://host/path
        m = re.match(r"https?://([^/:\s]+)(?::(\d+))?(/.*)?$", target)
        if m and method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
            host = m.group(1)
            port = int(m.group(2) or (443 if target.startswith("https") else 80))
            path = m.group(3) or "/"
            if target.startswith("https"):
                send_http(client, 400, "Bad Request",
                          b"Use CONNECT para HTTPS (tunel SSL).")
                return
            try:
                upstream = socket.create_connection((host, port), timeout=15)
            except OSError as e:
                send_http(client, 502, "Bad Gateway", f"upstream error: {e}".encode())
                return
            new_headers = []
            for line in lines[1:]:
                lk = line.split(":", 1)[0].strip().lower()
                if lk in ("proxy-authorization", "proxy-connection"):
                    continue
                new_headers.append(line)
            req = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(new_headers) + "\r\n\r\n"
            upstream.sendall(req.encode("iso-8859-1", "ignore"))
            if rest:
                upstream.sendall(rest)
            log("INFO", f"HTTP {username or '-'} {addr} -> {host}:{port}{path}")
            with client, upstream:
                relay(client, upstream)
            return

        # Origem simples (GET /): página/banners como o --response do original
        body = f"{ctx_response()}\r\nopenproto-server (proxy aberto, sem token)\r\n".encode()
        send_http(client, 200, "OK", body)
    finally:
        if username:
            with ONLINE_LOCK:
                ONLINE.discard(username)
            save_stats()


def handle_client(client, addr, use_ssl, ssl_ctx):
    with ONLINE_LOCK:
        TOTAL["connections"] += 1
    save_stats()
    try:
        if use_ssl:
            try:
                client = ssl_ctx.wrap_socket(client, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log("WARN", f"TLS handshake falhou de {addr}: {e}")
                return
        client.settimeout(10)
        # Lê os primeiros bytes (SSLSocket não aceita MSG_PEEK, então
        # lemos de verdade e reaproveitamos os dados no handler).
        try:
            first = client.recv(8192)
        except (socket.timeout, TimeoutError):
            first = b""
        except OSError:
            return
        if not first:
            # Cliente silencioso esperando banner (ex.: cliente SSH): modo raw
            client.settimeout(None)
            handle_raw(client, addr)
            return
        text = first[:8].decode("ascii", "ignore").upper()
        if any(text.startswith(m) for m in ("GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "CONN", "PATC")):
            client.settimeout(30)
            client.settimeout(None)
            handle_http(client, addr, first)
        else:
            # raw: devolve os bytes já lidos para o upstream SSH
            try:
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                probe.connect(("127.0.0.1", ctx_ssh_port()))
                probe.sendall(first)
                with client, probe:
                    relay(client, probe)
                return
            except OSError:
                pass
            client.settimeout(None)
            handle_raw(client, addr)
    except Exception as e:
        log("WARN", f"erro na conexão {addr}: {e}")
    finally:
        try:
            client.close()
        except OSError:
            pass


# ------------------------------------------------------------------------ TLS
def ensure_cert(cert_path, key_path):
    if os.path.isfile(cert_path) and os.path.isfile(key_path):
        return
    os.makedirs(os.path.dirname(cert_path) or ".", exist_ok=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key_path, "-out", cert_path, "-days", "825",
         "-subj", "/CN=DTunnel"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    log("INFO", f"certificado autoassinado gerado em {cert_path}")


def serve_listener(spec, ssl_ctx):
    host = str(spec.get("host", "0.0.0.0"))
    port = int(spec.get("port", 443))
    use_ssl = bool(spec.get("ssl", False))
    resp = spec.get("response") or spec.get("message")
    ssh_p = spec.get("ssh_port") or spec.get("ssh")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    log("INFO", f"proxy escutando em {host}:{port} ssl={use_ssl}")

    def _handle(client, addr):
        _CTX.response = str(resp) if resp else None
        try:
            _CTX.ssh_port = int(ssh_p) if ssh_p else None
        except (TypeError, ValueError):
            _CTX.ssh_port = None
        handle_client(client, addr, use_ssl, ssl_ctx)

    while True:
        try:
            client, addr = srv.accept()
        except OSError:
            break
        threading.Thread(
            target=_handle, args=(client, addr), daemon=True
        ).start()


def main():
    ap = argparse.ArgumentParser(description="openproto-server (proxy aberto, sem token)")
    ap.add_argument("-c", "--config", default="/etc/openproto/config.json")
    ap.add_argument("--validate", action="store_true", help="modo compatível: sempre válido (sem licença)")
    ap.add_argument("--token", default=None, help="ignorado (não há licença neste servidor aberto)")
    ap.add_argument("--version", action="store_true")
    # Flags compatíveis com o binário original (sobrepõem o config quando presentes)
    ap.add_argument("-l", "--listen", default=None, help="listeners extras: porta[,ssl:porta]")
    ap.add_argument("--proxy", action="store_true", help="compat: habilita proxy")
    ap.add_argument("--ssh-port", type=int, default=None)
    ap.add_argument("--ssh-only", action="store_true", help="compat: apenas documenta o modo SSH")
    ap.add_argument("--buffer-size", type=int, default=None)
    ap.add_argument("--response", default=None, help="mensagem HTTP (--response do original)")
    ap.add_argument("--cert", default=None)
    ap.add_argument("--log-level", default=None)
    ap.add_argument("--auth-system", action="store_true")
    ap.add_argument("--auth-file", default=None)
    ap.add_argument("--auth-url", default=None)
    ap.add_argument("--stats-file", default=None)
    ap.add_argument("--virtual-subnet-cidr", default=None)
    ap.add_argument("--tun", default=None)
    ap.add_argument("--tun-buffer-size", type=int, default=None)
    ap.add_argument("--protocol", default=None)
    ap.add_argument("--client-cleanup-interval", type=int, default=None)
    ap.add_argument("--client-inactive-timeout", type=int, default=None)
    ap.add_argument("--dns", action="store_true", help="compat: SlowDNS detalhado fica no serviço iodine")
    ap.add_argument("--dns-listen", default=None)
    ap.add_argument("--dns-domain", default=None)
    ap.add_argument("--dns-ns", default=None)
    ap.add_argument("--dns-privkey", default=None)
    ap.add_argument("--dns-privkey-file", default=None)
    ap.add_argument("--dns-pubkey-file", default=None)
    ap.add_argument("--dns-mtu", type=int, default=None)
    ap.add_argument("--dns-ssh-port", type=int, default=None)
    ap.add_argument("--dns-ssh-only", action="store_true")
    ap.add_argument("--dns-gen-key", action="store_true", help="compat: gera par X25519 do SlowDNS")
    ap.add_argument("--dns-pubkey", action="store_true", help="compat: imprime chave pública do SlowDNS")
    ap.add_argument("--dns-sniff-timeout-ms", type=int, default=None)
    args = ap.parse_args()

    if args.version:
        print("openproto-server 1.0.0")
        return 0
    if args.validate:
        print("token validation disabled (open server)")
        return 0
    if args.dns_gen_key or args.dns_pubkey:
        print("SlowDNS neste servidor aberto usa iodine (menu openproto > 09).")
        print("Nenhuma chave X25519 gerada/impressa por este binário.")
        return 0

    load_config(args.config)
    log("INFO", f"Loaded configuration from {args.config}")
    # Overrides de CLI (mesma precedência do binário original)
    server_cfg = CONFIG.setdefault("server", {})
    proxy_cfg_cli = CONFIG.setdefault("proxy", {})
    if args.stats_file:
        server_cfg["stats_file"] = args.stats_file
        globals()["STATS_FILE"] = args.stats_file
    if args.ssh_port:
        server_cfg["ssh_port"] = args.ssh_port
        globals()["SSH_PORT"] = args.ssh_port
    if args.response:
        proxy_cfg_cli["response"] = args.response
        globals()["RESPONSE_MSG"] = args.response
    if args.cert:
        proxy_cfg_cli["cert"] = args.cert
    if args.auth_system:
        server_cfg["auth"] = {"system": True}
    elif args.auth_file:
        server_cfg["auth"] = {"file": args.auth_file}
    elif args.auth_url:
        server_cfg["auth"] = {"url": args.auth_url}
    if args.listen:
        extra = []
        for part in str(args.listen).split(","):
            part = part.strip()
            if not part:
                continue
            if part.lower().startswith("ssl:"):
                extra.append({"host": "0.0.0.0", "port": int(part[4:]), "ssl": True})
            elif ":" in part:
                h, _, p = part.rpartition(":")
                extra.append({"host": h or "0.0.0.0", "port": int(p), "ssl": False})
            else:
                extra.append({"host": "0.0.0.0", "port": int(part), "ssl": False})
        proxy_cfg_cli["listen"] = (proxy_cfg_cli.get("listen") or []) + extra
    if args.proxy:
        proxy_cfg_cli["enabled"] = True
    save_stats()

    proxy_cfg = CONFIG.get("proxy", {})
    listeners = proxy_cfg.get("listen") or [
        {"host": "0.0.0.0", "port": 443, "ssl": True},
        {"host": "0.0.0.0", "port": 80, "ssl": False},
    ]
    if proxy_cfg.get("enabled") is False:
        log("WARN", "proxy.enabled=false no config; usando listeners mesmo assim")

    ssl_ctx = None
    if any(l.get("ssl") for l in listeners):
        base_dir = os.path.dirname(os.path.abspath(args.config))
        cert = proxy_cfg.get("cert") or os.path.join(base_dir, "server.crt")
        key = proxy_cfg.get("key") or os.path.join(base_dir, "server.key")
        ensure_cert(cert, key)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(cert, key)

    threads = []
    for spec in listeners:
        t = threading.Thread(target=serve_listener, args=(spec, ssl_ctx), daemon=True)
        t.start()
        threads.append(t)
    log("INFO", "openproto-server pronto (sem token, sem licença)")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log("INFO", "encerrando...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
