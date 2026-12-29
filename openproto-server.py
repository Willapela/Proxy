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
      server.auth.system == true      -> PAM via libpam (serviço "openproto-server",
                                         /etc/pam.d/openproto-server); sem libpam,
                                         fallback para /etc/shadow (spwd/crypt)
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
import ctypes
import ctypes.util
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import struct
import threading
import time
import urllib.request
import urllib.error
import urllib.parse

CONFIG = {}
STATS_FILE = "/etc/openproto/stats.json"
SSH_PORT = 22
RESPONSE_MSG = "DTunnel"
ONLINE = set()
HTTP_ONLINE = set()
SSH_ONLINE = set()
ONLINE_SINCE = {}
SSH_SINCE = {}
ONLINE_LOCK = threading.Lock()
TOTAL = {"connections": 0}
STATS_LOCK = threading.Lock()
# Contexto da porta atual (mensagem/SSH por listener, como no menu original)
_CTX = threading.local()


def ctx_response():
    return getattr(_CTX, "response", None) or RESPONSE_MSG


def ctx_ssh_port():
    return int(getattr(_CTX, "ssh_port", None) or SSH_PORT)


# --------------------------------------------------------------- SlowDNS keys
# O proto usa HC SlowDNS com par X25519 em hex (64 chars):
#   dns.key = privada hex, dns.pub = pública hex derivada.
# Aqui a derivação é X25519(base=9) pura, sem depender de cryptography.
_X25519_P = 2**255 - 19
_X25519_A24 = 121665


def _x25519_clamp(raw32):
    b = bytearray(raw32)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")


def _x25519_pubkey_from_priv(priv_raw):
    k = _x25519_clamp(priv_raw)
    # RFC 7748: x1 = u (base point = 9), nunca muda no loop.
    x1 = 9
    x2, z2, x3, z3, swap = 1, 0, 9, 1, 0
    p = _X25519_P
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = (a * a) % p
        b = (x2 - z2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x3 = ((da + cb) ** 2) % p
        z3 = (x1 * ((da - cb) ** 2)) % p
        x2 = (aa * bb) % p
        z2 = (e * (aa + _X25519_A24 * e)) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    out = (x2 * pow(z2, p - 2, p)) % p
    return out.to_bytes(32, "little")


def _normalize_hex_key(text):
    t = "".join(str(text or "").split()).lower()
    if t.startswith("0x"):
        t = t[2:]
    return t


def dns_pubkey_hex(priv_hex):
    t = _normalize_hex_key(priv_hex)
    if len(t) != 64:
        raise ValueError("chave privada deve ter 64 caracteres hex (32 bytes)")
    raw = bytes.fromhex(t)
    return _x25519_pubkey_from_priv(raw).hex()


def _read_key_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return _normalize_hex_key(f.read())


def _write_key_file(path, hexval, mode):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, (hexval + "\n").encode())
    finally:
        os.close(fd)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def dns_gen_key(priv_file, pub_file):
    priv = os.urandom(32)
    # Mesmo clamp da RFC 7748 na hora de derivar; o arquivo guarda os
    # 32 bytes gerados (hex), como o proto faz.
    priv_hex = priv.hex()
    pub_hex = dns_pubkey_hex(priv_hex)
    _write_key_file(priv_file, priv_hex, 0o600)
    if pub_file:
        _write_key_file(pub_file, pub_hex, 0o644)
    return priv_hex, pub_hex


def dns_resolve_priv_hex(args):
    if getattr(args, "dns_privkey", None):
        return _normalize_hex_key(args.dns_privkey)
    priv_file = getattr(args, "dns_privkey_file", None) or "/etc/openproto/dns.key"
    return _read_key_file(priv_file)


def ensure_dns_keypair_files(priv_file, pub_file):
    """Gera o par se faltar; deriva a pública se só a privada existir.
    Nunca sobrescreve uma privada existente (igual ao menu do proto)."""
    if not priv_file:
        return None
    if not os.path.isfile(priv_file):
        return dns_gen_key(priv_file, pub_file)
    priv_hex = _read_key_file(priv_file)
    pub_hex = dns_pubkey_hex(priv_hex)
    try:
        os.chmod(priv_file, 0o600)
    except OSError:
        pass
    if pub_file:
        cur = _read_key_file(pub_file) if os.path.isfile(pub_file) else ""
        if cur != pub_hex:
            _write_key_file(pub_file, pub_hex, 0o644)
    return priv_hex, pub_hex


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
        now = int(time.time())
        with ONLINE_LOCK:
            combined = set(HTTP_ONLINE) | set(SSH_ONLINE)
            ONLINE.clear()
            ONLINE.update(combined)
            since = {
                u: (ONLINE_SINCE.get(u) or SSH_SINCE.get(u) or now)
                for u in combined
            }
        users_list = sorted(combined)
        users = {u: {"online_since": since[u]} for u in users_list}
        data = {
            "online": len(users_list),
            "users": users,
            "users_online": users_list,
            "online_users": users_list,
            "total_connections": TOTAL["connections"],
            "updated_at": now,
        }
        # Compatibilidade com o formato do proto original: o menu/checkuser
        # dele conta online com `length` do objeto stats inteiro
        # (jq 'if type == "object" then length else 0 end'), ou seja o
        # arquivo é {usuario: {...}, ...}. Gravamos esse objeto como
        # arquivo principal e mantemos os campos acima em stats_full.json
        # + dentro de cada usuário, pra quem lê .online continuar vendo.
        proto_data = {u: {"online_since": since[u]} for u in users_list}
    try:
        os.makedirs(os.path.dirname(STATS_FILE) or ".", exist_ok=True)
        tmp = STATS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(proto_data, f, indent=2)
        os.replace(tmp, STATS_FILE)
        full_path = os.path.join(os.path.dirname(STATS_FILE) or ".", "stats_full.json")
        with open(full_path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(full_path + ".tmp", full_path)
    except OSError:
        pass


def _ssh_users_from_session_dir():
    """Usuários das sessões sshd autenticadas em /run/sshd/session.

    É assim que SSHPlus/checkuser enxergam o cliente: o túnel SSH do APK
    não abre shell/pty, então NÃO aparece no `who` (só utmp com pts),
    mas o sshd cria o arquivo da sessão autenticada. Formato típico:
    /run/sshd/session/<pid>-<usuario>-<data> ou conteudo com USER=.
    Retorna set() se o dir nao existir (fallback pros outros metodos).
    """
    users = set()
    base = "/run/sshd/session"
    try:
        names = os.listdir(base)
    except OSError:
        return users
    for name in names:
        path = os.path.join(base, name)
        try:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("USER="):
                        u = line[5:].strip()
                        if u:
                            users.add(u)
                        break
        except OSError:
            continue
    return users


def _ssh_users_from_ps():
    """Mesma regra do checkuser (count_sessions): so conta sessao real.

    Aceita:  "sshd: usuario" (exato, sem @) e "sshd: usuario@pts/N|notty"
    Ignora:  listener "/usr/sbin/sshd -D", "[priv]"/"[net]" (auxiliares),
             "unknown" (pre-auth) e o dono root da sessao.
    """
    users = set()
    try:
        out = subprocess.run(
            ["ps", "-eo", "user=,args="], capture_output=True, text=True, timeout=5
        ).stdout
    except Exception:
        return users
    for line in out.splitlines():
        if "sshd:" not in line or "/usr/sbin/sshd" in line:
            continue
        rest = line.split("sshd:", 1)[1].strip()
        # pega o primeiro token: "ldk22", "ldk22@notty", "ldk22@pts/0",
        # "ldk22 [priv]", "unknown [priv]"...
        token = rest.split()[0] if rest else ""
        if not token or token in ("[priv]", "[net]", "unknown"):
            continue
        if token.startswith("["):
            continue
        user = token.split("@", 1)[0]
        # Auxiliar tem o token seguinte [priv]/[net]: "sshd: ldk22 [priv]"
        after = rest[len(token):].strip()
        if after.startswith("[priv]") or after.startswith("[net]"):
            continue
        if user and user not in ("root", "unknown", "sshd"):
            users.add(user)
    return users


def _ssh_users_from_who():
    """Fallback antigo via utmp/`who` (so enxerga sessao com shell/pty)."""
    users = set()
    try:
        out = subprocess.run(
            ["who"], capture_output=True, text=True, timeout=5
        ).stdout
    except Exception:
        return users
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        user, tty = parts[0], parts[1]
        if not tty.startswith("pts/"):
            continue
        host = ""
        for tok in reversed(parts):
            if tok.startswith("(") and tok.endswith(")"):
                host = tok[1:-1]
                break
        # Tunel do OpenProto chega no SSH como 127.0.0.1; SSH direto
        # (admin) vem do IP externo e nao deve contar pro checkuser.
        if host and host not in ("127.0.0.1", "::1", "localhost"):
            continue
        if user != "root":
            users.add(user)
    return users


def ssh_online_users():
    """Usuários SSH ativos (sem depender do `who`).

    No modo payload/101 o login acontece dentro do SSH, nao no HTTP.
    O cliente do APK abre tunel SSH sem shell, entao o `who` (utmp)
    nao lista ele — so aparece a sessao admin. Por isso lemos as
    sessoes autenticadas do sshd (/run/sshd/session + processos sshd:),
    que e como SSHPlus/checkuser enxergam o online.
    Retorna None so se TODAS as fontes falharem (mantem estado anterior).
    """
    users = set()
    ok = False
    for fn in (_ssh_users_from_session_dir, _ssh_users_from_ps, _ssh_users_from_who):
        try:
            got = fn()
            ok = True
            users |= set(got or set())
        except Exception:
            continue
    if not ok:
        return None
    # Admin direto nao conta como online do proxy/checkuser.
    users.discard("root")
    users.discard("unknown")
    users.discard("/usr/sbin/sshd")
    return users


def refresh_stats_with_ssh():
    """Reconstrói SSH_ONLINE do zero a cada ciclo (sem usuários presos)."""
    ssh_users = ssh_online_users()
    if ssh_users is None:
        save_stats()
        return set()
    now = int(time.time())
    with ONLINE_LOCK:
        for u in list(SSH_ONLINE):
            if u not in ssh_users:
                SSH_SINCE.pop(u, None)
        for u in ssh_users:
            SSH_SINCE.setdefault(u, now)
        SSH_ONLINE.clear()
        SSH_ONLINE.update(ssh_users)
    save_stats()
    return ssh_users


# ---------------------------------------------------------------- autenticação
PAM_SERVICE = "openproto-server"
_PAM_LOCAL = threading.local()
_LIBPAM = None
_LIBPAM_TRIED = False


def _load_libpam():
    global _LIBPAM, _LIBPAM_TRIED
    if _LIBPAM_TRIED:
        return _LIBPAM
    _LIBPAM_TRIED = True
    for name in ("libpam.so.0", ctypes.util.find_library("pam") or "", "libpam.so"):
        if not name:
            continue
        try:
            _LIBPAM = ctypes.CDLL(name, use_errno=True)
            break
        except OSError:
            continue
    if _LIBPAM is not None:
        _LIBPAM.pam_start.restype = ctypes.c_int
        _LIBPAM.pam_authenticate.restype = ctypes.c_int
        _LIBPAM.pam_acct_mgmt.restype = ctypes.c_int
        _LIBPAM.pam_end.restype = ctypes.c_int
    return _LIBPAM


class _PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class _PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_char_p), ("resp_retcode", ctypes.c_int)]


_PAM_CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(_PamMessage)),
    ctypes.POINTER(ctypes.POINTER(_PamResponse)),
    ctypes.c_void_p,
)


def _pam_conv(num_msg, msg, resp, appdata_ptr):
    # PAM_PROMPT_ECHO_OFF=1 (senha), PAM_PROMPT_ECHO_ON=2 (usuário)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # strdup precisa retornar o ponteiro C cru: o PAM dá free() nele.
        # Se usar restype=c_char_p, o ctypes copia pra bytes do Python e o
        # free() cai em ponteiro inválido (crash).
        libc.strdup.restype = ctypes.c_void_p
        libc.strdup.argtypes = [ctypes.c_char_p]
        libc.calloc.restype = ctypes.c_void_p
        libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        raw = libc.calloc(num_msg, ctypes.sizeof(_PamResponse))
        if not raw:
            return 1
        responses = ctypes.cast(raw, ctypes.POINTER(_PamResponse))
        for i in range(num_msg):
            style = msg[i].contents.msg_style
            if style == 1:
                value = getattr(_PAM_LOCAL, "password", "") or ""
            elif style == 2:
                value = getattr(_PAM_LOCAL, "username", "") or ""
            else:
                value = ""
            dup = libc.strdup(value.encode("utf-8", "ignore"))
            responses[i].resp = ctypes.cast(dup, ctypes.c_char_p) if dup else None
            responses[i].resp_retcode = 0
        resp[0] = responses
        return 0
    except Exception:
        return 1


_PAM_CONV_CB = _PAM_CONV_FUNC(_pam_conv)


class _PamConv(ctypes.Structure):
    _fields_ = [("conv", _PAM_CONV_FUNC), ("appdata_ptr", ctypes.c_void_p)]


def pam_service_name():
    for name in ("openproto-server", "proto-server"):
        if os.path.isfile(f"/etc/pam.d/{name}"):
            return name
    return PAM_SERVICE


def auth_pam(username, password):
    """Valida via libpam (pam_authenticate + pam_acct_mgmt), como o original.
    Retorna True/False, ou None se a libpam não estiver disponível."""
    lib = _load_libpam()
    if lib is None:
        return None
    _PAM_LOCAL.username = username
    _PAM_LOCAL.password = password
    conv = _PamConv(_PAM_CONV_CB, None)
    handle = ctypes.c_void_p()
    ret = lib.pam_start(
        pam_service_name().encode(),
        (username or "").encode("utf-8", "ignore"),
        ctypes.byref(conv),
        ctypes.byref(handle),
    )
    if ret != 0:
        log("WARN", f"PAM pam_start falhou (ret={ret}); usando fallback shadow")
        return None
    try:
        ret = lib.pam_authenticate(handle, 0)
        if ret != 0:
            return False
        ret = lib.pam_acct_mgmt(handle, 0)
        return ret == 0
    except Exception as e:
        log("WARN", f"PAM falhou: {e}")
        return None
    finally:
        try:
            lib.pam_end(handle, ret)
        except Exception:
            pass
        _PAM_LOCAL.username = ""
        _PAM_LOCAL.password = ""


def auth_system(username, password):
    """Usuário do sistema Linux via PAM (libpam). Se a libpam não existir,
    cai para a leitura direta de /etc/shadow (mesma base do pam_unix)."""
    if not username:
        # Sem usuário não há o que autenticar: nega sem chamar o PAM
        # (evita o ruído "user unknown" do pam_unix no log do sistema).
        return False
    pam_result = auth_pam(username, password)
    if pam_result is not None:
        return pam_result
    try:
        import spwd
        import crypt
    except ImportError:
        log("WARN", "libpam e spwd/crypt indisponíveis; auth system negada")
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


def _decode_basic(raw):
    raw = (raw or "").strip()
    if raw.lower().startswith("basic "):
        raw = raw[6:].strip()
    try:
        decoded = base64.b64decode(raw).decode("utf-8", "ignore")
    except Exception:
        return "", ""
    if ":" in decoded:
        user, pw = decoded.split(":", 1)
        return user, pw
    return "", ""


def parse_basic(headers):
    # 1) Proxy-Authorization / Authorization (Basic) — o normal em conexão
    #    direta. Atrás da Cloudflare laranja o Proxy-Authorization é
    #    descartado, por isso as fontes 2-4 abaixo importam.
    for key in ("proxy-authorization", "x-proxy-authorization", "authorization", "x-authorization"):
        raw = headers.get(key) or ""
        if raw:
            user, pw = _decode_basic(raw)
            if user:
                return user, pw
    # 2) Headers extras usados por DTunnel/HTTP Injector (payload) atrás da
    #    Cloudflare — a nuvem laranja preserva estes headers comuns.
    user = (
        headers.get("x-proxy-user") or headers.get("x-user") or headers.get("x-username")
        or headers.get("x-auth-user") or headers.get("x-forwarded-user") or ""
    )
    pw = (
        headers.get("x-proxy-pass") or headers.get("x-pass") or headers.get("x-password")
        or headers.get("x-auth-pass") or headers.get("x-passwd") or ""
    )
    if user:
        return user, pw
    # 3) Cookie de sessão simples: user=...; pass=...
    cookie = headers.get("cookie") or ""
    if cookie:
        parts = {}
        for pair in cookie.split(";"):
            if "=" in pair:
                k, v = pair.strip().split("=", 1)
                parts[k.strip().lower()] = v.strip()
        if parts.get("user"):
            return parts["user"], parts.get("pass") or parts.get("password") or parts.get("passwd") or ""
    # 4) Sec-WebSocket-Protocol: apps de túnel (payload websocket) às vezes
    #    embutem "user.pass" ou Basic base64 nesse header, que a Cloudflare
    #    preserva. Formatos aceitos:
    #      Sec-WebSocket-Protocol: <base64 de user:pass>
    #      Sec-WebSocket-Protocol: user.pass   (primeiro '.' separa)
    #      Sec-WebSocket-Protocol: user:pass
    swp = headers.get("sec-websocket-protocol") or ""
    if swp:
        token = swp.split(",")[0].strip()
        if ":" in token:
            u, p = token.split(":", 1)
            if u:
                return u, p
        if "." in token:
            u, p = token.split(".", 1)
            if u:
                return u, p
        u, p = _decode_basic(token)
        if u:
            return u, p
    return "", ""


def parse_query_credentials(target):
    """Fallback atrás da Cloudflare: ?user=...&pass=... (ou username/password)."""
    if "?" not in target:
        return "", ""
    query = target.split("?", 1)[1]
    params = {}
    for pair in query.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            params[k.strip().lower()] = urllib.parse.unquote(v.strip())
    user = params.get("user") or params.get("username") or params.get("u") or ""
    pw = params.get("pass") or params.get("password") or params.get("passwd") or params.get("p") or ""
    return user, pw


def ssh_delegate_enabled():
    """Quando true, payload vindo pela Cloudflare SEM credencial HTTP abre
    o túnel e deixa o SSH autenticar (comportamento do proto: o 101 vem
    antes, a senha é a do SSH). Ligar com:
      "auth": {"system": true, "ssh_delegate": true}
    ou "proxy": {"tunnel": true}. Desligado por padrão (mais seguro)."""
    auth = CONFIG.get("server", {}).get("auth", {})
    if isinstance(auth, dict) and auth.get("ssh_delegate") is True:
        return True
    return CONFIG.get("proxy", {}).get("tunnel") is True


def is_cf_payload(headers):
    """Request origin-form que chegou pela Cloudflare pedindo Upgrade
    (túnel websocket/payload) — mesmo sem credencial HTTP."""
    tem_cf = any(k in headers for k in ("cf-ray", "cf-connecting-ip", "x-forwarded-proto"))
    upgrade = (headers.get("upgrade") or "").strip().lower()
    tem_upgrade = "websocket" in upgrade or "tls" in upgrade or "h2c" in upgrade
    return bool(tem_cf and tem_upgrade)


def is_payload_tunnel(method, target, headers, username):
    """Modo payload do DTunnel/HTTP Injector: o app manda um GET/POST comum
    (origin-form, ex.: GET /) e espera o servidor responder 200 e abrir o
    túnel cru para o SSH. Atrás da Cloudflare esse request chega como
    GET / com headers cf-*; em conexão direta com headers X-Proxy-* também.
    Requests CONNECT e proxy absoluto (http://...) NÃO entram aqui."""
    if not target.startswith("/"):
        return False
    proxy_cfg = CONFIG.get("proxy", {})
    if proxy_cfg.get("tunnel") is True or proxy_cfg.get("payload_tunnel") is True:
        return True
    flag = (headers.get("x-tunnel") or headers.get("x-payload-mode") or "").strip().lower()
    if flag and flag not in ("0", "false", "no", "off"):
        return True
    tem_cf = any(k in headers for k in ("cf-ray", "cf-connecting-ip", "x-forwarded-proto"))
    tem_cred_header = any(
        k in headers
        for k in ("x-proxy-user", "x-user", "x-username", "x-auth-user", "x-proxy-authorization")
    )
    return bool(username and (tem_cf or tem_cred_header))


# --------------------------------------------------------------------- relay
BHTTP_MAX = 32768

def is_bhttp_request(headers, rest=b""):
    """Detecta cliente BHTTP do DTunnel pelos headers do handshake ou
    pelos primeiros bytes binários (frame [len BE u32][payload])."""
    for k in ("x-bhttp", "x-bhttp-mode", "x-transport", "x-connection-mode"):
        v = (headers.get(k) or "").strip().lower()
        if "bhttp" in v:
            return True
    ua = (headers.get("user-agent") or "").strip().lower()
    if "bhttp" in ua:
        return True
    upgrade = (headers.get("upgrade") or "").strip().lower()
    conn = (headers.get("connection") or "").strip().lower()
    if "websocket" in upgrade or "websocket" in conn:
        return True
    if rest and len(rest) >= 4:
        ln = struct.unpack(">I", rest[:4])[0]
        if 0 < ln <= 1048576:
            return True
    return False

def _bhttp_framed_send(client, data):
    view = memoryview(data)
    off = 0
    while off < len(view):
        chunk = view[off:off+BHTTP_MAX]
        client.sendall(struct.pack(">I", len(chunk)) + bytes(chunk))
        off += len(chunk)

def relay_bhttp(client, upstream, rest=b""):
    # Cliente -> SSH: lê frames [len BE u32][payload], entrega cru ao SSH.
    # A primeira leitura pode trazer bytes crus do handshake/probe:
    # se não couber o framing, encaminha como está.
    def up_pump():
        buf = rest or b""
        try:
            framed = True
            # Aguarda o primeiro frame do cliente (probe do Path Probe)
            # sem bloquear para sempre: se nada chegar, segue em modo cru.
            try:
                client.settimeout(3)
                while len(buf) < 4:
                    chunk = client.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
            except (socket.timeout, TimeoutError):
                framed = False
            finally:
                try:
                    client.settimeout(None)
                except OSError:
                    pass
            if framed and len(buf) >= 4:
                ln = struct.unpack(">I", buf[:4])[0]
                if ln == 0 or ln > 1048576:
                    framed = False
            while True:
                if not framed:
                    if buf:
                        upstream.sendall(buf)
                        buf = b""
                    chunk = client.recv(65536)
                    if not chunk:
                        return
                    upstream.sendall(chunk)
                    continue
                while len(buf) < 4:
                    chunk = client.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                ln = struct.unpack(">I", buf[:4])[0]
                if ln == 0 or ln > 1048576:
                    upstream.sendall(buf)
                    buf = b""
                    framed = False
                    continue
                while len(buf) < 4 + ln:
                    chunk = client.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                upstream.sendall(buf[4:4+ln])
                buf = buf[4+ln:]
        except OSError:
            pass
        finally:
            try:
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
    # SSH -> cliente: enquadra cada leitura como frame BHTTP.
    def down_pump():
        try:
            while True:
                data = upstream.recv(32768)
                if not data:
                    break
                _bhttp_framed_send(client, data)
        except OSError:
            pass
        finally:
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError:
                pass
    t = threading.Thread(target=up_pump, daemon=True)
    t.start()
    down_pump()
    t.join(timeout=2)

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
        # Cliente silencioso pode ser probe BHTTP esperando o banner
        # enquadrado: relay_bhttp enquadra a resposta do SSH e, se o
        # cliente não mandar frame em 3s, cai para o modo cru.
        relay_bhttp(client, upstream)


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

    if not username:
        # Atrás da Cloudflare (nuvem laranja) o Proxy-Authorization some;
        # aceita ?user=...&pass=... como último recurso.
        username, password = parse_query_credentials(target)
    auth_cfg = CONFIG.get("server", {}).get("auth", {})
    if auth_cfg and not authenticate(username, password):
        # Payload pela Cloudflare sem credencial HTTP: se ssh_delegate
        # estiver ligado, responde 101 e tunela pro SSH — quem autentica
        # é o SSH dentro do túnel (igual ao proto original). Sem essa
        # opção, mantém o 407 seguro.
        if (
            not username
            and target.startswith("/")
            and is_cf_payload(headers)
            and ssh_delegate_enabled()
        ):
            ssh_port = ctx_ssh_port()
            try:
                upstream = socket.create_connection(("127.0.0.1", ssh_port), timeout=15)
            except OSError as e:
                send_http(client, 502, "Bad Gateway", f"upstream error: {e}".encode())
                return
            try:
                client.sendall(
                    f"HTTP/1.1 101 {ctx_response()}\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"\r\n".encode()
                )
            except OSError:
                upstream.close()
                return
            log("INFO", f"101 DTunnel (ssh_delegate) {addr} {method} {target[:40]} host={headers.get('host','')!r} cf_ray={headers.get('cf-ray','')!r} -> 127.0.0.1:{ssh_port}")
            with client, upstream:
                # O modo 101/payload e um stream SSH cru, nao BHTTP.
                # relay_bhttp adiciona/remove frames de 4 bytes, corrompendo
                # o banner e a negociacao de cifras do SSH/JSch.
                if rest:
                    upstream.sendall(rest)
                relay(client, upstream)
            return
        send_http(
            client, 407, "Proxy Authentication Required", b"Authentication required",
            extra='Proxy-Authenticate: Basic realm="DTunnel"\r\n',
        )
        cf_ip = headers.get("cf-connecting-ip", "")
        cf_ray = headers.get("cf-ray", "")
        tem_proxy_auth = "proxy-authorization" in headers
        tem_auth = "authorization" in headers
        log(
            "WARN",
            f"auth negada de {addr} user={username!r} method={method} "
            f"target={target[:80]!r} host={headers.get('host', '')!r} "
            f"proxy_auth={tem_proxy_auth} auth={tem_auth} "
            f"cf_ip={cf_ip!r} cf_ray={cf_ray!r} "
            f"headers={','.join(sorted(headers.keys()))}",
        )
        return

    if username:
        with ONLINE_LOCK:
            HTTP_ONLINE.add(username)
            ONLINE_SINCE.setdefault(username, int(time.time()))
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
                if is_bhttp_request(headers, rest):
                    relay_bhttp(client, upstream, rest)
                else:
                    if rest:
                        upstream.sendall(rest)
                    relay(client, upstream)
            return

        # Proxy HTTP absoluto: GET http://host/path
        m = re.match(r"https?://([^/:\s]+)(?::(\d+))?(/.*)?$", target)
        if m and method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
            # Compatibilidade DTunnel/HTTP Injector (payload clássico):
            # o proto original responde 101 DTunnel e trata a conexão como
            # túnel. O curl com -x http://... cai aqui e recebe esse 101,
            # seguido do stream cru (SSH/raw) — não é proxy HTTP comum.
            # Só intercepta request ABSOLUTO autenticado; GET / continua
            # caindo no modo payload/SSH mais abaixo.
            if username and (target.startswith("http://") or target.startswith("https://")):
                ssh_port = ctx_ssh_port()
                try:
                    upstream = socket.create_connection(("127.0.0.1", ssh_port), timeout=15)
                except OSError as e:
                    send_http(client, 502, "Bad Gateway", f"upstream error: {e}".encode())
                    return
                try:
                    client.sendall(
                        f"HTTP/1.1 101 {ctx_response()}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"\r\n".encode()
                    )
                except OSError:
                    upstream.close()
                    return
                log("INFO", f"101 DTunnel {username or '-'} {addr} {method} {target[:80]} -> 127.0.0.1:{ssh_port}")
                with client, upstream:
                    relay_bhttp(client, upstream, rest)
                return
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
        # Modo payload DTunnel/HTTP Injector: GET / autenticado (direto com
        # X-Proxy-* ou via Cloudflare com cf-*) = túnel cru para o SSH.
        if is_payload_tunnel(method, target, headers, username):
            ssh_port = ctx_ssh_port()
            try:
                upstream = socket.create_connection(("127.0.0.1", ssh_port), timeout=15)
            except OSError as e:
                send_http(client, 502, "Bad Gateway", f"upstream error: {e}".encode())
                return
            try:
                if is_bhttp_request(headers, rest):
                    client.sendall(
                        f"HTTP/1.1 101 {ctx_response()}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"\r\n".encode()
                    )
                else:
                    client.sendall(
                        f"HTTP/1.1 200 OK\r\nServer: {ctx_response()}\r\n\r\n".encode()
                    )
            except OSError:
                upstream.close()
                return
            log("INFO", f"payload tunnel {username or '-'} {addr} -> 127.0.0.1:{ssh_port}")
            with client, upstream:
                relay_bhttp(client, upstream, rest)
            return
        body = f"{ctx_response()}\r\nopenproto-server (proxy aberto, sem token)\r\n".encode()
        send_http(client, 200, "OK", body)
    finally:
        if username:
            with ONLINE_LOCK:
                HTTP_ONLINE.discard(username)
                ONLINE_SINCE.pop(username, None)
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
            # BHTTP direto: primeiros 4 bytes = length BE plausível do frame do cliente
            if len(first) >= 4:
                ln0 = struct.unpack(">I", first[:4])[0]
                if 0 < ln0 <= 32768 and len(first) >= 4:
                    try:
                        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        probe.connect(("127.0.0.1", ctx_ssh_port()))
                        with client, probe:
                            relay_bhttp(client, probe, first)
                        return
                    except OSError:
                        pass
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
    ap.add_argument("--dns-gen-key", action="store_true", help="gera par X25519 do SlowDNS e sai")
    ap.add_argument("--dns-pubkey", action="store_true", help="imprime a pública X25519 da privada e sai")
    ap.add_argument("--dns-sniff-timeout-ms", type=int, default=None)
    args = ap.parse_args()

    if args.version:
        print("openproto-server 1.0.0")
        return 0
    if args.validate:
        print("token validation disabled (open server)")
        return 0
    if args.dns_gen_key or args.dns_pubkey:
        # Compatível com o proto: privada em /etc/openproto/dns.key
        # (ou --dns-privkey-file), pública em dns.pub (ou --dns-pubkey-file).
        priv_file = args.dns_privkey_file or "/etc/openproto/dns.key"
        pub_file = args.dns_pubkey_file or "/etc/openproto/dns.pub"
        try:
            if args.dns_gen_key:
                priv_hex, pub_hex = dns_gen_key(priv_file, pub_file)
                print(pub_hex)
            else:
                priv_hex = dns_resolve_priv_hex(args)
                pub_hex = dns_pubkey_hex(priv_hex)
                print(pub_hex)
                if args.dns_pubkey_file:
                    _write_key_file(args.dns_pubkey_file, pub_hex, 0o644)
        except Exception as e:
            print(f"erro ao gerar/derivar chave SlowDNS: {e}", file=sys.stderr)
            return 1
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
        server_cfg["auth"] = {"system": True, "ssh_delegate": True}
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
    # SlowDNS ligado: garante dns.key/dns.pub (pública derivada da privada)
    dns_cfg = CONFIG.get("dns", {}) or {}
    if dns_cfg.get("enabled"):
        _privf = args.dns_privkey_file or dns_cfg.get("privkey_file") or "/etc/openproto/dns.key"
        _pubf = args.dns_pubkey_file or dns_cfg.get("pubkey_file") or "/etc/openproto/dns.pub"
        try:
            ensure_dns_keypair_files(_privf, _pubf)
        except Exception as e:
            log("WARN", f"nao foi possivel gerar/derivar chave SlowDNS: {e}")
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

    def _stats_loop():
        # O checkuser lê o stats.json do disco. No túnel payload o usuário
        # só existe na sessão SSH, então mescla `who` a cada 15s.
        while True:
            time.sleep(15)
            try:
                refresh_stats_with_ssh()
            except Exception:
                pass

    threading.Thread(target=_stats_loop, daemon=True).start()
    log("INFO", "openproto-server pronto (sem token, sem licença)")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log("INFO", "encerrando...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
