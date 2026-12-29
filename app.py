#!/usr/bin/env python3
import os, sys, json, subprocess, secrets, string, time, re, hashlib, hmac, requests, threading, base64, ipaddress, zipfile, io, sqlite3, tempfile
import concurrent.futures
from flask import Flask, render_template, request, redirect, url_for, flash, Response, stream_with_context, send_from_directory, session, jsonify
from flask.sessions import SecureCookieSessionInterface
from datetime import datetime, timedelta
from urllib.parse import urlparse, quote
from collections import defaultdict
import shlex
import copy

# 全局高性能 HTTP 连接池 Session（复用 TCP/TLS 保持长连接，大幅降低 Keycloak REST API 往返延迟）
_HTTP_SESSION = requests.Session()
_HTTP_ADAPTER = requests.adapters.HTTPAdapter(pool_connections=30, pool_maxsize=100, max_retries=1)
_HTTP_SESSION.mount('http://', _HTTP_ADAPTER)
_HTTP_SESSION.mount('https://', _HTTP_ADAPTER)

# 配置文件路径

CONFIG_FILE = "/opt/keycloak-auth-manager/config.json"
DATA_FILE = "/opt/keycloak-auth-manager/data.json"
ENCRYPTION_KEY_FILE = "/opt/keycloak-auth-manager/encryption.key"

# 加密模块加载（支持 Fernet，缺失时安全回退，防止崩溃）
CIPHER_AVAILABLE = False

def _in_test_env():
    """判定当前是否处于单测/工具化调用环境（避免测试触碰生产密钥与系统文件）"""
    return bool(os.environ.get('TESTING') or 'unittest' in sys.modules or 'pytest' in sys.modules)

try:
    from cryptography.fernet import Fernet
    _is_test_env = _in_test_env()
    _key_file = ENCRYPTION_KEY_FILE
    # 测试环境一律使用 /tmp 独立密钥，即使生产目录可写也不触碰（修复测试对生产不隔离）
    if _is_test_env:
        _key_file = '/tmp/test_encryption.key'

    if not os.path.exists(_key_file):
        os.makedirs(os.path.dirname(_key_file), exist_ok=True)
        key = Fernet.generate_key()
        with open(_key_file, 'wb') as f:
            f.write(key)
        try:
            os.chmod(_key_file, 0o600)
        except Exception:
            pass

    if os.path.exists(_key_file):
        with open(_key_file, 'rb') as f:
            fernet_key = f.read().strip()
        cipher = Fernet(fernet_key)
        CIPHER_AVAILABLE = True
except Exception as e:
    print(f"提示: cryptography 模块未就绪 ({e})，使用内置兼容模式。")

_ENCRYPT_WARNED = False

def encrypt_val(val):
    global _ENCRYPT_WARNED
    if not val: return ""
    if CIPHER_AVAILABLE:
        try:
            return cipher.encrypt(val.encode('utf-8')).decode('utf-8')
        except Exception as e:
            print("加密失败:", str(e))
            return val
    if not _ENCRYPT_WARNED:
        _ENCRYPT_WARNED = True
        print("安全警告: cryptography 模块不可用，密码与密钥将以明文写入配置文件！请尽快执行: pip3 install cryptography")
    return val

def decrypt_val(val, fallback_empty=False):
    if not val: return ""
    if not isinstance(val, str) or not val.startswith("gAAAA"):
        return val
    if CIPHER_AVAILABLE:
        try:
            return cipher.decrypt(val.encode('utf-8')).decode('utf-8')
        except Exception:
            # 密钥文件被删除/更换或数据损坏：显式告警，便于排查站点 secret 静默失效
            print("解密失败: 密钥可能已被更换或删除，相关凭据将无法还原（站点 secret 可能需要重置）")
            return "" if fallback_empty else val
    return "" if fallback_empty else val

# 配置变量（从 config.json 加载，无默认值）
KEYCLOAK_URL = ""
KEYCLOAK_ADMIN = ""
KEYCLOAK_PASSWORD = ""
KEYCLOAK_CONTAINER = "keycloak"
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = ""
ONEPANEL_API_KEY = ""
ONEPANEL_PORT = 40455
WEB_PORT = 8088
CLOUDFLARE_API_TOKEN = ""
CLOUDFLARE_SERVER_IP = ""
CLOUDFLARE_PROXIED = False
SESSION_TTL_DAYS = 30
SSO_REDIS_CONTAINER = "oauth2-proxy-redis"
SSO_REDIS_PORT = 6389

_CACHED_PUBLIC_IP = None
_CACHED_PUBLIC_IP_TIME = 0
TRUSTED_PROXIES = []

# ─── 数据与并发线程安全锁 ───
_data_lock = threading.RLock()
_sso_container_lock = threading.RLock()
_nginx_lock = threading.RLock()
_oidc_meta_lock = threading.RLock()
_PERM_QUERY_STATE = threading.local()
_login_fail_lock = threading.Lock()
_login_fail_records = defaultdict(list)   # {ip: [timestamp, ...]}
LOGIN_RATE_WINDOW = 300   # 5 分钟滑动窗口
LOGIN_RATE_MAX_FAIL = 10  # 窗口内最多失败 10 次

def _normalize_valid_ip(ip_str):
    if not ip_str or not isinstance(ip_str, str):
        return ""
    s = ip_str.strip().strip("[]")
    if not s or len(s) > 64:
        return ""
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""

def _is_trusted_proxy_ip(ip_str):
    """判定是否为受信任的反向代理来源（默认仅信任本地回环地址，以及 config.json 中显式配置的 trusted_proxies）"""
    if not ip_str or ip_str == '0.0.0.0':
        return False
    if ip_str in ('127.0.0.1', '::1', 'localhost'):
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip().strip("[]"))
        if ip_obj.is_loopback:
            return True
        if TRUSTED_PROXIES:
            for item in TRUSTED_PROXIES:
                entry = str(item or "").strip()
                if not entry:
                    continue
                try:
                    if "/" in entry:
                        if ip_obj in ipaddress.ip_network(entry, strict=False):
                            return True
                    elif ip_obj == ipaddress.ip_address(entry.strip("[]")):
                        return True
                except ValueError:
                    continue
        return False
    except Exception:
        return False

def _get_client_ip():
    """安全获取真实客户端 IP：从受信任反代链最右侧向左回溯取首个非受信合法 IP，拒绝畸形伪造头部污染内存表"""
    raw_remote = (request.remote_addr or '0.0.0.0').strip()
    remote = _normalize_valid_ip(raw_remote) or '0.0.0.0'
    xff = request.headers.get('X-Forwarded-For', '')
    candidates = [c.strip() for c in xff.split(',') if c.strip()] if xff else []
    if candidates and _is_trusted_proxy_ip(remote):
        current = remote
        idx = len(candidates) - 1
        while _is_trusted_proxy_ip(current) and idx >= 0:
            cand_ip = _normalize_valid_ip(candidates[idx])
            if not cand_ip:
                break
            current = cand_ip
            idx -= 1
        if current:
            return current
    if _is_trusted_proxy_ip(remote):
        x_real = _normalize_valid_ip(request.headers.get('X-Real-IP', ''))
        if x_real:
            return x_real
    return remote

def _is_rate_limited(ip):
    now = time.time()
    with _login_fail_lock:
        records = _login_fail_records[ip]
        # 清理过期记录
        _login_fail_records[ip] = [t for t in records if now - t < LOGIN_RATE_WINDOW]
        return len(_login_fail_records[ip]) >= LOGIN_RATE_MAX_FAIL

def _record_fail(ip):
    now = time.time()
    with _login_fail_lock:
        _login_fail_records[ip].append(now)
        # 限制内存表上限，防止伪造海量 XFF IP 撑爆内存
        if len(_login_fail_records) > 10000:
            for k in list(_login_fail_records.keys()):
                rec = [t for t in _login_fail_records[k] if now - t < LOGIN_RATE_WINDOW]
                if rec:
                    _login_fail_records[k] = rec
                else:
                    _login_fail_records.pop(k, None)
            if len(_login_fail_records) > 10000:
                _login_fail_records.clear()

def _reset_fail(ip):
    with _login_fail_lock:
        _login_fail_records.pop(ip, None)

# ─── 域名与目标主机格式白名单校验（防路径遍历、任意文件写与 Nginx 注入，修复S7/S8/N3）───
DOMAIN_RE = re.compile(r'^[a-z0-9]([a-z0-9\-\.]{0,253}[a-z0-9])?$')
SINGLE_HOST_RE = re.compile(r'^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$')

def is_valid_domain(domain):
    """严格校验多级 DNS 域名格式（至少包含一个点），防止路径遍历、换行注入及单标签非法根域 Cookie"""
    if not domain or not isinstance(domain, str):
        return False
    if any(c in domain for c in ['\n', '\r', ' ', '\t', '/', '\\', '..', ';', '$', '`', '{', '}']):
        return False
    d = domain.strip().lower()
    if '.' not in d or len(d) > 253 or not DOMAIN_RE.fullmatch(d):
        return False
    labels = d.rstrip('.').split('.')
    return len(labels) >= 2 and all(0 < len(label) <= 63 and not label.startswith('-') and not label.endswith('-')
                                    for label in labels)

def is_valid_target_host(host):
    """严格校验后端目标主机格式，支持合法域名、Docker 单标签服务名、localhost、IPv4 及 IPv6，严禁注入字符"""
    if not host or not isinstance(host, str):
        return False
    # 优先在原始字符串上校验恶意字符（防止 strip 吞噬结尾换行/回车）
    if any(c in host for c in ['\n', '\r', ';', '{', '}', ' ', '\t', '"', "'", '\\', '$', '`', '<', '>']):
        return False
    h = host.strip().strip("[]").lower()
    if h == "localhost" or SINGLE_HOST_RE.fullmatch(h) or is_valid_domain(h):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def get_server_public_ip():
    global _CACHED_PUBLIC_IP, _CACHED_PUBLIC_IP_TIME
    if CLOUDFLARE_SERVER_IP and CLOUDFLARE_SERVER_IP.strip():
        return CLOUDFLARE_SERVER_IP.strip()
    now = time.time()
    if _CACHED_PUBLIC_IP and (now - _CACHED_PUBLIC_IP_TIME < 300):
        return _CACHED_PUBLIC_IP
    ip_services = [
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
        "https://checkip.amazonaws.com"
    ]
    for s in ip_services:
        try:
            r = _HTTP_SESSION.get(s, timeout=3)
            if r.status_code == 200:
                ip = r.text.strip()
                if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ip):
                    _CACHED_PUBLIC_IP = ip
                    _CACHED_PUBLIC_IP_TIME = now
                    return ip
        except Exception:
            continue
    return ""

def run_cmd_args(args, input_text=None):
    # 安全地以列表形式调用命令，不经过 Shell（支持通过 stdin 传递敏感凭据，避免命令行参数明文暴露）
    try:
        r = subprocess.run(args, input=input_text, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=30)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as exc:
        return 124, exc.stdout or "", f"命令执行超过 30 秒，已终止: {args[0]}"
    except OSError as exc:
        return 127, "", str(exc)

def atomic_write_json(path, value, mode=0o600):
    """同目录临时文件加原子替换，避免进程中断留下截断的 JSON。"""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=directory,
                                         prefix=".tmp-", delete=False) as f:
            tmp_path = f.name
            json.dump(value, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        tmp_path = None
        try:
            dir_fd = os.open(directory, os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except (AttributeError, OSError):
            pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

def _read_json_file_safe(path, strict=False):
    """安全读取 JSON 配置文件；若非空文件损坏则自动创建备份，strict=True 时拒绝静默回退为空字典防止抹空数据"""
    if not path or not os.path.exists(path):
        return {}
    try:
        if os.path.getsize(path) == 0:
            return {}
        with open(path, "r", encoding="utf-8") as f:
            parsed = json.load(f)
        if not isinstance(parsed, dict):
            raise ValueError("JSON 根节点不是对象字典")
        return parsed
    except Exception as exc:
        try:
            bak_path = f"{path}.corrupt.{int(time.time())}.bak"
            import shutil as _shutil
            _shutil.copy2(path, bak_path)
            os.chmod(bak_path, 0o600)
            print(f"严重警告: 配置文件 {path} 读取/解析异常 ({exc})，已备份至 {bak_path}")
        except Exception:
            print(f"严重警告: 配置文件 {path} 读取/解析异常 ({exc})")
        if strict:
            raise RuntimeError(f"配置文件 {os.path.basename(path)} 解析失败，已中止写入以保护存量数据")
        return None

def _ensure_hosts_nat_loopback_async(kc_url):
    """异步检测并补充云服务器公网 NAT 回环 /etc/hosts 映射，避免阻塞配置锁"""
    if not kc_url or _in_test_env():
        return
    def _worker():
        try:
            import socket
            _host = urlparse(kc_url).hostname
            if _host and _host not in ('localhost', '127.0.0.1') and not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', _host):
                _resolved = socket.gethostbyname(_host)
                _pub = get_server_public_ip()
                if _pub and _resolved == _pub:
                    if os.path.exists('/etc/hosts') and os.access('/etc/hosts', os.W_OK):
                        with open('/etc/hosts', 'r', encoding='utf-8', errors='ignore') as _hf:
                            _hcontent = _hf.read()
                        if not re.search(rf'(?:^|\s){re.escape(_host)}(?:\s|$)', _hcontent):
                            with open('/etc/hosts', 'a', encoding='utf-8') as _hf:
                                _hf.write(f"\n127.0.0.1 {_host}\n")
                            print(f"已自动补充 /etc/hosts 回环映射: 127.0.0.1 -> {_host}")
        except Exception:
            pass
    threading.Thread(target=_worker, daemon=True).start()

def load_config():
    global KEYCLOAK_URL, KEYCLOAK_ADMIN, KEYCLOAK_PASSWORD, KEYCLOAK_CONTAINER
    global ADMIN_USERNAME, ADMIN_PASSWORD
    global WEB_PORT, ONEPANEL_API_KEY, ONEPANEL_PORT
    global CLOUDFLARE_API_TOKEN, CLOUDFLARE_SERVER_IP, CLOUDFLARE_PROXIED, TRUSTED_PROXIES
    global SESSION_TTL_DAYS, SSO_REDIS_PORT
    try:
        if not os.path.exists(CONFIG_FILE):
            return
        with _data_lock:
            cfg = _read_json_file_safe(CONFIG_FILE, strict=False)
            if cfg is None:
                return

        raw_password = cfg.get("keycloak_password", "")
        raw_console_user = cfg.get("console_username", "admin").strip()
        # 修复 N1：同时兼容读取 console_password 与 admin_password
        raw_console_pwd = cfg.get("console_password", "") or cfg.get("admin_password", "")
        raw_api_key = cfg.get("onepanel_api_key", "")
        raw_cf_token = cfg.get("cloudflare_api_token", "")

        kc_password = decrypt_val(raw_password)
        admin_username = raw_console_user or "admin"
        if raw_console_pwd:
            admin_password = decrypt_val(raw_console_pwd)
        elif kc_password:
            admin_password = kc_password
        else:
            # 锁外嗅探运行中的 Keycloak 容器初始管理员密码，避免阻塞 _data_lock
            admin_password = ""
            if not _in_test_env():
                try:
                    rc_env, out_env, _ = run_cmd_args(["docker", "inspect", cfg.get("keycloak_container", "keycloak"), "--format", "{{range .Config.Env}}{{println .}}{{end}}"])
                    if rc_env == 0 and out_env:
                        for line in out_env.splitlines():
                            if line.startswith("KC_BOOTSTRAP_ADMIN_PASSWORD=") or line.startswith("KEYCLOAK_ADMIN_PASSWORD="):
                                admin_password = line.split("=", 1)[1].strip()
                                break
                except Exception:
                    admin_password = ""

        onepanel_api_key = decrypt_val(raw_api_key)
        cf_api_token = decrypt_val(raw_cf_token)
        cf_server_ip = cfg.get("cloudflare_server_ip", "")
        cf_proxied = bool(cfg.get("cloudflare_proxied", False))
        raw_tp = cfg.get("trusted_proxies")
        trusted_proxies = list(raw_tp) if isinstance(raw_tp, list) else []

        need_rewrite = False
        if raw_password and not raw_password.startswith("gAAAA"):
            cfg["keycloak_password"] = encrypt_val(raw_password)
            need_rewrite = True
        if raw_console_pwd and not raw_console_pwd.startswith("gAAAA"):
            cfg["console_password"] = encrypt_val(raw_console_pwd)
            cfg["admin_password"] = encrypt_val(raw_console_pwd)
            need_rewrite = True
        if raw_api_key and not raw_api_key.startswith("gAAAA"):
            cfg["onepanel_api_key"] = encrypt_val(raw_api_key)
            need_rewrite = True
        if raw_cf_token and not raw_cf_token.startswith("gAAAA"):
            cfg["cloudflare_api_token"] = encrypt_val(raw_cf_token)
            need_rewrite = True

        raw_url = cfg.get("keycloak_url", "").strip()
        if raw_url:
            if not raw_url.startswith("http://") and not raw_url.startswith("https://"):
                raw_url = "https://" + raw_url
            raw_url = raw_url.rstrip("/")

        kc_admin = cfg.get("keycloak_admin", "")
        kc_container = cfg.get("keycloak_container", "keycloak")
        web_port = cfg.get("web_port", 8088)
        onepanel_port = cfg.get("onepanel_port", 40455)
        try:
            ttl_days = int(cfg.get("session_ttl_days", 30))
            if not (1 <= ttl_days <= 365):
                ttl_days = 30
        except (ValueError, TypeError):
            ttl_days = 30
        try:
            redis_port = int(cfg.get("sso_redis_port", 6389))
            if not (1 <= redis_port <= 65535):
                redis_port = 6389
        except (ValueError, TypeError):
            redis_port = 6389

        with _data_lock:
            KEYCLOAK_PASSWORD = kc_password
            ADMIN_USERNAME = admin_username
            ADMIN_PASSWORD = admin_password
            ONEPANEL_API_KEY = onepanel_api_key
            CLOUDFLARE_API_TOKEN = cf_api_token
            CLOUDFLARE_SERVER_IP = cf_server_ip
            CLOUDFLARE_PROXIED = cf_proxied
            TRUSTED_PROXIES = trusted_proxies
            KEYCLOAK_URL = raw_url
            KEYCLOAK_ADMIN = kc_admin
            KEYCLOAK_CONTAINER = kc_container
            WEB_PORT = web_port
            ONEPANEL_PORT = onepanel_port
            SESSION_TTL_DAYS = ttl_days
            SSO_REDIS_PORT = redis_port
            if 'app' in globals() and globals()['app'] is not None:
                globals()['app'].permanent_session_lifetime = timedelta(days=ttl_days)
            if need_rewrite:
                atomic_write_json(CONFIG_FILE, cfg)

        if raw_url and not _in_test_env():
            _ensure_hosts_nat_loopback_async(raw_url)
    except Exception as e:
        print("加载配置失败:", str(e))

load_config()

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024  # 限制最大上传体积 32MB，防止超大请求体耗尽内存
app.permanent_session_lifetime = timedelta(days=SESSION_TTL_DAYS)

def _is_request_https():
    """判断当前请求是否运行在 HTTPS / TLS 之下（兼容多级反向代理 X-Forwarded-Proto: https, http）"""
    if request.is_secure:
        return True
    xfp = request.headers.get('X-Forwarded-Proto', '')
    first_proto = xfp.split(',')[0].strip().lower() if xfp else ''
    return first_proto == 'https'

class RequestAwareSessionInterface(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        # 反向代理终止 TLS 时依据其协议头设置 Secure；HTTP 直连仍可用于首次部署。
        return _is_request_https()

app.session_interface = RequestAwareSessionInterface()
# 修复：使用固定的或持久化的 secret_key，测试环境隔离且异常时显式生成临时密钥防止 session 不可用
_secret_key_file = '/tmp/test_secret.key' if _in_test_env() else '/opt/keycloak-auth-manager/secret.key'
try:
    if not os.path.exists(_secret_key_file):
        os.makedirs(os.path.dirname(_secret_key_file), exist_ok=True)
        with open(_secret_key_file, 'w') as f:
            f.write(secrets.token_hex(32))
        try:
            os.chmod(_secret_key_file, 0o600)
        except Exception:
            pass
    with open(_secret_key_file, 'r') as f:
        app.secret_key = f.read().strip()
except Exception as e:
    app.secret_key = secrets.token_hex(32)
    print(f"警告: 无法读取持久化 secret_key，使用随机密钥 ({e})")
# Session Cookie 安全配置（HttpOnly + SameSite 防劫持）
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

@app.after_request
def set_csrf_cookie(response):
    """将 CSRF token 设置为非 HttpOnly Cookie，供前端 JS 读取并在 POST 请求中附带（Double Submit Cookie 模式）"""
    if session.get('logged_in') and session.get('csrf_token'):
        is_https = _is_request_https()
        cookie_kwargs = {
            'httponly': False,
            'secure': is_https,
            'path': '/',
            'max_age': int(SESSION_TTL_DAYS) * 86400
        }
        try:
            response.set_cookie(
                'csrf_token',
                session['csrf_token'],
                samesite='Lax',
                **cookie_kwargs
            )
        except TypeError:
            # 兼容低版本 Werkzeug / Flask（如 Python 3.6 / Werkzeug < 0.15 不支持 samesite 参数）
            response.set_cookie(
                'csrf_token',
                session['csrf_token'],
                **cookie_kwargs
            )
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    if _is_request_https():
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
    return response

@app.before_request
def check_auth():
    # 静态资源与原生客户端只读发现/Passkey 认证端点放行（内部自带速率限制与 WebAuthn 密码学验签）
    if (request.path.startswith('/static/')
            or request.path in ('/favicon.ico', '/favicon.svg')
            or request.path in (
                '/native-auth/.well-known/openid-configuration',
                '/native-auth/jwks.json',
                '/native-auth/passkey/options',
                '/native-auth/passkey/verify',
                '/native-auth/passkey/refresh',
            )):
        return None

    # ─── 漏洞 S1 彻底封堵：系统未初始化管理密码时，强制阻断所有数据接口与页面，仅允许访问初始化向导 ───
    if not ADMIN_PASSWORD:
        if request.path in ('/init_password', '/api/init_password'):
            return None
        if request.path.startswith('/api/'):
            return Response(json.dumps({
                "success": False,
                "error": "控制台尚未初始化管理密码，所有数据接口已安全锁定。请先访问控制台完成首次密码初始化。",
                "code": 403,
                "need_init": True
            }), status=403, mimetype="application/json")
        return redirect(url_for('init_password_page'))

    # 已设密码但访问初始化页面或接口，页面跳转登录，API 返回明确 JSON 409
    if request.path == '/init_password':
        return redirect(url_for('login_page'))
    if request.path == '/api/init_password':
        return jsonify({"success": False, "error": "系统已初始化管理密码，禁止重复初始化"}), 409

    # 登录页放行
    if request.path == '/login':
        return None

    # 检查 session 登录态
    if session.get('logged_in') and session.get('user') == ADMIN_USERNAME:
        if not session.permanent:
            session.permanent = True
        # ─── 漏洞#9 修复：POST 写操作强制校验 CSRF token ───
        if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            session_token = session.get('csrf_token', '')
            json_body = request.get_json(silent=True) if request.is_json else None
            json_csrf = json_body.get('_csrf_token', '') if isinstance(json_body, dict) else ''
            form_token = (request.form.get('_csrf_token', '') or
                          request.headers.get('X-CSRF-Token', '') or
                          request.headers.get('X-CSRFToken', '') or
                          request.headers.get('X-Csrf-Token', '') or
                          request.args.get('_csrf_token', '') or
                          json_csrf or '')
            if not session_token or not form_token or not hmac.compare_digest(str(session_token), str(form_token)):
                if request.path.startswith('/api/'):
                    return Response(json.dumps({"success": False, "error": "CSRF token 校验失败，请刷新页面后重试", "code": 403}),
                                    status=403, mimetype="application/json")
                flash("请求校验失败，请刷新页面后重试", "danger")
                return redirect(url_for('index'))
        return None

    # 检查 HTTP Basic Auth（必须在 ADMIN_PASSWORD 存在且非空时才允许匹配）
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Basic ") and ADMIN_PASSWORD:
        client_ip = _get_client_ip()
        if _is_rate_limited(client_ip):
            return Response(json.dumps({"success": False, "error": "登录尝试过于频繁，请 5 分钟后再试", "code": 429}),
                            status=429, mimetype="application/json")
        try:
            auth_decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
            u, p = auth_decoded.split(":", 1)
            if hmac.compare_digest(u, ADMIN_USERNAME) and len(p) > 0 and hmac.compare_digest(p, ADMIN_PASSWORD):
                _reset_fail(client_ip)
                session['logged_in'] = True
                session['user'] = ADMIN_USERNAME
                if 'csrf_token' not in session:
                    session['csrf_token'] = secrets.token_hex(32)
                return None
            else:
                _record_fail(client_ip)
        except Exception:
            pass

    if request.path.startswith('/api/'):
        return Response(json.dumps({"success": False, "error": "未授权访问，请先登录控制台", "code": 401}),
                        status=401, mimetype="application/json")

    return redirect(url_for('login_page', next=request.path))

def _safe_redirect_url(next_url):
    """漏洞#2 修复：安全过滤重定向 URL，防止 Open Redirect（包括反斜杠与双斜杠绕过）"""
    if not next_url or not isinstance(next_url, str):
        return '/'
    if next_url.startswith('//') or '\\' in next_url or any(ord(ch) < 32 for ch in next_url):
        return '/'
    parsed = urlparse(next_url)
    # 拒绝含有 scheme 或 netloc 的 URL（如 //evil.com、https://evil.com、/\evil.com）
    if parsed.scheme or parsed.netloc:
        return '/'
    if not next_url.startswith('/'):
        return '/'
    return next_url

@app.route('/init_password', methods=['GET', 'POST'])
def init_password_page():
    global ADMIN_PASSWORD
    if ADMIN_PASSWORD:
        return redirect(url_for('login_page'))

    if request.method == 'POST':
        client_ip = _get_client_ip()
        if _is_rate_limited(client_ip):
            flash("尝试过于频繁，请 5 分钟后再试", "danger")
            return render_template('init_password.html')
        _record_fail(client_ip)

        pwd = request.form.get('password', '').strip()
        pwd_confirm = request.form.get('password_confirm', '').strip()
        if not pwd or len(pwd) < 6:
            flash("管理员密码长度至少需要 6 个字符", "danger")
            return render_template('init_password.html')
        if pwd != pwd_confirm:
            flash("两次输入的密码不一致", "danger")
            return render_template('init_password.html')
        _reset_fail(client_ip)

        with _data_lock:
            if ADMIN_PASSWORD:
                flash("系统已完成初始化", "danger")
                return redirect(url_for('login_page'))
            cfg = {}
            if os.path.exists(CONFIG_FILE):
                try:
                    with open(CONFIG_FILE, 'r') as f:
                        cfg = json.load(f)
                except Exception:
                    pass
            enc_pwd = encrypt_val(pwd)
            cfg['console_password'] = enc_pwd
            cfg['admin_password'] = enc_pwd
            atomic_write_json(CONFIG_FILE, cfg)
            load_config()

        session['logged_in'] = True
        session['user'] = ADMIN_USERNAME
        session['csrf_token'] = secrets.token_hex(32)
        flash("管理员密码初始化成功！欢迎使用 Keycloak Auth Manager", "success")
        return redirect('/')

    return render_template('init_password.html')

@app.route('/api/init_password', methods=['POST'])
def api_init_password():
    global ADMIN_PASSWORD
    if ADMIN_PASSWORD:
        return jsonify({"success": False, "error": "系统已初始化管理密码，禁止重复初始化"}), 409

    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return jsonify({"success": False, "error": "尝试过于频繁，请 5 分钟后再试"}), 429
    _record_fail(client_ip)

    req_json = request.get_json(silent=True)
    req_data = req_json if isinstance(req_json, dict) else request.form
    pwd = (req_data.get('password') or '').strip()
    pwd_confirm = (req_data.get('password_confirm') or '').strip()

    if not pwd or len(pwd) < 6:
        return jsonify({"success": False, "error": "密码长度至少需 6 个字符"}), 400
    if pwd != pwd_confirm:
        return jsonify({"success": False, "error": "两次输入的密码不一致"}), 400
    _reset_fail(client_ip)

    with _data_lock:
        if ADMIN_PASSWORD:
            return jsonify({"success": False, "error": "系统已初始化管理密码，禁止重复初始化"}), 409
        cfg = {}
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, 'r') as f:
                    cfg = json.load(f)
            except Exception:
                pass
        enc_pwd = encrypt_val(pwd)
        cfg['console_password'] = enc_pwd
        cfg['admin_password'] = enc_pwd
        atomic_write_json(CONFIG_FILE, cfg)
        load_config()

    session.permanent = True
    session['logged_in'] = True
    session['user'] = ADMIN_USERNAME
    session['csrf_token'] = secrets.token_hex(32)
    return jsonify({"success": True, "message": "管理员密码初始化成功"})

@app.route('/login', methods=['GET', 'POST'])
def login_page():
    if not ADMIN_PASSWORD:
        return redirect(url_for('init_password_page'))

    if request.method == 'POST':
        client_ip = _get_client_ip()
        # ─── 漏洞#10 修复：速率限制检查 ───
        if _is_rate_limited(client_ip):
            flash("登录尝试过于频繁，请 5 分钟后再试", "danger")
            return render_template('login.html', username='', csrf_token=session.get('csrf_token', ''))

        user = request.form.get('username', '').strip()
        pwd = request.form.get('password', '').strip()
        next_url = _safe_redirect_url(request.args.get('next', '/'))

        user_matched = hmac.compare_digest(user, ADMIN_USERNAME) or (bool(KEYCLOAK_ADMIN) and hmac.compare_digest(user, KEYCLOAK_ADMIN))
        if ADMIN_PASSWORD and user_matched and hmac.compare_digest(pwd, ADMIN_PASSWORD):
            _reset_fail(client_ip)
            session.permanent = True
            session['logged_in'] = True
            session['user'] = ADMIN_USERNAME
            # 生成会话级 CSRF token
            session['csrf_token'] = secrets.token_hex(32)
            flash("登录成功", "success")
            return redirect(next_url)
        else:
            _record_fail(client_ip)
            if 'csrf_token' not in session:
                session['csrf_token'] = secrets.token_hex(32)
            flash("用户名或密码错误", "danger")
            return render_template('login.html', username=user, csrf_token=session.get('csrf_token', ''))

    if session.get('logged_in') and session.get('user') == ADMIN_USERNAME:
        return redirect('/')
    # 确保 session 中有 csrf_token
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return render_template('login.html', username=ADMIN_USERNAME, csrf_token=session.get('csrf_token', ''))

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    flash("已成功退出登录", "success")
    return redirect(url_for('login_page'))


# 线程安全且支持断点重连的日志缓冲区
MAX_LOG_HISTORY = 500
log_history = []
log_seq = 0
logs_lock = threading.Lock()

def check_domain_ssl_enabled(domain):
    if not domain:
        return False
    domain = domain.strip().lower()
    
    # 1. 检查 conf.d/ 下的站点主配置文件中是否配置并启用了 SSL
    conf_paths = [
        f"/opt/1panel/www/conf.d/{domain}.conf",
        f"/opt/1panel/apps/openresty/openresty/conf/conf.d/{domain}.conf",
        f"/opt/1panel/conf/conf.d/{domain}.conf",
        f"/etc/nginx/conf.d/{domain}.conf"
    ]
    for p in conf_paths:
        if os.path.exists(p):
            try:
                with open(p, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                if 'ssl_certificate' in content or ('listen' in content and '443' in content and 'ssl' in content):
                    return True
            except Exception:
                pass

    # 2. 检查站点目录下的 ssl/ 证书文件是否存在且非空
    ssl_paths = [
        f"/opt/1panel/apps/openresty/openresty/www/sites/{domain}/ssl/fullchain.pem",
        f"/opt/1panel/apps/openresty/openresty/www/sites/{domain}/ssl/cert.pem",
        f"/opt/1panel/www/sites/{domain}/ssl/fullchain.pem",
        f"/opt/1panel/www/sites/{domain}/ssl/cert.pem"
    ]
    for p in ssl_paths:
        if os.path.exists(p) and os.path.getsize(p) > 0:
            return True

    # 3. 若配置了 1Panel API Key，通过 API 实时查询 HTTPS 开启状态
    if ONEPANEL_API_KEY:
        try:
            ws_res = call_1panel_api("/api/v1/websites/search", "POST", {"page": 1, "pageSize": 10, "info": domain, "orderBy": "created_at", "order": "null"})
            if ws_res and ws_res.get("code") == 200 and ws_res.get("data") and ws_res["data"]["items"]:
                ws_item = next((x for x in ws_res["data"]["items"] if x.get("primaryDomain") == domain or domain in x.get("domains", [])), None)
                if ws_item and ws_item.get("protocol", "").upper() == "HTTPS":
                    return True
        except Exception:
            pass

    return False

def load_data():
    """线程安全、纯净无副作用的数据读取函数；若文件损坏则自动备份并拒绝后续空字典抹盘"""
    with _data_lock:
        if os.path.exists(DATA_FILE):
            data = _read_json_file_safe(DATA_FILE, strict=False)
            if data is None:
                return {}
            for domain, auth in data.items():
                if isinstance(auth, dict):
                    if 'client_secret' in auth:
                        auth['client_secret'] = decrypt_val(auth['client_secret'])
                    if 'cookie_secret' in auth:
                        auth['cookie_secret'] = decrypt_val(auth['cookie_secret'])
                    if 'target_host' not in auth:
                        auth['target_host'] = '127.0.0.1'
                    if 'target_port' not in auth:
                        auth['target_port'] = auth.get('port') or 80
                    if 'proxy_enabled' not in auth:
                        auth['proxy_enabled'] = True
                    if 'auth_enabled' not in auth:
                        auth['auth_enabled'] = True
            return data
        return {}

def save_data(data):
    """线程安全、原子写入并设置 600 权限的数据保存函数（带损坏文件保护，防止异常回退空字典抹空线上数据）。"""
    with _data_lock:
        if not data and os.path.exists(DATA_FILE) and os.path.getsize(DATA_FILE) > 4:
            # 当传入空字典且磁盘存在非空数据时，校验磁盘文件并非因解析损坏导致的假空回退
            _read_json_file_safe(DATA_FILE, strict=True)
        write_data = copy.deepcopy(data)
        for domain, auth in write_data.items():
            if isinstance(auth, dict):
                if 'client_secret' in auth:
                    auth['client_secret'] = encrypt_val(auth['client_secret'])
                if 'cookie_secret' in auth:
                    auth['cookie_secret'] = encrypt_val(auth['cookie_secret'])
        try:
            atomic_write_json(DATA_FILE, write_data)
        except Exception as e:
            print("保存数据失败:", str(e))
            raise
        return True

def generate_secret(length=32):
    return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length))

def log(msg):
    global log_seq
    line = "[{}] {}".format(datetime.now().strftime("%H:%M:%S"), msg)
    with logs_lock:
        log_seq += 1
        entry = {"id": log_seq, "text": line}
        log_history.append(entry)
        if len(log_history) > MAX_LOG_HISTORY:
            log_history.pop(0)
    print(line)

def clear_logs():
    global log_history
    with logs_lock:
        log_history.clear()

_ONEPANEL_API_VERSION_PREF = None  # 缓存已验证可用的 1Panel API 前缀 ("/api/v1/" 或 "/api/v2/")

def call_1panel_api(endpoint, method="POST", payload=None):
    global _ONEPANEL_API_VERSION_PREF
    if not ONEPANEL_API_KEY:
        log("警告: 未配置 1Panel API Key，跳过 API 调用")
        return None

    # 规范化分页与排序参数，严格兼容 1Panel 接口约束
    req_payload = payload
    if isinstance(payload, dict):
        req_payload = dict(payload)
        for old_k, new_k in [("Page", "page"), ("PageSize", "pageSize"), ("OrderBy", "orderBy"), ("Order", "order"), ("Info", "info")]:
            if old_k in req_payload and new_k not in req_payload:
                req_payload[new_k] = req_payload.pop(old_k)
        if "page" in req_payload and "pageSize" in req_payload:
            req_payload.setdefault("orderBy", "created_at")
            req_payload.setdefault("order", "null")

    ts = str(int(time.time()))
    token = hashlib.md5(("1panel" + ONEPANEL_API_KEY + ts).encode()).hexdigest()
    headers = {
        "1Panel-Token": token,
        "1Panel-Timestamp": ts,
        "Content-Type": "application/json"
    }

    # 按已缓存的 1Panel 版本优先请求；未探测时先 v1 再 v2，遇 404 或安全入口 HTML 自动切换
    if endpoint.startswith("/api/v1/") or endpoint.startswith("/api/v2/"):
        suffix = endpoint[len("/api/v1/"):]
        primary_prefix = _ONEPANEL_API_VERSION_PREF or "/api/v1/"
        fallback_prefix = "/api/v2/" if primary_prefix == "/api/v1/" else "/api/v1/"
        endpoints_to_try = [primary_prefix + suffix, fallback_prefix + suffix]
    else:
        endpoints_to_try = [endpoint]

    for ep in endpoints_to_try:
        url = f"http://127.0.0.1:{ONEPANEL_PORT}{ep}"
        try:
            res = _HTTP_SESSION.request(method.upper(), url, headers=headers,
                                        json=req_payload if method.upper() in ("POST", "PUT", "PATCH", "DELETE") else None,
                                        params=req_payload if method.upper() == "GET" else None, timeout=10)
            
            # 若返回 HTML (通常为 404 或安全入口拦截)，继续尝试下一个兼容端点
            if res.status_code == 200 and res.text.strip().startswith("<!DOCTYPE"):
                continue
            if res.status_code == 404:
                continue
            parsed = res.json()
            if ep.startswith("/api/v2/"):
                _ONEPANEL_API_VERSION_PREF = "/api/v2/"
            elif ep.startswith("/api/v1/"):
                _ONEPANEL_API_VERSION_PREF = "/api/v1/"
            return parsed
        except Exception as e:
            if ep == endpoints_to_try[-1]:
                log(f"1Panel API 错误 ({ep}): {e}")
    return None

def get_cloudflare_zones():
    if not CLOUDFLARE_API_TOKEN:
        return []
    url = "https://api.cloudflare.com/client/v4/zones?status=active&per_page=50"
    headers = {
        "Authorization": f"Bearer {CLOUDFLARE_API_TOKEN}",
        "Content-Type": "application/json"
    }
    try:
        res = _HTTP_SESSION.get(url, headers=headers, timeout=10)
        data = res.json()
        if data.get("success") and data.get("result"):
            zones = []
            for z in data["result"]:
                zones.append({
                    "id": z.get("id"),
                    "name": z.get("name"),
                    "status": z.get("status")
                })
            return zones
        else:
            err_msg = data.get("errors", [{}])[0].get("message", "未知错误") if data.get("errors") else "请求失败"
            log(f"获取 Cloudflare Zones 失败: {err_msg}")
            return []
    except Exception as e:
        log(f"获取 Cloudflare Zones 异常: {e}")
        return []

def add_or_update_cloudflare_dns(full_domain, server_ip=None, proxied=None):
    if not CLOUDFLARE_API_TOKEN:
        return False, "未配置 Cloudflare API Token"
    
    full_domain = full_domain.strip().lower()
    if not full_domain:
        return False, "域名为空"
        
    zones = get_cloudflare_zones()
    if not zones:
        return False, "未能获取到 Cloudflare Zone 列表，请检查 Token 权限"
        
    matched_zone = None
    for z in zones:
        z_name = z["name"].lower()
        if full_domain == z_name or full_domain.endswith("." + z_name):
            if not matched_zone or len(z_name) > len(matched_zone["name"]):
                matched_zone = z
                
    if not matched_zone:
        return False, f"在 Cloudflare 中未找到与域名 {full_domain} 匹配的 Zone 托管区域"
        
    zone_id = matched_zone["id"]
    zone_name = matched_zone["name"]
    
    target_ip = (server_ip or "").strip() or get_server_public_ip()
    if not target_ip:
        return False, "无法获取服务器公网 IP，请在设置中指定或手动输入"
        
    is_proxied = CLOUDFLARE_PROXIED if proxied is None else bool(proxied)
    
    headers = {
        "Authorization": f"Bearer {CLOUDFLARE_API_TOKEN}",
        "Content-Type": "application/json"
    }
    
    log(f"[Cloudflare DNS] 正在自动配置 A 记录: {full_domain} -> {target_ip} (Zone: {zone_name}, Proxy: {is_proxied})")
    
    try:
        query_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type=A&name={full_domain}"
        res = _HTTP_SESSION.get(query_url, headers=headers, timeout=10)
        data = res.json()
        
        if not data.get("success"):
            err_msg = data.get("errors", [{}])[0].get("message", "查询记录失败") if data.get("errors") else "查询失败"
            log(f"[Cloudflare DNS] 查询 DNS 记录失败: {err_msg}")
            return False, f"Cloudflare API: {err_msg}"
            
        records = data.get("result", [])
        if records:
            rec = records[0]
            rec_id = rec["id"]
            if rec.get("content") == target_ip and rec.get("proxied") == is_proxied:
                log(f"[Cloudflare DNS] A 记录已存在且完全匹配 (IP: {target_ip}, Proxy: {is_proxied})，无需修改。")
                return True, ""
                
            update_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec_id}"
            payload = {
                "type": "A",
                "name": full_domain,
                "content": target_ip,
                "ttl": 1,
                "proxied": is_proxied,
                "comment": "Managed by Auth Manager"
            }
            up_res = _HTTP_SESSION.put(update_url, headers=headers, json=payload, timeout=10)
            up_data = up_res.json()
            if up_data.get("success"):
                log(f"[Cloudflare DNS] 成功更新 A 记录: {full_domain} -> {target_ip}")
                return True, ""
            else:
                err_msg = up_data.get("errors", [{}])[0].get("message", "更新失败") if up_data.get("errors") else "更新失败"
                log(f"[Cloudflare DNS] 更新 A 记录失败: {err_msg}")
                return False, f"Cloudflare API: {err_msg}"
        else:
            create_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
            payload = {
                "type": "A",
                "name": full_domain,
                "content": target_ip,
                "ttl": 1,
                "proxied": is_proxied,
                "comment": "Managed by Auth Manager"
            }
            cr_res = _HTTP_SESSION.post(create_url, headers=headers, json=payload, timeout=10)
            cr_data = cr_res.json()
            if cr_data.get("success"):
                log(f"[Cloudflare DNS] 成功创建 A 记录: {full_domain} -> {target_ip}")
                return True, ""
            else:
                err_msg = cr_data.get("errors", [{}])[0].get("message", "创建失败") if cr_data.get("errors") else "创建失败"
                log(f"[Cloudflare DNS] 创建 A 记录失败: {err_msg}")
                return False, f"Cloudflare API: {err_msg}"
                
    except Exception as e:
        log(f"[Cloudflare DNS] API 请求发生异常: {e}")
        return False, str(e)

_KC_CREDS_CACHE = {"data": None, "expires_at": 0}
_KC_CREDS_LOCK = threading.Lock()

def get_keycloak_admin_credentials(force_refresh=False):
    global KEYCLOAK_ADMIN, KEYCLOAK_PASSWORD, KEYCLOAK_URL, KEYCLOAK_CONTAINER, _KC_CREDS_CACHE
    now = time.time()
    with _KC_CREDS_LOCK:
        if not force_refresh and _KC_CREDS_CACHE["data"] and now < _KC_CREDS_CACHE["expires_at"]:
            return _KC_CREDS_CACHE["data"]

        admin_user = KEYCLOAK_ADMIN
        admin_pass = KEYCLOAK_PASSWORD
        kc_url = KEYCLOAK_URL

        # 优先从本地已保存的 config.json 中读取
        if not admin_pass or not kc_url:
            cfg = {}
            if os.path.exists(CONFIG_FILE):
                try:
                    with open(CONFIG_FILE, 'r') as f:
                        cfg = json.load(f)
                except Exception:
                    pass
            if not admin_user:
                admin_user = cfg.get("keycloak_admin", "admin")
            if not admin_pass:
                admin_pass = decrypt_val(cfg.get("keycloak_password", ""))
            if not kc_url:
                kc_url = cfg.get("keycloak_url", "")

        container_user = ""
        container_pass = ""
        container_host = ""
        try:
            rc, out, _ = run_cmd_args(["docker", "inspect", KEYCLOAK_CONTAINER, "--format", "{{range .Config.Env}}{{println .}}{{end}}"])
            if rc == 0 and out:
                env_map = {}
                for line in out.strip().splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        env_map[k.strip()] = v.strip()
                container_user = env_map.get("KC_BOOTSTRAP_ADMIN_USERNAME") or env_map.get("KEYCLOAK_ADMIN") or "admin"
                container_pass = env_map.get("KC_BOOTSTRAP_ADMIN_PASSWORD") or env_map.get("KEYCLOAK_ADMIN_PASSWORD") or ""
                container_host = env_map.get("KC_HOSTNAME", "")
        except Exception:
            pass

        if not admin_pass:
            admin_pass = container_pass
        if not admin_user:
            admin_user = container_user or "admin"
        if not kc_url and container_host:
            kc_url = container_host

        if not kc_url:
            kc_url = "http://127.0.0.1:8080"

        if not kc_url.startswith("http://") and not kc_url.startswith("https://"):
            kc_url = "https://" + kc_url
        kc_url = kc_url.rstrip("/")

        res = (admin_user or "admin", admin_pass or "", kc_url)
        _KC_CREDS_CACHE["data"] = res
        _KC_CREDS_CACHE["expires_at"] = now + 300 # 缓存 5 分钟
        return res

# ─── Keycloak Admin REST API 统一封装与 Token 缓存 ───
_KC_TOKEN_CACHE = {"token": None, "expires_at": 0, "base": None}
_KC_TOKEN_LOCK = threading.Lock()

def get_keycloak_admin_token(force_refresh=False):
    global _KC_TOKEN_CACHE, _KC_CREDS_CACHE, KEYCLOAK_ADMIN, KEYCLOAK_PASSWORD
    now = time.time()
    with _KC_TOKEN_LOCK:
        if not force_refresh and _KC_TOKEN_CACHE["token"] and (now < _KC_TOKEN_CACHE["expires_at"]):
            return _KC_TOKEN_CACHE["token"], _KC_TOKEN_CACHE["base"]
            
        admin_user, admin_pass, kc_base = get_keycloak_admin_credentials()
        
        # 收集所有可能的管理员账号密码组合（按优先级排列）
        cred_candidates = []
        if admin_user and admin_pass:
            cred_candidates.append((admin_user, admin_pass))
            
        # 提取容器内的 Bootstrap 环境变量作为保底候选
        try:
            rc, out, _ = run_cmd_args(["docker", "inspect", KEYCLOAK_CONTAINER, "--format", "{{range .Config.Env}}{{println .}}{{end}}"])
            if rc == 0 and out:
                env_map = {}
                for line in out.strip().splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        env_map[k.strip()] = v.strip()
                c_user = env_map.get("KC_BOOTSTRAP_ADMIN_USERNAME") or env_map.get("KEYCLOAK_ADMIN") or "admin"
                c_pass = env_map.get("KC_BOOTSTRAP_ADMIN_PASSWORD") or env_map.get("KEYCLOAK_ADMIN_PASSWORD") or ""
                if c_user and c_pass and (c_user, c_pass) not in cred_candidates:
                    cred_candidates.append((c_user, c_pass))
                if c_pass and ("admin", c_pass) not in cred_candidates:
                    cred_candidates.append(("admin", c_pass))
        except Exception:
            pass

        if admin_pass and ("admin", admin_pass) not in cred_candidates:
            cred_candidates.append(("admin", admin_pass))

        if not cred_candidates:
            return None, None
            
        # 优先使用本地极速回路 127.0.0.1:8080，避免公网回路和 DNS 解析延迟
        endpoints = ["http://127.0.0.1:8080"]
        if kc_base and kc_base not in endpoints:
            endpoints.append(kc_base)
            
        token = None
        active_base = None
        working_user = None
        working_pass = None
        
        for base in endpoints:
            if token:
                break
            for u, p in cred_candidates:
                token_url = f"{base}/realms/master/protocol/openid-connect/token"
                try:
                    res = _HTTP_SESSION.post(token_url, data={
                        "client_id": "admin-cli",
                        "username": u,
                        "password": p,
                        "grant_type": "password"
                    }, timeout=3)
                    if res.status_code == 200:
                        data = res.json()
                        token = data.get("access_token")
                        expires_in = data.get("expires_in", 60)
                        if token:
                            active_base = base
                            working_user = u
                            working_pass = p
                            _KC_TOKEN_CACHE["token"] = token
                            _KC_TOKEN_CACHE["expires_at"] = now + max(10, expires_in - 10)
                            _KC_TOKEN_CACHE["base"] = active_base
                            # 记录并持久化已验证通过的正确凭据
                            _KC_CREDS_CACHE["data"] = (working_user, working_pass, kc_base)
                            _KC_CREDS_CACHE["expires_at"] = now + 600
                            break
                except Exception:
                    continue
                
        return token, active_base


def call_keycloak_api(endpoint, method="GET", json_data=None, params=None):
    token, base = get_keycloak_admin_token()
    if not token or not base:
        token, base = get_keycloak_admin_token(force_refresh=True)
        if not token or not base:
            return None, 500, "无法连接 Keycloak Admin API，请检查管理员密码与容器运行状态"
            
    url = f"{base}/admin/realms/master/{endpoint.lstrip('/')}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    try:
        if method == "GET":
            res = _HTTP_SESSION.get(url, headers=headers, params=params, timeout=5)
        elif method == "POST":
            res = _HTTP_SESSION.post(url, headers=headers, json=json_data, timeout=5)
        elif method == "PUT":
            res = _HTTP_SESSION.put(url, headers=headers, json=json_data, timeout=5)
        elif method == "DELETE":
            res = _HTTP_SESSION.delete(url, headers=headers, json=json_data, timeout=5)
        else:
            return None, 400, f"不支持的 HTTP 方法: {method}"
            
        if res.status_code == 401:
            token, base = get_keycloak_admin_token(force_refresh=True)
            if token and base:
                url = f"{base}/admin/realms/master/{endpoint.lstrip('/')}"
                headers["Authorization"] = f"Bearer {token}"
                if method == "GET":
                    res = _HTTP_SESSION.get(url, headers=headers, params=params, timeout=5)
                elif method == "POST":
                    res = _HTTP_SESSION.post(url, headers=headers, json=json_data, timeout=5)
                elif method == "PUT":
                    res = _HTTP_SESSION.put(url, headers=headers, json=json_data, timeout=5)
                elif method == "DELETE":
                    res = _HTTP_SESSION.delete(url, headers=headers, json=json_data, timeout=5)

        data = None
        if res.text:
            try:
                data = res.json()
            except Exception:
                data = res.text
        return data, res.status_code, ""
    except Exception as e:
        return None, 500, str(e)


def _fetch_all_keycloak_items(endpoint, params=None, page_size=200, max_pages=50):
    """分页拉取 Keycloak REST API 列表资源，避免默认 max=100 截断导致漏数据"""
    all_items = []
    base_params = dict(params or {})
    first = int(base_params.pop("first", 0) or 0)
    for _ in range(max_pages):
        page_params = dict(base_params)
        page_params["first"] = first
        page_params["max"] = page_size
        chunk, code, err = call_keycloak_api(endpoint, "GET", params=page_params)
        if code != 200 or not isinstance(chunk, list):
            return None, code, err
        all_items.extend(chunk)
        if len(chunk) < page_size:
            break
        first += len(chunk)
    return all_items, 200, ""


def ensure_keycloak_user_profile_allowed_sites():
    """确保 Keycloak 启用了非托管自定义属性 (unmanagedAttributePolicy) 并注册 allowed_sites 属性支持"""
    try:
        up, code, _ = call_keycloak_api("users/profile", "GET")
        if code == 200 and isinstance(up, dict):
            modified = False
            if up.get("unmanagedAttributePolicy") != "ENABLED":
                up["unmanagedAttributePolicy"] = "ENABLED"
                modified = True
            attrs_list = up.get("attributes", [])
            if not any(a.get("name") == "allowed_sites" for a in attrs_list):
                attrs_list.append({
                    "name": "allowed_sites",
                    "displayName": "Allowed Sites",
                    "permissions": {"view": ["admin", "user"], "edit": ["admin"]},
                    "multivalued": True
                })
                up["attributes"] = attrs_list
                modified = True
            if modified:
                call_keycloak_api("users/profile", "PUT", json_data=up)
                log("Keycloak 用户属性规范已成功注册 allowed_sites 存储支持！")
    except Exception as e:
        log(f"配置 Keycloak 用户属性规范异常: {e}")

def setup_keycloak_adaptive_sso_flow():
    token, active_base = get_keycloak_admin_token()
    if not token or not active_base:
        log("提示: 暂未连接到 Keycloak API (可忽略)，跳过自适应认证流配置")
        return {}

    try:
        # 1. 确保 Keycloak User Profile 允许保存 allowed_sites
        ensure_keycloak_user_profile_allowed_sites()

        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        api_base = f"{active_base}/admin/realms/master"
        auth_api = f"{api_base}/authentication"

        # 1.1 自动优化 Realm 级别的 WebAuthn Passwordless 跨子域名单点登录策略，并自动激活 Apple 主题
        try:
            _, _, configured_kc_url = get_keycloak_admin_credentials()
            effective_kc_url = KEYCLOAK_URL or configured_kc_url or ""
            kc_host = urlparse(effective_kc_url).hostname or ""
            realm_update = {
                "displayName": "Auth",
                "displayNameHtml": "Auth",
                "registrationAllowed": False,
            }
            # 若容器内或宿主机挂载目录已安装 apple 主题且当前仍在使用默认主题，则自动激活
            try:
                cur_realm_res = _HTTP_SESSION.get(api_base, headers=headers, timeout=5)
                cur_login_theme = (cur_realm_res.json().get("loginTheme") or "").strip().lower() if cur_realm_res.status_code == 200 else ""
                apple_exists = os.path.isdir("/opt/keycloak/themes/apple/login")
                if not apple_exists:
                    t_rc, _, _ = run_cmd_args(["docker", "exec", KEYCLOAK_CONTAINER, "test", "-d", "/opt/keycloak/themes/apple/login"])
                    apple_exists = (t_rc == 0)
                if apple_exists and cur_login_theme in ("", "keycloak", "keycloak.v2"):
                    realm_update["loginTheme"] = "apple"
                    log("已检测到 Apple 登录主题，自动激活为 Master Realm 默认登录主题")
            except Exception as theme_ex:
                log(f"自动检测/激活 Apple 主题提示: {theme_ex}")

            try:
                ipaddress.ip_address(kc_host)
                log("提示: Keycloak 当前使用 IP 地址，跳过 WebAuthn RP ID 自动覆盖")
            except ValueError:
                root_domain = get_root_domain(kc_host).lstrip(".")
                if root_domain:
                    realm_update.update({
                        "webAuthnPolicyPasswordlessRpEntityName": "ABAB Auth Manager",
                        "webAuthnPolicyPasswordlessRpId": root_domain,
                        "webAuthnPolicyPasswordlessRequireResidentKey": "Yes",
                        "webAuthnPolicyPasswordlessUserVerificationRequirement": "preferred",
                        "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES256", "RS256", "EdDSA"],
                        "webAuthnPolicyRpEntityName": "ABAB Auth Manager",
                        "webAuthnPolicyRpId": root_domain,
                        "webAuthnPolicyRequireResidentKey": "Yes",
                        "webAuthnPolicyUserVerificationRequirement": "preferred",
                        "webAuthnPolicySignatureAlgorithms": ["ES256", "RS256", "EdDSA"],
                    })
                else:
                    log("自动配置 WebAuthn 策略警告: 无法从 Keycloak URL 推导 WebAuthn RP ID")
            _HTTP_SESSION.put(api_base, headers=headers, json=realm_update, timeout=6)
        except Exception as ex:
            log(f"自动配置 Realm / WebAuthn 策略警告: {ex}")

        # 2. 强制注册时绑定 Passkey Required Action
        req_actions_url = f"{auth_api}/required-actions"
        actions_res = _HTTP_SESSION.get(req_actions_url, headers=headers, timeout=6)
        if actions_res.status_code == 200:
            for action in actions_res.json():
                if action.get("alias") == "webauthn-register-passwordless":
                    action["enabled"] = True
                    action["defaultAction"] = True
                    _HTTP_SESSION.put(f"{req_actions_url}/{action['alias']}", headers=headers, json=action, timeout=6)
                    break

        def _get_json_list(url):
            r = _HTTP_SESSION.get(url, headers=headers, timeout=6)
            if r.status_code == 200:
                body = r.json()
                if isinstance(body, list):
                    return body
            return None

        # 3. 创建/校验 passkey-only-browser 纯免密流 (Cookie ALTERNATIVE + WebAuthn ALTERNATIVE，物理彻底拔除密码表单)
        flows = _get_json_list(f"{auth_api}/flows")
        if flows is None:
            log("警告: 查询 Keycloak authentication/flows 失败，中止认证流配置")
            return {}

        pk_flow = next((f for f in flows if f.get("alias") == "passkey-only-browser"), None)
        if not pk_flow:
            _HTTP_SESSION.post(f"{auth_api}/flows", headers=headers, json={
                "alias": "passkey-only-browser",
                "providerId": "basic-flow",
                "topLevel": True,
                "builtIn": False,
                "description": "Auth manager passkey only flow"
            }, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/passkey-only-browser/executions/execution", headers=headers, json={"provider": "auth-cookie"}, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/passkey-only-browser/executions/execution", headers=headers, json={"provider": "webauthn-authenticator-passwordless"}, timeout=6)
        
        # 严谨设置 requirement：同级全部为 ALTERNATIVE，避免 Keycloak 引擎因同级 REQUIRED/DISABLED 忽略 auth-cookie
        pk_execs = _get_json_list(f"{auth_api}/flows/passkey-only-browser/executions") or []
        for ex in pk_execs:
            if ex.get("requirement") != "ALTERNATIVE":
                ex["requirement"] = "ALTERNATIVE"
                r_put = _HTTP_SESSION.put(f"{auth_api}/flows/passkey-only-browser/executions", headers=headers, json=ex, timeout=6)
                if r_put.status_code not in (200, 202, 204):
                    log(f"警告: 更新 passkey-only-browser 执行器状态返回 HTTP {r_put.status_code}")

        # 4. 创建/更新 global-sso-browser 流 (Cookie + Forms + Passkey 混合免密模式)
        flows = _get_json_list(f"{auth_api}/flows") or []

        existing_global_flow = next((f for f in flows if f.get("alias") == "global-sso-browser"), None)
        cur_execs = []
        if existing_global_flow:
            cur_execs = _get_json_list(f"{auth_api}/flows/global-sso-browser/executions") or []
            top_providers = [e.get("displayName") or e.get("providerId") for e in cur_execs if e.get("level") == 0]
            if len(top_providers) != 3 or any(e.get("requirement") == "CONDITIONAL" for e in cur_execs):
                for e in reversed(cur_execs):
                    eid = e.get("id")
                    if eid:
                        try:
                            _HTTP_SESSION.delete(f"{auth_api}/executions/{eid}", headers=headers, timeout=6)
                        except Exception as del_ex:
                            log(f"清理旧认证流执行器提示: {del_ex}")
                cur_execs = []

        if not existing_global_flow or (existing_global_flow and not cur_execs):
            if not existing_global_flow:
                _HTTP_SESSION.post(f"{auth_api}/flows", headers=headers, json={
                    "alias": "global-sso-browser",
                    "providerId": "basic-flow",
                    "topLevel": True,
                    "builtIn": False,
                    "description": "Global SSO Multi-mode Adaptive Browser Flow"
                }, timeout=6)

            _HTTP_SESSION.post(f"{auth_api}/flows/global-sso-browser/executions/execution", headers=headers, json={"provider": "auth-cookie"}, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/global-sso-browser/executions/flow", headers=headers, json={
                "alias": "global-sso-forms",
                "type": "basic-flow",
                "provider": "registration-page-form",
                "description": "Username Password Form Subflow"
            }, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/global-sso-forms/executions/execution", headers=headers, json={"provider": "auth-username-password-form"}, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/global-sso-browser/executions/execution", headers=headers, json={"provider": "webauthn-authenticator-passwordless"}, timeout=6)

            for ex in (_get_json_list(f"{auth_api}/flows/global-sso-browser/executions") or []):
                ex["requirement"] = "ALTERNATIVE"
                _HTTP_SESSION.put(f"{auth_api}/flows/global-sso-browser/executions", headers=headers, json=ex, timeout=6)

            for ex in (_get_json_list(f"{auth_api}/flows/global-sso-forms/executions") or []):
                ex["requirement"] = "REQUIRED"
                _HTTP_SESSION.put(f"{auth_api}/flows/global-sso-forms/executions", headers=headers, json=ex, timeout=6)

        flows = _get_json_list(f"{auth_api}/flows") or []

        # 5. 创建/校验 password-only-browser 纯密码流 (Cookie ALTERNATIVE + Username/Password 表单 ALTERNATIVE，不含 WebAuthn)
        pw_flow = next((f for f in flows if f.get("alias") == "password-only-browser"), None)
        if not pw_flow:
            _HTTP_SESSION.post(f"{auth_api}/flows", headers=headers, json={
                "alias": "password-only-browser",
                "providerId": "basic-flow",
                "topLevel": True,
                "builtIn": False,
                "description": "Auth manager password only flow"
            }, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/password-only-browser/executions/execution", headers=headers, json={"provider": "auth-cookie"}, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/password-only-browser/executions/flow", headers=headers, json={
                "alias": "password-only-forms",
                "type": "basic-flow",
                "provider": "registration-page-form",
                "description": "Username Password Form Subflow"
            }, timeout=6)
            _HTTP_SESSION.post(f"{auth_api}/flows/password-only-forms/executions/execution", headers=headers, json={"provider": "auth-username-password-form"}, timeout=6)

            for ex in (_get_json_list(f"{auth_api}/flows/password-only-browser/executions") or []):
                ex["requirement"] = "ALTERNATIVE"
                _HTTP_SESSION.put(f"{auth_api}/flows/password-only-browser/executions", headers=headers, json=ex, timeout=6)
            for ex in (_get_json_list(f"{auth_api}/flows/password-only-forms/executions") or []):
                ex["requirement"] = "REQUIRED"
                _HTTP_SESSION.put(f"{auth_api}/flows/password-only-forms/executions", headers=headers, json=ex, timeout=6)

        flows = _get_json_list(f"{auth_api}/flows") or []
        hybrid_f = next((f for f in flows if f.get("alias") == "global-sso-browser"), None)
        pk_f = next((f for f in flows if f.get("alias") == "passkey-only-browser"), None)
        pw_f = next((f for f in flows if f.get("alias") == "password-only-browser"), None)

        return {
            "hybrid": hybrid_f["id"] if hybrid_f else None,
            "passkey_only": pk_f["id"] if pk_f else None,
            "password_only": pw_f["id"] if pw_f else None,
        }
    except Exception as e:
        log(f"配置 Keycloak 自适应认证流异常: {e}")
        return {}


def setup_keycloak_passkey_flow():
    """兼容旧函数名别名，返回字典或混合流 ID"""
    flow_map = setup_keycloak_adaptive_sso_flow()
    return flow_map.get("hybrid") if isinstance(flow_map, dict) else flow_map


def sync_site_policy_to_keycloak_theme():
    """将所有站点的登录认证方式策略 (allow_passkey, allow_password) 同步至 Keycloak 主题静态资源"""
    try:
        data = load_data()
        policy = {}
        for domain, auth in data.items():
            d = domain.strip().lower()
            if d:
                policy[d] = {
                    "allow_passkey": auth.get("allow_passkey", True) is not False,
                    "allow_password": auth.get("allow_password", True) is not False
                }
        
        policy_json = json.dumps(policy, indent=2, ensure_ascii=False)

        # 1. 写入 Nginx 拦截规则直接读取的文件（最高优先级，绕过 Keycloak gzip 缓存）
        nginx_policy_file = "/opt/keycloak-auth-manager/site-policy.json"
        os.makedirs("/opt/keycloak-auth-manager", exist_ok=True)
        with open(nginx_policy_file, "w", encoding="utf-8") as f:
            f.write(policy_json)

        # 2. 写入本地代码仓主题目录（保持代码仓同步，路径随应用位置自适应）
        local_policy_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'themes', 'apple', 'login', 'resources', 'site-policy.json')
        try:
            os.makedirs(os.path.dirname(local_policy_file), exist_ok=True)
            with open(local_policy_file, "w", encoding="utf-8") as f:
                f.write(policy_json)
        except Exception:
            pass
            
        # 3. 若容器尚未安装 apple 主题但本地主题包完备，先自动补齐整个主题目录，再同步最新 site-policy.json
        if not _in_test_env():
            local_apple_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'themes', 'apple')
            chk_rc, _, _ = run_cmd_args(["docker", "exec", KEYCLOAK_CONTAINER, "test", "-f", "/opt/keycloak/themes/apple/login/theme.properties"])
            if chk_rc != 0 and os.path.isdir(local_apple_dir):
                run_cmd_args(["docker", "exec", KEYCLOAK_CONTAINER, "mkdir", "-p", "/opt/keycloak/themes"])
                run_cmd_args(["docker", "cp", local_apple_dir, f"{KEYCLOAK_CONTAINER}:/opt/keycloak/themes/"])
            run_cmd_args([
                "docker", "cp",
                nginx_policy_file,
                f"{KEYCLOAK_CONTAINER}:/opt/keycloak/themes/apple/login/resources/site-policy.json"
            ])
        log(f"已同步站点登录策略至 Keycloak 主题: {list(policy.keys())}")
        return True
    except Exception as e:
        log(f"同步站点登录策略异常: {e}")
        return False


# ─── 路径 B：分类聚合三 SSO 代理服务常量（4180 混合 / 4181 纯 Passkey / 4182 纯密码物理流隔离）───
GLOBAL_SSO_PORT = 4180
GLOBAL_SSO_CLIENT_ID = "global-sso"
GLOBAL_SSO_CONTAINER = "oauth2-proxy-sso"

GLOBAL_PASSKEY_SSO_PORT = 4181
GLOBAL_PASSKEY_SSO_CLIENT_ID = "global-sso-passkey"
GLOBAL_PASSKEY_SSO_CONTAINER = "oauth2-proxy-passkey-sso"

GLOBAL_PASSWORD_SSO_PORT = 4182
GLOBAL_PASSWORD_SSO_CLIENT_ID = "global-sso-password"
GLOBAL_PASSWORD_SSO_CONTAINER = "oauth2-proxy-password-sso"

# 面向原生客户端（iOS / macOS / Android / Desktop）的通用 Public PKCE OIDC 客户端常量
GLOBAL_NATIVE_SSO_CLIENT_ID = "global-native-sso"
GLOBAL_NATIVE_PASSKEY_CLIENT_ID = "global-native-passkey"
DEFAULT_NATIVE_REDIRECT_URI = "keycloak-auth-native://auth/callback"

ALL_GLOBAL_SSO_CLIENTS = (
    GLOBAL_SSO_CLIENT_ID,
    GLOBAL_PASSKEY_SSO_CLIENT_ID,
    GLOBAL_PASSWORD_SSO_CLIENT_ID,
    GLOBAL_NATIVE_SSO_CLIENT_ID,
    GLOBAL_NATIVE_PASSKEY_CLIENT_ID,
)
ALL_GLOBAL_SSO_CONTAINERS = (GLOBAL_SSO_CONTAINER, GLOBAL_PASSKEY_SSO_CONTAINER, GLOBAL_PASSWORD_SSO_CONTAINER)
ALL_GLOBAL_SSO_PORTS = (GLOBAL_SSO_PORT, GLOBAL_PASSKEY_SSO_PORT, GLOBAL_PASSWORD_SSO_PORT)

_FORBIDDEN_CUSTOM_SCHEMES = {"javascript", "data", "vbscript", "file", "blob", "about", "ws", "wss", "ftp"}
_CUSTOM_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,31}$")


def _is_safe_native_redirect_uri(uri):
    """校验符合 RFC 8252 规范的原生客户端自定义回调 Scheme（拒绝危险协议、通配符与注入字符）"""
    if not uri or not isinstance(uri, str):
        return False
    if len(uri) > 256 or any(ch in uri for ch in ('\r', '\n', ' ', '\t', '"', "'", '<', '>', '\\', '*', ';')):
        return False
    if "://" not in uri:
        return False
    parsed = urlparse(uri)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("http", "https") or scheme in _FORBIDDEN_CUSTOM_SCHEMES:
        return False
    if not _CUSTOM_SCHEME_RE.fullmatch(scheme):
        return False
    if parsed.username or parsed.password or parsed.fragment:
        return False
    if not (parsed.netloc or (parsed.path and parsed.path != "/")):
        return False
    return True


def _get_native_redirect_uris():
    """读取受控的原生客户端回调 URI 白名单（默认包含标准回调，绝不使用通配符）"""
    uris = [DEFAULT_NATIVE_REDIRECT_URI]
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            extra = cfg.get("native_redirect_uris") or []
            if isinstance(extra, list):
                for item in extra:
                    u = str(item or "").strip()
                    if u and u not in uris and _is_safe_native_redirect_uri(u):
                        uris.append(u)
        except Exception:
            pass
    return uris


def _ensure_client_audience_mapper(client_uuid, audience_client_id):
    """确保 Keycloak OIDC 客户端携带 oidc-audience-mapper，使 JWT aud 包含 client_id 以供 oauth2-proxy 离线验签"""
    if not client_uuid or not audience_client_id:
        return False
    mapper_name = f"audience-{audience_client_id}"
    mappers, code, _ = call_keycloak_api(f"clients/{client_uuid}/protocol-mappers/models", "GET")
    if code == 200 and isinstance(mappers, list):
        for m in mappers:
            cfg = m.get("config") or {}
            if m.get("protocolMapper") == "oidc-audience-mapper" and cfg.get("included.client.audience") == audience_client_id:
                return True
    payload = {
        "name": mapper_name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "consentRequired": False,
        "config": {
            "included.client.audience": audience_client_id,
            "id.token.claim": "true",
            "access.token.claim": "true",
        },
    }
    _, c_code, _ = call_keycloak_api(f"clients/{client_uuid}/protocol-mappers/models", "POST", json_data=payload)
    return c_code in (200, 201, 204)


def _ensure_native_public_client(client_id, flow_id, display_name):
    """同步面向原生客户端（iOS/macOS/Android/Desktop）的 Public PKCE OIDC 客户端"""
    if not flow_id:
        return False, "未找到对应的 Keycloak 浏览器认证流"
    redirect_uris = _get_native_redirect_uris()
    client_payload = {
        "clientId": client_id,
        "name": display_name,
        "enabled": True,
        "publicClient": True,
        "protocol": "openid-connect",
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "redirectUris": redirect_uris,
        "webOrigins": [],
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "post.logout.redirect.uris": "+",
        },
        "authenticationFlowBindingOverrides": {"browser": flow_id},
    }
    try:
        clients_res, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
        cid = None
        if code == 200 and isinstance(clients_res, list) and clients_res:
            cid = clients_res[0].get("id")
            if cid:
                _, u_code, _ = call_keycloak_api(f"clients/{cid}", "PUT", json_data=client_payload)
                if u_code in (200, 204):
                    _ensure_client_audience_mapper(cid, client_id)
                    log(f"Keycloak 原生 Public PKCE 客户端 {client_id} 已同步更新")
                    return True, ""
        elif code == 200 and isinstance(clients_res, list) and not clients_res:
            _, c_code, _ = call_keycloak_api("clients", "POST", json_data=client_payload)
            if c_code in (200, 201, 204):
                c_list, c2, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
                if c2 == 200 and isinstance(c_list, list) and c_list:
                    _ensure_client_audience_mapper(c_list[0].get("id"), client_id)
                log(f"Keycloak 原生 Public PKCE 客户端 {client_id} 已创建")
                return True, ""
    except Exception as e:
        log(f"同步原生 Public PKCE 客户端 {client_id} 异常: {e}")
        return False, str(e)
    return False, f"同步原生客户端 {client_id} 失败"

def get_domain_sso_profile(site_data):
    """根据站点认证策略返回 (port, client_id, container_name)，实现混合/纯Passkey/纯密码后端流物理隔离"""
    if isinstance(site_data, dict):
        allow_pk = site_data.get('allow_passkey', True) is not False
        allow_pwd = site_data.get('allow_password', True) is not False
        if allow_pk and not allow_pwd:
            return GLOBAL_PASSKEY_SSO_PORT, GLOBAL_PASSKEY_SSO_CLIENT_ID, GLOBAL_PASSKEY_SSO_CONTAINER
        if not allow_pk and allow_pwd:
            return GLOBAL_PASSWORD_SSO_PORT, GLOBAL_PASSWORD_SSO_CLIENT_ID, GLOBAL_PASSWORD_SSO_CONTAINER
    return GLOBAL_SSO_PORT, GLOBAL_SSO_CLIENT_ID, GLOBAL_SSO_CONTAINER

def get_domain_sso_port(site_data):
    """根据站点的认证策略，自动分流到对应的 SSO 代理端口 (4181: 纯Passkey, 4182: 纯密码, 4180: 混合)"""
    port, _, _ = get_domain_sso_profile(site_data)
    return port

def get_root_domain(domain):
    """从域名中提取用于 SSO Cookie 共享的根域 (如 ips.abab.pw -> .abab.pw)"""
    if not domain:
        return ""
    domain = domain.strip().lower()
    try:
        ipaddress.ip_address(domain.strip('[]'))
        return ""
    except ValueError:
        pass
    parts = domain.split('.')
    compound_suffixes = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.nz", "org.nz", "co.jp", "co.kr", "com.br", "com.cn", "net.cn",
        "org.cn", "com.sg", "com.hk", "com.tw", "com.mx", "co.za", "com.tr"
    }
    suffix = ".".join(parts[-2:])
    if suffix in compound_suffixes and len(parts) == 2:
        return ""
    if suffix in compound_suffixes and len(parts) >= 3:
        return "." + ".".join(parts[-3:])
    if len(parts) >= 2:
        return "." + ".".join(parts[-2:])
    return "." + domain

def get_all_cookie_and_whitelist_domains(data=None, extra_domain=None):
    """计算所有站点所需的作用域 Cookie 域名和白名单域名"""
    if data is None:
        data = load_data()
    all_domains = list(data.keys())
    if extra_domain and extra_domain not in all_domains:
        all_domains.append(extra_domain)
        
    cookie_domains = set()
    whitelist_domains = set()
    
    for d in all_domains:
        d = d.strip().lower()
        if not d:
            continue
        rd = get_root_domain(d)
        if rd:
            cookie_domains.add(rd)
            whitelist_domains.add(f"*{rd}")
            whitelist_domains.add(rd.lstrip('.'))
            
    # 自动将 Keycloak 域名加入白名单，确保注销与切换账号跳转允许跨域重定向
    try:
        _, _, kc_url = get_keycloak_admin_credentials()
        if kc_url and "://" in kc_url:
            kc_host = kc_url.split("://", 1)[1].split("/")[0].split(":")[0].strip().lower()
            if kc_host:
                whitelist_domains.add(kc_host)
                kc_rd = get_root_domain(kc_host)
                if kc_rd:
                    whitelist_domains.add(f"*{kc_rd}")
                    whitelist_domains.add(kc_rd.lstrip('.'))
    except Exception:
        pass

    # 默认兜底：若暂未配置任何站点，从 Keycloak 域名中提取根域，不再硬编码特定域名
    if not cookie_domains:
        try:
            _, _, kc_url = get_keycloak_admin_credentials()
            if kc_url and "://" in kc_url:
                kc_host = kc_url.split("://", 1)[1].split("/")[0].split(":")[0].strip().lower()
                kc_rd = get_root_domain(kc_host)
                if kc_rd:
                    cookie_domains.add(kc_rd)
                    whitelist_domains.add(f"*{kc_rd}")
                    whitelist_domains.add(kc_rd.lstrip('.'))
        except Exception:
            pass

    return ",".join(sorted(list(cookie_domains))), ",".join(sorted(list(whitelist_domains)))


def _kcadm_login(admin_user, admin_pass):
    """通过标准输入向 kcadm.sh 传递密码，禁止使用 --password 命令行明文参数暴露给 ps aux"""
    return run_cmd_args([
        "docker", "exec", "-i", KEYCLOAK_CONTAINER,
        "/opt/keycloak/bin/kcadm.sh", "config", "credentials",
        "--server", "http://localhost:8080",
        "--realm", "master",
        "--user", admin_user
    ], input_text=f"{admin_pass}\n")

def _ensure_specific_sso_client(client_id, flow_id, secret_cfg_key, target_domains, extra_domain=None, extra_ssl_enabled=None):
    """通用同步 Keycloak 客户端 (支持 global-sso / global-sso-passkey / global-sso-password)"""
    admin_user, admin_pass, _ = get_keycloak_admin_credentials()
    if not admin_pass:
        return False, "未获取到 Keycloak 管理员密码", ""
    if not flow_id:
        return False, "未找到对应的 Keycloak 浏览器认证流，拒绝使用默认流启动代理客户端", ""

    # config.json 读写与 _save_settings_from_dict 共用 _data_lock，避免并发互相覆盖 secret
    try:
        with _data_lock:
            cfg = _read_json_file_safe(CONFIG_FILE, strict=True)

            client_secret = ""
            raw_sec = cfg.get(secret_cfg_key, "")
            if raw_sec:
                client_secret = decrypt_val(raw_sec, fallback_empty=True)

            if not client_secret:
                client_secret = generate_secret(32)
                cfg[secret_cfg_key] = encrypt_val(client_secret)
                atomic_write_json(CONFIG_FILE, cfg)
    except Exception as e:
        log(f"读取或保存 SSO 客户端密钥配置失败: {e}")
        return False, "读取或保存 SSO 配置文件失败，请检查文件权限与格式", ""

    domains = list(target_domains)
    if extra_domain and extra_domain not in domains:
        domains.append(extra_domain)

    r_uris = []
    web_origins = set()
    site_data = load_data()
    for d in domains:
        d = d.strip().lower()
        if d:
            site = site_data.get(d, {})
            ssl_enabled = site.get('ssl_enabled') if d in site_data else extra_ssl_enabled
            # 当站点尚未在本机开启 1Panel SSL（如前置 Cloudflare CDN 终止 TLS 或准备升级 HTTPS）时同时允许 http 与 https 回调
            schemes = ("https",) if ssl_enabled is True else ("http", "https")
            for scheme in schemes:
                r_uris.append(f"{scheme}://{d}/oauth2/callback")
                web_origins.add(f"{scheme}://{d}")

    unique_r_uris = sorted(list(set(filter(None, r_uris))))

    # 优先通过 Keycloak Admin REST API 查找并更新/创建客户端（含 post.logout.redirect.uris=+ 确保 403 切换账号注销正常跳转）
    try:
        clients_res, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
        client_payload = {
            "clientId": client_id,
            "secret": client_secret,
            "enabled": True,
            "publicClient": False,
            "protocol": "openid-connect",
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": unique_r_uris,
            "webOrigins": sorted(web_origins),
            "attributes": {
                "post.logout.redirect.uris": "+"
            }
        }
        if flow_id:
            client_payload["authenticationFlowBindingOverrides"] = {"browser": flow_id}

        if code == 200 and isinstance(clients_res, list) and clients_res:
            cid = clients_res[0].get("id")
            if cid:
                existing_attrs = clients_res[0].get("attributes")
                if isinstance(existing_attrs, dict):
                    merged_attrs = dict(existing_attrs)
                    merged_attrs["post.logout.redirect.uris"] = "+"
                    client_payload["attributes"] = merged_attrs
                u_data, u_code, _ = call_keycloak_api(f"clients/{cid}", "PUT", json_data=client_payload)
                if u_code in (200, 204):
                    log(f"Keycloak 客户端 {client_id} (流: {flow_id}) 已通过 REST API 成功同步更新")
                    return True, "", client_secret
        elif code == 200 and isinstance(clients_res, list) and not clients_res:
            c_data, c_code, _ = call_keycloak_api("clients", "POST", json_data=client_payload)
            if c_code in (200, 201, 204):
                log(f"Keycloak 客户端 {client_id} (流: {flow_id}) 已通过 REST API 成功创建")
                return True, "", client_secret
    except Exception as e:
        log(f"通过 REST API 同步 Keycloak 客户端 {client_id} 异常: {e}")

    # Fallback: 使用 docker exec -i kcadm.sh（密码经 stdin 传入，命令行不出现明文密码）
    _kcadm_login(admin_user, admin_pass)
    uuid_rc, uuid_out, _ = run_cmd_args([
        "docker", "exec", KEYCLOAK_CONTAINER,
        "/opt/keycloak/bin/kcadm.sh", "get", "clients",
        "-r", "master",
        "-q", f"clientId={client_id}",
        "--fields", "id",
        "--format", "csv",
        "--noquotes"
    ])
    uuid = uuid_out.strip().splitlines()[0].strip() if uuid_out.strip() else ""

    redirect_uris_json = json.dumps(unique_r_uris)
    if uuid:
        up_args = [
            "docker", "exec", KEYCLOAK_CONTAINER,
            "/opt/keycloak/bin/kcadm.sh", "update", f"clients/{uuid}",
            "-r", "master",
            "-s", f"secret={client_secret}",
            "-s", "enabled=true",
            "-s", "publicClient=false",
            "-s", "protocol=openid-connect",
            "-s", "standardFlowEnabled=true",
            "-s", "directAccessGrantsEnabled=false",
            "-s", f"redirectUris={redirect_uris_json}",
            "-s", f"webOrigins={json.dumps(sorted(web_origins))}",
            "-s", 'attributes."post.logout.redirect.uris"=+'
        ]
        if flow_id:
            up_args.extend(["-s", f"authenticationFlowBindingOverrides={{\"browser\":\"{flow_id}\"}}"])
        run_cmd_args(up_args)
        log(f"Keycloak 客户端 {client_id} (Fallback) 已同步更新")
    else:
        create_args = [
            "docker", "exec", KEYCLOAK_CONTAINER,
            "/opt/keycloak/bin/kcadm.sh", "create", "clients",
            "-r", "master",
            "-s", f"clientId={client_id}",
            "-s", f"secret={client_secret}",
            "-s", "enabled=true",
            "-s", "publicClient=false",
            "-s", "protocol=openid-connect",
            "-s", "standardFlowEnabled=true",
            "-s", "directAccessGrantsEnabled=false",
            "-s", f"redirectUris={redirect_uris_json}",
            "-s", f"webOrigins={json.dumps(sorted(web_origins))}",
            "-s", 'attributes."post.logout.redirect.uris"=+'
        ]
        if flow_id:
            create_args.extend(["-s", f"authenticationFlowBindingOverrides={{\"browser\":\"{flow_id}\"}}"])
        rc_c, _, err_c = run_cmd_args(create_args)
        if rc_c != 0:
            log(f"创建 Keycloak 客户端 {client_id} 异常: {err_c}")
            return False, f"创建 Keycloak 客户端失败: {err_c}", client_secret
        log(f"Keycloak 客户端 {client_id} (Fallback) 创建成功")
        
    return True, "", client_secret


def _sync_keycloak_session_timeouts(ttl_days):
    """同步 Keycloak master Realm 的会话空闲/最长生命周期与自定义免登录天数一致，避免 30 分钟空闲被踢下线"""
    try:
        days = max(1, min(365, int(ttl_days or 30)))
    except (ValueError, TypeError):
        days = 30
    ttl_sec = days * 86400
    max_sec = max(ttl_sec, 30 * 86400)
    try:
        realm, code, err = call_keycloak_api("")
        if code != 200 or not isinstance(realm, dict):
            return False
        desired = {
            "ssoSessionIdleTimeout": ttl_sec,
            "ssoSessionMaxLifespan": max_sec,
            "ssoSessionIdleTimeoutRememberMe": ttl_sec,
            "ssoSessionMaxLifespanRememberMe": max_sec,
            "accessTokenLifespan": max(int(realm.get("accessTokenLifespan") or 0), 1800),
            "rememberMe": True,
        }
        changed = any(realm.get(k) != v for k, v in desired.items())
        if not changed:
            return True
        payload = dict(realm)
        payload.update(desired)
        _, p_code, p_err = call_keycloak_api("", "PUT", json_data=payload)
        if p_code in (200, 204):
            log(f"Keycloak 会话有效期已同步为 {days} 天 (idle={ttl_sec}s, accessToken={desired['accessTokenLifespan']}s)")
            return True
        log(f"同步 Keycloak 会话有效期提示 (HTTP {p_code}): {p_err}")
    except Exception as e:
        log(f"同步 Keycloak 会话有效期异常: {e}")
    return False

def _ping_sso_redis(port, password, timeout=1.5):
    """使用原生 RESP 协议校验本机 Redis 鉴权与存活状态（零第三方依赖）"""
    import socket as _socket
    try:
        with _socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if password:
                pwd_b = password.encode("utf-8")
                cmd = b"*2\r\n$4\r\nAUTH\r\n$" + str(len(pwd_b)).encode("ascii") + b"\r\n" + pwd_b + b"\r\n"
                sock.sendall(cmd)
                if not sock.recv(128).startswith(b"+OK"):
                    return False
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            return sock.recv(128).startswith(b"+PONG")
    except OSError:
        return False


def _ensure_sso_redis_container():
    """启动或复用轻量本机 Redis 作为 oauth2-proxy Session Store，将 4KB+ 分片 Cookie 压缩为 ~120B 单片 ID。
    失败时返回 (None, None) 优雅降级为 Cookie 模式，不阻断业务启动。
    """
    if _in_test_env():
        return None, None
    try:
        with _data_lock:
            cfg = _read_json_file_safe(CONFIG_FILE, strict=True)
            redis_pwd = cfg.get("global_sso_redis_password")
            if redis_pwd:
                redis_pwd = decrypt_val(redis_pwd, fallback_empty=True)
            if not redis_pwd:
                redis_pwd = secrets.token_hex(24)
                cfg["global_sso_redis_password"] = encrypt_val(redis_pwd)
                atomic_write_json(CONFIG_FILE, cfg)
    except Exception as e:
        log(f"读取 SSO Redis 凭据失败，降级使用 Cookie 会话存储: {e}")
        return None, None

    redis_port = int(SSO_REDIS_PORT or 6389)
    redis_url = f"redis://127.0.0.1:{redis_port}"

    # 已运行且鉴权通过：直接复用，绝不重启（零会话丢失）
    if _ping_sso_redis(redis_port, redis_pwd):
        return redis_url, redis_pwd

    # 检查是否存在已停止的旧容器
    run_cmd_args(["docker", "rm", "-f", SSO_REDIS_CONTAINER])

    env_file_path = None
    try:
        env_dir = os.path.dirname(CONFIG_FILE) if os.path.isdir(os.path.dirname(CONFIG_FILE)) else "/tmp"
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=env_dir, prefix=".sso-redis-env-", delete=False) as ef:
            env_file_path = ef.name
            ef.write(f"SSO_REDIS_PORT={redis_port}\nSSO_REDIS_PASSWORD={redis_pwd}\n")
            ef.flush()
        os.chmod(env_file_path, 0o600)

        boot_cmd = (
            'umask 077 && '
            'printf "bind 127.0.0.1\\nport %s\\nappendonly no\\nsave \\"\\"\\n'
            'maxmemory 32mb\\nmaxmemory-policy allkeys-lru\\nrequirepass %s\\n" '
            '"$SSO_REDIS_PORT" "$SSO_REDIS_PASSWORD" > /tmp/sso-redis.conf && '
            'exec redis-server /tmp/sso-redis.conf'
        )
        rc, _, err_out = run_cmd_args([
            "docker", "run", "-d",
            "--name", SSO_REDIS_CONTAINER,
            "--restart", "always",
            "--network", "host",
            "--env-file", env_file_path,
            "redis:7-alpine",
            "sh", "-c", boot_cmd
        ])
    finally:
        if env_file_path and os.path.exists(env_file_path):
            try:
                os.unlink(env_file_path)
            except OSError:
                pass

    if rc != 0:
        log(f"启动轻量 SSO Redis 容器失败，降级使用 Cookie 存储: {err_out.strip()[:160]}")
        return None, None

    for _ in range(10):
        if _ping_sso_redis(redis_port, redis_pwd):
            log(f"轻量 SSO Redis 会话存储已就绪 (127.0.0.1:{redis_port}, 32MB LRU)")
            return redis_url, redis_pwd
        time.sleep(0.5)

    log("轻量 SSO Redis 启动后未就绪，降级使用 Cookie 存储")
    return None, None


def _ensure_single_sso_container(container_name, client_id, client_secret, port, cookie_secret, cookie_domains_str, safe_whitelist, cookie_secure=True, session_ttl_days=None, redis_url=None, redis_password=None, extra_jwt_audiences=None, extra_jwt_issuers=None):
    """启动或重载指定的 oauth2-proxy 常驻代理容器服务（支持 Redis Session Store、原生 Bearer JWT 验签、自定义免登录天数与配置哈希幂等）"""
    with _sso_container_lock:
        _, _, kc_issuer_base = get_keycloak_admin_credentials()
        issuer_url = f"{kc_issuer_base}/realms/master"
        extra_jwt_pairs = [
            f"{issuer_url}={aud}"
            for aud in (extra_jwt_audiences or [])
            if aud
        ]
        for pair in (extra_jwt_issuers or []):
            if pair and pair not in extra_jwt_pairs:
                extra_jwt_pairs.append(pair)
        try:
            ttl_days = max(1, min(365, int(session_ttl_days if session_ttl_days is not None else SESSION_TTL_DAYS)))
        except (ValueError, TypeError):
            ttl_days = 30
        cookie_expire_str = f"{ttl_days * 24}h"
        cookie_refresh_str = "2h" if ttl_days <= 1 else "6h"

        # 核心修复 #01 / #07：为 4180 (global-sso)、4181 (global-sso-passkey)、4182 (global-sso-password) 物理隔离 Cookie 名称
        if client_id == GLOBAL_PASSKEY_SSO_CLIENT_ID:
            cookie_name = "_auth_sso_pk"
        elif client_id == GLOBAL_PASSWORD_SSO_CLIENT_ID:
            cookie_name = "_auth_sso_pw"
        else:
            cookie_name = "_auth_sso"

        env_lines = [
            "OAUTH2_PROXY_PROVIDER=oidc",
            f"OAUTH2_PROXY_OIDC_ISSUER_URL={issuer_url}",
            f"OAUTH2_PROXY_CLIENT_ID={client_id}",
            f"OAUTH2_PROXY_CLIENT_SECRET={client_secret}",
            f"OAUTH2_PROXY_COOKIE_NAME={cookie_name}",
            f"OAUTH2_PROXY_COOKIE_SECRET={cookie_secret}",
            f"OAUTH2_PROXY_COOKIE_SECURE={'true' if cookie_secure else 'false'}",
            f"OAUTH2_PROXY_COOKIE_DOMAINS={cookie_domains_str}",
            "OAUTH2_PROXY_COOKIE_SAMESITE=lax",
            f"OAUTH2_PROXY_COOKIE_REFRESH={cookie_refresh_str}",
            f"OAUTH2_PROXY_COOKIE_EXPIRE={cookie_expire_str}",
            "OAUTH2_PROXY_COOKIE_CSRF_PER_REQUEST=false",
            "OAUTH2_PROXY_COOKIE_CSRF_EXPIRE=15m",
            "OAUTH2_PROXY_APPROVAL_PROMPT=",
            f"OAUTH2_PROXY_WHITELIST_DOMAINS={safe_whitelist}",
            "OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true",
            "OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256",
            "OAUTH2_PROXY_SCOPE=openid email profile",
            "OAUTH2_PROXY_EMAIL_DOMAINS=*",
            "OAUTH2_PROXY_INSECURE_OIDC_ALLOW_UNVERIFIED_EMAIL=true",
            "OAUTH2_PROXY_OIDC_EMAIL_CLAIM=preferred_username",
            "OAUTH2_PROXY_USER_ID_CLAIM=preferred_username",
            "OAUTH2_PROXY_SET_XAUTHREQUEST=true",
            "OAUTH2_PROXY_PASS_ACCESS_TOKEN=false",
            "OAUTH2_PROXY_PASS_AUTHORIZATION_HEADER=false",
            "OAUTH2_PROXY_SKIP_JWT_BEARER_TOKENS=true",
            "OAUTH2_PROXY_REVERSE_PROXY=true",
            f"OAUTH2_PROXY_HTTP_ADDRESS=127.0.0.1:{port}",
        ]
        if extra_jwt_pairs:
            env_lines.append(f"OAUTH2_PROXY_EXTRA_JWT_ISSUERS={','.join(extra_jwt_pairs)}")
        if redis_url:
            env_lines.extend([
                "OAUTH2_PROXY_SESSION_STORE_TYPE=redis",
                f"OAUTH2_PROXY_REDIS_CONNECTION_URL={redis_url}",
            ])
            if redis_password:
                env_lines.append(f"OAUTH2_PROXY_REDIS_PASSWORD={redis_password}")

        config_hash = hashlib.sha256("\n".join(sorted(env_lines)).encode("utf-8")).hexdigest()[:24]

        # 幂等检测：若容器已在运行且配置哈希完全一致，跳过重建，零中断
        chk_rc, chk_out, _ = run_cmd_args([
            "docker", "inspect", "--format",
            "{{.State.Running}}|{{index .Config.Labels \"kam.config.hash\"}}",
            container_name
        ])
        if chk_rc == 0 and chk_out.strip() == f"true|{config_hash}":
            log(f"代理容器 {container_name} 配置无变更，保持运行（免登录 {ttl_days} 天）")
            return True, ""

        rollback_name = f"{container_name}-rollback-{int(time.time())}"
        old_rc, _, _ = run_cmd_args(["docker", "inspect", "--format", "{{.Id}}", container_name])
        if old_rc != 0:
            # 自愈保护：若上次异常中断导致正式容器缺失但残留 rollback 容器，先自动扶正
            rb_rc, rb_out, _ = run_cmd_args(["docker", "ps", "-a", "--filter", f"name=^/{container_name}-rollback-", "--format", "{{.Names}}"])
            if rb_rc == 0 and rb_out.strip():
                orphan_rb = sorted(rb_out.strip().splitlines())[-1].strip()
                if orphan_rb:
                    run_cmd_args(["docker", "rename", orphan_rb, container_name])
                    run_cmd_args(["docker", "start", container_name])
                    old_rc = 0

        old_container_saved = old_rc == 0
        if old_container_saved:
            stop_rc, _, stop_err = run_cmd_args(["docker", "stop", container_name])
            rename_rc, _, rename_err = run_cmd_args(["docker", "rename", container_name, rollback_name])
            if stop_rc != 0 or rename_rc != 0:
                if rename_rc == 0:
                    run_cmd_args(["docker", "rename", rollback_name, container_name])
                run_cmd_args(["docker", "start", container_name])
                return False, f"无法安全替换代理容器，旧容器已保留: {stop_err or rename_err}"

        env_file_path = None
        try:
            env_dir = os.path.dirname(CONFIG_FILE) if os.path.isdir(os.path.dirname(CONFIG_FILE)) else "/tmp"
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=env_dir, prefix=".sso-env-", delete=False) as ef:
                env_file_path = ef.name
                ef.write("\n".join(env_lines) + "\n")
                ef.flush()
            os.chmod(env_file_path, 0o600)

            run_args = [
                "docker", "run", "-d",
                "--name", container_name,
                "--restart", "always",
                "--network", "host",
                "--label", f"kam.config.hash={config_hash}",
                "--env-file", env_file_path,
                "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0"
            ]
            rc, out, err_out = run_cmd_args(run_args)
        finally:
            if env_file_path and os.path.exists(env_file_path):
                try:
                    os.unlink(env_file_path)
                except OSError:
                    pass

        if rc != 0:
            if old_container_saved:
                run_cmd_args(["docker", "rm", "-f", container_name])
                run_cmd_args(["docker", "rename", rollback_name, container_name])
                run_cmd_args(["docker", "start", container_name])
            safe_err = re.sub(r'(secret|password|key|token)=[^\s,\]]+', r'\1=***', err_out.strip(), flags=re.IGNORECASE)
            log(f"代理容器 {container_name} 启动失败: {safe_err}")
            return False, f"代理容器 {container_name} 启动失败: {safe_err}"

        # 至少确认新代理端口已开始监听；否则恢复上一个可用容器。
        import socket as _socket
        healthy = False
        for _ in range(10):
            try:
                with _socket.create_connection(("127.0.0.1", int(port)), timeout=1):
                    healthy = True
                    break
            except OSError:
                time.sleep(1)
        if not healthy:
            run_cmd_args(["docker", "rm", "-f", container_name])
            if old_container_saved:
                run_cmd_args(["docker", "rename", rollback_name, container_name])
                run_cmd_args(["docker", "start", container_name])
            return False, f"代理容器 {container_name} 启动后端口 {port} 未就绪，已恢复旧容器（如有）"
        if old_container_saved:
            run_cmd_args(["docker", "rm", "-f", rollback_name])

        log(f"代理容器 {container_name} (127.0.0.1:{port}, 客户端: {client_id}) 已成功就绪")
        return True, ""


def ensure_global_sso_container(extra_domain=None, extra_ssl_enabled=None, extra_allow_passkey=True, extra_allow_password=True):
    """【路径B 架构核心】启动并维护分类 SSO 代理池服务 (4180混合池 + 4181纯Passkey池 + 4182按需纯密码池)，全程互斥加锁防并发冲突"""
    with _sso_container_lock:
        flows_map = setup_keycloak_adaptive_sso_flow()
        hybrid_flow_id = flows_map.get("hybrid")
        passkey_flow_id = flows_map.get("passkey_only")
        password_flow_id = flows_map.get("password_only")

        data = load_data()
        ssl_states = [bool(v.get('ssl_enabled') or CLOUDFLARE_PROXIED) for v in data.values() if isinstance(v, dict)]
        if extra_domain and extra_domain not in data:
            ssl_states.append(bool(extra_ssl_enabled or CLOUDFLARE_PROXIED))
        cookie_secure = bool(ssl_states) and all(ssl_states)
        if ssl_states and any(ssl_states) and not all(ssl_states):
            log("安全提示: 当前存在未启用 HTTPS 的纳管站点，代理容器 Cookie Secure 标志暂由 OpenResty 按 $real_proto 动态补齐；建议为所有站点开启 HTTPS。")
        hybrid_domains = []
        passkey_domains = []
        password_domains = []

        for d, auth in data.items():
            if not isinstance(auth, dict):
                continue
            allow_pk = auth.get('allow_passkey', True) is not False
            allow_pwd = auth.get('allow_password', True) is not False
            if allow_pk and not allow_pwd:
                passkey_domains.append(d)
            elif not allow_pk and allow_pwd:
                password_domains.append(d)
            else:
                hybrid_domains.append(d)

        extra_is_pure_pk = (extra_allow_passkey is not False) and (extra_allow_password is False)
        extra_is_pure_pw = (extra_allow_passkey is False) and (extra_allow_password is not False)
        if extra_domain and extra_domain not in hybrid_domains and extra_domain not in passkey_domains and extra_domain not in password_domains:
            if extra_is_pure_pk:
                passkey_domains.append(extra_domain)
            elif extra_is_pure_pw:
                password_domains.append(extra_domain)
            else:
                hybrid_domains.append(extra_domain)

        # 1. 同步混合 SSO 客户端 (global-sso -> global-sso-browser 流)
        ok1, err1, sec_hybrid = _ensure_specific_sso_client(
            client_id=GLOBAL_SSO_CLIENT_ID,
            flow_id=hybrid_flow_id,
            secret_cfg_key="global_sso_client_secret",
            target_domains=hybrid_domains,
            extra_domain=extra_domain if (not extra_is_pure_pk and not extra_is_pure_pw) else None,
            extra_ssl_enabled=extra_ssl_enabled
        )
        if not ok1:
            return False, f"混合 SSO 客户端同步失败: {err1}"

        # 2. 同步真·纯 Passkey 客户端 (global-sso-passkey -> passkey-only-browser 流，物理拔除密码)
        ok2, err2, sec_passkey = _ensure_specific_sso_client(
            client_id=GLOBAL_PASSKEY_SSO_CLIENT_ID,
            flow_id=passkey_flow_id,
            secret_cfg_key="global_passkey_sso_client_secret",
            target_domains=passkey_domains,
            extra_domain=extra_domain if extra_is_pure_pk else None,
            extra_ssl_enabled=extra_ssl_enabled
        )
        if not ok2:
            return False, f"纯 Passkey 客户端同步失败: {err2}"

        # 2.5 若存在纯密码站点，同步真·纯密码客户端 (global-sso-password -> password-only-browser 流，后端物理禁用 WebAuthn)
        sec_password = ""
        need_password_pool = bool(password_domains)
        if need_password_pool:
            ok3, err3, sec_password = _ensure_specific_sso_client(
                client_id=GLOBAL_PASSWORD_SSO_CLIENT_ID,
                flow_id=password_flow_id,
                secret_cfg_key="global_password_sso_client_secret",
                target_domains=password_domains,
                extra_domain=extra_domain if extra_is_pure_pw else None,
                extra_ssl_enabled=extra_ssl_enabled
            )
            if not ok3:
                return False, f"纯密码 SSO 客户端同步失败: {err3}"

        # 2.6 同步面向原生客户端的 Public PKCE 客户端（非致命，确保向后兼容旧环境）
        _ensure_native_public_client(GLOBAL_NATIVE_SSO_CLIENT_ID, hybrid_flow_id, "Global Native SSO (PKCE)")
        _ensure_native_public_client(GLOBAL_NATIVE_PASSKEY_CLIENT_ID, passkey_flow_id, "Global Native Passkey SSO (PKCE)")

        # 3. 准备共享 Cookie Secret 与域名列表
        try:
            with _data_lock:
                cfg = _read_json_file_safe(CONFIG_FILE, strict=True)
                cookie_secret = cfg.get("global_sso_cookie_secret")
                if cookie_secret:
                    cookie_secret = decrypt_val(cookie_secret, fallback_empty=True)
                if not cookie_secret:
                    cookie_secret = generate_secret(32)
                    cfg["global_sso_cookie_secret"] = encrypt_val(cookie_secret)
                    atomic_write_json(CONFIG_FILE, cfg)
        except Exception as e:
            log(f"读取或保存全局 SSO Cookie Secret 失败: {e}")
            return False, "读取或保存全局 SSO 配置文件失败，请检查文件权限与格式"

        cookie_domains_str, whitelist_domains_str = get_all_cookie_and_whitelist_domains(extra_domain=extra_domain)
        safe_whitelist = ",".join(
            d.strip() for d in whitelist_domains_str.split(',')
            if d.strip() and d.strip() != '*'
        )

        # 3.5 同步 Keycloak 会话超时并准备轻量 Redis 会话存储（消除 4KB 分片 Cookie 损坏）
        if not _in_test_env():
            _sync_keycloak_session_timeouts(SESSION_TTL_DAYS)
        redis_url, redis_pwd = _ensure_sso_redis_container()

        native_passkey_jwt_issuer = f"http://127.0.0.1:{int(WEB_PORT or 8088)}/native-auth={GLOBAL_NATIVE_PASSKEY_CLIENT_ID}"

        # 4. 启动/维护混合 SSO 代理容器 (127.0.0.1:4180，兼容混合与 Passkey 原生 Bearer JWT)
        c_ok1, c_err1 = _ensure_single_sso_container(
            container_name=GLOBAL_SSO_CONTAINER,
            client_id=GLOBAL_SSO_CLIENT_ID,
            client_secret=sec_hybrid,
            port=GLOBAL_SSO_PORT,
            cookie_secret=cookie_secret,
            cookie_domains_str=cookie_domains_str,
            safe_whitelist=safe_whitelist,
            cookie_secure=cookie_secure,
            session_ttl_days=SESSION_TTL_DAYS,
            redis_url=redis_url,
            redis_password=redis_pwd,
            extra_jwt_audiences=[GLOBAL_NATIVE_SSO_CLIENT_ID, GLOBAL_NATIVE_PASSKEY_CLIENT_ID],
            extra_jwt_issuers=[native_passkey_jwt_issuer]
        )
        if not c_ok1:
            return False, c_err1

        # 5. 启动/维护 Passkey 专用代理容器 (127.0.0.1:4181，严格仅接受 Passkey 签发的原生 Bearer JWT)
        c_ok2, c_err2 = _ensure_single_sso_container(
            container_name=GLOBAL_PASSKEY_SSO_CONTAINER,
            client_id=GLOBAL_PASSKEY_SSO_CLIENT_ID,
            client_secret=sec_passkey,
            port=GLOBAL_PASSKEY_SSO_PORT,
            cookie_secret=cookie_secret,
            cookie_domains_str=cookie_domains_str,
            safe_whitelist=safe_whitelist,
            cookie_secure=cookie_secure,
            session_ttl_days=SESSION_TTL_DAYS,
            redis_url=redis_url,
            redis_password=redis_pwd,
            extra_jwt_audiences=[GLOBAL_NATIVE_PASSKEY_CLIENT_ID],
            extra_jwt_issuers=[native_passkey_jwt_issuer]
        )
        if not c_ok2:
            return False, c_err2

        # 6. 按需启动/维护纯密码专用代理容器 (127.0.0.1:4182)
        if need_password_pool:
            c_ok3, c_err3 = _ensure_single_sso_container(
                container_name=GLOBAL_PASSWORD_SSO_CONTAINER,
                client_id=GLOBAL_PASSWORD_SSO_CLIENT_ID,
                client_secret=sec_password,
                port=GLOBAL_PASSWORD_SSO_PORT,
                cookie_secret=cookie_secret,
                cookie_domains_str=cookie_domains_str,
                safe_whitelist=safe_whitelist,
                cookie_secure=cookie_secure,
                session_ttl_days=SESSION_TTL_DAYS,
                redis_url=redis_url,
                redis_password=redis_pwd,
                extra_jwt_audiences=[GLOBAL_NATIVE_SSO_CLIENT_ID]
            )
            if not c_ok3:
                return False, c_err3
            log("三路 SSO 代理服务已全部就绪 (4180 混合 + 4181 纯 Passkey + 4182 纯密码，已支持原生 Bearer JWT 验签)")
        else:
            log("双 SSO 代理服务已全部就绪 (4180 混合模式 + 4181 Passkey 专用，已支持原生 Bearer JWT 验签)")
        return True, ""


def delete_keycloak_client(client_id):
    if client_id in ALL_GLOBAL_SSO_CLIENTS:
        return
    log("删除 Keycloak Client: {}".format(client_id))
    # 优先通过 Keycloak Admin REST API 删除，避免触发 CLI 进程
    try:
        clients_res, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
        if code == 200 and isinstance(clients_res, list):
            if not clients_res:
                return
            cid = clients_res[0].get("id")
            if cid:
                _, d_code, _ = call_keycloak_api(f"clients/{cid}", "DELETE")
                if d_code in (200, 204, 404):
                    return
    except Exception as e:
        log(f"通过 REST API 删除 Keycloak Client 异常，降级使用 kcadm: {e}")

    admin_user, admin_pass, _ = get_keycloak_admin_credentials()
    _kcadm_login(admin_user, admin_pass)
    uuid_rc, uuid_out, _ = run_cmd_args([
        "docker", "exec", KEYCLOAK_CONTAINER,
        "/opt/keycloak/bin/kcadm.sh", "get", "clients",
        "-r", "master",
        "-q", f"clientId={client_id}",
        "--fields", "id",
        "--format", "csv",
        "--noquotes"
    ])
    uuid = uuid_out.strip().splitlines()[0].strip() if uuid_out.strip() else ""
    if uuid:
        run_cmd_args([
            "docker", "exec", KEYCLOAK_CONTAINER,
            "/opt/keycloak/bin/kcadm.sh", "delete", f"clients/{uuid}",
            "-r", "master"
        ])

def stop_oauth2_container(container_name):
    if not container_name or container_name in ALL_GLOBAL_SSO_CONTAINERS:
        return
    log(f"停止并清理历史独立容器: {container_name}")
    run_cmd_args(["docker", "rm", "-f", container_name])

def get_proxy_conf_path(domain):
    if not domain:
        return None
    domain = domain.strip().lower()
    base_dirs = [
        f"/opt/1panel/apps/openresty/openresty/www/sites/{domain}",
        f"/opt/1panel/www/sites/{domain}"
    ]
    for b in base_dirs:
        if os.path.exists(b):
            proxy_dir = os.path.join(b, "proxy")
            os.makedirs(proxy_dir, exist_ok=True)
            return os.path.join(proxy_dir, "root.conf")
            
    parent_sites = None
    if os.path.exists("/opt/1panel/apps/openresty/openresty/www/sites"):
        parent_sites = "/opt/1panel/apps/openresty/openresty/www/sites"
    elif os.path.exists("/opt/1panel/www/sites"):
        parent_sites = "/opt/1panel/www/sites"
    elif os.path.exists("/www/sites"):
        parent_sites = "/www/sites"
        
    if parent_sites:
        site_dir = os.path.join(parent_sites, domain)
        proxy_dir = os.path.join(site_dir, "proxy")
        os.makedirs(proxy_dir, exist_ok=True)
        os.makedirs(os.path.join(site_dir, "log"), exist_ok=True)
        os.makedirs(os.path.join(site_dir, "ssl"), exist_ok=True)
        return os.path.join(proxy_dir, "root.conf")
    return None

def reload_openresty():
    """统一安全重载 Nginx / OpenResty 容器（持 _nginx_lock 互斥防并发测试重载互踩）"""
    with _nginx_lock:
        try:
            or_rc, or_out, or_err = run_cmd_args(["docker", "ps", "-q", "-f", "name=openresty"])
            openresty_id = or_out.strip().splitlines()[0].strip() if or_out.strip() else ""
            if openresty_id:
                t_rc, _, t_err = run_cmd_args(["docker", "exec", openresty_id, "nginx", "-t"])
                if t_rc == 0:
                    r_rc, _, r_err = run_cmd_args(["docker", "exec", openresty_id, "nginx", "-s", "reload"])
                    if r_rc != 0:
                        log(f"OpenResty 重载失败: {r_err.strip()}")
                        return False
                    log("OpenResty / Nginx 站点配置已成功重载！")
                    return True
                else:
                    log(f"OpenResty 配置测试失败: {t_err.strip()}")
        except Exception as e:
            log(f"重载 OpenResty 异常: {e}")
        return False

def _fetch_keycloak_admin_role_usernames():
    """获取 Keycloak 中拥有 admin Realm 角色的用户名集合及查询成功标志"""
    admin_role_users = set()
    try:
        r_users, r_code, _ = _fetch_all_keycloak_items("roles/admin/users")
        if r_code == 200 and isinstance(r_users, list):
            for u in r_users:
                uname = (u.get("username") or "").strip().lower()
                if uname:
                    admin_role_users.add(uname)
            return True, admin_role_users
        if r_code == 404:
            return True, admin_role_users
        return False, admin_role_users
    except Exception:
        return False, admin_role_users

def _get_keycloak_admin_role_usernames():
    """获取 Keycloak 中拥有 admin Realm 角色的用户名集合（统一小写）"""
    _, users_set = _fetch_keycloak_admin_role_usernames()
    return users_set

def get_allowed_users_for_domain(domain, users_data=None, admin_role_users=None):
    """
    计算特定域名允许访问的用户列表。
    返回: (is_all_allowed: bool, allowed_usernames: list)
    - 若没有任何用户受到站点限制（所有用户均为 *），返回 (True, ["*"])
    - 若有用户被配置为仅允许访问某些特定站点，则返回 (False, [该站点允许的用户名列表...])
    - 若 Keycloak API 查询失败，设置 _PERM_QUERY_STATE.last_failed = True 并返回 (False, [])
    """
    _PERM_QUERY_STATE.last_failed = False
    try:
        domain_lower = (domain or "").strip().lower()
        admin_user, _, _ = get_keycloak_admin_credentials()
        admin_user_lower = (admin_user or "").strip().lower()
        console_admin_lower = (ADMIN_USERNAME or "").strip().lower()
        if users_data is None:
            users_data, code, _ = _fetch_all_keycloak_items("users", params={"briefRepresentation": "false"})
            if code != 200 or not isinstance(users_data, list):
                _PERM_QUERY_STATE.last_failed = True
                log(f"获取用户列表失败 (code={code})，域名 {domain_lower} 权限计算 fail-close")
                return False, []

        if admin_role_users is None:
            role_ok, admin_role_users = _fetch_keycloak_admin_role_usernames()
            if not role_ok:
                _PERM_QUERY_STATE.last_failed = True
                log(f"获取管理员角色成员失败，域名 {domain_lower} 权限计算 fail-close")
                return False, []

        has_restricted_user = False
        allowed_users = set()
        if admin_user_lower:
            allowed_users.add(admin_user_lower)
        if console_admin_lower:
            allowed_users.add(console_admin_lower)
        allowed_users.update(admin_role_users)

        for u in users_data:
            if not u.get("enabled", True):
                continue
            username_raw = (u.get("username") or "").strip()
            username = username_raw.lower()
            if not username:
                continue

            if username in allowed_users:
                continue

            attrs = u.get("attributes") or {}
            has_sites_attr = isinstance(attrs, dict) and ("allowed_sites" in attrs)
            if not has_sites_attr:
                allowed_users.add(username)
                continue

            raw_sites = attrs.get("allowed_sites")
            user_sites = []
            if isinstance(raw_sites, str):
                user_sites = [s.strip().lower() for s in raw_sites.split(",") if s.strip() and s.strip() != "__none__"]
            elif isinstance(raw_sites, list):
                for item in raw_sites:
                    if isinstance(item, str):
                        for s in item.split(","):
                            st = s.strip().lower()
                            if st and st != "__none__":
                                user_sites.append(st)

            if "*" in user_sites:
                allowed_users.add(username)
            elif not user_sites:
                # 显式设置了 allowed_sites 但值为空或 __none__：严格拒绝所有站点，绝不回退为 *
                has_restricted_user = True
            else:
                has_restricted_user = True
                if domain_lower in user_sites:
                    allowed_users.add(username)

        if not has_restricted_user:
            return True, ["*"]

        return False, sorted(allowed_users)
    except Exception as e:
        _PERM_QUERY_STATE.last_failed = True
        log(f"计算域名 {domain} 授权用户异常: {e}，fail-close")
        return False, []

def sync_all_sites_permissions(users_data=None):
    """当用户站点权限变动时，平滑更新所有受保护站点的 OpenResty 反代配置并重载"""
    try:
        data = load_data()
        if users_data is None:
            users_data, code, _ = _fetch_all_keycloak_items("users", params={"briefRepresentation": "false"})
            if code != 200 or not isinstance(users_data, list):
                # 关键保护：Keycloak API 未就绪或查询失败时绝不覆盖现有站点配置，避免全站被锁死成 allowed={} 403
                log(f"Keycloak 用户列表不可用 (code={code})，已跳过站点权限覆写以防止误拦截 403")
                return False

        role_ok, admin_role_users = _fetch_keycloak_admin_role_usernames()
        if not role_ok:
            log("Keycloak 管理员角色列表暂不可用，已跳过站点权限覆写以防止误拦截管理员 403")
            return False

        failed_domains = []
        with _nginx_lock:
            for domain, auth in data.items():
                if isinstance(auth, dict) and auth.get('proxy_enabled', True):
                    oauth_port = auth.get('oauth_port', GLOBAL_SSO_PORT)
                    target_host = auth.get('target_host', '127.0.0.1')
                    target_port = auth.get('target_port', 80)
                    auth_enabled = auth.get('auth_enabled', True)
                    proxy_enabled = auth.get('proxy_enabled', True)
                    if not update_nginx_config(domain, oauth_port, target_host, target_port, auth_enabled, proxy_enabled, reload_nginx=False, users_data=users_data, admin_role_users=admin_role_users):
                        failed_domains.append(domain)
            reload_ok = reload_openresty()
        if failed_domains or not reload_ok:
            log(f"站点权限同步未完成，失败站点: {failed_domains or '无'}，重载结果: {reload_ok}")
            return False
        log("所有站点的用户站点访问权限已同步并重载 OpenResty！")
        return True
    except Exception as e:
        log(f"同步所有站点权限异常: {e}")
        return False

def _lua_escape_username_entry(u):
    """安全无损转义 Lua 表键名（保留 + 等合法用户名字符，仅转义反斜杠与双引号并拒绝控制字符）"""
    s = str(u or "").strip().lower()
    if not s or any(ord(ch) < 32 for ch in s):
        return ""
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'["{escaped}"] = true'

def _get_site_lua_paths(domain, proxy_conf):
    """计算站点外部 Lua 脚本目录：宿主机写入路径与 OpenResty 容器内引用路径。
    使用 *_by_lua_file 替代内联 *_by_lua_block，避免 1Panel v2 Go 版 Nginx 解析器在开启/修改 HTTPS 时因不识别 Lua 块语法而 panic 500 或锁死 1panel-agent。
    """
    norm_conf = os.path.normpath(proxy_conf)
    proxy_dir = os.path.dirname(norm_conf)
    if os.path.basename(proxy_dir) == "proxy":
        site_host_dir = os.path.dirname(proxy_dir)
    else:
        site_host_dir = proxy_dir
    lua_host_dir = os.path.join(site_host_dir, "lua")

    clean_domain = (domain or "").strip().lower()
    if (
        norm_conf.startswith("/opt/1panel/www/sites/")
        or norm_conf.startswith("/opt/1panel/apps/openresty/openresty/www/sites/")
        or norm_conf.startswith("/www/sites/")
    ):
        lua_container_dir = f"/www/sites/{clean_domain}/lua"
    else:
        lua_container_dir = lua_host_dir
    return lua_host_dir, lua_container_dir

def _atomic_write_text_file(file_path, content, mode=0o644):
    directory = os.path.dirname(file_path)
    os.makedirs(directory, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=directory,
                                         prefix='.kam-tmp-', delete=False) as f:
            temp_path = f.name
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, mode)
        os.replace(temp_path, file_path)
        temp_path = None
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError:
                pass

def _parse_bypass_paths_input(raw_value):
    """校验并规范化站点免认证路径配置（支持 JSON 数组或换行/逗号分隔路径）。返回 (list, None) 或 (None, err_msg)。"""
    if raw_value is None:
        return [], None
    if isinstance(raw_value, str):
        s = raw_value.strip()
        if not s:
            return [], None
        if s.startswith("["):
            try:
                items = json.loads(s)
            except ValueError:
                return None, "免认证路径 JSON 格式非法"
            if not isinstance(items, list):
                return None, "免认证路径必须为列表格式"
        else:
            items = [p.strip() for p in re.split(r'[\r\n,]+', s) if p.strip()]
    elif isinstance(raw_value, list):
        items = raw_value
    else:
        return None, "免认证路径参数类型非法"

    if len(items) > 30:
        return None, "免认证路径最多配置 30 条"

    normalized = []
    seen = set()
    for item in items:
        if isinstance(item, str):
            raw_path = item.strip()
            pass_req_body = True
            buffering = True
            read_timeout = None
        elif isinstance(item, dict):
            raw_path = str(item.get("path", "")).strip()
            pass_req_body = item.get("pass_request_body", True) is not False
            buffering = item.get("buffering", True) is not False
            read_timeout = item.get("read_timeout")
            if read_timeout == "" or read_timeout is False:
                read_timeout = None
        else:
            return None, "免认证路径条目格式非法"

        if not raw_path:
            continue
        if raw_path == "/":
            return None, "禁止将根路径 / 设为免认证路径"
        if raw_path.startswith("/oauth2"):
            return None, "禁止覆盖 /oauth2 认证保留路径"
        if ".." in raw_path or not re.match(r'^/[A-Za-z0-9._/\-]+$', raw_path):
            return None, f"免认证路径格式非法: {raw_path}"
        if raw_path in seen:
            continue
        seen.add(raw_path)

        entry = {"path": raw_path}
        if not pass_req_body:
            entry["pass_request_body"] = False
        if not buffering:
            entry["buffering"] = False
        if read_timeout is not None:
            try:
                rt = int(read_timeout)
                if not (10 <= rt <= 3600):
                    return None, f"超时时间必须在 10 ~ 3600 秒之间: {read_timeout}"
                entry["read_timeout"] = rt
            except (ValueError, TypeError):
                return None, f"超时时间格式非法: {read_timeout}"
        normalized.append(entry)
    return normalized, None

def _render_bypass_locations(bypass_paths, target_upstream):
    """生成站点白名单免认证 location 块（严格校验路径防注入，且 100% 兼容 1Panel Go Nginx Parser）"""
    if not isinstance(bypass_paths, list) or not bypass_paths:
        return ""
    blocks = []
    seen = set()
    for item in bypass_paths:
        if isinstance(item, str):
            raw_path = item.strip()
            pass_req_body = True
            buffering = True
            read_timeout = None
        elif isinstance(item, dict):
            raw_path = str(item.get("path", "")).strip()
            pass_req_body = item.get("pass_request_body", True) is not False
            buffering = item.get("buffering", True) is not False
            read_timeout = item.get("read_timeout")
        else:
            continue

        if not raw_path or raw_path == "/" or raw_path.startswith("/oauth2"):
            continue
        if not re.match(r'^/[A-Za-z0-9._/\-]+$', raw_path) or ".." in raw_path:
            continue
        if raw_path in seen:
            continue
        seen.add(raw_path)

        lines = [
            f"# 免认证反代路径 ({raw_path})",
            f"location ^~ {raw_path} {{",
            "    auth_request off;",
            f"    proxy_pass http://{target_upstream};",
            "    proxy_set_header Host $host;",
            "    proxy_set_header X-Real-IP $remote_addr;",
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "    proxy_set_header X-Forwarded-Proto $scheme;",
            "    proxy_http_version 1.1;",
        ]
        if not pass_req_body:
            lines.append("    proxy_pass_request_body off;")
            lines.append("    proxy_set_header Content-Length 0;")
        if not buffering:
            lines.append("    proxy_buffering off;")
        if read_timeout is not None:
            try:
                rt = int(read_timeout)
                if 10 <= rt <= 3600:
                    lines.append(f"    proxy_read_timeout {rt}s;")
            except (ValueError, TypeError):
                pass
        lines.append("}")
        blocks.append("\n".join(lines))
    return ("\n\n".join(blocks) + "\n\n") if blocks else ""

def update_nginx_config(domain, oauth_port, target_host, target_port, auth_enabled, proxy_enabled, reload_nginx=True, users_data=None, admin_role_users=None, bypass_paths_override=None):
    proxy_conf = get_proxy_conf_path(domain)
    if not proxy_conf:
        log("未找到 OpenResty 站点目录，无法生成反代配置文件")
        return None
    
    target_host = target_host.strip() if target_host else "127.0.0.1"
    upstream_host = f"[{target_host.strip('[]')}]" if ":" in target_host else target_host
    target_upstream = f"{upstream_host}:{target_port}"

    all_data_for_site = load_data()
    site_info = all_data_for_site.get(domain, {}) if isinstance(all_data_for_site, dict) else {}
    allow_passkey = site_info.get('allow_passkey', True) is not False
    allow_password = site_info.get('allow_password', True) is not False

    prof_port, prof_client, _ = get_domain_sso_profile({
        'allow_passkey': allow_passkey,
        'allow_password': allow_password
    })
    if prof_port in (GLOBAL_PASSKEY_SSO_PORT, GLOBAL_PASSWORD_SSO_PORT):
        sso_port = prof_port
        client_for_logout = prof_client
    else:
        sso_port = oauth_port or GLOBAL_SSO_PORT  # 4180 混合代理池
        client_for_logout = GLOBAL_SSO_CLIENT_ID

    lua_host_dir, lua_container_dir = _get_site_lua_paths(domain, proxy_conf)
    lua_files_to_write = {}
    lua_files_to_remove = []

    if not proxy_enabled:
        # 如果反代被关闭，返回 503 状态码
        new_content = """# 反向代理已关闭
location / {
    return 503;
}
"""
    elif not auth_enabled:
        # 普通反向代理（未开启 Keycloak 认证）
        new_content = """# 普通反代（未开启 Keycloak 认证）
location ^~ / {
    proxy_pass http://""" + target_upstream + """;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    client_max_body_size 0;
    proxy_connect_timeout 60s;
    proxy_send_timeout 60s;
    proxy_read_timeout 60s;
}
"""
    else:
        _PERM_QUERY_STATE.last_failed = False
        is_all_allowed, allowed_users = get_allowed_users_for_domain(domain, users_data=users_data, admin_role_users=admin_role_users)
        if getattr(_PERM_QUERY_STATE, "last_failed", False):
            log(f"Keycloak 权限查询失败，已拒绝把空权限表写入站点 {domain} 的反代配置（防止全员误触发 403）")
            return None
        admin_user, admin_pass, kc_public_url = get_keycloak_admin_credentials()

        # 拼入 Lua 字符串的 URL、client_id 与目标地址做字符白名单，防止引号/换行写坏脚本
        safe_kc_url = re.sub(r'[^A-Za-z0-9:/.\-_?=&]', '', str(kc_public_url or ""))
        safe_client_logout = re.sub(r'[^A-Za-z0-9_\-.]', '', str(client_for_logout or ""))
        safe_target_upstream = re.sub(r'[^A-Za-z0-9.:\[\]\-_]', '', str(target_upstream or ""))

        access_check_directive = ""
        if not is_all_allowed:
            # 无损转义 Lua 键名，支持含 + / . / @ 的合法账号，杜绝引号/换行语法逃逸
            clean_lua_entries = []
            for u in allowed_users:
                entry = _lua_escape_username_entry(u)
                if entry:
                    clean_lua_entries.append(entry)
            lua_entries = ", ".join(clean_lua_entries)
            lua_files_to_write["access_control.lua"] = f"""local function html_esc(s)
    s = tostring(s or "")
    s = s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"):gsub("'", "&#39;")
    return s
end
local u = ngx.var.preferred_username or ""
if u == "" then
    u = ngx.var.upstream_http_x_auth_request_preferred_username or ""
end
if u == "" then
    u = ngx.var.email or ""
end
if u == "" then
    u = ngx.var.upstream_http_x_auth_request_email or ""
end
if u == "" then
    u = ngx.var.user or ""
end
if u == "" then
    u = ngx.var.upstream_http_x_auth_request_user or ""
end
u = string.lower(tostring(u or ""):match("^%s*(.-)%s*$") or "")
local allowed = {{ {lua_entries} }}
if not allowed["*"] and (u == "" or not allowed[u]) then
    ngx.status = 403
    ngx.header.content_type = "text/html; charset=utf-8"
    local host = ngx.var.host or ""
    local proto = ngx.var.real_proto or ngx.var.scheme or "https"
    local post_redir = proto .. "://" .. host .. "/"
    local kc_logout_target = "{safe_kc_url}/realms/master/protocol/openid-connect/logout?client_id={safe_client_logout}&post_logout_redirect_uri=" .. ngx.escape_uri(post_redir)
    local sign_out_url = "/oauth2/sign_out?rd=" .. ngx.escape_uri(kc_logout_target)
    ngx.say([[<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>403 访问受限</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f8fafc;font-family:system-ui,-apple-system,sans-serif}}.card{{background:#1e293b;padding:36px 32px;border-radius:20px;box-shadow:0 20px 40px rgba(0,0,0,0.5);text-align:center;max-width:440px;border:1px solid rgba(255,255,255,0.08)}}.icon{{font-size:48px;margin-bottom:16px}}h1{{font-size:22px;margin:0 0 10px;font-weight:700;color:#f43f5e}}p{{color:#94a3b8;font-size:14px;line-height:1.6;margin:0 0 24px}}.badge{{display:inline-block;padding:4px 10px;background:rgba(244,63,94,0.15);color:#fb7185;border-radius:6px;font-family:monospace;font-size:13px;margin-bottom:16px}}.btn{{display:inline-block;padding:10px 22px;background:#3b82f6;color:#fff;text-decoration:none;border-radius:10px;font-size:14px;font-weight:600;transition:all .2s;cursor:pointer}}.btn:hover{{background:#2563eb;transform:translateY(-1px)}}</style></head>
<body><div class="card"><div class="icon">🚫</div><div class="badge">账号: ]] .. (u ~= "" and html_esc(u) or "未识别") .. [[</div><h1>403 访问受限</h1><p>您已通过身份认证，但未获得访问当前站点 <strong>]] .. html_esc(host) .. [[</strong> 的权限。<br>如需开通，请联系管理员分配站点访问权限。</p><a href="]] .. sign_out_url .. [[" class="btn" onclick="this.innerHTML='⏳ 正在注销并跳转登录...'; this.style.pointerEvents='none';">🔄 切换账号登录</a></div></body></html>]])
    ngx.exit(403)
end
"""
            access_check_directive = f"""
    # 细粒度用户站点访问权限校验 (Access Control)
    access_by_lua_file {lua_container_dir}/access_control.lua;
"""
        else:
            lua_files_to_remove.append("access_control.lua")

        lua_files_to_write["real_proto.lua"] = """local xfp = ngx.var.http_x_forwarded_proto or ""
local first = xfp:match("^%s*([^,%s]+)")
if first and string.lower(first) == "https" then
    return "https"
end
return ngx.var.scheme or "http"
"""

        lua_files_to_write["oauth2_cookie_secure.lua"] = """if ngx.var.real_proto == "https" then
    local sc = ngx.header["Set-Cookie"]
    if sc then
        local list = type(sc) == "table" and sc or { sc }
        for i, c in ipairs(list) do
            if type(c) == "string" and not c:lower():find(";%s*secure") then
                list[i] = c .. "; Secure"
            end
        end
        ngx.header["Set-Cookie"] = list
    end
end
"""

        lua_files_to_write["oauth2_auth_cookie_encode.lua"] = """local sc = ngx.header["Set-Cookie"]
if sc then
    local list = type(sc) == "table" and sc or { sc }
    local encoded = {}
    for _, c in ipairs(list) do
        if type(c) == "string" and c ~= "" then
            encoded[#encoded + 1] = ngx.encode_base64(c, true)
        end
    end
    if #encoded > 0 then
        ngx.header["X-Auth-Set-Cookies"] = table.concat(encoded, ",")
    end
end
"""

        lua_files_to_write["login_redirect.lua"] = """local uri = ngx.var.uri or "/"
local lower_uri = string.lower(uri)
local fetch_dest = string.lower(ngx.var.http_sec_fetch_dest or "")
local xhr = string.lower(ngx.var.http_x_requested_with or "")
local is_subresource = (
    lower_uri == "/favicon.ico" or
    lower_uri == "/robots.txt" or
    lower_uri:match("^/apple%-touch%-icon") ~= nil or
    fetch_dest == "image" or
    fetch_dest == "style" or
    fetch_dest == "script" or
    fetch_dest == "font" or
    xhr == "xmlhttprequest"
)
if is_subresource then
    ngx.status = 401
    ngx.header.cache_control = "no-store"
    return ngx.exit(401)
end
local proto = ngx.var.real_proto or ngx.var.scheme or "https"
local host = ngx.var.host or ""
local args = ngx.var.args
local rd = uri .. (args and args ~= "" and ("?" .. args) or "")
return ngx.redirect(proto .. "://" .. host .. "/oauth2/sign_in?rd=" .. ngx.escape_uri(rd), 302)
"""

        lua_files_to_write["auth_error.lua"] = """local function html_esc(s)
    s = tostring(s or "")
    s = s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"):gsub("'", "&#39;")
    return s
end
ngx.status = 503
ngx.header.content_type = "text/html; charset=utf-8"
ngx.say([[<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>503 服务暂不可用</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f8fafc;font-family:system-ui,-apple-system,sans-serif}.card{background:#1e293b;padding:36px 32px;border-radius:20px;box-shadow:0 20px 40px rgba(0,0,0,0.5);text-align:center;max-width:440px;border:1px solid rgba(255,255,255,0.08)}.icon{font-size:48px;margin-bottom:16px}h1{font-size:22px;margin:0 0 10px;font-weight:700;color:#f59e0b}p{color:#94a3b8;font-size:14px;line-height:1.6;margin:0 0 24px}.badge{display:inline-block;padding:4px 10px;background:rgba(245,158,11,0.15);color:#fbbf24;border-radius:6px;font-family:monospace;font-size:13px;margin-bottom:16px}.btn{display:inline-block;padding:10px 22px;background:#3b82f6;color:#fff;text-decoration:none;border-radius:10px;font-size:14px;font-weight:600;transition:all .2s;cursor:pointer}.btn:hover{background:#2563eb;transform:translateY(-1px)}</style></head>
<body><div class="card"><div class="icon">⚠️</div><div class="badge">目标: ]] .. html_esc(ngx.var.host or "") .. [[ (]] .. html_esc(\"""" + safe_target_upstream + """\") .. [[)</div><h1>后端服务未就绪 (503)</h1><p>身份认证已成功通过，但当前站点的目标后端服务未能正常响应连接。<br>请确认后端业务容器或服务已正常运行并监听指定端口。</p><a href="javascript:location.reload()" class="btn">🔄 重试连接</a></div></body></html>]])
ngx.exit(503)
"""

        lua_files_to_write["main_cookie_merge.lua"] = """local cookies_to_add = {}
local b64_all = ngx.var.auth_cookies_b64 or ""
if b64_all ~= "" then
    for part in b64_all:gmatch("[^,]+") do
        local decoded = ngx.decode_base64(part)
        if decoded and decoded ~= "" then
            cookies_to_add[#cookies_to_add + 1] = decoded
        end
    end
elseif (ngx.var.auth_cookie or "") ~= "" then
    cookies_to_add[1] = ngx.var.auth_cookie
end
if #cookies_to_add > 0 then
    local existing = ngx.header["Set-Cookie"]
    local merged = {}
    if type(existing) == "table" then
        for _, v in ipairs(existing) do merged[#merged + 1] = v end
    elseif type(existing) == "string" and existing ~= "" then
        merged[1] = existing
    end
    local is_https = (ngx.var.real_proto == "https")
    for _, c in ipairs(cookies_to_add) do
        if is_https and not c:lower():find(";%s*secure") then
            c = c .. "; Secure"
        end
        merged[#merged + 1] = c
    end
    ngx.header["Set-Cookie"] = merged
end
"""

        lua_files_to_remove.append("clear_content_length.lua")

        lua_files_to_write["clear_auth_headers.lua"] = """local spoofed = {
    "X-User",
    "X-Email",
    "X-WEBAUTH-USER",
    "X-Forwarded-User",
    "X-Forwarded-Email",
    "X-Forwarded-Groups",
    "X-Forwarded-Preferred-Username",
    "X-Auth-Request-User",
    "X-Auth-Request-Email",
    "X-Auth-Request-Groups",
    "X-Auth-Request-Preferred-Username",
    "Remote-User",
    "Remote-Email",
    "X-Original-URL",
    "X-Rewrite-URL",
}
for _, h in ipairs(spoofed) do
    ngx.req.clear_header(h)
end
"""

        proto_detect_directive = f"    set_by_lua_file $real_proto {lua_container_dir}/real_proto.lua;"
        effective_bypass = bypass_paths_override if bypass_paths_override is not None else site_info.get('bypass_paths')
        bypass_locations_block = _render_bypass_locations(effective_bypass, target_upstream)

        if allow_passkey and not allow_password:
            native_auth_mode = "passkey_only"
            native_client_id = GLOBAL_NATIVE_PASSKEY_CLIENT_ID
        elif not allow_passkey and allow_password:
            native_auth_mode = "password_only"
            native_client_id = GLOBAL_NATIVE_SSO_CLIENT_ID
        else:
            native_auth_mode = "hybrid"
            native_client_id = GLOBAL_NATIVE_SSO_CLIENT_ID

        well_known_block = ""
        if safe_kc_url:
            issuer_clean = f"{safe_kc_url}/realms/master"
            effective_rp_id = _get_effective_webauthn_rp_id() or (urlparse(safe_kc_url).hostname or "")
            discovery_obj = {
                "auth_type": "oidc",
                "issuer": issuer_clean,
                "authorization_endpoint": f"{issuer_clean}/protocol/openid-connect/auth",
                "token_endpoint": f"{issuer_clean}/protocol/openid-connect/token",
                "end_session_endpoint": f"{issuer_clean}/protocol/openid-connect/logout",
                "client_id": native_client_id,
                "auth_mode": native_auth_mode,
                "pkce": "S256",
                "scope": "openid profile email",
                "redirect_uri": DEFAULT_NATIVE_REDIRECT_URI,
            }
            native_passkey_proxy_block = ""
            site_apple_passkey = site_info.get('apple_passkey')
            enable_native_passkey = bool(site_apple_passkey) if site_apple_passkey is not None else bool(allow_passkey)
            if enable_native_passkey and allow_passkey and effective_rp_id:
                discovery_obj["native_passkey"] = {
                    "rp_id": effective_rp_id,
                    "options_endpoint": "/native-auth/passkey/options",
                    "verify_endpoint": "/native-auth/passkey/verify",
                    "refresh_endpoint": "/native-auth/passkey/refresh",
                }
                native_passkey_proxy_block = f"""# 原生 Passkey 无浏览器直连认证接口（直连本机管理端验签，零网页弹窗）
location ^~ /native-auth/passkey/ {{
{proto_detect_directive}
    proxy_pass http://127.0.0.1:{int(WEB_PORT or 8088)}/native-auth/passkey/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $real_proto;
    add_header Cache-Control "no-store";
}}

"""
            discovery_payload = json.dumps(discovery_obj, ensure_ascii=True, separators=(",", ":"))
            lua_files_to_write["auth-client.json"] = discovery_payload + "\n"
            well_known_block = f"""# 原生客户端标准 OIDC 发现元数据（静态文件提供，避免内联 JSON 花括号触发 1Panel Go Nginx 解析器 panic）
location = /.well-known/auth-client.json {{
    default_type application/json;
    add_header Cache-Control "public, max-age=300";
    add_header X-Content-Type-Options "nosniff";
    alias {lua_container_dir}/auth-client.json;
}}

""" + native_passkey_proxy_block

        # 完整全局 SSO 认证反代（全部采用标准单行 *_by_lua_file 指令且避免空双引号字面量，100% 兼容 1Panel Go Nginx Parser）
        new_content = well_known_block + """# OAuth2 全局 SSO 认证路径 - 需要大缓冲区处理 cookie
location ^~ /oauth2/ {
""" + proto_detect_directive + """
    proxy_pass http://127.0.0.1:""" + str(sso_port) + """;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Scheme $real_proto;
    proxy_set_header X-Forwarded-Proto $real_proto;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Uri $request_uri;
    proxy_set_header X-Auth-Request-Redirect $request_uri;
    header_filter_by_lua_file """ + lua_container_dir + """/oauth2_cookie_secure.lua;

    # 增加缓冲区大小，解决 oauth2 callback header 太大问题
    proxy_buffer_size 128k;
    proxy_buffers 4 256k;
    proxy_busy_buffers_size 256k;
}

location = /oauth2/auth {
    internal;
""" + proto_detect_directive + """
    error_page 500 502 503 504 = @auth_error;
    proxy_pass http://127.0.0.1:""" + str(sso_port) + """/oauth2/auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length 0;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Host $host;
    proxy_set_header X-Scheme $real_proto;
    proxy_set_header X-Forwarded-Proto $real_proto;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Uri $request_uri;
    proxy_set_header X-Auth-Request-Redirect $request_uri;
    header_filter_by_lua_file """ + lua_container_dir + """/oauth2_auth_cookie_encode.lua;

    # 子请求返回身份头与刷新 Cookie 时同样需要大缓冲区
    proxy_buffer_size 128k;
    proxy_buffers 4 256k;
    proxy_busy_buffers_size 256k;
}

# 非页面导航子请求返回 401，页面导航安全 302 跳转并保留真实外部 HTTPS 协议
location @login {
""" + proto_detect_directive + """
    content_by_lua_file """ + lua_container_dir + """/login_redirect.lua;
}

# auth_request 子请求 5xx 或后端连接失败时返回规范的 HTML 错误卡片
location @auth_error {
    content_by_lua_file """ + lua_container_dir + """/auth_error.lua;
}

""" + bypass_locations_block + """# 主内容 - 需要 SSO 认证 (支持全站 Passkey 免密)
location ^~ / {
""" + proto_detect_directive + """
    rewrite_by_lua_file """ + lua_container_dir + """/clear_auth_headers.lua;
    auth_request /oauth2/auth;
    error_page 401 = @login;
    add_header Cache-Control "no-cache, no-store, must-revalidate";

    auth_request_set $user $upstream_http_x_auth_request_user;
    auth_request_set $email $upstream_http_x_auth_request_email;
    auth_request_set $preferred_username $upstream_http_x_auth_request_preferred_username;
    auth_request_set $auth_cookie $upstream_http_set_cookie;
    auth_request_set $auth_cookies_b64 $upstream_http_x_auth_set_cookies;
    header_filter_by_lua_file """ + lua_container_dir + """/main_cookie_merge.lua;
""" + access_check_directive + """
    proxy_pass http://""" + target_upstream + """;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $real_proto;
    
    proxy_set_header X-User $user;
    proxy_set_header X-Email $email;
    proxy_set_header X-WEBAUTH-USER $user;
    proxy_set_header X-Forwarded-User $user;
    proxy_set_header X-Auth-Request-User $user;
    proxy_set_header X-Auth-Request-Email $email;
    proxy_set_header X-Auth-Request-Preferred-Username $preferred_username;

    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    client_max_body_size 0;
    proxy_connect_timeout 60s;
    proxy_send_timeout 60s;
    proxy_read_timeout 60s;
}
"""

    with _nginx_lock:
        old_content = None
        old_lua_contents = {}
        try:
            if os.path.exists(proxy_conf):
                with open(proxy_conf, 'r', encoding='utf-8') as f:
                    old_content = f.read()

            if lua_files_to_write:
                os.makedirs(lua_host_dir, exist_ok=True)
                for fname, fcontent in lua_files_to_write.items():
                    fpath = os.path.join(lua_host_dir, fname)
                    if os.path.exists(fpath):
                        with open(fpath, 'r', encoding='utf-8') as rf:
                            old_lua_contents[fpath] = rf.read()
                    else:
                        old_lua_contents[fpath] = None
                    _atomic_write_text_file(fpath, fcontent, mode=0o644)

            _atomic_write_text_file(proxy_conf, new_content, mode=0o644)

            if reload_nginx and not reload_openresty():
                if old_content is None:
                    if os.path.exists(proxy_conf):
                        os.remove(proxy_conf)
                else:
                    _atomic_write_text_file(proxy_conf, old_content, mode=0o644)
                for fpath, prev_txt in old_lua_contents.items():
                    if prev_txt is None:
                        if os.path.exists(fpath):
                            os.remove(fpath)
                    else:
                        _atomic_write_text_file(fpath, prev_txt, mode=0o644)
                reload_openresty()
                return None

            for fname in lua_files_to_remove:
                fpath = os.path.join(lua_host_dir, fname)
                if os.path.exists(fpath):
                    try:
                        os.remove(fpath)
                    except OSError:
                        pass

            return new_content
        except Exception as e:
            log(f"写入 OpenResty 反代配置失败: {e}")
            return None

def ensure_openresty_site_conf(domain):
    if not domain:
        return
    domain = domain.strip().lower()
    conf_dirs = [
        "/opt/1panel/www/conf.d",
        "/opt/1panel/apps/openresty/openresty/conf/conf.d",
        "/opt/1panel/conf/conf.d",
        "/etc/nginx/conf.d"
    ]
    for cd in conf_dirs:
        if os.path.exists(cd):
            conf_file = os.path.join(cd, f"{domain}.conf")
            if not os.path.exists(conf_file):
                # 检查该域名是否已经存在证书文件
                ssl_pairs = [
                    (f"/opt/1panel/www/sites/{domain}/ssl/fullchain.pem", f"/opt/1panel/www/sites/{domain}/ssl/privkey.pem"),
                    (f"/opt/1panel/apps/openresty/openresty/www/sites/{domain}/ssl/fullchain.pem", f"/opt/1panel/apps/openresty/openresty/www/sites/{domain}/ssl/privkey.pem"),
                ]
                has_ssl = any(os.path.exists(c) and os.path.exists(k) and os.path.getsize(c) > 0 for c, k in ssl_pairs)
                
                if has_ssl:
                    main_conf = """server {
    listen 80;
    server_name """ + domain + """;
    
    location ^~ /.well-known/acme-challenge {
        default_type "text/plain";
        root /usr/share/nginx/html;
    }
    
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl http2;
    server_name """ + domain + """;
    
    access_log /www/sites/""" + domain + """/log/access.log main;
    error_log /www/sites/""" + domain + """/log/error.log;
    
    ssl_certificate /www/sites/""" + domain + """/ssl/fullchain.pem;
    ssl_certificate_key /www/sites/""" + domain + """/ssl/privkey.pem;
    ssl_protocols TLSv1.3 TLSv1.2;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    add_header Strict-Transport-Security "max-age=31536000";
    
    include /www/sites/""" + domain + """/proxy/*.conf;
}
"""
                else:
                    main_conf = """server {
    listen 80;
    server_name """ + domain + """;
    
    access_log /www/sites/""" + domain + """/log/access.log main;
    error_log /www/sites/""" + domain + """/log/error.log;
    
    location ^~ /.well-known/acme-challenge {
        default_type "text/plain";
        root /usr/share/nginx/html;
    }
    
    include /www/sites/""" + domain + """/proxy/*.conf;
}
"""
                try:
                    with open(conf_file, 'w', encoding='utf-8') as f:
                        f.write(main_conf)
                    log(f"已自动生成 OpenResty 站点主配置文件: {conf_file}")
                except Exception as e:
                    log(f"生成主配置文件异常: {e}")

def _is_port_exposed_on_wildcard(port):
    """检测本机指定 TCP 端口是否监听在 0.0.0.0 或 :: 通配地址（可能绕过 Nginx 直连暴露）"""
    try:
        port_hex = f"{int(port):04X}"
        for proc_file, wildcard_prefixes in (("/proc/net/tcp", ("00000000:",)), ("/proc/net/tcp6", ("00000000000000000000000000000000:",))):
            if not os.path.exists(proc_file):
                continue
            with open(proc_file, "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[1:]:
                    parts = line.strip().split()
                    if len(parts) >= 4 and parts[3] == "0A":  # TCP_LISTEN
                        local_addr = parts[1].upper()
                        if ":" in local_addr:
                            addr_h, port_h = local_addr.split(":", 1)
                            if port_h == port_hex and any((addr_h + ":").startswith(p) for p in wildcard_prefixes):
                                return True
    except Exception:
        pass
    return False

def _audit_1panel_site_security(domain, target_host, target_port):
    """审计 1Panel 站点主配置抢占规则与后端端口公网暴露风险"""
    try:
        domain_clean = (domain or "").strip().lower()
        conf_dirs = [
            "/opt/1panel/www/conf.d",
            "/opt/1panel/apps/openresty/openresty/conf/conf.d",
            "/opt/1panel/conf/conf.d",
        ]
        for cd in conf_dirs:
            conf_file = os.path.join(cd, f"{domain_clean}.conf")
            if os.path.exists(conf_file):
                try:
                    with open(conf_file, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    # 检测除 acme-challenge、@ 命名 location、及仅做 HTTPS 301 的 location / 之外的自定义高优先级 location
                    for m in re.finditer(r'(?m)^\s*location\s+(=|\^~)?\s*([^\s{]+)\s*\{', content):
                        mod = (m.group(1) or "").strip()
                        path = (m.group(2) or "").strip()
                        if path.startswith("@") or ".well-known/acme-challenge" in path:
                            continue
                        if mod in ("=", "^~") or (path != "/" and not path.startswith("~")):
                            log(f"⚠️ 安全提示: 站点 {domain_clean} 主配置 {conf_file} 存在高优先级规则 'location {mod} {path}'，请确认其未绕过 / 认证拦截")
                except Exception:
                    pass

        host_norm = (target_host or "127.0.0.1").strip().strip("[]").lower()
        if host_norm in ("127.0.0.1", "localhost", "::1") and _is_port_exposed_on_wildcard(target_port):
            log(f"⚠️ 安全提示: 目标端口 {target_port} 当前监听在 0.0.0.0/:: 通配网卡，请确认已用防火墙屏蔽该端口外网访问或改绑 127.0.0.1，防止绕过认证直连！")
    except Exception:
        pass

def create_nginx_auth(domain, oauth_port, target_host, target_port):
    log("配置 Nginx / OpenResty 站点与反代...")
    target_host = target_host.strip() if target_host else "127.0.0.1"
    upstream_host = f"[{target_host.strip('[]')}]" if ":" in target_host else target_host
    target_upstream = f"{upstream_host}:{target_port}"
    
    # 1. 尝试通过 1Panel API 自动建站（若已配置 API Key 且站点尚未在 1Panel 中建立）
    if ONEPANEL_API_KEY:
        already_in_1panel = False
        try:
            ws_check = call_1panel_api("/api/v1/websites/search", "POST", {"page": 1, "pageSize": 20, "info": domain, "orderBy": "created_at", "order": "null"})
            if ws_check and ws_check.get("code") == 200 and ws_check.get("data") and ws_check["data"].get("items"):
                already_in_1panel = any(
                    x.get("primaryDomain") == domain or domain in (x.get("domains") or [])
                    for x in ws_check["data"]["items"]
                )
        except Exception:
            pass

        if already_in_1panel:
            log(f"1Panel 中已存在站点 {domain}，跳过新建网站直接接管反代认证配置")
        else:
            openresty_app_install_id = 1
            try:
                apps_res = call_1panel_api("/api/v1/apps/installed/search", "POST", {"page": 1, "pageSize": 20, "name": "openresty"})
                if apps_res and apps_res.get("code") == 200 and apps_res.get("data") and apps_res["data"].get("items"):
                    or_item = next((a for a in apps_res["data"]["items"] if "openresty" in str(a.get("key") or a.get("app", {}).get("key") or a.get("name") or "").lower()), None)
                    if or_item and or_item.get("id"):
                        openresty_app_install_id = int(or_item["id"])
            except Exception:
                pass

            api_payload = {
                "primaryDomain": domain,
                "type": "proxy",
                "alias": domain,
                "webSiteGroupId": 1,
                "domains": [{"domain": domain, "port": 80}],
                "appType": "installed",
                "appInstallId": openresty_app_install_id,
                "proxy": f"http://{target_upstream}",
                "remark": "Auth Manager 自动创建"
            }
            res = call_1panel_api("/api/v1/websites", "POST", api_payload)
            if res and res.get("code") == 200:
                log("通过 1Panel API 成功创建反向代理网站")
                time.sleep(1.5)
            else:
                if res:
                    log(f"1Panel API 建站提示: {res.get('message', res)}")
    
    # 2. 无论是否调用 API，均确保站点主配置文件与目录存在（自愈机制）
    ensure_openresty_site_conf(domain)
    
    # 3. 获取 proxy 配置文件路径并自动隔离同级冲突 .conf 文件（防止子路径反代绕过 auth_request）
    proxy_conf = get_proxy_conf_path(domain)
    if not proxy_conf:
        log("未找到 OpenResty 站点目录，请确认 OpenResty 已安装")
        return None
    disabled_backups = []
    try:
        proxy_dir = os.path.dirname(proxy_conf)
        extra_confs = [f for f in os.listdir(proxy_dir) if f.endswith(".conf") and f not in ("root.conf", "aasa.conf")]
        for fname in extra_confs:
            src_p = os.path.join(proxy_dir, fname)
            dst_p = os.path.join(proxy_dir, f"{fname}.kam-disabled")
            os.replace(src_p, dst_p)
            disabled_backups.append((src_p, dst_p))
        if disabled_backups:
            log(f"已隔离冲突的同级反代配置 {[os.path.basename(s) for s, _ in disabled_backups]}（已备份为 .kam-disabled），防止绕过认证拦截")
    except Exception as ex:
        log(f"检查/隔离冲突 proxy 配置提示: {ex}")
    
    # 4. 写入完整认证反代配置并重载；若失败则恢复此前隔离的备份
    new_conf = update_nginx_config(domain, oauth_port, target_host, target_port, auth_enabled=True, proxy_enabled=True)
    if not new_conf and disabled_backups:
        for src_p, dst_p in disabled_backups:
            try:
                if os.path.exists(dst_p):
                    os.replace(dst_p, src_p)
            except Exception:
                pass
    if new_conf:
        _audit_1panel_site_security(domain, target_host, target_port)
    return new_conf

def _ensure_1panel_parser_compatible_proxy_conf(domain):
    """在调用 1Panel 网站 HTTPS/配置解析 API 前，自动将残留内联 *_by_lua_block 或内联 JSON (return 200 '{...}')
    的站点升级为外部脚本/静态文件 + alias，防止 1Panel v2 Go Nginx 解析器 panic 500 甚至锁死 1panel-agent。
    """
    try:
        proxy_conf = get_proxy_conf_path(domain)
        if not proxy_conf:
            return
        # 1. 兼容迁移同级 aasa.conf（如仍含内联 JSON 花括号）
        aasa_conf = os.path.join(os.path.dirname(proxy_conf), "aasa.conf")
        if os.path.exists(aasa_conf):
            with open(aasa_conf, 'r', encoding='utf-8', errors='ignore') as af:
                aasa_txt = af.read()
            if "return 200 '{" in aasa_txt or 'return 200 "{' in aasa_txt:
                m_apps = re.findall(r'"([A-Z0-9]{10}\.[A-Za-z0-9.\-]+)"', aasa_txt)
                log(f"检测到站点 {domain} 的 aasa.conf 存在旧版内联 JSON，自动迁移为 alias 静态文件...")
                sync_apple_aasa_config(apps=m_apps if m_apps else None, reload_nginx=True, target_domain=domain)

        if not os.path.exists(proxy_conf):
            return
        with open(proxy_conf, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        needs_migrate = (
            "_by_lua_block" in content
            or '""' in content
            or "return 200 '{" in content
            or 'return 200 "{' in content
        )
        if not needs_migrate:
            return
        fresh_data = load_data()
        auth = fresh_data.get(domain) if isinstance(fresh_data, dict) else None
        if not isinstance(auth, dict):
            return
        log(f"检测到站点 {domain} 存在旧版不兼容 1Panel 解析器的反代配置，先自动迁移为外部文件格式...")
        migrated = update_nginx_config(
            domain,
            auth.get('oauth_port', GLOBAL_SSO_PORT),
            auth.get('target_host', '127.0.0.1'),
            auth.get('target_port', 80),
            auth.get('auth_enabled', True),
            auth.get('proxy_enabled', True),
            reload_nginx=True
        )
        if migrated:
            with _data_lock:
                latest = load_data()
                if domain in latest and isinstance(latest[domain], dict):
                    latest[domain]['nginx_config'] = migrated
                    save_data(latest)
    except Exception as e:
        log(f"自动迁移站点 {domain} 外部 Lua/JSON 配置时发生异常: {e}")

def migrate_all_1panel_parser_incompatible_confs(reload_nginx=True):
    """扫描全部已托管站点的 proxy/root.conf 与 aasa.conf，将残留内联 JSON/Lua 自动迁移为 1Panel v2 兼容格式。"""
    migrated = []
    data = load_data()
    if not isinstance(data, dict):
        return migrated
    for domain in list(data.keys()):
        try:
            proxy_conf = get_proxy_conf_path(domain)
            if not proxy_conf:
                continue
            needs = False
            for fname in ("root.conf", "aasa.conf"):
                fp = os.path.join(os.path.dirname(proxy_conf), fname)
                if os.path.exists(fp):
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        txt = f.read()
                    if any(tok in txt for tok in ("_by_lua_block", '""', "return 200 '{", 'return 200 "{')):
                        needs = True
                        break
            if needs:
                _ensure_1panel_parser_compatible_proxy_conf(domain)
                migrated.append(domain)
        except Exception as e:
            log(f"批量迁移站点 {domain} 配置异常: {e}")
    if migrated and reload_nginx:
        reload_openresty()
    return migrated


def toggle_nginx_ssl(domain, enable, ssl_id=None):
    """控制 1Panel 网站 HTTPS 开关，使用 1Panel v2 标准 WebsiteHTTPSOp 字段并前置消除解析器不兼容配置"""
    _ensure_1panel_parser_compatible_proxy_conf(domain)
    ws_res = call_1panel_api("/api/v1/websites/search", "POST", {"page": 1, "pageSize": 10, "info": domain, "orderBy": "created_at", "order": "null"})
    if not (ws_res and ws_res.get("code") == 200 and ws_res.get("data") and ws_res["data"]["items"]):
        log("警告: 未在 1Panel 中找到对应的网站ID，跳过 SSL 设置")
        return False
        
    ws_item = next((x for x in ws_res["data"]["items"] if x.get("primaryDomain") == domain or domain in x.get("domains", [])), None)
    if not ws_item:
        log(f"未在 1Panel 匹配到对应的网站信息: {domain}")
        return False
        
    ws_id = ws_item["id"]
    default_ciphers = (
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:"
        "ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:!aNULL:!eNULL:!EXPORT:!DSS:!DES:!RC4:!3DES:!MD5:!PSK:!KRB5:!SRP:!CAMELLIA:!SEED"
    )
    
    if not enable:
        # 关闭 SSL
        https_payload = {
            "websiteId": ws_id,
            "enable": False,
            "websiteSSLId": 0,
            "type": "manual",
            "httpConfig": "HTTPAlso",
            "httpsPorts": [443],
            "SSLProtocol": ["TLSv1.3", "TLSv1.2"],
            "algorithm": default_ciphers,
            "hsts": False,
            "hstsIncludeSubDomains": False,
            "http3": False,
        }
        res = call_1panel_api(f"/api/v1/websites/{ws_id}/https", "POST", https_payload)
        if res and res.get("code") == 200:
            log(f"1Panel SSL 已成功关闭 (域名: {domain})")
            return True
        log(f"1Panel SSL 关闭失败: {res}")
        return False

    # 开启 SSL
    target_ssl_id = 0
    if ssl_id:
        try: target_ssl_id = int(ssl_id)
        except: target_ssl_id = 0
    else:
        fresh_data = load_data()
        if domain in fresh_data:
            target_ssl_id = fresh_data[domain].get('ssl_id') or 0

    if not target_ssl_id:
        # 兼容兜底：若未手动指定证书，尝试在 1Panel 中寻找匹配该域名的证书
        ssl_res = call_1panel_api("/api/v1/websites/ssl/search", "POST", {"page": 1, "pageSize": 100, "orderBy": "created_at", "order": "null"})
        if ssl_res and ssl_res.get("code") == 200 and ssl_res.get("data") and ssl_res["data"]["items"]:
            items = ssl_res["data"]["items"]
            for item in items:
                p_dom = item.get("primaryDomain", "")
                if p_dom == domain:
                    target_ssl_id = item["id"]
                    break
                if p_dom.startswith("*.") and domain.endswith(p_dom[1:]):
                    target_ssl_id = item["id"]
                    break

    https_payload = {
        "websiteId": ws_id,
        "enable": True,
        "websiteSSLId": int(target_ssl_id) if target_ssl_id else 0,
        "type": "existed" if target_ssl_id else "manual",
        "httpConfig": "HTTPToHTTPS",
        "httpsPorts": [443],
        "SSLProtocol": ["TLSv1.3", "TLSv1.2"],
        "algorithm": default_ciphers,
        "hsts": False,
        "hstsIncludeSubDomains": False,
        "http3": False,
    }
    res = call_1panel_api(f"/api/v1/websites/{ws_id}/https", "POST", https_payload)
    if res and res.get("code") == 200:
        log(f"1Panel SSL 开启成功 (域名: {domain}, 绑定证书 ID: {target_ssl_id})")
        return True
    log(f"1Panel SSL 设置失败: {res}")
    return False

def delete_1panel_website(domain):
    log(f"跳过删除 1Panel 网站 {domain}：站点可能承载用户业务，需由用户在 1Panel 中单独处理。")
    return False

# ─── SSL 异步申请任务与全局跟踪字典 ───
_SSL_TASKS_LOCK = threading.Lock()
_SSL_TASKS = {}
# 结构: { domain: { 'task_id': str, 'domain': str, 'ssl_id': int, 'status': 'applying'|'ready'|'failed'|'cancelled', 'message': str, 'logs': [str], 'created_at': str, 'updated_at': str, 'cancel_requested': bool } }

def _ssl_task_set_status(task_id, status, message):
    """线程安全写入任务状态；用户已取消的任务不再被后台线程覆盖（修复取消竞态）"""
    with _SSL_TASKS_LOCK:
        t = _SSL_TASKS.get(task_id)
        if not t or t.get('status') == 'cancelled':
            return
        t['status'] = status
        t['message'] = message
        t['updated_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _ssl_background_worker(task_id, domain, acme_id, dns_id):
    with _SSL_TASKS_LOCK:
        task = _SSL_TASKS.get(task_id)
    if not task:
        return

    def task_log(msg):
        with _SSL_TASKS_LOCK:
            t = _SSL_TASKS.get(task_id)
            if t:
                t['logs'].append(msg)
                t['updated_at'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log(f"[{domain}] {msg}")

    try:
        task_log(f"开始为 {domain} 申请 SSL 证书...")
        # 若未指定 acme_id，自动从 1Panel 查询默认 ACME 账户
        if not acme_id:
            acme_res = call_1panel_api("/api/v1/websites/acme/search", "POST", {"page": 1, "pageSize": 10, "orderBy": "created_at", "order": "null"})
            if acme_res and acme_res.get("code") == 200 and acme_res.get("data") and acme_res["data"].get("items"):
                acme_id = acme_res["data"]["items"][0]["id"]

        if not acme_id:
            _ssl_task_set_status(task_id, 'failed', '未在 1Panel 中找到可用的 ACME 账户')
            task_log("❌ 未在 1Panel 中找到可用的 ACME 账户 (请先在 1Panel -> 证书 中添加 ACME 账户)")
            return

        ssl_payload = {
            "primaryDomain": domain,
            "provider": "dnsAccount" if dns_id else "http",
            "acmeAccountId": int(acme_id),
            "autoRenew": True,
            "description": "Auto SSL by KAM",
            "apply": True,
            "keyType": "2048",
        }
        if dns_id:
            ssl_payload["dnsAccountId"] = int(dns_id)

        task_log("正在向 1Panel 提交 SSL 申请...")
        ssl_res = call_1panel_api("/api/v1/websites/ssl", "POST", ssl_payload)
        if not (ssl_res and ssl_res.get("code") == 200 and ssl_res.get("data")):
            err_msg = ssl_res.get('message', '未知错误') if ssl_res else '1Panel 无响应'
            _ssl_task_set_status(task_id, 'failed', f"提交失败: {err_msg}")
            task_log(f"❌ 提交 SSL 申请失败: {err_msg}")
            return

        ssl_id = ssl_res["data"]["id"]
        with _SSL_TASKS_LOCK:
            if task_id in _SSL_TASKS:
                _SSL_TASKS[task_id]['ssl_id'] = ssl_id
        task_log(f"申请已提交 (SSL ID: {ssl_id})，等待证书签发中...")

        ssl_ready = False
        last_log_size = 0
        log_file = None

        def read_1panel_task_log(current_last_size, current_log_file):
            try:
                import glob
                if not current_log_file:
                    possible_logs = glob.glob(f"/opt/1panel/log/ssl/*{domain}-ssl-{ssl_id}.log")
                    if not possible_logs:
                        possible_logs = glob.glob(f"/opt/1panel/log/ssl/{domain}-ssl-{ssl_id}.log")
                    if possible_logs:
                        current_log_file = possible_logs[0]

                if current_log_file and os.path.exists(current_log_file):
                    with open(current_log_file, 'r', encoding='utf-8') as f:
                        f.seek(current_last_size)
                        new_content = f.read()
                        if new_content:
                            for line in new_content.strip().split('\n'):
                                if line:
                                    task_log(f"[1Panel SSL] {line}")
                        current_last_size = f.tell()
            except Exception as e:
                task_log(f"[Debug] 读取日志异常: {str(e)}")
            return current_last_size, current_log_file

        # 最多等待 20 分钟（兼容 DNS 传播）
        for loop_idx in range(240):
            was_cancelled = False
            with _SSL_TASKS_LOCK:
                t = _SSL_TASKS.get(task_id)
                if t and t.get('cancel_requested'):
                    t['status'] = 'cancelled'
                    t['message'] = '已停止本地跟踪；1Panel 后台签发可能仍会继续'
                    was_cancelled = True
            if was_cancelled:
                task_log("⚠️ 已停止本地跟踪；1Panel 后台签发可能仍会继续")
                return

            time.sleep(5)
            last_log_size, log_file = read_1panel_task_log(last_log_size, log_file)

            search_res = call_1panel_api("/api/v1/websites/ssl/search", "POST", {"page": 1, "pageSize": 100, "orderBy": "created_at", "order": "null"})
            if search_res and search_res.get("code") == 200 and search_res.get("data") and search_res["data"].get("items"):
                item = next((x for x in search_res["data"]["items"] if x["id"] == ssl_id), None)
                if item:
                    status = str(item.get("status", "")).lower()
                    if status in ["ready", "success", "issued"]:
                        ssl_ready = True
                        last_log_size, log_file = read_1panel_task_log(last_log_size, log_file)
                        task_log("🎉 证书签发成功！")
                        break
                    elif status in ["error", "failed", "fail"]:
                        # 严格判定：只有 1Panel 明确标记证书状态为 Error/Failed 时才判定为真正失败
                        err_msg = item.get('message', status)
                        last_log_size, log_file = read_1panel_task_log(last_log_size, log_file)
                        _ssl_task_set_status(task_id, 'failed', err_msg)
                        task_log(f"❌ 证书申请失败: {err_msg}")
                        return

        if not ssl_ready:
            _ssl_task_set_status(task_id, 'failed', '证书申请超时，请查看详情')
            task_log("❌ 证书申请超时，请前往 1Panel 后台或详情日志查看")
            return

        task_log("正在将证书绑定到反代网站并开启 HTTPS...")
        _ensure_1panel_parser_compatible_proxy_conf(domain)
        ws_res = call_1panel_api("/api/v1/websites/search", "POST", {"page": 1, "pageSize": 10, "info": domain, "orderBy": "created_at", "order": "null"})
        if ws_res and ws_res.get("code") == 200 and ws_res.get("data") and ws_res["data"].get("items"):
            ws_item = next((x for x in ws_res["data"]["items"] if x.get("primaryDomain") == domain or domain in x.get("domains", [])), None)
            if ws_item:
                ws_id = ws_item["id"]
                https_payload = {
                    "websiteID": ws_id,
                    "enable": True,
                    "websiteSSLID": ssl_id,
                    "type": "existed",
                    "httpConfig": "HTTPToHTTPS",
                    "httpsPorts": [443]
                }
                bind_res = call_1panel_api(f"/api/v1/websites/{ws_id}/https", "POST", https_payload)
                if not (bind_res and bind_res.get("code") == 200):
                    _ssl_task_set_status(task_id, 'failed', '证书已签发，但绑定 HTTPS 失败')
                    task_log(f"❌ 证书已签发，但 1Panel 绑定 HTTPS 失败: {bind_res}")
                    return
                task_log("HTTPS 绑定成功，网站配置已无缝重载！")

                with _data_lock:
                    fresh_data = load_data()
                    if domain in fresh_data:
                        fresh_data[domain]['ssl_enabled'] = True
                        fresh_data[domain]['ssl_id'] = ssl_id
                        save_data(fresh_data)

                # 站点升级为 HTTPS 后，同步更新 Keycloak redirectUris 与代理 Cookie Secure 状态
                try:
                    task_log("正在同步 Keycloak HTTPS 回调地址与 SSO 代理配置...")
                    ensure_global_sso_container()
                except Exception as sso_ex:
                    task_log(f"⚠️ 同步 SSO 代理配置警告: {sso_ex}")

                _ssl_task_set_status(task_id, 'ready', '证书签发成功并已绑定 HTTPS')
                task_log("全部完成！")
                return

        _ssl_task_set_status(task_id, 'ready', '证书签发成功 (未关联反代网站)')
        task_log("证书已签发就绪 (未找到 1Panel 反代网站，未自动绑定)")

    except Exception as exc:
        _ssl_task_set_status(task_id, 'failed', str(exc))
        task_log(f"❌ 申请发生异常: {str(exc)}")

def do_apply_ssl(domain, acme_id, dns_id=None):
    """发起后台 SSL 申请任务"""
    if not domain:
        return False, "域名参数缺失"

    task_id = f"ssl_{domain}_{int(time.time())}"
    with _SSL_TASKS_LOCK:
        # 任务表上限保护：超过 100 条时优先清理已终结的旧任务，防止内存无限增长
        if len(_SSL_TASKS) >= 100:
            finished = sorted(
                [tid for tid, t in _SSL_TASKS.items() if t.get('status') in ('ready', 'failed', 'cancelled')],
                key=lambda tid: _SSL_TASKS[tid].get('created_at', '')
            )
            for tid in finished[:len(_SSL_TASKS) - 99]:
                _SSL_TASKS.pop(tid, None)
        _SSL_TASKS[task_id] = {
            "task_id": task_id,
            "domain": domain,
            "ssl_id": 0,
            "status": "applying",
            "message": "正在提交申请...",
            "logs": [f"[{datetime.now().strftime('%H:%M:%S')}] 任务已启动，正在向 1Panel 提交申请..."],
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "cancel_requested": False,
        }

    th = threading.Thread(target=_ssl_background_worker, args=(task_id, domain, acme_id, dns_id), daemon=True)
    th.start()
    return True, task_id

def _extract_primary_apple_app(cfg):
    """从配置中提取全局 Apple Team ID 与兼容旧版的 Bundle ID"""
    if not isinstance(cfg, dict):
        return "", ""
    team_id = str(cfg.get("apple_team_id") or "").strip().upper()
    bundle_id = str(cfg.get("apple_bundle_id") or "").strip()
    if team_id:
        return team_id, bundle_id
    apps = cfg.get("apple_webcredentials_apps") or []
    if isinstance(apps, list):
        for item in apps:
            s = str(item or "").strip()
            if _APPLE_APP_ID_RE.fullmatch(s):
                parts = s.split(".", 1)
                return parts[0].upper(), parts[1]
    return team_id, bundle_id


def _resolve_site_apple_app_id(raw_value, cfg=None):
    """解析站点的 iOS Bundle ID（或完整 TeamID.BundleID），与全局 Apple Team ID 组合校验"""
    val = str(raw_value or "").strip()
    if not val:
        return "", "", None
    # 向下兼容直接粘贴完整的 TeamID.BundleID
    if _APPLE_APP_ID_RE.fullmatch(val):
        parts = val.split(".", 1)
        return parts[1], f"{parts[0].upper()}.{parts[1]}", None
    if cfg is None:
        cfg = _read_json_file_safe(CONFIG_FILE) if os.path.exists(CONFIG_FILE) else {}
    global_team, _ = _extract_primary_apple_app(cfg)
    if not global_team or not re.fullmatch(r"^[A-Z0-9]{10}$", global_team):
        return "", "", "请先在「系统设置」中配置全局 10 位 Apple Team ID（或直接填写完整 TeamID.BundleID）"
    combined = f"{global_team}.{val}"
    if not _APPLE_APP_ID_RE.fullmatch(combined):
        return "", "", "iOS Bundle ID 格式非法（例如 com.example.app）"
    return val, combined, None


def _save_settings_from_dict(form_dict):
    """统一保存系统设置配置的底层函数，消除 /settings 与 /api/settings 重复逻辑（修复A1）"""
    kc_changed = False
    session_ttl_changed = False
    apple_changed = False
    with _data_lock:
        cfg = _read_json_file_safe(CONFIG_FILE, strict=True)

        old_kc_url = cfg.get("keycloak_url", "")
        old_kc_admin = cfg.get("keycloak_admin", "")
        old_ttl_days = int(cfg.get("session_ttl_days", 30))
        old_team_id, _ = _extract_primary_apple_app(cfg)

        if form_dict.get('web_port'):
            cfg['web_port'] = int(form_dict['web_port'])
            if not 1 <= cfg['web_port'] <= 65535:
                raise ValueError("面板端口必须为 1 到 65535")
        if form_dict.get('session_ttl_days') is not None and str(form_dict.get('session_ttl_days')).strip() != "":
            ttl_days_val = int(str(form_dict.get('session_ttl_days')).strip())
            if not 1 <= ttl_days_val <= 365:
                raise ValueError("免登录有效天数必须为 1 到 365 之间的整数")
            cfg['session_ttl_days'] = ttl_days_val
            if ttl_days_val != old_ttl_days:
                session_ttl_changed = True
        if form_dict.get('keycloak_url') is not None:
            k_url = form_dict['keycloak_url'].strip()
            if k_url:
                if not k_url.startswith("http://") and not k_url.startswith("https://"):
                    k_url = "https://" + k_url
                cfg['keycloak_url'] = k_url.rstrip("/")
        if form_dict.get('keycloak_admin') is not None:
            cfg['keycloak_admin'] = form_dict['keycloak_admin'].strip()
        if form_dict.get('keycloak_container') is not None:
            cfg['keycloak_container'] = form_dict['keycloak_container'].strip()
        if form_dict.get('onepanel_port'):
            cfg['onepanel_port'] = int(form_dict['onepanel_port'])
            if not 1 <= cfg['onepanel_port'] <= 65535:
                raise ValueError("1Panel 端口必须为 1 到 65535")
        if form_dict.get('cloudflare_server_ip') is not None:
            cfg['cloudflare_server_ip'] = form_dict['cloudflare_server_ip'].strip()
        if form_dict.get('cloudflare_proxied') is not None or form_dict.get('has_cloudflare_proxied_field'):
            cfg['cloudflare_proxied'] = str(form_dict.get('cloudflare_proxied', 'false')).lower() in ['true', '1', 'on']
        if form_dict.get('console_username'):
            cfg['console_username'] = form_dict['console_username'].strip()

        # Apple 原生 Passkey 全局配置（仅保存全局 Team ID；各应用 Bundle ID 按站点配置）
        if 'apple_team_id' in form_dict:
            raw_team = str(form_dict.get('apple_team_id', '') or '').strip().upper()
            if raw_team and not re.fullmatch(r"^[A-Z0-9]{10}$", raw_team):
                raise ValueError("Apple Team ID 格式无效，应为 10 位大写字母或数字（例如 A1B2C3D4E5）")
            cfg['apple_team_id'] = raw_team
            if raw_team != old_team_id:
                apple_changed = True

        # 加密敏感凭据
        if form_dict.get('console_password'):
            enc_pwd = encrypt_val(form_dict['console_password'].strip())
            cfg['console_password'] = enc_pwd
            cfg['admin_password'] = enc_pwd
        if form_dict.get('keycloak_password'):
            cfg['keycloak_password'] = encrypt_val(form_dict['keycloak_password'].strip())
            kc_changed = True
        if form_dict.get('onepanel_api_key'):
            cfg['onepanel_api_key'] = encrypt_val(form_dict['onepanel_api_key'].strip())
        if form_dict.get('cloudflare_api_token'):
            cfg['cloudflare_api_token'] = encrypt_val(form_dict['cloudflare_api_token'].strip())

        if cfg.get("keycloak_url", "") != old_kc_url or cfg.get("keycloak_admin", "") != old_kc_admin:
            kc_changed = True

        atomic_write_json(CONFIG_FILE, cfg)

        load_config()
        try:
            if session.get('logged_in'):
                session['user'] = ADMIN_USERNAME
        except RuntimeError:
            pass
        if kc_changed:
            with _KC_CREDS_LOCK:
                _KC_CREDS_CACHE["data"] = None
                _KC_CREDS_CACHE["expires_at"] = 0
            with _KC_TOKEN_LOCK:
                _KC_TOKEN_CACHE["token"] = None
                _KC_TOKEN_CACHE["expires_at"] = 0

    if apple_changed:
        try:
            sync_all_apple_aasa_configs(reload_nginx=not _in_test_env())
        except Exception as ex:
            log(f"系统设置变更后同步 Apple AASA 配置提示: {ex}")

    if (kc_changed or session_ttl_changed) and not _in_test_env():
        def _sync_after_settings_change():
            try:
                _sync_keycloak_session_timeouts(SESSION_TTL_DAYS)
                if load_data():
                    ensure_global_sso_container()
                    if kc_changed:
                        sync_all_sites_permissions()
            except Exception as ex:
                log(f"系统设置变更后同步 SSO 会话配置提示: {ex}")
        threading.Thread(target=_sync_after_settings_change, daemon=True).start()

    return True, ""

@app.route('/settings', methods=['GET', 'POST'])
def settings():
    if request.method == 'POST':
        try:
            _save_settings_from_dict(request.form)
            flash('配置已成功保存！如果您修改了“面板监听端口 (web_port)”，需手动在服务器终端执行 "sudo systemctl restart keycloak-auth-manager.service" 才能生效。', 'success')
            return redirect('/settings')
        except Exception as e:
            flash(f'保存失败: {str(e)}', 'danger')
            return redirect('/settings')

    cfg = {}
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception:
            pass
    apple_team_id, apple_bundle_id = _extract_primary_apple_app(cfg)
    return render_template(
        'settings.html',
        config=cfg,
        apple_team_id=apple_team_id,
        apple_bundle_id=apple_bundle_id,
    )

@app.route('/api/settings', methods=['POST'])
def api_settings():
    try:
        req_dict = request.form or request.get_json(silent=True) or {}
        ok, err = _save_settings_from_dict(req_dict)
        if ok:
            return jsonify({"success": True})
        return jsonify({"success": False, "error": err}), 400
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        log(f"保存系统设置异常: {e}")
        return jsonify({"success": False, "error": "保存系统设置失败，请查看服务端日志"}), 500

def migrate_to_single_sso():
    """将所有存量站点平滑迁移收敛至单个全局 SSO 代理服务 (127.0.0.1:4180) 并清理旧容器"""
    log("=== 开始执行多容器向全局单一 SSO 架构平滑迁移 ===")
    
    # 1. 确保全局单一 SSO 容器就绪
    ok, err = ensure_global_sso_container()
    if not ok:
        log(f"初始化全局 SSO 服务失败: {err}")
        return False, err
        
    data = load_data()
    original_data = copy.deepcopy(data)
    legacy_containers = {
        auth.get("container_name") for auth in data.values()
        if isinstance(auth, dict) and auth.get("container_name")
    }
    
    # 2. 先重新生成并验证全部站点配置；旧容器待新配置成功重载后再清理。
    results = []
    with _data_lock:
        for domain, auth in data.items():
            if not isinstance(auth, dict):
                continue
            target_host = auth.get("target_host", "127.0.0.1")
            target_port = auth.get("target_port", auth.get("port", 80))
            auth_enabled = auth.get("auth_enabled", True)
            proxy_enabled = auth.get("proxy_enabled", True)

            # 按认证策略精准归入三路独立池（4180混合 / 4181纯Passkey / 4182纯密码）
            site_port, site_client, site_container = get_domain_sso_profile(auth)

            auth["oauth_port"] = site_port
            auth["container_name"] = site_container
            auth["client_id"] = site_client

            new_conf = update_nginx_config(domain, site_port, target_host, target_port, auth_enabled, proxy_enabled, reload_nginx=False)
            if new_conf:
                auth["nginx_config"] = new_conf
                results.append({"domain": domain, "status": "success"})
            else:
                results.append({"domain": domain, "status": "failed", "error": "生成 Nginx 配置失败"})

    failed = [item for item in results if item.get("status") != "success"]
    if failed:
        for domain, auth in original_data.items():
            old_conf = auth.get("nginx_config") if isinstance(auth, dict) else None
            proxy_conf = get_proxy_conf_path(domain)
            if old_conf and proxy_conf:
                with open(proxy_conf, 'w', encoding='utf-8') as f:
                    f.write(old_conf)
            elif proxy_conf and os.path.exists(proxy_conf):
                os.remove(proxy_conf)
        save_data(original_data)
        return False, {"results": results, "reload_ok": False}

    # 3. 统一测试并重载 OpenResty；仅成功后提交新数据并清理旧容器。
    reload_ok = reload_openresty()
    log(f"=== 全局单一 SSO 架构迁移完成！{len(results)} 个站点已统一接入全局 SSO 代理进程 ===")
    if not reload_ok:
        for domain, auth in original_data.items():
            old_conf = auth.get("nginx_config") if isinstance(auth, dict) else None
            proxy_conf = get_proxy_conf_path(domain)
            if old_conf and proxy_conf:
                with open(proxy_conf, 'w', encoding='utf-8') as f:
                    f.write(old_conf)
            elif proxy_conf and os.path.exists(proxy_conf):
                os.remove(proxy_conf)
        save_data(original_data)
        reload_openresty()
        return False, {"results": results, "reload_ok": False}
    save_data(data)

    for old_container in legacy_containers:
        if old_container not in ALL_GLOBAL_SSO_CONTAINERS:
            stop_oauth2_container(old_container)
    rc_ps, out_ps, _ = run_cmd_args(["docker", "ps", "-a", "--filter", "name=oauth2-", "--format", "{{.Names}}"])
    if rc_ps == 0 and out_ps:
        for cname in out_ps.splitlines():
            cname = cname.strip()
            if cname and cname not in ALL_GLOBAL_SSO_CONTAINERS:
                stop_oauth2_container(cname)
    return True, results

@app.route('/api/security/redeploy_all', methods=['POST'])
def api_security_redeploy_all():
    try:
        ok, results = migrate_to_single_sso()
        return jsonify({"success": ok, "results": results})
    except Exception as e:
        log(f"批量重新部署全局 SSO 异常: {e}")
        return jsonify({"success": False, "error": "重新部署失败，请查看服务端日志"}), 500

@app.route('/api/cloudflare/zones')
def api_cloudflare_zones():
    zones = get_cloudflare_zones()
    server_ip = get_server_public_ip()
    return jsonify({
        "configured": bool(CLOUDFLARE_API_TOKEN),
        "zones": zones,
        "server_ip": server_ip,
        "default_proxied": CLOUDFLARE_PROXIED
    })

@app.route('/favicon.ico')
@app.route('/favicon.svg')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'), 'favicon.svg', mimetype='image/svg+xml')

@app.route('/')
def index():
    cfg = {}
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                cfg = json.load(f)
        except Exception:
            pass
    auths = load_data()
    # 首页内联数据仅用于列表渲染：剔除明文密钥与 Nginx 配置，避免全量泄露进页面源码/缓存（修复密钥泄露）
    safe_auths = {}
    for domain, auth in auths.items():
        if isinstance(auth, dict):
            safe_auths[domain] = {k: v for k, v in auth.items()
                                  if k not in ('client_secret', 'cookie_secret', 'nginx_config')}
        else:
            safe_auths[domain] = auth
    apple_team_id, apple_bundle_id = _extract_primary_apple_app(cfg)
    return render_template(
        'index.html',
        auths=safe_auths,
        config=cfg,
        apple_team_id=apple_team_id,
        apple_bundle_id=apple_bundle_id,
    )

@app.route('/add')
def add_page():
    return redirect('/#add')

@app.route('/api/logs')
def api_logs():
    last_id_param = request.args.get('last_id')
    header_last_id = request.headers.get('Last-Event-ID')
    try:
        client_last_id = int(last_id_param if last_id_param is not None else (header_last_id or 0))
    except (ValueError, TypeError):
        client_last_id = 0

    def gen(start_id):
        with logs_lock:
            cur_id = log_seq if start_id < 0 else start_id
        deadline = time.time() + 120
        try:
            while time.time() < deadline:
                new_entries = []
                with logs_lock:
                    for item in log_history:
                        if item['id'] > cur_id:
                            new_entries.append(item)
                for entry in new_entries:
                    cur_id = entry['id']
                    yield f"id: {entry['id']}\ndata: {entry['text']}\n\n"
                # 心跳包保证连接不被反代关闭，同时规避缓存；超时后由前端 EventSource 或轮询无缝接管，防占满工作线程
                yield ": heartbeat\n\n"
                time.sleep(0.5)
        except GeneratorExit:
            pass

    res = Response(stream_with_context(gen(client_last_id)), mimetype='text/event-stream')
    res.headers['Cache-Control'] = 'no-cache, no-transform'
    res.headers['X-Accel-Buffering'] = 'no'
    # 注意: 不设置 hop-by-hop 响应头 Connection，避免 Waitress 触发 PEP 3333 AssertionError
    return res

@app.route('/api/logs/poll')
def api_logs_poll():
    last_id_param = request.args.get('last_id', '0')
    try:
        client_last_id = int(last_id_param)
    except (ValueError, TypeError):
        client_last_id = 0
    new_entries = []
    with logs_lock:
        if client_last_id < 0:
            return jsonify({"logs": [], "last_id": log_seq})
        max_id = client_last_id
        for item in log_history:
            if item['id'] > client_last_id:
                new_entries.append(item)
                if item['id'] > max_id:
                    max_id = item['id']
    return jsonify({"logs": new_entries, "last_id": max_id})

@app.route('/api/acme_accounts')
def api_acme_accounts():
    res = call_1panel_api("/api/v1/websites/acme/search", "POST", {"page": 1, "pageSize": 100, "orderBy": "created_at", "order": "null"})
    if not res or res.get("code") != 200:
        res = call_1panel_api("/api/v1/websites/ca/search", "POST", {"page": 1, "pageSize": 100, "orderBy": "created_at", "order": "null"})
    accounts = []
    if res and res.get("code") == 200 and res.get("data") and res["data"].get("items"):
        for item in res["data"]["items"]:
            email = item.get("email") or item.get("acmeAccount", {}).get("email") or f"ACME #{item.get('id')}"
            acc_type = f" ({item.get('type')})" if item.get('type') else ""
            accounts.append({"id": item["id"], "email": f"{email}{acc_type}"})
    return jsonify(accounts)

@app.route('/api/dns_accounts')
def api_dns_accounts():
    res = call_1panel_api("/api/v1/websites/dns/search", "POST", {"page":1, "pageSize":100, "orderBy":"created_at", "order":"null"})
    accounts = []
    if res and res.get("code") == 200 and res.get("data") and res["data"].get("items"):
        for item in res["data"]["items"]:
            accounts.append({"id": item["id"], "name": item["name"]})
    return jsonify(accounts)

@app.route('/api/create', methods=['POST'])
def api_create():
    domain = request.form.get('domain', '').strip().lower()
    port = request.form.get('port', '').strip()
    target_type = request.form.get('target_type', 'local').strip()
    target_host = request.form.get('target_host', '').strip()
    
    if target_type == 'custom':
        if not target_host:
            return jsonify({"success": False, "error": "自定义模式下目标主机/IP必填"})
        # 清理用户误输入的 http:// 或 https://
        target_host = re.sub(r'^https?://', '', target_host).rstrip('/')
    else:
        target_host = '127.0.0.1'
    
    if not domain or not port:
        return jsonify({"success": False, "error": "域名和端口必填"})
    # 漏洞 S7/S8 修复：严格校验 domain 与 target_host 格式
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法，仅允许合法的 DNS 域名（小写字母、数字、连字符和点）"})
    if not is_valid_target_host(target_host):
        return jsonify({"success": False, "error": "目标主机格式非法，仅允许合法的 IP 地址或主机名，禁止包含分号、换行或特殊字符"})
    try:
        port = int(port)
        if not (1 <= port <= 65535):
            raise ValueError("端口范围非法")
    except Exception:
        return jsonify({"success": False, "error": "端口必须是 1-65535 的数字"})
    
    data = load_data()
    if domain in data:
        return jsonify({"success": False, "error": "该域名已配置"})

    allow_passkey = request.form.get('allow_passkey', 'true').lower() in ['true', '1', 'on']
    allow_password = request.form.get('allow_password', 'true').lower() in ['true', '1', 'on']
    apple_passkey = request.form.get('apple_passkey', 'false').lower() in ['true', '1', 'on']
    raw_apple_bundle = (request.form.get('apple_bundle_id') or request.form.get('apple_app_id') or '').strip()
    if apple_passkey and not allow_passkey:
        return jsonify({"success": False, "error": "启用 Apple 原生 Passkey 认证需同时开启 Passkey (WebAuthn) 认证"}), 400
    apple_bundle_id, apple_app_id = '', ''
    if apple_passkey and raw_apple_bundle:
        apple_bundle_id, apple_app_id, apple_err = _resolve_site_apple_app_id(raw_apple_bundle)
        if apple_err:
            return jsonify({"success": False, "error": apple_err}), 400
    if not allow_passkey and not allow_password:
        return jsonify({"success": False, "error": "必须至少启用一种登录认证方式（Passkey 或密码）"}), 400

    bypass_paths, bypass_err = _parse_bypass_paths_input(request.form.get('bypass_paths', ''))
    if bypass_err:
        return jsonify({"success": False, "error": bypass_err}), 400

    
    # 1. 优先执行 Cloudflare DNS 记录添加 (若启用)
    cf_add_dns = request.form.get('cf_add_dns', 'false').lower() in ['true', '1', 'on']
    if cf_add_dns:
        if not CLOUDFLARE_API_TOKEN:
            return jsonify({"success": False, "error": "未在设置中配置 Cloudflare API Token，无法自动添加 DNS"})
        cf_proxied_form = request.form.get('cf_proxied')
        cf_proxied_val = cf_proxied_form.lower() in ['true', '1', 'on'] if cf_proxied_form is not None else None
        cf_server_ip = request.form.get('cf_server_ip', '').strip()
        
        log("----------------------------------------")
        log(f"开始通过 Cloudflare API 解析域名 {domain}...")
        dns_ok, dns_err = add_or_update_cloudflare_dns(domain, server_ip=cf_server_ip, proxied=cf_proxied_val)
        if not dns_ok:
            log(f"❌ Cloudflare DNS 配置失败: {dns_err}")
            return jsonify({"success": False, "error": f"Cloudflare DNS 解析失败: {dns_err}"})
        log("✅ Cloudflare DNS 记录已就绪！")
        log("----------------------------------------")
    
    log(f"开始配置 {domain} (目标地址: {target_host}:{port})...")
    
    _site_ssl_now = check_domain_ssl_enabled(domain)

    # 先完成输入校验和站点 SSL 状态读取，再创建或重载全局代理（按认证模式分流到对应代理池）。
    ok, err = ensure_global_sso_container(
        extra_domain=domain,
        extra_ssl_enabled=_site_ssl_now,
        extra_allow_passkey=allow_passkey,
        extra_allow_password=allow_password,
    )
    if not ok:
        return jsonify({"success": False, "error": f"全局 SSO 认证服务就绪失败: {err}"}), 500

    oauth_port, client_id, container_name = get_domain_sso_profile({
        'allow_passkey': allow_passkey,
        'allow_password': allow_password
    })

    # 1Panel SSL 状态查询是网络 IO，放在锁外执行
    with _data_lock:
        fresh_data = load_data()
        fresh_data[domain] = {
            'client_id': client_id,
            'oauth_port': oauth_port,
            'target_host': target_host,
            'target_port': port,
            'container_name': container_name,
            'created_at': datetime.now().isoformat(),
            'proxy_enabled': True,
            'ssl_enabled': _site_ssl_now,
            'auth_enabled': True,
            'allow_passkey': allow_passkey,
            'allow_password': allow_password,
            'apple_passkey': apple_passkey,
            'apple_bundle_id': apple_bundle_id if apple_passkey else '',
            'apple_app_id': apple_app_id if apple_passkey else '',
            'bypass_paths': bypass_paths
        }
        save_data(fresh_data)
    sync_site_policy_to_keycloak_theme()
    if apple_passkey and (apple_app_id or apple_bundle_id):
        sync_all_apple_aasa_configs(reload_nginx=False)

    # 3. 极速生成 Nginx / OpenResty 反代配置（根据纯 Passkey 还是混合模式精准连接对应代理池端口）
    conf = create_nginx_auth(domain, oauth_port, target_host, port)
    if conf:
        with _data_lock:
            fresh_data = load_data()
            if domain in fresh_data:
                fresh_data[domain]['nginx_config'] = conf
                save_data(fresh_data)
    else:
        log("Nginx 配置生成、语法检查或重载失败，正在撤销新站点记录")
        with _data_lock:
            fresh_data = load_data()
            fresh_data.pop(domain, None)
            save_data(fresh_data)
        sync_site_policy_to_keycloak_theme()
        return jsonify({"success": False, "error": "Nginx 配置失败，站点未完成创建；请检查 OpenResty 状态和日志"}), 500

    
    # 检查是否勾选了同时申请 SSL 证书
    apply_ssl = request.form.get('apply_ssl', 'false').lower() in ['true', '1', 'on']
    if apply_ssl:
        acme_id = request.form.get('acme_id')
        dns_id = request.form.get('dns_id')
        log("----------------------------------------")
        log(f"检测到勾选申请证书，正在为 {domain} 申请 SSL 证书...")
        ssl_ok, ssl_err = do_apply_ssl(domain, acme_id, dns_id)
        if ssl_ok:
            log("🎉 认证配置与 SSL 证书申请已全部成功就绪！")
        else:
            log(f"⚠️ 认证配置已完成，但 SSL 申请未完成: {ssl_err}")
            log("您可以在后续前往“证书申请”页面重新提交申请。")
    else:
        log("🎉 认证配置完成! (已接入全局 SSO 与 Passkey 免密支持)")
        
    return jsonify({"success": True, "ssl_applied": apply_ssl})

@app.route('/api/apply_ssl', methods=['POST'])
def api_apply_ssl():
    domain = request.form.get('domain', '').strip().lower()
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法"})
    acme_id = request.form.get('acme_id')
    dns_id = request.form.get('dns_id')

    ssl_ok, task_id_or_err = do_apply_ssl(domain, acme_id, dns_id)
    if ssl_ok:
        return jsonify({"success": True, "task_id": task_id_or_err, "message": "SSL 申请任务已在后台启动"})
    else:
        return jsonify({"success": False, "error": task_id_or_err})

@app.route('/api/ssl/certificates')
def api_ssl_certificates():
    """获取 1Panel 所有已申请和申请中的 SSL 证书列表，并融合当前活跃任务"""
    certs = []
    fetch_error = None
    try:
        if not ONEPANEL_API_KEY:
            fetch_error = "未配置 1Panel API Key，无法读取证书列表"
        else:
            search_res = call_1panel_api("/api/v1/websites/ssl/search", "POST", {"page": 1, "pageSize": 100, "orderBy": "created_at", "order": "null"})
            if not isinstance(search_res, dict):
                fetch_error = "1Panel API 请求超时或无响应，请检查 1panel-agent 服务状态"
            elif search_res.get("code") != 200:
                fetch_error = f"1Panel API 返回异常 ({search_res.get('code')}): {search_res.get('message') or '未知错误'}"
            else:
                items = (search_res.get("data") or {}).get("items") or []
                for item in items:
                    # 关联的反代站点域名
                    bound_websites = []
                    if item.get("websites"):
                        bound_websites = [w.get("primaryDomain") or w.get("alias") for w in item["websites"] if w]

                    acme_name = ""
                    if item.get("acmeAccount"):
                        acme_name = item["acmeAccount"].get("email") or item["acmeAccount"].get("type", "")

                    dns_name = ""
                    if item.get("dnsAccount"):
                        dns_name = item["dnsAccount"].get("name") or item["dnsAccount"].get("type", "")

                    certs.append({
                        "id": item.get("id"),
                        "primary_domain": item.get("primaryDomain", ""),
                        "domains": item.get("domains", ""),
                        "provider": item.get("provider", ""),
                        "organization": item.get("organization", "Let's Encrypt"),
                        "status": str(item.get("status", "")).lower(),
                        "message": item.get("message", ""),
                        "start_date": item.get("startDate", ""),
                        "expire_date": item.get("expireDate", ""),
                        "auto_renew": bool(item.get("autoRenew")),
                        "key_type": item.get("keyType", "2048"),
                        "acme_account": acme_name,
                        "dns_account": dns_name,
                        "websites": bound_websites,
                        "log_path": item.get("logPath", ""),
                    })
    except Exception as e:
        fetch_error = f"获取 1Panel SSL 列表异常: {str(e)}"
        log(fetch_error)

    # 融合当前内存中的后台活跃任务，自动清理已在 1Panel 中就绪完成的任务
    ready_ids = {c['id'] for c in certs if c.get('status') in ['ready', 'success', 'issued']}

    active_tasks = []
    with _SSL_TASKS_LOCK:
        for tid, t in list(_SSL_TASKS.items()):
            domain_lower = (t.get('domain') or '').lower()
            ssl_id = t.get('ssl_id')

            # 1. 若 1Panel 中该证书已标记为就绪，清理任务
            if ssl_id and ssl_id in ready_ids:
                _SSL_TASKS.pop(tid, None)
                continue

            # 2. 若任务本身状态为 ready，且 1Panel 已同步，也清理
            if t.get('status') in ['ready', 'success']:
                _SSL_TASKS.pop(tid, None)
                continue

            active_tasks.append(t)

    if fetch_error:
        return jsonify({
            "success": False,
            "error": fetch_error,
            "certificates": [],
            "active_tasks": active_tasks
        })

    return jsonify({
        "success": True,
        "certificates": certs,
        "active_tasks": active_tasks
    })

@app.route('/api/ssl/task/<task_id>')
def api_ssl_task_status(task_id):
    """查询指定 SSL 申请任务的实时状态与最新日志"""
    with _SSL_TASKS_LOCK:
        task = _SSL_TASKS.get(task_id)
        if not task:
            return jsonify({"success": False, "error": "任务不存在"}), 404
        return jsonify({"success": True, "task": task})

@app.route('/api/ssl/cancel/<task_id>', methods=['POST'])
def api_ssl_cancel_task(task_id):
    """取消指定的 SSL 申请任务"""
    with _SSL_TASKS_LOCK:
        task = _SSL_TASKS.get(task_id)
        if not task:
            return jsonify({"success": False, "error": "任务不存在"}), 404
        task['cancel_requested'] = True
        task['status'] = 'cancelled'
        task['message'] = '已停止本地跟踪；已提交给 1Panel 的签发流程可能仍会继续'
        task['logs'].append(f"[{datetime.now().strftime('%H:%M:%S')}] 已停止本地跟踪，1Panel 后台签发可能继续")
    return jsonify({"success": True, "message": "已停止本地任务跟踪；如需终止签发，请在 1Panel 中检查并取消"})

@app.route('/api/ssl/logs/<int:ssl_id>')
def api_ssl_item_logs(ssl_id):
    """读取指定 SSL ID 对应的 1Panel 历史证书日志"""
    try:
        import glob
        possible_logs = glob.glob(f"/opt/1panel/log/ssl/*-ssl-{ssl_id}.log")
        if not possible_logs:
            possible_logs = glob.glob(f"/opt/1panel/log/ssl/*ssl-{ssl_id}*.log")
        if possible_logs and os.path.exists(possible_logs[0]):
            with open(possible_logs[0], 'r', encoding='utf-8') as f:
                content = f.read()
            return jsonify({"success": True, "logs": content.split('\n')})
        return jsonify({"success": True, "logs": ["(暂无日志文件或日志已被 1Panel 轮转归档)"]})
    except Exception as e:
        log(f"读取 SSL 日志异常: {e}")
        return jsonify({"success": False, "error": "读取 SSL 日志失败，请查看服务端日志"}), 500

def get_1panel_db_path():
    candidates = [
        "/opt/1panel/db/agent.db",
        "/var/lib/1panel/db/agent.db",
        "agent.db"
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return "/opt/1panel/db/agent.db"

def get_1panel_db_conn():
    db_path = get_1panel_db_path()
    if not os.path.exists(db_path):
        return None
    try:
        conn = sqlite3.connect(db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn
    except Exception as e:
        log(f"连接 1Panel agent.db 数据库失败: {e}")
        return None

def _sanitize_ssl_folder_name(domain, ssl_id=None):
    if not domain:
        return f"cert_{ssl_id}" if ssl_id else "cert"
    d = domain.strip().replace("*", "wildcard")
    d = re.sub(r'[^\w\-.]', '_', d)
    return d

def _generate_ssl_readme(primary_domain, domains, org, auto_renew, expire_date, start_date, provider, key_type):
    auto_renew_str = "开启 (Enabled)" if auto_renew else "关闭 (Disabled)"
    return f"""==================================================
1Panel SSL 证书备份包 (Certificate Backup)
==================================================
主域名 (Primary Domain) : {primary_domain}
绑定域名 (Domains)        : {domains}
颁发机构 (Organization)  : {org}
证书算法 (Key Type)      : {key_type}
申请方式 (Provider)      : {provider}
自动续签 (Auto Renew)    : {auto_renew_str}
签发时间 (Start Date)    : {start_date}
到期时间 (Expire Date)   : {expire_date}
备份生成时间             : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

目录文件说明:
- privkey.pem   : SSL 私钥文件 (Private Key)
- fullchain.pem : SSL 证书及中间证书链 (Certificate Chain)
- metadata.json : 完整 1Panel 数据库元数据 (含 ACME/DNS 凭据配置，用于全量恢复与继续自动续签)
==================================================
"""

@app.route('/api/ssl/export/<int:ssl_id>')
def api_ssl_export(ssl_id):
    """导出单个 SSL 证书为分目录 ZIP 压缩包（包含 privkey.pem, fullchain.pem, metadata.json）"""
    conn = get_1panel_db_conn()
    if not conn:
        return jsonify({"success": False, "error": "无法连接 1Panel 数据库"}), 500
    try:
        c = conn.cursor()
        c.execute("SELECT * FROM website_ssls WHERE id = ?", (ssl_id,))
        row = c.fetchone()
        if not row:
            return jsonify({"success": False, "error": "未查找到对应证书"}), 404
        
        row_dict = dict(row)
        
        # 提取关联 ACME 账户信息
        acme_info = None
        if row_dict.get('acme_account_id'):
            c.execute("SELECT id, email, type, key_type, url FROM website_acme_accounts WHERE id = ?", (row_dict['acme_account_id'],))
            acme_row = c.fetchone()
            if acme_row:
                acme_info = dict(acme_row)
                
        # 提取关联 DNS 账户信息（仅元数据，不含 authorization 云厂商凭据，防止导出包泄露 DNS 控制权）
        dns_info = None
        if row_dict.get('dns_account_id'):
            c.execute("SELECT id, name, type FROM website_dns_accounts WHERE id = ?", (row_dict['dns_account_id'],))
            dns_row = c.fetchone()
            if dns_row:
                dns_info = dict(dns_row)

        primary_domain = row_dict.get("primary_domain") or f"cert_{ssl_id}"
        priv_key = row_dict.get("private_key") or ""
        pem = row_dict.get("pem") or ""
        domains = row_dict.get("domains") or primary_domain
        org = row_dict.get("organization") or "Let's Encrypt"
        auto_renew = row_dict.get("auto_renew", 1)
        expire_date = str(row_dict.get("expire_date") or "")
        start_date = str(row_dict.get("start_date") or "")
        provider = row_dict.get("provider") or "dnsAccount"
        key_type = row_dict.get("key_type") or "RSA2048"

        bundle = {
            "version": "1.0",
            "format": "1panel_ssl_bundle",
            "exported_at": datetime.now().isoformat(),
            "certificate": {
                "id": row_dict["id"],
                "primary_domain": primary_domain,
                "domains": domains,
                "private_key": priv_key,
                "pem": pem,
                "cert_url": row_dict.get("cert_url") or "",
                "type": row_dict.get("type") or "YR1",
                "provider": provider,
                "organization": org,
                "auto_renew": auto_renew,
                "expire_date": expire_date,
                "start_date": start_date,
                "status": row_dict.get("status") or "ready",
                "key_type": key_type,
                "skip_dns": row_dict.get("skip_dns") or 0,
                "nameserver1": row_dict.get("nameserver1") or "",
                "nameserver2": row_dict.get("nameserver2") or "",
                "disable_cname": row_dict.get("disable_cname") or 0,
                "exec_shell": row_dict.get("exec_shell") or 0,
                "shell": row_dict.get("shell") or "",
                "dir": row_dict.get("dir") or "",
                "description": row_dict.get("description") or ""
            },
            "acme_account": acme_info,
            "dns_account": dns_info
        }

        req_format = request.args.get('format', 'zip').lower()
        if req_format == 'json' or request.args.get('download') == 'false':
            return jsonify({"success": True, "bundle": bundle})

        folder_name = _sanitize_ssl_folder_name(primary_domain, ssl_id)
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"{folder_name}/privkey.pem", priv_key)
            zf.writestr(f"{folder_name}/fullchain.pem", pem)
            zf.writestr(f"{folder_name}/metadata.json", json.dumps(bundle, indent=2, ensure_ascii=False))
            zf.writestr(f"{folder_name}/README.txt", _generate_ssl_readme(primary_domain, domains, org, auto_renew, expire_date, start_date, provider, key_type))

        filename = f"ssl_{folder_name}_{ssl_id}.zip"
        return Response(
            zip_buf.getvalue(),
            mimetype="application/zip",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )
    except Exception as e:
        log(f"导出证书异常: {e}")
        return jsonify({"success": False, "error": "导出证书失败，请查看服务端日志"}), 500
    finally:
        conn.close()

@app.route('/api/ssl/export_all')
def api_ssl_export_all():
    """批量导出 1Panel 所有证书为按域名分目录的 ZIP 压缩包"""
    conn = get_1panel_db_conn()
    if not conn:
        return jsonify({"success": False, "error": "无法连接 1Panel 数据库"}), 500
    try:
        c = conn.cursor()
        c.execute("SELECT * FROM website_ssls ORDER BY id ASC")
        rows = c.fetchall()

        c.execute("SELECT id, email, type, key_type, url FROM website_acme_accounts")
        acme_map = {r['id']: dict(r) for r in c.fetchall()}

        c.execute("SELECT id, name, type FROM website_dns_accounts")
        dns_map = {r['id']: dict(r) for r in c.fetchall()}

        cert_bundles = []
        for r in rows:
            rd = dict(r)
            cert_bundles.append({
                "id": rd["id"],
                "primary_domain": rd.get("primary_domain") or "",
                "domains": rd.get("domains") or "",
                "private_key": rd.get("private_key") or "",
                "pem": rd.get("pem") or "",
                "cert_url": rd.get("cert_url") or "",
                "type": rd.get("type") or "YR1",
                "provider": rd.get("provider") or "dnsAccount",
                "organization": rd.get("organization") or "Let's Encrypt",
                "auto_renew": rd.get("auto_renew", 1),
                "expire_date": str(rd.get("expire_date") or ""),
                "start_date": str(rd.get("start_date") or ""),
                "status": rd.get("status") or "ready",
                "key_type": rd.get("key_type") or "RSA2048",
                "skip_dns": rd.get("skip_dns") or 0,
                "nameserver1": rd.get("nameserver1") or "",
                "nameserver2": rd.get("nameserver2") or "",
                "disable_cname": rd.get("disable_cname") or 0,
                "exec_shell": rd.get("exec_shell") or 0,
                "shell": rd.get("shell") or "",
                "dir": rd.get("dir") or "",
                "description": rd.get("description") or "",
                "acme_account": acme_map.get(rd.get('acme_account_id')),
                "dns_account": dns_map.get(rd.get('dns_account_id'))
            })

        all_manifest = {
            "version": "1.0",
            "format": "1panel_ssl_bundle_collection",
            "exported_at": datetime.now().isoformat(),
            "total_count": len(cert_bundles),
            "certificates": cert_bundles
        }

        req_format = request.args.get('format', 'zip').lower()
        if req_format == 'json':
            json_bytes = json.dumps(all_manifest, indent=2, ensure_ascii=False).encode('utf-8')
            filename = f"1panel_all_ssls_export_{datetime.now().strftime('%Y%m%d%H%M%S')}.json"
            return Response(
                json_bytes,
                mimetype="application/json",
                headers={"Content-Disposition": f"attachment; filename={filename}"}
            )

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(all_manifest, indent=2, ensure_ascii=False))
            
            readme_lines = [
                "==================================================",
                "1Panel 全部 SSL 证书批量备份汇总",
                "==================================================",
                f"备份生成时间 : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                f"证书总数量   : {len(cert_bundles)} 张",
                "--------------------------------------------------",
                "证书清单:"
            ]
            for cb in cert_bundles:
                readme_lines.append(f"- [{cb['id']}] {cb['primary_domain']} ({cb['organization']}) | 到期: {cb['expire_date']}")
            readme_lines.append("==================================================")
            zf.writestr("README.txt", "\n".join(readme_lines))

            seen_folders = {}
            for cb in cert_bundles:
                raw_folder = _sanitize_ssl_folder_name(cb['primary_domain'], cb['id'])
                if raw_folder in seen_folders:
                    folder_name = f"{raw_folder}_{cb['id']}"
                else:
                    seen_folders[raw_folder] = True
                    folder_name = raw_folder

                single_bundle = {
                    "version": "1.0",
                    "format": "1panel_ssl_bundle",
                    "exported_at": datetime.now().isoformat(),
                    "certificate": cb,
                    "acme_account": cb.get("acme_account"),
                    "dns_account": cb.get("dns_account")
                }
                zf.writestr(f"{folder_name}/privkey.pem", cb.get("private_key") or "")
                zf.writestr(f"{folder_name}/fullchain.pem", cb.get("pem") or "")
                zf.writestr(f"{folder_name}/metadata.json", json.dumps(single_bundle, indent=2, ensure_ascii=False))
                zf.writestr(f"{folder_name}/README.txt", _generate_ssl_readme(
                    cb.get("primary_domain") or "",
                    cb.get("domains") or "",
                    cb.get("organization") or "",
                    cb.get("auto_renew", 1),
                    cb.get("expire_date") or "",
                    cb.get("start_date") or "",
                    cb.get("provider") or "",
                    cb.get("key_type") or "RSA2048"
                ))

        filename = f"1panel_all_ssls_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
        return Response(
            zip_buf.getvalue(),
            mimetype="application/zip",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )
    except Exception as e:
        log(f"批量导出证书异常: {e}")
        return jsonify({"success": False, "error": "批量导出证书失败，请查看服务端日志"}), 500
    finally:
        conn.close()

def _domain_matches_cert_patterns(domain, cert_domains):
    """判定目标域名是否匹配导入证书的域名或通配符模式（如 *.example.com）"""
    d = (domain or "").strip().lower()
    if not d:
        return False
    for raw_pat in cert_domains:
        pat = (raw_pat or "").strip().lower()
        if not pat:
            continue
        if pat == d:
            return True
        if pat.startswith("*.") and len(pat) > 2:
            suffix = pat[1:]  # ".example.com"
            if d.endswith(suffix) and "." not in d[:-len(suffix)]:
                return True
    return False

def _sync_imported_certs_to_openresty(imported_certs):
    """将导入成功的 SSL 证书同步落盘至对应已绑定 OpenResty 站点的 ssl/ 目录并重载 OpenResty"""
    if not imported_certs:
        return []
    updated_domains = []
    data = load_data()
    if not isinstance(data, dict) or not data:
        return []

    def _atomic_write_text(path, content, mode):
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=directory, prefix=".ssl-", delete=False) as tf:
                tmp_path = tf.name
                tf.write(content)
                tf.flush()
                os.fsync(tf.fileno())
            os.chmod(tmp_path, mode)
            os.replace(tmp_path, path)
            tmp_path = None
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    with _nginx_lock:
        for domain, auth in data.items():
            if not isinstance(auth, dict) or not auth.get("ssl_enabled"):
                continue
            matched_cert = None
            site_ssl_id = auth.get("ssl_id")
            for cert in imported_certs:
                if site_ssl_id and cert.get("ssl_id") == site_ssl_id:
                    matched_cert = cert
                    break
            if not matched_cert:
                for cert in imported_certs:
                    if _domain_matches_cert_patterns(domain, cert.get("patterns", [])):
                        matched_cert = cert
                        break
            if not matched_cert:
                continue
            proxy_conf = get_proxy_conf_path(domain)
            if not proxy_conf:
                continue
            site_dir = os.path.dirname(os.path.dirname(proxy_conf))
            ssl_dir = os.path.join(site_dir, "ssl")
            try:
                _atomic_write_text(os.path.join(ssl_dir, "fullchain.pem"), matched_cert["pem"], 0o644)
                _atomic_write_text(os.path.join(ssl_dir, "privkey.pem"), matched_cert["private_key"], 0o600)
                updated_domains.append(domain)
            except Exception as e:
                log(f"同步证书文件至站点 {domain} 失败: {e}")

        if updated_domains:
            reload_openresty()
            log(f"已同步导入证书文件并重载 OpenResty，生效站点: {', '.join(updated_domains)}")
    return updated_domains

@app.route('/api/ssl/import', methods=['POST'])
def api_ssl_import():
    """完整导入证书并写入 1Panel agent.db，支持分目录 ZIP 压缩包、JSON 文件及文本"""
    items_to_import = []
    
    # 1. 尝试从上传的 ZIP 或 JSON 文件读取
    if 'file' in request.files and request.files['file'].filename:
        file = request.files['file']
        filename = file.filename.lower()
        file_bytes = file.read()
        
        # 判断是否为 ZIP 压缩包
        if filename.endswith('.zip') or file_bytes.startswith(b'PK\x03\x04'):
            try:
                with zipfile.ZipFile(io.BytesIO(file_bytes), 'r') as zf:
                    infolist = zf.infolist()
                    if len(infolist) > 200:
                        return jsonify({"success": False, "error": "ZIP 压缩包包含文件数量过多（上限 200 个），已拒绝解析"}), 400
                    total_uncompressed = sum(info.file_size for info in infolist)
                    if total_uncompressed > 20 * 1024 * 1024:
                        return jsonify({"success": False, "error": "ZIP 解压后总大小超过 20MB 安全上限，已拒绝解析"}), 400
                    zip_entries = defaultdict(dict)
                    manifest_data = None
                    
                    for info in infolist:
                        name = info.filename
                        if info.file_size > 2 * 1024 * 1024:
                            continue
                        if '__MACOSX' in name or name.endswith('.DS_Store') or name.endswith('/'):
                            continue
                        
                        parts = [p for p in name.split('/') if p]
                        if not parts:
                            continue
                        
                        try:
                            content_bytes = zf.read(name)
                        except Exception:
                            continue
                        
                        content_str = None
                        for enc in ['utf-8', 'gbk', 'latin1']:
                            try:
                                content_str = content_bytes.decode(enc)
                                break
                            except Exception:
                                pass
                        
                        if content_str is None:
                            continue
                        
                        if len(parts) == 1:
                            folder = "_root_"
                            fname = parts[0]
                        else:
                            folder = parts[0]
                            fname = parts[-1]
                        
                        lower_fname = fname.lower()
                        if lower_fname == 'manifest.json':
                            try:
                                manifest_data = json.loads(content_str)
                            except Exception:
                                pass
                        elif lower_fname == 'metadata.json' or (lower_fname.endswith('.json') and lower_fname != 'manifest.json'):
                            try:
                                zip_entries[folder]['metadata'] = json.loads(content_str)
                            except Exception:
                                pass
                        elif lower_fname in ['privkey.pem', 'private.key', 'privkey.key', 'server.key', 'key.pem'] or lower_fname.endswith('.key'):
                            zip_entries[folder]['key'] = content_str
                        elif lower_fname in ['fullchain.pem', 'cert.pem', 'certificate.crt', 'fullchain.crt', 'server.crt', 'cert.crt'] or (lower_fname.endswith('.pem') and 'priv' not in lower_fname and 'key' not in lower_fname) or lower_fname.endswith('.crt'):
                            zip_entries[folder]['cert'] = content_str

                    # 处理解析出的 entries
                    for folder, entry in zip_entries.items():
                        meta = entry.get('metadata')
                        if meta:
                            if meta.get('format') == '1panel_ssl_bundle_collection' and isinstance(meta.get('certificates'), list):
                                for c in meta['certificates']:
                                    items_to_import.append(c)
                            elif 'certificate' in meta:
                                cert_obj = meta['certificate']
                                cert_obj['acme_account'] = meta.get('acme_account')
                                cert_obj['dns_account'] = meta.get('dns_account')
                                if not cert_obj.get('pem') and entry.get('cert'):
                                    cert_obj['pem'] = entry['cert']
                                if not cert_obj.get('private_key') and entry.get('key'):
                                    cert_obj['private_key'] = entry['key']
                                items_to_import.append(cert_obj)
                            elif meta.get('primary_domain'):
                                cert_obj = dict(meta)
                                if not cert_obj.get('pem') and entry.get('cert'):
                                    cert_obj['pem'] = entry['cert']
                                if not cert_obj.get('private_key') and entry.get('key'):
                                    cert_obj['private_key'] = entry['key']
                                items_to_import.append(cert_obj)
                        elif entry.get('key') and entry.get('cert'):
                            folder_clean = folder if folder != '_root_' else 'cert'
                            folder_clean = re.sub(r'_\d+$', '', folder_clean)
                            domain_name = folder_clean.replace('wildcard.', '*.').replace('_wildcard_.', '*.').replace('_wildcard_', '*')
                            items_to_import.append({
                                "primary_domain": domain_name,
                                "domains": domain_name,
                                "pem": entry['cert'],
                                "private_key": entry['key'],
                                "provider": "manual",
                                "auto_renew": 0,
                                "organization": "Manual Upload",
                                "status": "ready"
                            })

                    # 如果没有子目录但根目录存在 manifest
                    if not items_to_import and manifest_data and isinstance(manifest_data.get('certificates'), list):
                        items_to_import = manifest_data.get('certificates')
            except Exception as e:
                log(f"解析 SSL ZIP 压缩包异常: {e}")
                return jsonify({"success": False, "error": "解析 ZIP 压缩包失败，请确认文件格式有效"}), 400
        else:
            # 可能是 JSON 文件
            try:
                content = file_bytes.decode('utf-8')
                bundle_json = json.loads(content)
                if isinstance(bundle_json, dict):
                    if bundle_json.get('format') == '1panel_ssl_bundle_collection' and isinstance(bundle_json.get('certificates'), list):
                        items_to_import = bundle_json.get('certificates')
                    elif 'certificate' in bundle_json:
                        cert_obj = bundle_json['certificate']
                        cert_obj['acme_account'] = bundle_json.get('acme_account')
                        cert_obj['dns_account'] = bundle_json.get('dns_account')
                        items_to_import = [cert_obj]
                    elif 'primary_domain' in bundle_json and 'pem' in bundle_json:
                        items_to_import = [bundle_json]
                elif isinstance(bundle_json, list):
                    items_to_import = bundle_json
            except Exception as e:
                log(f"解析上传的 SSL JSON 文件异常: {e}")
                return jsonify({"success": False, "error": "上传的 JSON 文件格式无效"}), 400

    # 2. 尝试从表单 bundle_json 或 JSON body 读取
    if not items_to_import:
        raw_text = request.form.get('bundle_json', '').strip()
        if raw_text:
            try:
                bundle_json = json.loads(raw_text)
                if isinstance(bundle_json, dict):
                    if bundle_json.get('format') == '1panel_ssl_bundle_collection' and isinstance(bundle_json.get('certificates'), list):
                        items_to_import = bundle_json.get('certificates')
                    elif 'certificate' in bundle_json:
                        cert_obj = bundle_json['certificate']
                        cert_obj['acme_account'] = bundle_json.get('acme_account')
                        cert_obj['dns_account'] = bundle_json.get('dns_account')
                        items_to_import = [cert_obj]
                    elif 'primary_domain' in bundle_json and 'pem' in bundle_json:
                        items_to_import = [bundle_json]
                elif isinstance(bundle_json, list):
                    items_to_import = bundle_json
            except Exception as e:
                log(f"解析粘贴的 SSL JSON 内容异常: {e}")
                return jsonify({"success": False, "error": "粘贴的 JSON 内容格式无效"}), 400

    if not items_to_import and request.is_json:
        req_json = request.get_json()
        if isinstance(req_json, dict):
            if req_json.get('format') == '1panel_ssl_bundle_collection' and isinstance(req_json.get('certificates'), list):
                items_to_import = req_json.get('certificates')
            elif 'certificate' in req_json:
                cert_obj = req_json['certificate']
                cert_obj['acme_account'] = req_json.get('acme_account')
                cert_obj['dns_account'] = req_json.get('dns_account')
                items_to_import = [cert_obj]
            elif 'primary_domain' in req_json and 'pem' in req_json:
                items_to_import = [req_json]
        elif isinstance(req_json, list):
            items_to_import = req_json

    # 3. 兼容手动 PEM + 私钥表单导入
    if not items_to_import:
        manual_domain = request.form.get('primary_domain', '').strip()
        manual_pem = request.form.get('pem', '').strip()
        manual_key = request.form.get('private_key', '').strip()
        if manual_domain and manual_pem and manual_key:
            items_to_import = [{
                "primary_domain": manual_domain,
                "domains": manual_domain,
                "pem": manual_pem,
                "private_key": manual_key,
                "provider": "manual",
                "auto_renew": 0,
                "organization": "Manual Upload",
                "status": "ready"
            }]

    if not items_to_import:
        return jsonify({"success": False, "error": "未解析出任何有效的证书记录，请确认上传了有效的 ZIP 压缩包或 JSON 备份"}), 400

    conn = get_1panel_db_conn()
    if not conn:
        return jsonify({"success": False, "error": "无法连接 1Panel agent.db 数据库"}), 500

    success_count = 0
    imported_ids = []
    imported_certs = []
    errors = []

    try:
        c = conn.cursor()

        c.execute("SELECT id, email, type FROM website_acme_accounts")
        local_acmes = [dict(r) for r in c.fetchall()]
        c.execute("SELECT id, name, type FROM website_dns_accounts")
        local_dnss = [dict(r) for r in c.fetchall()]

        default_acme_id = local_acmes[0]['id'] if local_acmes else 1
        default_dns_id = local_dnss[0]['id'] if local_dnss else 0

        # 去重防止重复处理同一个主域名
        seen_domains = set()
        unique_items = []
        for it in items_to_import:
            p_domain = (it.get('primary_domain') or '').strip()
            if not p_domain:
                continue
            if p_domain in seen_domains:
                continue
            seen_domains.add(p_domain)
            unique_items.append(it)

        for item in unique_items:
            p_domain = item.get('primary_domain', '').strip()
            pem = item.get('pem', '').strip()
            priv_key = item.get('private_key', '').strip()

            if not p_domain or not pem or not priv_key:
                errors.append(f"跳过无效记录: 域名或密钥为空 ({p_domain})")
                continue

            acme_id = default_acme_id
            acme_meta = item.get('acme_account') or {}
            if acme_meta:
                matched_acme = next((a for a in local_acmes if a.get('email') == acme_meta.get('email') or a.get('type') == acme_meta.get('type')), None)
                if matched_acme:
                    acme_id = matched_acme['id']

            dns_id = default_dns_id
            dns_meta = item.get('dns_account') or {}
            if dns_meta:
                matched_dns = next((d for d in local_dnss if d.get('name') == dns_meta.get('name') or d.get('type') == dns_meta.get('type')), None)
                if matched_dns:
                    dns_id = matched_dns['id']

            domains = item.get('domains') or p_domain
            cert_url = item.get('cert_url') or ""
            cert_type = item.get('type') or "YR1"
            provider = item.get('provider') or "dnsAccount"
            org = item.get('organization') or "Let's Encrypt"
            auto_renew = 1 if item.get('auto_renew') in [1, True, '1', 'true'] else 0
            expire_date = item.get('expire_date') or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            start_date = item.get('start_date') or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            status = 'ready'
            key_type = item.get('key_type') or "RSA2048"
            skip_dns = item.get('skip_dns') or 0
            nameserver1 = item.get('nameserver1') or ""
            nameserver2 = item.get('nameserver2') or ""
            disable_cname = item.get('disable_cname') or 0
            # 导入数据不可信；禁止恢复 1Panel 证书续期钩子，避免导入时植入可执行脚本。
            exec_shell = 0
            shell = ""
            dir_path = item.get('dir') or ""
            desc = item.get('description') or f"由 Keycloak Auth Manager 导入于 {datetime.now().strftime('%Y-%m-%d %H:%M')}"

            c.execute("SELECT id FROM website_ssls WHERE primary_domain = ? ORDER BY id DESC LIMIT 1", (p_domain,))
            existing = c.fetchone()

            if existing:
                row_id = existing['id']
                c.execute("""
                    UPDATE website_ssls SET
                        updated_at = datetime('now'),
                        private_key = ?,
                        pem = ?,
                        domains = ?,
                        cert_url = ?,
                        type = ?,
                        provider = ?,
                        organization = ?,
                        dns_account_id = ?,
                        acme_account_id = ?,
                        auto_renew = ?,
                        expire_date = ?,
                        start_date = ?,
                        status = ?,
                        key_type = ?,
                        skip_dns = ?,
                        nameserver1 = ?,
                        nameserver2 = ?,
                        disable_cname = ?,
                        exec_shell = ?,
                        shell = ?,
                        dir = ?,
                        description = ?
                    WHERE id = ?
                """, (
                    priv_key, pem, domains, cert_url, cert_type, provider, org,
                    dns_id, acme_id, auto_renew, expire_date, start_date, status,
                    key_type, skip_dns, nameserver1, nameserver2, disable_cname,
                    exec_shell, shell, dir_path, desc, row_id
                ))
            else:
                c.execute("""
                    INSERT INTO website_ssls (
                        created_at, updated_at, primary_domain, private_key, pem, domains,
                        cert_url, type, provider, organization, dns_account_id, acme_account_id,
                        ca_id, auto_renew, expire_date, start_date, status, message, key_type,
                        push_dir, dir, description, skip_dns, nameserver1, nameserver2,
                        disable_cname, exec_shell, shell, master_ssl_id, nodes, push_node,
                        private_key_path, cert_path, is_ip
                    ) VALUES (
                        datetime('now'), datetime('now'), ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?,
                        0, ?, ?, ?, ?, '', ?,
                        0, ?, ?, ?, ?, ?,
                        ?, ?, ?, 0, '', 0,
                        '', '', 0
                    )
                """, (
                    p_domain, priv_key, pem, domains, cert_url, cert_type, provider, org,
                    dns_id, acme_id, auto_renew, expire_date, start_date, status,
                    key_type, dir_path, desc, skip_dns, nameserver1, nameserver2,
                    disable_cname, exec_shell, shell
                ))
                row_id = c.lastrowid

            imported_ids.append(row_id)
            cert_patterns = [p_domain]
            for extra_d in re.split(r'[\s,;]+', str(domains or "")):
                if extra_d.strip() and extra_d.strip() not in cert_patterns:
                    cert_patterns.append(extra_d.strip())
            imported_certs.append({
                "ssl_id": row_id,
                "patterns": cert_patterns,
                "pem": pem,
                "private_key": priv_key
            })
            success_count += 1
            log(f"证书 {p_domain} 已成功导入 1Panel (SSL ID: {row_id}, AutoRenew: {auto_renew})")

        conn.commit()
    except Exception as e:
        conn.rollback()
        log(f"导入证书写入数据库异常: {e}")
        return jsonify({"success": False, "error": "写入 1Panel 数据库失败，请查看服务端日志"}), 500
    finally:
        conn.close()

    synced_domains = _sync_imported_certs_to_openresty(imported_certs)

    return jsonify({
        "success": True,
        "imported_count": success_count,
        "imported_ids": imported_ids,
        "synced_domains": synced_domains,
        "errors": errors,
        "message": f"成功导入 {success_count} 张证书！" + (f" 已自动热更新站点证书: {', '.join(synced_domains)}" if synced_domains else "已完整恢复状态并保持自动续签")
    })

@app.route('/api/domain/<domain>/ssl_cert', methods=['POST'])
def api_update_domain_ssl_cert(domain):
    domain = domain.strip().lower()
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法"}), 400

    data = load_data()
    if domain not in data:
        return jsonify({"success": False, "error": "域名配置不存在"}), 404

    ssl_id_str = request.form.get('ssl_id', '0').strip()
    try:
        ssl_id = int(ssl_id_str)
    except (ValueError, TypeError):
        ssl_id = 0

    auth = data[domain]
    auth['ssl_id'] = ssl_id
    save_data(data)

    # 若当前已经开启了 SSL，立即在 1Panel 中重新绑定该证书
    if auth.get('ssl_enabled', False) and ssl_id > 0:
        ok = toggle_nginx_ssl(domain, True, ssl_id=ssl_id)
        if not ok:
            log(f"警告: 1Panel 切换绑定 SSL 证书 ID {ssl_id} 失败")

    log(f"域名 {domain} 关联 SSL 证书已更新为 ID: {ssl_id}")
    return jsonify({
        "success": True,
        "domain": domain,
        "ssl_id": ssl_id
    })

@app.route('/detail/<domain>')
def detail(domain):
    domain = domain.strip().lower()
    if not is_valid_domain(domain):
        flash("域名格式非法", "danger")
        return redirect(url_for('index'))
    # 实时从 1Panel 查询此站点的 HTTPS 开启状态（网络 IO 在锁外，读-改-写在锁内，避免并发覆盖）
    ws_res = call_1panel_api("/api/v1/websites/search", "POST", {"page": 1, "pageSize": 10, "info": domain, "orderBy": "created_at", "order": "null"})
    real_ssl_state = None
    if ws_res and ws_res.get("code") == 200 and ws_res.get("data") and ws_res["data"]["items"]:
        ws_item = next((x for x in ws_res["data"]["items"] if x.get("primaryDomain") == domain or domain in x.get("domains", [])), None)
        if ws_item:
            real_ssl_state = ws_item.get("protocol", "").upper() == "HTTPS"

    with _data_lock:
        data = load_data()
        if domain not in data:
            return redirect(url_for('index'))
        auth = data[domain]
        if real_ssl_state is not None and auth.get('ssl_enabled') != real_ssl_state:
            auth['ssl_enabled'] = real_ssl_state
            save_data(data)
                
    _, _, expected_container = get_domain_sso_profile(auth)
    actual_container = auth.get('container_name') or expected_container
    rc, out, err = run_cmd_args([
        "docker", "ps", 
        "--filter", f"name=^/{actual_container}$", 
        "--format", "{{.Status}}"
    ])
    auth['status'] = out.strip() or "全局 SSO 运行中"
    return render_template('detail.html', domain=domain, auth=auth)

def async_cleanup_domain_resources(client_id, container_name, domain):
    """在后台线程中清理站点专属资源，保留共享代理和 1Panel 业务网站，并同步收敛全局 SSO 白名单。"""
    if container_name and container_name not in ALL_GLOBAL_SSO_CONTAINERS:
        try:
            stop_oauth2_container(container_name)
        except Exception as e:
            log(f"[后台释放] 删除容器 {container_name} 异常: {e}")
            
    if client_id and client_id not in ALL_GLOBAL_SSO_CLIENTS:
        try:
            delete_keycloak_client(client_id)
        except Exception as e:
            log(f"[后台释放] 删除 Keycloak Client {client_id} 异常: {e}")

    if not _in_test_env():
        try:
            ensure_global_sso_container()
        except Exception as e:
            log(f"[后台释放] 同步全局 SSO 白名单提示: {e}")
            
    if domain:
        log(f"[后台释放] 保留 1Panel 网站 {domain}，避免删除用户业务站点")
            
    log(f"[后台释放] 域名 {domain} 的底层关联资源已全部销毁清理完成")

@app.route('/delete/<domain>', methods=['POST'])
def delete(domain):
    domain = domain.strip().lower()
    is_ajax = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest' or
        'application/json' in request.headers.get('Accept', '') or
        request.is_json
    )
    if not is_valid_domain(domain):
        if is_ajax:
            return jsonify({"success": False, "error": "域名格式非法"}), 400
        flash("域名格式非法", "danger")
        return redirect(url_for('index'))

    log(f"收到删除请求，domain: '{domain}'")

    # 读-改-写全程持锁，避免并发请求互相覆盖丢更新
    with _data_lock:
        data = load_data()
        if domain not in data:
            log(f"域名 {domain} 不在数据中，直接返回成功")
            if is_ajax:
                return jsonify({"success": True, "msg": f"域名 {domain} 已被移除"})
            return redirect(url_for('index'))

        auth = data[domain]
        client_id = auth.get('client_id')
        container_name = auth.get('container_name')

        # 1. 优先立即从持久化数据中移除并保存，确保状态即刻生效
        del data[domain]
        save_data(data)
    sync_site_policy_to_keycloak_theme()
    log(f"域名 {domain} 已立即从配置文件中移除保存")
    
    # 2. 清理 Nginx 反代配置并恢复此前隔离的 1Panel 原生反代文件 (.kam-disabled)
    proxy_conf = get_proxy_conf_path(domain)
    if proxy_conf:
        with _nginx_lock:
            try:
                if os.path.exists(proxy_conf):
                    os.remove(proxy_conf)
                proxy_dir = os.path.dirname(proxy_conf)
                if os.path.isdir(proxy_dir):
                    for fname in os.listdir(proxy_dir):
                        if fname.endswith(".kam-disabled"):
                            orig_name = fname[:-len(".kam-disabled")]
                            os.replace(os.path.join(proxy_dir, fname), os.path.join(proxy_dir, orig_name))
                reload_openresty()
            except Exception as e:
                log(f"清理站点 Nginx 配置文件异常: {e}")
        
    # 3. 异步清理非共享 Keycloak 资源；1Panel 站点保留供业务继续使用。
    threading.Thread(
        target=async_cleanup_domain_resources,
        args=(client_id, container_name, domain),
        daemon=True
    ).start()
    
    log(f"域名 {domain} 删除请求处理完毕，立即响应前端")
    if is_ajax:
        return jsonify({"success": True, "msg": f"已移除域名 {domain} 的认证配置；1Panel 网站已保留"})
        
    flash('已移除域名的认证配置；1Panel 网站已保留', 'success')
    return redirect(url_for('index'))

@app.route('/api/toggle/<domain>/<feature>', methods=['POST'])
def api_toggle(domain, feature):
    domain = domain.strip().lower()
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法"}), 400

    enabled_str = request.form.get('enabled', 'false')
    enabled = enabled_str.lower() == 'true'

    # 阶段1：持锁完成读取与快照（网络 IO 一律不持锁，避免拖慢面板其它请求）
    with _data_lock:
        data = load_data()
        if domain not in data:
            return jsonify({"success": False, "error": "域名配置不存在"})

        auth = data[domain]

        if 'target_host' not in auth: auth['target_host'] = '127.0.0.1'
        if 'proxy_enabled' not in auth: auth['proxy_enabled'] = True
        if 'ssl_enabled' not in auth: auth['ssl_enabled'] = False
        if 'auth_enabled' not in auth: auth['auth_enabled'] = True

        target_host = auth.get('target_host', '127.0.0.1')
        target_port = auth.get('target_port', 80)
        oauth_port = auth.get('oauth_port', 4180)
        cur_auth_enabled = auth.get('auth_enabled', True)
        cur_proxy_enabled = auth.get('proxy_enabled', True)
        old_ssl_enabled = bool(auth.get('ssl_enabled', False))

    # 仅在配置记录缺失目标地址时从 Nginx 文件回退提取（支持 IPv6，并严格排除 SSO 代理端口）
    if not target_host or not target_port:
        proxy_conf = get_proxy_conf_path(domain)
        if proxy_conf:
            try:
                with open(proxy_conf, 'r') as f:
                    content = f.read()
                matches = re.findall(r'proxy_pass\s+http://(\[[0-9a-fA-F:]+\]|[^:/;\s]+):([0-9]+);', content)
                excluded_ports = {str(oauth_port)} | {str(p) for p in ALL_GLOBAL_SSO_PORTS}
                for h, p in matches:
                    if p not in excluded_ports:
                        target_host = h.strip('[]')
                        target_port = int(p)
                        break
            except Exception as e:
                log(f"提取原目标地址失败: {e}")

    # 阶段2：Nginx / 1Panel 网络 IO 在锁外执行
    if feature == 'proxy':
        new_conf = update_nginx_config(domain, oauth_port, target_host, target_port, cur_auth_enabled, enabled)
    elif feature == 'auth':
        new_conf = update_nginx_config(domain, oauth_port, target_host, target_port, enabled, cur_proxy_enabled)
    elif feature == 'ssl':
        ssl_id = request.form.get('ssl_id')
        target_ssl_id = 0
        if ssl_id is not None:
            try:
                target_ssl_id = int(ssl_id)
            except (ValueError, TypeError):
                target_ssl_id = 0
        ok = toggle_nginx_ssl(domain, enabled, ssl_id=target_ssl_id)
        new_conf = None
    else:
        return jsonify({"success": False, "error": "无效的控制类型"})

    # 阶段3：持锁重读-合并-保存，避免覆盖并发写入
    with _data_lock:
        data = load_data()
        if domain not in data:
            return jsonify({"success": False, "error": "域名配置已被移除"})
        auth = data[domain]
        auth['target_host'] = target_host
        auth['target_port'] = target_port

        if feature == 'ssl':
            if ssl_id is not None:
                try:
                    auth['ssl_id'] = int(ssl_id)
                except (ValueError, TypeError):
                    pass
            if not ok:
                return jsonify({"success": False, "error": "1Panel SSL 设置失败，请确认 1Panel 网站与证书配置"})
            auth['ssl_enabled'] = enabled
            save_data(data)
            if bool(enabled) != old_ssl_enabled:
                threading.Thread(
                    target=lambda: ensure_global_sso_container(),
                    daemon=True
                ).start()
            return jsonify({"success": True, "ssl_enabled": enabled, "ssl_id": auth.get('ssl_id', 0)})

        if not new_conf:
            return jsonify({"success": False, "error": "更新 Nginx 配置失败"})
        auth['proxy_enabled' if feature == 'proxy' else 'auth_enabled'] = enabled
        auth['nginx_config'] = new_conf
        save_data(data)
        return jsonify({"success": True, "nginx_config": new_conf})

@app.route('/api/domain/<domain>/auth_methods', methods=['POST'])
def api_update_domain_auth_methods(domain):
    domain = domain.strip().lower()
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法"}), 400

    with _data_lock:
        data = load_data()
        if domain not in data:
            return jsonify({"success": False, "error": "域名配置不存在"})

        allow_passkey = request.form.get('allow_passkey', 'true').lower() == 'true'
        allow_password = request.form.get('allow_password', 'true').lower() == 'true'
        apple_passkey_raw = request.form.get('apple_passkey')
        has_bundle_param = ('apple_bundle_id' in request.form) or ('apple_app_id' in request.form)
        raw_apple_bundle = (request.form.get('apple_bundle_id') if 'apple_bundle_id' in request.form else request.form.get('apple_app_id', '')).strip()

        if not allow_passkey and not allow_password:
            return jsonify({"success": False, "error": "必须至少保留一种登录认证方式（Passkey 或密码）"})

        auth = data[domain]
        original_auth = copy.deepcopy(auth)
        auth['allow_passkey'] = allow_passkey
        auth['allow_password'] = allow_password
        if apple_passkey_raw is not None:
            auth['apple_passkey'] = (apple_passkey_raw.lower() == 'true') and allow_passkey
        elif not allow_passkey:
            auth['apple_passkey'] = False

        apple_aasa_dirty = (bool(original_auth.get('apple_passkey')) != bool(auth.get('apple_passkey')))
        if has_bundle_param:
            if auth.get('apple_passkey') and raw_apple_bundle:
                b_id, a_id, b_err = _resolve_site_apple_app_id(raw_apple_bundle)
                if b_err:
                    return jsonify({"success": False, "error": b_err}), 400
                auth['apple_bundle_id'] = b_id
                auth['apple_app_id'] = a_id
            else:
                auth['apple_bundle_id'] = ''
                auth['apple_app_id'] = ''
            apple_aasa_dirty = True

        oauth_port, client_id, container_name = get_domain_sso_profile({
            'allow_passkey': allow_passkey,
            'allow_password': allow_password
        })

        auth['oauth_port'] = oauth_port
        auth['client_id'] = client_id
        auth['container_name'] = container_name

        target_host = auth.get('target_host', '127.0.0.1')
        target_port = auth.get('target_port', 80)
        auth_enabled = auth.get('auth_enabled', True)
        proxy_enabled = auth.get('proxy_enabled', True)

        save_data(data)

    sync_site_policy_to_keycloak_theme()
    # 动态同步双 SSO 代理池白名单与容器
    sso_ok, sso_err = ensure_global_sso_container()
    if not sso_ok:
        with _data_lock:
            data = load_data()
            if domain in data:
                data[domain] = original_auth
                save_data(data)
        return jsonify({"success": False, "error": f"SSO 代理更新失败，已恢复站点认证设置: {sso_err}"}), 500

    new_conf = update_nginx_config(domain, oauth_port, target_host, target_port, auth_enabled, proxy_enabled)
    if new_conf:
        with _data_lock:
            data = load_data()
            if domain in data:
                data[domain]['nginx_config'] = new_conf
                save_data(data)
        if apple_aasa_dirty:
            sync_all_apple_aasa_configs(reload_nginx=not _in_test_env())
        log(f"域名 {domain} 登录方式策略已更新 (Passkey: {allow_passkey}, Password: {allow_password}, Port: {oauth_port})")
        return jsonify({
            "success": True,
            "allow_passkey": allow_passkey,
            "allow_password": allow_password,
            "apple_passkey": bool(data.get(domain, {}).get('apple_passkey', False)),
            "apple_bundle_id": data.get(domain, {}).get('apple_bundle_id', ''),
            "apple_app_id": data.get(domain, {}).get('apple_app_id', ''),
            "oauth_port": oauth_port,
            "nginx_config": new_conf
        })

    with _data_lock:
        data = load_data()
        if domain in data:
            data[domain] = original_auth
            save_data(data)
    return jsonify({"success": False, "error": "更新 Nginx 反代配置失败，已恢复站点认证设置"}), 500


@app.route('/api/domain/<domain>/target', methods=['POST'])
def api_update_domain_target(domain):
    domain = domain.strip().lower()
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法"}), 400

    with _data_lock:
        data = load_data()
        if domain not in data:
            return jsonify({"success": False, "error": "域名配置不存在"}), 404

        target_host = request.form.get('target_host', '127.0.0.1').strip()
        target_port_str = request.form.get('target_port', '').strip()

        if not target_host:
            target_host = '127.0.0.1'

        # 与 api_create 同等强度：校验目标主机，防止 Nginx 配置注入（修复S8 遗漏的更新入口）
        if not is_valid_target_host(target_host):
            return jsonify({"success": False, "error": "目标主机格式非法（仅支持 IPv4 / IPv6 / localhost / 合法域名）"}), 400

        try:
            target_port = int(target_port_str)
            if target_port < 1 or target_port > 65535:
                raise ValueError()
        except (ValueError, TypeError):
            return jsonify({"success": False, "error": "目标端口必须为 1 ~ 65535 之间的有效整数"}), 400

        auth = data[domain]
        auth['target_host'] = target_host
        auth['target_port'] = target_port
        auth['port'] = target_port

        oauth_port = auth.get('oauth_port', GLOBAL_SSO_PORT)
        auth_enabled = auth.get('auth_enabled', True)
        proxy_enabled = auth.get('proxy_enabled', True)

    # Nginx 配置生成与重载在锁外执行，避免网络 IO 拖慢面板其它请求
    new_conf = update_nginx_config(domain, oauth_port, target_host, target_port, auth_enabled, proxy_enabled, reload_nginx=True)
    if new_conf:
        with _data_lock:
            data = load_data()
            if domain in data:
                data[domain]['target_host'] = target_host
                data[domain]['target_port'] = target_port
                data[domain]['port'] = target_port
                data[domain]['nginx_config'] = new_conf
                save_data(data)
        _audit_1panel_site_security(domain, target_host, target_port)
        log(f"域名 {domain} 目标后端地址与端口已更新为 {target_host}:{target_port}")
        return jsonify({
            "success": True,
            "target_host": target_host,
            "target_port": target_port,
            "nginx_config": new_conf
        })

    return jsonify({"success": False, "error": "更新 Nginx 反代配置失败"}), 500


@app.route('/api/domain/<domain>/bypass_paths', methods=['POST'])
def api_update_domain_bypass_paths(domain):
    domain = domain.strip().lower()
    if not is_valid_domain(domain):
        return jsonify({"success": False, "error": "域名格式非法"}), 400

    raw_val = request.form.get('bypass_paths')
    if raw_val is None and request.is_json:
        jb = request.get_json(silent=True)
        if isinstance(jb, dict):
            raw_val = jb.get('bypass_paths')

    parsed_paths, err_msg = _parse_bypass_paths_input(raw_val)
    if err_msg:
        return jsonify({"success": False, "error": err_msg}), 400

    with _data_lock:
        data = load_data()
        if domain not in data:
            return jsonify({"success": False, "error": "域名配置不存在"}), 404
        auth = data[domain]
        target_host = auth.get('target_host', '127.0.0.1')
        target_port = auth.get('target_port') or auth.get('port') or 80
        oauth_port = auth.get('oauth_port', GLOBAL_SSO_PORT)
        auth_enabled = auth.get('auth_enabled', True)
        proxy_enabled = auth.get('proxy_enabled', True)

    new_conf = update_nginx_config(
        domain, oauth_port, target_host, target_port,
        auth_enabled, proxy_enabled, reload_nginx=True,
        bypass_paths_override=parsed_paths
    )
    if new_conf:
        with _data_lock:
            data = load_data()
            if domain in data:
                data[domain]['bypass_paths'] = parsed_paths
                data[domain]['nginx_config'] = new_conf
                save_data(data)
        log(f"域名 {domain} 免认证路径已更新为 {[p['path'] for p in parsed_paths]}")
        return jsonify({
            "success": True,
            "bypass_paths": parsed_paths,
            "nginx_config": new_conf
        })

    return jsonify({"success": False, "error": "更新 Nginx 反代配置失败"}), 500


@app.route('/api/list')
def api_list():
    auths = load_data()
    safe_auths = {}
    for domain, auth in auths.items():
        if isinstance(auth, dict):
            safe_auths[domain] = {k: v for k, v in auth.items() if k not in ('client_secret', 'cookie_secret')}
        else:
            safe_auths[domain] = auth
    return jsonify(safe_auths)


@app.route('/ssl')
def ssl_page():
    return render_template('ssl.html')

@app.route('/users')
def users_page():
    return redirect('/#users')

# ─── Keycloak 用户与角色权限管理 API ───
_USERS_CACHE = {"data": None, "expires_at": 0}
_USERS_CACHE_LOCK = threading.Lock()
_USERS_FETCH_LOCK = threading.Lock()
_USER_ENRICH_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=10, thread_name_prefix="kam-user-enrich")

def invalidate_users_cache():
    global _USERS_CACHE
    with _USERS_CACHE_LOCK:
        _USERS_CACHE["data"] = None
        _USERS_CACHE["expires_at"] = 0

def _fetch_realm_roles_user_map():
    """通过 Realm 角色列表反查用户角色归属，将 N 次单用户角色请求降为 R 次角色成员查询（失败返回 None 供降级）"""
    roles_data, r_code, _ = call_keycloak_api("roles", "GET")
    if r_code != 200 or not isinstance(roles_data, list):
        return None
    user_roles_map = defaultdict(list)
    for role_obj in roles_data:
        rname = (role_obj.get("name") or "").strip()
        if not rname:
            continue
        encoded_name = quote(rname, safe="")
        members, m_code, _ = _fetch_all_keycloak_items(f"roles/{encoded_name}/users")
        if m_code != 200 or not isinstance(members, list):
            return None
        for m in members:
            uid = m.get("id")
            if uid and rname not in user_roles_map[uid]:
                user_roles_map[uid].append(rname)
    return user_roles_map

@app.route('/api/users')
def api_users():
    search = request.args.get('search', '').strip()
    try:
        first = max(0, int(request.args.get('first', 0)))
    except (ValueError, TypeError):
        first = 0
    try:
        max_count = min(max(1, int(request.args.get('max', 100))), 500)
    except (ValueError, TypeError):
        max_count = 100
    force = request.args.get('force', 'false').lower() in ['true', '1']
    is_cacheable_full = (not search and first == 0)

    # 若为常规全量列表且无搜索词，且未强制刷新，优先返回服务端短期内存缓存（30 秒有效）
    if is_cacheable_full and not force:
        now = time.time()
        with _USERS_CACHE_LOCK:
            if _USERS_CACHE["data"] and now < _USERS_CACHE["expires_at"]:
                return jsonify(_USERS_CACHE["data"])

    def _compute_users_payload():
        has_explicit_paging = ('first' in request.args) or ('max' in request.args)
        if has_explicit_paging:
            params = {"first": first, "max": max_count, "briefRepresentation": "false"}
            if search:
                params["search"] = search
            data, code, err = call_keycloak_api("users", "GET", params=params)
        else:
            params = {"briefRepresentation": "false"}
            if search:
                params["search"] = search
            data, code, err = _fetch_all_keycloak_items("users", params=params)
        if code != 200 or not isinstance(data, list):
            return {"success": False, "error": err or "获取用户列表失败", "users": []}, False

        admin_user, _, _ = get_keycloak_admin_credentials()
        # 优先按 Realm 角色反查用户角色映射（当用户数较多时显著消除 N+1 请求放大）
        bulk_roles_map = _fetch_realm_roles_user_map() if len(data) > 5 else None

        def enrich_single_user(u):
            uid = u.get("id")
            username = u.get("username", "")
            email = u.get("email", "")
            enabled = bool(u.get("enabled", True))
            created_ts = u.get("createdTimestamp", 0)
            req_actions = u.get("requiredActions", [])

            has_passkey = False
            passkey_count = 0
            has_password = False

            # 并发查询用户绑定的凭据
            creds_data, creds_code, _ = call_keycloak_api(f"users/{uid}/credentials", "GET")
            if creds_code == 200 and isinstance(creds_data, list):
                for c in creds_data:
                    ctype = c.get("type", "").lower()
                    if "webauthn" in ctype:
                        has_passkey = True
                        passkey_count += 1
                    elif ctype == "password":
                        has_password = True

            # 查询用户的 Realm 角色（优先命中批量角色反查映射，未命中时降级单用户查询）
            roles_list = []
            is_admin = (username == admin_user)
            if bulk_roles_map is not None:
                roles_list = list(bulk_roles_map.get(uid, []))
                if "admin" in roles_list:
                    is_admin = True
            else:
                roles_data, roles_code, _ = call_keycloak_api(f"users/{uid}/role-mappings/realm", "GET")
                if roles_code == 200 and isinstance(roles_data, list):
                    for r in roles_data:
                        rname = r.get("name", "")
                        if rname:
                            roles_list.append(rname)
                            if rname == "admin":
                                is_admin = True

            # 解析用户站点访问权限
            attrs = u.get("attributes") or {}
            has_sites_attr = isinstance(attrs, dict) and ("allowed_sites" in attrs)
            if not has_sites_attr:
                user_sites = ["*"]
            else:
                allowed_sites_attr = attrs.get("allowed_sites")
                user_sites = []
                if isinstance(allowed_sites_attr, str):
                    user_sites = [s.strip() for s in allowed_sites_attr.split(",") if s.strip() and s.strip() != "__none__"]
                elif isinstance(allowed_sites_attr, list):
                    for item in allowed_sites_attr:
                        if isinstance(item, str):
                            for sub in item.split(","):
                                st = sub.strip()
                                if st and st != "__none__":
                                    user_sites.append(st)

            all_sites_access = ("*" in user_sites) or is_admin

            return {
                "id": uid,
                "username": username,
                "email": email,
                "enabled": enabled,
                "created_timestamp": created_ts,
                "has_passkey": has_passkey,
                "passkey_count": passkey_count,
                "has_password": has_password,
                "required_actions": req_actions,
                "roles": roles_list,
                "is_admin": is_admin,
                "allowed_sites": user_sites,
                "all_sites_access": all_sites_access
            }

        enriched_users = list(_USER_ENRICH_EXECUTOR.map(enrich_single_user, data))
        return {"success": True, "users": enriched_users, "total": len(enriched_users)}, True

    # 对全量可缓存请求执行完整 Singleflight（二次判缓存 -> 拉取 -> 回填缓存全程在 _USERS_FETCH_LOCK 内）
    if is_cacheable_full:
        with _USERS_FETCH_LOCK:
            if not force:
                now_chk = time.time()
                with _USERS_CACHE_LOCK:
                    if _USERS_CACHE["data"] and now_chk < _USERS_CACHE["expires_at"]:
                        return jsonify(_USERS_CACHE["data"])
            res_obj, ok = _compute_users_payload()
            if ok:
                with _USERS_CACHE_LOCK:
                    _USERS_CACHE["data"] = res_obj
                    _USERS_CACHE["expires_at"] = time.time() + 30
            return jsonify(res_obj)

    res_obj, _ = _compute_users_payload()
    return jsonify(res_obj)

@app.route('/api/users/create', methods=['POST'])
def api_users_create():
    username = request.form.get('username', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '').strip()
    temporary = request.form.get('temporary', 'false').lower() in ['true', '1', 'on']
    require_passkey = request.form.get('require_passkey', 'true').lower() in ['true', '1', 'on']
    is_admin = request.form.get('is_admin', 'false').lower() in ['true', '1', 'on']
    
    if not username:
        return jsonify({"success": False, "error": "用户名不能为空"})
        
    if not re.match(r'^[a-zA-Z0-9_\.\@\-]+$', username):
        return jsonify({"success": False, "error": "用户名仅支持字母、数字、点、下划线和连字符"})
        
    req_actions = []
    if require_passkey:
        req_actions.append("webauthn-register-passwordless")
        
    user_payload = {
        "username": username,
        "enabled": True,
        "emailVerified": bool(email),
        "requiredActions": req_actions
    }
    if email:
        user_payload["email"] = email
        
    if password:
        user_payload["credentials"] = [{
            "type": "password",
            "value": password,
            "temporary": temporary
        }]
        
    data, code, err = call_keycloak_api("users", "POST", json_data=user_payload)
    if code not in (200, 201, 204):
        err_msg = err or "创建用户失败"
        if isinstance(data, dict) and data.get("errorMessage"):
            err_msg = data["errorMessage"]
        return jsonify({"success": False, "error": err_msg})
        
    # 查询刚创建的用户获取其 ID
    created_id = None
    u_list, u_code, _ = call_keycloak_api("users", "GET", params={"username": username, "exact": "true"})
    if u_code == 200 and isinstance(u_list, list) and u_list:
        created_id = u_list[0].get("id")
        
    # 若勾选管理员角色，赋予 admin Realm 角色；失败时回滚新建账号防止权限半成态
    if is_admin:
        role_assigned = False
        if created_id:
            r_data, r_code, _ = call_keycloak_api("roles/admin", "GET")
            if r_code == 200 and isinstance(r_data, dict):
                _, m_code, _ = call_keycloak_api(f"users/{created_id}/role-mappings/realm", "POST", json_data=[r_data])
                role_assigned = m_code in (200, 204)
        if not role_assigned:
            if created_id:
                call_keycloak_api(f"users/{created_id}", "DELETE")
            return jsonify({"success": False, "error": "授予管理员角色失败，已回滚用户创建"}), 500
            
    invalidate_users_cache()
    sync_all_sites_permissions()
    log(f"成功创建 Keycloak 用户: {username} (Passkey绑定预置: {require_passkey}, 管理员: {is_admin})")
    return jsonify({"success": True, "msg": f"用户 {username} 创建成功", "user_id": created_id})

@app.route('/api/users/<user_id>/toggle', methods=['POST'])
def api_users_toggle(user_id):
    enabled_str = request.form.get('enabled', 'false')
    enabled = enabled_str.lower() in ['true', '1', 'on']
    
    admin_user, _, _ = get_keycloak_admin_credentials()
    u_data, u_code, _ = call_keycloak_api(f"users/{user_id}", "GET")
    if u_code == 200 and isinstance(u_data, dict):
        if not enabled and (u_data.get("username") or "").strip().lower() == (admin_user or "").strip().lower():
            return jsonify({"success": False, "error": "禁止停用系统超级管理员账号"})
            
    data, code, err = call_keycloak_api(f"users/{user_id}", "PUT", json_data={"enabled": enabled})
    if code not in (200, 204):
        return jsonify({"success": False, "error": err or "更新用户状态失败"})

    if not enabled:
        # 停用账号时立即吊销该用户在 Keycloak 中的全部活跃 SSO 会话
        call_keycloak_api(f"users/{user_id}/logout", "POST")
        
    invalidate_users_cache()
    sync_all_sites_permissions()
    log(f"用户状态已更新: {user_id} -> {'启用' if enabled else '停用'}")
    return jsonify({"success": True, "enabled": enabled})

@app.route('/api/users/<user_id>/delete', methods=['POST'])
def api_users_delete(user_id):
    admin_user, _, _ = get_keycloak_admin_credentials()
    u_data, u_code, _ = call_keycloak_api(f"users/{user_id}", "GET")
    if u_code == 200 and isinstance(u_data, dict):
        if (u_data.get("username") or "").strip().lower() == (admin_user or "").strip().lower():
            return jsonify({"success": False, "error": "禁止删除系统超级管理员账号"})

    # 删除前先吊销用户在 Keycloak 中的全部活跃 SSO 会话
    call_keycloak_api(f"users/{user_id}/logout", "POST")
    data, code, err = call_keycloak_api(f"users/{user_id}", "DELETE")
    if code not in (200, 204):
        return jsonify({"success": False, "error": err or "删除用户失败"})
        
    invalidate_users_cache()
    sync_all_sites_permissions()
    log(f"用户已成功删除: {user_id}")
    return jsonify({"success": True, "msg": "用户已彻底删除"})

@app.route('/api/users/<user_id>/reset_password', methods=['POST'])
def api_users_reset_password(user_id):
    new_password = request.form.get('new_password', '').strip()
    temporary = request.form.get('temporary', 'false').lower() in ['true', '1', 'on']
    require_passkey = request.form.get('require_passkey', 'false').lower() in ['true', '1', 'on']
    clear_passkey = request.form.get('clear_passkey', 'false').lower() in ['true', '1', 'on']
    
    # 1. 重置密码
    if new_password:
        pwd_payload = {
            "type": "password",
            "value": new_password,
            "temporary": temporary
        }
        _, p_code, p_err = call_keycloak_api(f"users/{user_id}/reset-password", "PUT", json_data=pwd_payload)
        if p_code not in (200, 204):
            return jsonify({"success": False, "error": p_err or "重置密码失败"})
            
    # 2. 清除旧 Passkey 凭据（若勾选）
    if clear_passkey:
        creds_data, c_code, _ = call_keycloak_api(f"users/{user_id}/credentials", "GET")
        if c_code != 200 or not isinstance(creds_data, list):
            return jsonify({"success": False, "error": "读取用户凭据失败，未清除 Passkey"})
        for c in creds_data:
            if "webauthn" in c.get("type", "").lower():
                cid = c.get("id")
                if cid:
                    _, d_code, d_err = call_keycloak_api(f"users/{user_id}/credentials/{cid}", "DELETE")
                    if d_code not in (200, 204):
                        return jsonify({"success": False, "error": d_err or "删除 Passkey 凭据失败"})
                        
    # 3. 设置必填操作：要求下次登录绑定 Passkey
    u_data, u_code, u_err = call_keycloak_api(f"users/{user_id}", "GET")
    if u_code != 200 or not isinstance(u_data, dict):
        return jsonify({"success": False, "error": u_err or "读取用户必需操作失败"})
    actions = u_data.get("requiredActions", []) or []
    old_actions = list(actions)
    passkey_action = "webauthn-register-passwordless"
    if require_passkey and passkey_action not in actions:
        actions.append(passkey_action)
    elif not require_passkey and passkey_action in actions:
        actions.remove(passkey_action)
    if actions != old_actions:
        u_data["requiredActions"] = actions
        _, u_code, u_err = call_keycloak_api(f"users/{user_id}", "PUT", json_data=u_data)
        if u_code not in (200, 204):
            return jsonify({"success": False, "error": u_err or "更新 Passkey 必需操作失败"})
            
    if new_password or clear_passkey:
        # 密码重置或旧 Passkey 清除后立即吊销该用户现有活跃会话
        call_keycloak_api(f"users/{user_id}/logout", "POST")
    invalidate_users_cache()
    log(f"用户凭据与密码重置成功: {user_id}")
    return jsonify({"success": True, "msg": "密码与凭据设置已成功生效"})

# ─── 角色列表内存缓存 ───
_ROLES_CACHE = {"data": None, "expires_at": 0}
_ROLES_CACHE_LOCK = threading.Lock()

@app.route('/api/roles')
def api_roles():
    now = time.time()
    with _ROLES_CACHE_LOCK:
        if _ROLES_CACHE["data"] and now < _ROLES_CACHE["expires_at"]:
            return jsonify(_ROLES_CACHE["data"])

    data, code, err = _fetch_all_keycloak_items("roles")
    if code != 200 or not isinstance(data, list):
        return jsonify({"success": False, "error": err or "获取角色列表失败", "roles": []})
    roles = []
    for r in data:
        rname = r.get("name", "")
        if rname:
            roles.append({
                "id": r.get("id"),
                "name": rname,
                "description": r.get("description", "")
            })
    res_obj = {"success": True, "roles": roles}
    with _ROLES_CACHE_LOCK:
        _ROLES_CACHE["data"] = res_obj
        _ROLES_CACHE["expires_at"] = now + 60 # 缓存 60 秒
    return jsonify(res_obj)


@app.route('/api/users/<user_id>/roles', methods=['POST'])
def api_users_update_roles(user_id):
    role_names_raw = request.form.get('roles', '').strip()
    target_roles = [r.strip() for r in role_names_raw.split(',') if r.strip()]
    
    # 1. 获取所有可用的 Realm 角色
    all_roles, r_code, _ = _fetch_all_keycloak_items("roles")
    if r_code != 200 or not isinstance(all_roles, list):
        return jsonify({"success": False, "error": "获取角色元数据失败"})
    role_map = {r["name"]: r for r in all_roles if "name" in r}
    
    # 2. 获取用户当前已有的 Realm 角色
    curr_roles, c_code, _ = call_keycloak_api(f"users/{user_id}/role-mappings/realm", "GET")
    if c_code != 200 or not isinstance(curr_roles, list):
        return jsonify({"success": False, "error": "获取用户当前角色失败，未执行更新"})
    curr_role_names = set(r["name"] for r in curr_roles if "name" in r)
    
    # 3. 计算需要新增和删除的角色
    to_add = [role_map[name] for name in target_roles if name in role_map and name not in curr_role_names]
    to_remove = [r for r in curr_roles if r.get("name") not in target_roles and r.get("name") != "default-roles-master"]
    
    if to_add:
        _, add_code, add_err = call_keycloak_api(f"users/{user_id}/role-mappings/realm", "POST", json_data=to_add)
        if add_code not in (200, 204):
            return jsonify({"success": False, "error": add_err or "添加用户角色失败"})
    if to_remove:
        _, remove_code, remove_err = call_keycloak_api(f"users/{user_id}/role-mappings/realm", "DELETE", json_data=to_remove)
        if remove_code not in (200, 204):
            return jsonify({"success": False, "error": remove_err or "移除用户角色失败"})
        
    invalidate_users_cache()
    sync_all_sites_permissions()
    log(f"用户角色权限已更新: {user_id} -> {target_roles}")
    return jsonify({"success": True, "msg": "用户角色权限更新成功"})

@app.route('/api/users/<user_id>/sites', methods=['POST'])
def api_users_update_sites(user_id):
    sites_raw = request.form.get('sites', '').strip()
    if sites_raw == '*':
        sites_list = ['*']
        display_sites = ['*']
    elif not sites_raw or sites_raw == '__none__':
        # 显式撤销该用户的全部站点权限（写入占位标记确保 Keycloak 不删除属性键而回退为全放行）
        sites_list = ['__none__']
        display_sites = []
    else:
        parsed_domains = []
        for s in sites_raw.split(','):
            dom = s.strip().lower()
            if not dom or dom == '__none__':
                continue
            if dom == '*':
                parsed_domains = ['*']
                break
            if not is_valid_domain(dom):
                return jsonify({"success": False, "error": f"站点域名格式非法: {dom}"}), 400
            if dom not in parsed_domains:
                parsed_domains.append(dom)
        if parsed_domains == ['*']:
            sites_list = ['*']
            display_sites = ['*']
        elif not parsed_domains:
            sites_list = ['__none__']
            display_sites = []
        else:
            sites_list = parsed_domains
            display_sites = parsed_domains

    # 确保 Keycloak 声明式用户属性已注册 allowed_sites
    ensure_keycloak_user_profile_allowed_sites()

    u_data, u_code, u_err = call_keycloak_api(f"users/{user_id}", "GET")
    if u_code != 200 or not isinstance(u_data, dict):
        return jsonify({"success": False, "error": u_err or "获取用户信息失败"})

    admin_user, _, _ = get_keycloak_admin_credentials()
    username = u_data.get("username", "")

    # 获取现有 attributes 并更新 allowed_sites
    attrs = u_data.get("attributes", {})
    if not isinstance(attrs, dict):
        attrs = {}
    attrs["allowed_sites"] = sites_list
    u_data["attributes"] = attrs

    p_data, p_code, p_err = call_keycloak_api(f"users/{user_id}", "PUT", json_data=u_data)
    if p_code not in (200, 204):
        return jsonify({"success": False, "error": p_err or "更新用户站点权限失败"})

    invalidate_users_cache()
    sync_all_sites_permissions()
    log(f"用户站点访问权限已更新: {username} -> {display_sites}")
    return jsonify({"success": True, "msg": f"用户 {username} 站点权限已成功更新", "allowed_sites": display_sites})


# ─── OIDC 客户端应用接入管理模块 ───
OIDC_CLIENTS_FILE = os.path.join(os.path.dirname(DATA_FILE), "oidc_clients.json")
SYSTEM_RESERVED_CLIENT_IDS = {
    "master-realm", "account", "account-console", "admin-cli", 
    "broker", "realm-management", "security-admin-console"
}

def load_oidc_clients():
    """线程安全读取本地 OIDC 客户端元数据缓存"""
    with _oidc_meta_lock:
        if os.path.exists(OIDC_CLIENTS_FILE):
            data = _read_json_file_safe(OIDC_CLIENTS_FILE, strict=False)
            return data if isinstance(data, dict) else {}
        return {}

def save_oidc_clients(clients):
    """线程安全原子保存本地 OIDC 客户端元数据"""
    with _oidc_meta_lock:
        try:
            if not clients and os.path.exists(OIDC_CLIENTS_FILE) and os.path.getsize(OIDC_CLIENTS_FILE) > 4:
                _read_json_file_safe(OIDC_CLIENTS_FILE, strict=True)
            atomic_write_json(OIDC_CLIENTS_FILE, clients)
            return True
        except Exception as e:
            log(f"保存 OIDC 客户端元数据失败: {e}")
            return False

def _update_oidc_clients_atomic(mutator):
    """在 _oidc_meta_lock 保护下原子执行 oidc_clients.json 的读-改-写，消除跨锁并发丢更新"""
    with _oidc_meta_lock:
        local_meta = load_oidc_clients()
        changed = mutator(local_meta)
        if changed is not False:
            return save_oidc_clients(local_meta)
        return True

def get_keycloak_public_url():
    """获取 Keycloak 外部公网访问 URL"""
    cfg = {}
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                cfg = json.load(f)
        except Exception:
            pass
    url = cfg.get("keycloak_url", "").strip().rstrip('/')
    if not url:
        _, _, url = get_keycloak_admin_credentials()
        url = (url or "").strip().rstrip('/')
    if not url:
        log("警告: 未配置 keycloak_url，无法生成 Keycloak 公网访问地址，请前往设置页补全")
    return url

def get_standard_oidc_endpoints():
    """生成 Keycloak 标准 OIDC 端点字典"""
    kc_url = get_keycloak_public_url()
    realm = "master"
    return {
        "issuer": f"{kc_url}/realms/{realm}",
        "discovery_url": f"{kc_url}/realms/{realm}/.well-known/openid-configuration",
        "authorization_endpoint": f"{kc_url}/realms/{realm}/protocol/openid-connect/auth",
        "token_endpoint": f"{kc_url}/realms/{realm}/protocol/openid-connect/token",
        "userinfo_endpoint": f"{kc_url}/realms/{realm}/protocol/openid-connect/userinfo",
        "jwks_uri": f"{kc_url}/realms/{realm}/protocol/openid-connect/certs",
        "end_session_endpoint": f"{kc_url}/realms/{realm}/protocol/openid-connect/logout",
        "realm": realm,
        "keycloak_url": kc_url,
        "webauthn_rp_id": _get_effective_webauthn_rp_id(),
        "default_native_redirect_uri": DEFAULT_NATIVE_REDIRECT_URI,
    }

OIDC_AUTH_FLOW_ALIASES = {
    "hybrid": "global-sso-browser",
    "passkey_only": "passkey-only-browser",
    "password_only": "password-only-browser",
}

_APPLE_APP_ID_RE = re.compile(r"^[A-Z0-9]{10}\.[A-Za-z0-9][A-Za-z0-9.\-]{1,128}$")

def _parse_oidc_client_uris(redirect_uris_raw, post_logout_raw, allow_custom_schemes=False):
    """校验并规范化 OIDC 客户端的 Redirect URIs 与 Post-Logout Redirect URIs"""
    r_uris = set()
    origins = set()
    for line in re.split(r'[\r\n,]+', redirect_uris_raw or ""):
        uri = line.strip()
        if not uri:
            continue
        parsed = urlparse(uri)
        if parsed.scheme in ("http", "https"):
            if (not parsed.hostname or
                    parsed.username or parsed.password or parsed.fragment or
                    any(ch in uri for ch in ('\r', '\n', ' '))):
                return None, None, None, f"回调地址格式非法: '{uri}'（必须以 http:// 或 https:// 开头）"
            r_uris.add(uri)
            origins.add(f"{parsed.scheme}://{parsed.netloc}")
        elif allow_custom_schemes and _is_safe_native_redirect_uri(uri):
            r_uris.add(uri)
        else:
            hint = "（支持 http://、https:// 或符合 RFC 8252 的原生自定义 Scheme）" if allow_custom_schemes else "（必须以 http:// 或 https:// 开头）"
            return None, None, None, f"回调地址格式非法: '{uri}'{hint}"

    if not r_uris:
        return None, None, None, "请至少填写一个合法的回调地址 (Redirect URI)"

    logout_raw = (post_logout_raw or "").strip()
    if not logout_raw or logout_raw == "+":
        return sorted(r_uris), sorted(origins), "+", None

    logout_uris = []
    for item in re.split(r'(?:##|[\r\n,]+)', logout_raw):
        logout_uri = item.strip()
        if not logout_uri:
            continue
        if logout_uri == "+":
            return sorted(r_uris), sorted(origins), "+", None
        parsed_logout = urlparse(logout_uri)
        if parsed_logout.scheme in ("http", "https"):
            logout_origin = f"{parsed_logout.scheme}://{parsed_logout.netloc}"
            if (not parsed_logout.hostname or
                    parsed_logout.username or parsed_logout.password or
                    parsed_logout.fragment or logout_origin not in origins or
                    any(ch in logout_uri for ch in ('\r', '\n', ' '))):
                return None, None, None, "退出回调必须是已登记回调地址所属来源下的合法 URL，或填 +"
            if logout_uri not in logout_uris:
                logout_uris.append(logout_uri)
        elif allow_custom_schemes and _is_safe_native_redirect_uri(logout_uri) and logout_uri in r_uris:
            if logout_uri not in logout_uris:
                logout_uris.append(logout_uri)
        else:
            return None, None, None, "退出回调必须是已登记回调地址所属来源下的合法 URL，或填 +"

    post_logout_attr = "##".join(logout_uris) if logout_uris else "+"
    return sorted(r_uris), sorted(origins), post_logout_attr, None

def _resolve_oidc_browser_flow_id(auth_method):
    """根据认证模式解析 Keycloak 浏览器认证流 ID，必要时自动补建缺失流"""
    target_alias = OIDC_AUTH_FLOW_ALIASES.get(auth_method)
    if not target_alias:
        return ""

    flows_res, f_code, _ = call_keycloak_api("authentication/flows", "GET")
    if f_code == 200 and isinstance(flows_res, list):
        for f in flows_res:
            if f.get("alias") == target_alias:
                return f.get("id") or ""
        # 流列表可查但目标流尚未创建（如首次使用 password_only），自动初始化认证流
        flow_map = setup_keycloak_adaptive_sso_flow()
        if isinstance(flow_map, dict):
            return flow_map.get(auth_method) or ""
    return ""

@app.route('/api/oidc/endpoints', methods=['GET'])
def api_get_oidc_endpoints():
    """获取当前身份中心标准 OIDC 端点配置"""
    return jsonify(get_standard_oidc_endpoints())

@app.route('/api/oidc/clients', methods=['GET'])
def api_list_oidc_clients():
    """获取所有 OIDC 客户端列表（整合 Keycloak 实时状态与本地元数据）"""
    clients_res, code, err = _fetch_all_keycloak_items("clients")
    if code != 200 or not isinstance(clients_res, list):
        return jsonify({"success": False, "error": err or "获取 Keycloak 客户端列表失败"}), 500

    local_meta = load_oidc_clients()
    result = []

    # 查 flow 映射
    flows_res, f_code, _ = call_keycloak_api("authentication/flows", "GET")
    flow_map = {}
    if f_code == 200 and isinstance(flows_res, list):
        for f in flows_res:
            flow_map[f.get("id")] = f.get("alias")

    alias_to_method = {
        "global-sso-browser": "hybrid",
        "passkey-only-browser": "passkey_only",
        "password-only-browser": "password_only",
    }

    for c in clients_res:
        cid = c.get("clientId", "")
        # 排除 Keycloak 内部保留客户端
        if cid in SYSTEM_RESERVED_CLIENT_IDS:
            continue

        c_uuid = c.get("id", "")
        is_public = c.get("publicClient", False)
        
        # 获取 client secret
        secret = ""
        if not is_public and c_uuid:
            s_res, s_code, _ = call_keycloak_api(f"clients/{c_uuid}/client-secret", "GET")
            if s_code == 200 and isinstance(s_res, dict):
                secret = s_res.get("value", "")

        # 解析 flow 绑定
        overrides = c.get("authenticationFlowBindingOverrides", {}) or {}
        browser_flow_id = overrides.get("browser", "")
        browser_flow_alias = flow_map.get(browser_flow_id, "")

        meta = local_meta.get(cid, {})
        app_name = meta.get("name") or c.get("name") or cid
        auth_method = meta.get("auth_method") or alias_to_method.get(browser_flow_alias, "hybrid")
        created_at = meta.get("created_at") or ""
        description = meta.get("description") or c.get("description") or ""
        attrs = c.get("attributes") if isinstance(c.get("attributes"), dict) else {}

        # 是否为系统核心代理/原生全局客户端
        is_system = cid in ALL_GLOBAL_SSO_CLIENTS

        result.append({
            "id": c_uuid,
            "client_id": cid,
            "name": app_name,
            "description": description,
            "enabled": c.get("enabled", True),
            "public_client": is_public,
            "redirect_uris": c.get("redirectUris", []),
            "post_logout_redirect_uris": attrs.get("post.logout.redirect.uris") or "+",
            "web_origins": c.get("webOrigins", []),
            "client_secret": secret,
            "auth_method": auth_method,
            "browser_flow": browser_flow_alias or "默认流",
            "created_at": created_at,
            "is_system": is_system
        })

    # 排序：系统客户端在前，其他按创建时间倒序
    result.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    result.sort(key=lambda x: not x["is_system"])
    return jsonify({"success": True, "clients": result, "endpoints": get_standard_oidc_endpoints()})

@app.route('/api/oidc/clients', methods=['POST'])
def api_create_oidc_client():
    """在 Keycloak 中一键创建新的 OIDC 客户端应用"""
    name = request.form.get("name", "").strip()
    client_id = request.form.get("client_id", "").strip().lower()
    redirect_uris_raw = request.form.get("redirect_uris", "").strip()
    post_logout_raw = request.form.get("post_logout_redirect_uris", "").strip()
    auth_method = request.form.get("auth_method", "hybrid").strip().lower()
    description = request.form.get("description", "").strip()
    public_client = request.form.get("public_client", "false").strip().lower() in ("true", "1", "on", "yes")

    if not name:
        return jsonify({"success": False, "error": "请输入应用名称"}), 400
    if auth_method not in OIDC_AUTH_FLOW_ALIASES:
        return jsonify({"success": False, "error": "认证方式无效"}), 400

    # 应用名称白名单：禁止引号/尖括号/反斜杠/控制字符，防止存储型 XSS 与 JS 字符串逃逸（修复S-XSS链路）
    if len(name) > 60 or any(ch in name for ch in ('\'', '"', '<', '>', '\\', '`', '$', '\n', '\r', '\t')):
        return jsonify({"success": False, "error": "应用名称含非法字符（禁止引号、尖括号、反斜杠、$ 等），长度不超过 60"}), 400

    if not client_id:
        return jsonify({"success": False, "error": "请输入 Client ID"}), 400

    if not re.match(r'^[a-z0-9_-]{2,50}$', client_id):
        return jsonify({"success": False, "error": "Client ID 格式非法（仅支持 2-50 位字母、数字、下划线与连字符）"}), 400

    if client_id in SYSTEM_RESERVED_CLIENT_IDS or client_id in ALL_GLOBAL_SSO_CLIENTS:
        return jsonify({"success": False, "error": "该 Client ID 为系统保留名称，禁止使用"}), 400

    # 检查是否已存在
    existing, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
    if code == 200 and isinstance(existing, list) and len(existing) > 0:
        return jsonify({"success": False, "error": f"Client ID '{client_id}' 已存在，请更换"}), 400

    unique_r_uris, web_origins, post_logout_attr, uri_err = _parse_oidc_client_uris(
        redirect_uris_raw, post_logout_raw, allow_custom_schemes=public_client
    )
    if uri_err:
        return jsonify({"success": False, "error": uri_err}), 400

    flow_id = _resolve_oidc_browser_flow_id(auth_method)
    if not flow_id:
        return jsonify({"success": False, "error": "未找到对应的 Keycloak 认证流；客户端未创建"}), 500

    secret_val = "" if public_client else generate_secret(32)
    client_attrs = {"post.logout.redirect.uris": post_logout_attr}
    if public_client:
        client_attrs["pkce.code.challenge.method"] = "S256"

    payload = {
        "clientId": client_id,
        "name": name,
        "description": description,
        "enabled": True,
        "publicClient": public_client,
        "protocol": "openid-connect",
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "redirectUris": unique_r_uris,
        "webOrigins": web_origins,
        "attributes": client_attrs
    }
    if not public_client:
        payload["secret"] = secret_val
    if flow_id:
        payload["authenticationFlowBindingOverrides"] = {"browser": flow_id}

    c_res, c_code, c_err = call_keycloak_api("clients", "POST", json_data=payload)
    if c_code not in (200, 201, 204):
        return jsonify({"success": False, "error": c_err or "Keycloak 创建客户端失败"}), 500

    if public_client:
        created_list, cl_code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
        if cl_code == 200 and isinstance(created_list, list) and created_list:
            _ensure_client_audience_mapper(created_list[0].get("id"), client_id)
    now_iso = datetime.now().isoformat()
    def _add_meta(local_meta):
        local_meta[client_id] = {
            "name": name,
            "auth_method": auth_method,
            "description": description,
            "created_at": now_iso
        }
    _update_oidc_clients_atomic(_add_meta)

    log(f"成功创建 OIDC 客户端应用: {name} ({client_id}), 认证策略: {auth_method}")
    return jsonify({
        "success": True,
        "client_id": client_id,
        "client_secret": secret_val,
        "name": name,
        "msg": f"OIDC 客户端应用 '{name}' 已成功创建！"
    })

@app.route('/api/oidc/clients/<client_id>', methods=['PUT', 'POST'])
def api_update_oidc_client(client_id):
    """更新指定 OIDC 客户端应用配置（重定向地址、注销白名单、认证流等）"""
    client_id = client_id.strip().lower()
    if client_id in SYSTEM_RESERVED_CLIENT_IDS or client_id in ALL_GLOBAL_SSO_CLIENTS:
        return jsonify({"success": False, "error": "系统核心客户端禁止在此修改"}), 400

    clients_res, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
    if code != 200 or not isinstance(clients_res, list) or not clients_res:
        return jsonify({"success": False, "error": "未找到该客户端"}), 404

    client_obj = clients_res[0]
    c_uuid = client_obj.get("id")
    is_public = bool(client_obj.get("publicClient", False))
    if "public_client" in request.form:
        is_public = request.form.get("public_client", "").strip().lower() in ("true", "1", "on", "yes")

    name = request.form.get("name", "").strip() or client_obj.get("name", client_id)
    # 与创建接口同等的名称白名单校验（防 XSS）
    if len(name) > 60 or any(ch in name for ch in ('\'', '"', '<', '>', '\\', '`', '$', '\n', '\r', '\t')):
        return jsonify({"success": False, "error": "应用名称含非法字符（禁止引号、尖括号、反斜杠、$ 等），长度不超过 60"}), 400
    redirect_uris_raw = request.form.get("redirect_uris", "").strip()
    post_logout_raw = request.form.get("post_logout_redirect_uris", "").strip()
    auth_method = request.form.get("auth_method", "hybrid").strip().lower()
    if auth_method not in OIDC_AUTH_FLOW_ALIASES:
        return jsonify({"success": False, "error": "认证方式无效"}), 400
    description = request.form.get("description", "").strip()

    unique_r_uris, web_origins, post_logout_attr, uri_err = _parse_oidc_client_uris(
        redirect_uris_raw, post_logout_raw, allow_custom_schemes=is_public
    )
    if uri_err:
        return jsonify({"success": False, "error": uri_err}), 400

    flow_id = _resolve_oidc_browser_flow_id(auth_method)
    if not flow_id:
        return jsonify({"success": False, "error": "未找到对应的 Keycloak 认证流；客户端未更新"}), 500

    client_obj["name"] = name
    client_obj["description"] = description
    client_obj["publicClient"] = is_public
    client_obj["redirectUris"] = unique_r_uris
    client_obj["webOrigins"] = web_origins
    client_obj["directAccessGrantsEnabled"] = False
    attrs = client_obj.get("attributes", {}) or {}
    attrs["post.logout.redirect.uris"] = post_logout_attr
    if is_public:
        attrs["pkce.code.challenge.method"] = "S256"
    client_obj["attributes"] = attrs
    if flow_id:
        client_obj["authenticationFlowBindingOverrides"] = {"browser": flow_id}

    u_res, u_code, u_err = call_keycloak_api(f"clients/{c_uuid}", "PUT", json_data=client_obj)
    if u_code not in (200, 204):
        return jsonify({"success": False, "error": u_err or "更新 Keycloak 客户端失败"}), 500
    if is_public:
        _ensure_client_audience_mapper(c_uuid, client_id)

    def _upd_meta(local_meta):
        if client_id not in local_meta:
            local_meta[client_id] = {}
        local_meta[client_id]["name"] = name
        local_meta[client_id]["auth_method"] = auth_method
        local_meta[client_id]["description"] = description
    _update_oidc_clients_atomic(_upd_meta)

    log(f"已成功更新 OIDC 客户端应用: {name} ({client_id})")
    return jsonify({"success": True, "msg": f"客户端应用 '{name}' 已成功更新！"})

@app.route('/api/oidc/clients/<client_id>/secret/regenerate', methods=['POST'])
def api_regenerate_oidc_client_secret(client_id):
    """一键重置指定 OIDC 客户端的 Client Secret"""
    client_id = client_id.strip().lower()
    if client_id in ALL_GLOBAL_SSO_CLIENTS:
        return jsonify({"success": False, "error": "系统核心代理客户端禁止重置密钥"}), 400

    clients_res, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})
    if code != 200 or not isinstance(clients_res, list) or not clients_res:
        return jsonify({"success": False, "error": "未找到该客户端"}), 404

    c_uuid = clients_res[0].get("id")
    reg_res, reg_code, reg_err = call_keycloak_api(f"clients/{c_uuid}/client-secret", "POST")
    if reg_code == 200 and isinstance(reg_res, dict):
        new_sec = reg_res.get("value", "")
        log(f"已重置 OIDC 客户端 {client_id} 的 Client Secret")
        return jsonify({"success": True, "client_secret": new_sec, "msg": "Client Secret 已成功重置！"})

    return jsonify({"success": False, "error": reg_err or "重置密钥失败"}), 500

@app.route('/api/oidc/clients/<client_id>', methods=['DELETE'])
@app.route('/api/oidc/clients/<client_id>/delete', methods=['POST'])
def api_delete_oidc_client(client_id):
    """删除指定的 OIDC 客户端应用"""
    client_id = client_id.strip().lower()
    if client_id in SYSTEM_RESERVED_CLIENT_IDS or client_id in ALL_GLOBAL_SSO_CLIENTS:
        return jsonify({"success": False, "error": "系统核心客户端禁止删除"}), 400

    clients_res, code, _ = call_keycloak_api("clients", "GET", params={"clientId": client_id})

    def _del_meta(local_meta):
        if client_id in local_meta:
            del local_meta[client_id]
            return True
        return False

    # 如果 Keycloak 中已不存在该客户端（例如已手动删除），直接清理本地元数据并返回成功
    if code != 200 or not isinstance(clients_res, list) or not clients_res:
        _update_oidc_clients_atomic(_del_meta)
        log(f"已清理本地 OIDC 客户端应用元数据: {client_id}")
        return jsonify({"success": True, "msg": f"客户端应用 '{client_id}' 已成功删除！"})

    c_uuid = clients_res[0].get("id")
    del_res, del_code, del_err = call_keycloak_api(f"clients/{c_uuid}", "DELETE")
    if del_code in (200, 204, 404):
        _update_oidc_clients_atomic(_del_meta)
        log(f"已成功删除 OIDC 客户端应用: {client_id}")
        return jsonify({"success": True, "msg": f"客户端应用 '{client_id}' 已成功删除！"})

    return jsonify({"success": False, "error": del_err or f"Keycloak 删除客户端失败 (HTTP {del_code})"}), 500


def init_background_startup_checks():
    """在后台异步执行开机自检与环境就绪任务（等待 Keycloak 就绪后再初始化，避免冷启动误触发 fail-close 锁死站点）"""
    def _run():
        time.sleep(2)
        try:
            # 最多等待约 45 秒待 Keycloak Admin API 就绪
            kc_ready = False
            for _ in range(15):
                tok, base = get_keycloak_admin_token(force_refresh=True)
                if tok and base:
                    kc_ready = True
                    break
                time.sleep(3)

            sync_site_policy_to_keycloak_theme()
            if not kc_ready:
                log("开机自检提示: Keycloak 尚未就绪，跳过本次权限覆写（保持现有站点配置不变）")
                return

            # 1. 确保 Keycloak Passkey 认证流、Apple 主题与 User Profile allowed_sites 属性支持
            setup_keycloak_passkey_flow()
            ensure_keycloak_user_profile_allowed_sites()

            # 2. 如果存在已配置的站点，确保全局 SSO 代理服务与 OpenResty 站点配置保持最新
            data = load_data()
            if data:
                ensure_global_sso_container()
                sync_all_sites_permissions()
            sync_all_apple_aasa_configs(reload_nginx=True)
        except Exception as e:
            log(f"开机自检与初始化异常 (可忽略): {e}")

    t = threading.Thread(target=_run, daemon=True)
    t.start()


# ─── 原生 Passkey（Apple ASAuthorizationController / Android Credential Manager）无浏览器直连认证与 JWKS 引擎 ───
NATIVE_JWT_KEY_FILE = "/opt/keycloak-auth-manager/native_jwt_key.pem"
NATIVE_ACCESS_TOKEN_TTL = 900          # 15 分钟短时 JWT
NATIVE_REFRESH_TOKEN_TTL = 30 * 86400  # 30 天可撤销刷新令牌
NATIVE_CHALLENGE_TTL = 120             # 120 秒一次性挑战

_native_jwt_lock = threading.Lock()
_native_jwt_private_key = None
_native_jwt_kid = None
_native_challenges_lock = threading.Lock()
_native_challenges = {}  # challenge_id -> {challenge, rp_id, exp, site_host}
_webauthn_rp_cache = {"rp_id": "", "ts": 0.0}


def _get_effective_webauthn_rp_id(force_refresh=False):
    """优先读取 Keycloak Realm 配置的真实 webAuthnPolicyPasswordlessRpId，未配置时回退为 Keycloak 主机名"""
    now = time.time()
    if not force_refresh and not _in_test_env() and _webauthn_rp_cache["rp_id"] and (now - _webauthn_rp_cache["ts"] < 60.0):
        return _webauthn_rp_cache["rp_id"]
    rp_id = ""
    try:
        realm, code, _ = call_keycloak_api("", "GET")
        if code == 200 and isinstance(realm, dict):
            cand = str(realm.get("webAuthnPolicyPasswordlessRpId") or realm.get("webAuthnPolicyRpId") or "").strip().lower()
            if cand and is_valid_domain(cand):
                rp_id = cand
    except Exception:
        pass
    if not rp_id:
        _, _, kc_public_url = get_keycloak_admin_credentials()
        rp_id = (urlparse(kc_public_url or "").hostname or "").strip().lower()
    if rp_id:
        _webauthn_rp_cache["rp_id"] = rp_id
        _webauthn_rp_cache["ts"] = now
    return rp_id


def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64_decode_any(text):
    """兼容标准 Base64 与 Base64URL（带或不带 = 填充）"""
    if not text or not isinstance(text, str):
        raise ValueError("empty base64")
    s = text.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    return base64.b64decode(s)


def _cbor_decode_one(buf, offset):
    """零依赖极简 CBOR 解码器（覆盖 WebAuthn COSE_Key 所需的整数、字节串、文本串与 Map）"""
    if offset >= len(buf):
        raise ValueError("truncated CBOR")
    initial = buf[offset]
    offset += 1
    major = initial >> 5
    addl = initial & 0x1F

    def _read_uint(ai, pos):
        if ai < 24:
            return ai, pos
        if ai == 24:
            return buf[pos], pos + 1
        if ai == 25:
            return int.from_bytes(buf[pos:pos + 2], "big"), pos + 2
        if ai == 26:
            return int.from_bytes(buf[pos:pos + 4], "big"), pos + 4
        if ai == 27:
            return int.from_bytes(buf[pos:pos + 8], "big"), pos + 8
        raise ValueError(f"unsupported CBOR additional info {ai}")

    val, offset = _read_uint(addl, offset)
    if major == 0:
        return val, offset
    if major == 1:
        return -1 - val, offset
    if major == 2:
        end = offset + val
        if end > len(buf):
            raise ValueError("truncated CBOR bytes")
        return bytes(buf[offset:end]), end
    if major == 3:
        end = offset + val
        if end > len(buf):
            raise ValueError("truncated CBOR text")
        return buf[offset:end].decode("utf-8"), end
    if major == 4:
        arr = []
        for _ in range(val):
            item, offset = _cbor_decode_one(buf, offset)
            arr.append(item)
        return arr, offset
    if major == 5:
        mp = {}
        for _ in range(val):
            k, offset = _cbor_decode_one(buf, offset)
            v, offset = _cbor_decode_one(buf, offset)
            mp[k] = v
        return mp, offset
    raise ValueError(f"unsupported CBOR major type {major}")


def _cose_key_to_public_key(raw_key_bytes):
    """将 Keycloak 存储的 COSE_Key CBOR 字节（或 SPKI DER）解析为 cryptography 公钥与算法"""
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    try:
        cose, _ = _cbor_decode_one(raw_key_bytes, 0)
        if isinstance(cose, dict):
            kty = cose.get(1)
            alg = cose.get(3)
            if kty == 2:  # EC2
                crv = cose.get(-1)
                x = int.from_bytes(cose.get(-2), "big")
                y = int.from_bytes(cose.get(-3), "big")
                curve = ec.SECP256R1() if crv == 1 else (ec.SECP384R1() if crv == 2 else None)
                if curve is None:
                    raise ValueError(f"unsupported EC curve {crv}")
                pub = ec.EllipticCurvePublicNumbers(x, y, curve).public_key(default_backend())
                return pub, alg or (-7 if crv == 1 else -35)
            if kty == 3:  # RSA
                n = int.from_bytes(cose.get(-1), "big")
                e = int.from_bytes(cose.get(-2), "big")
                pub = rsa.RSAPublicNumbers(e, n).public_key(default_backend())
                return pub, alg or -257
    except Exception:
        pass
    # 兼容旧版 SPKI DER 公钥格式
    pub = serialization.load_der_public_key(raw_key_bytes, backend=default_backend())
    return pub, -7 if isinstance(pub, ec.EllipticCurvePublicKey) else -257


def _verify_webauthn_assertion(rp_id, expected_challenge, client_data_b64, auth_data_b64, sig_b64, public_key_b64):
    """严格按 W3C WebAuthn L2 标准验证客户端 Passkey 断言签名（ES256 / ES384 / RS256）"""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    client_data_bytes = _b64_decode_any(client_data_b64)
    auth_data_bytes = _b64_decode_any(auth_data_b64)
    sig_bytes = _b64_decode_any(sig_b64)
    pub_bytes = _b64_decode_any(public_key_b64)

    cd = json.loads(client_data_bytes.decode("utf-8"))
    if cd.get("type") != "webauthn.get":
        return False, "invalid_client_data_type"
    if not hmac.compare_digest(str(cd.get("challenge") or ""), str(expected_challenge)):
        return False, "challenge_mismatch"
    origin = str(cd.get("origin") or "").rstrip("/")
    expected_origin = f"https://{rp_id}"
    if origin != expected_origin and not origin.startswith(expected_origin + ":"):
        return False, f"origin_mismatch:{origin}"

    if len(auth_data_bytes) < 37:
        return False, "auth_data_too_short"
    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data_bytes[:32], expected_rp_hash):
        return False, "rp_id_hash_mismatch"
    flags = auth_data_bytes[32]
    if (flags & 0x01) == 0:
        return False, "user_not_present"
    if (flags & 0x04) == 0:
        return False, "user_not_verified"

    signed_payload = auth_data_bytes + hashlib.sha256(client_data_bytes).digest()
    pub_key, alg = _cose_key_to_public_key(pub_bytes)
    try:
        if isinstance(pub_key, ec.EllipticCurvePublicKey):
            hash_alg = hashes.SHA384() if alg == -35 else hashes.SHA256()
            pub_key.verify(sig_bytes, signed_payload, ec.ECDSA(hash_alg))
            return True, ""
        if isinstance(pub_key, rsa.RSAPublicKey):
            pub_key.verify(sig_bytes, signed_payload, padding.PKCS1v15(), hashes.SHA256())
            return True, ""
        return False, "unsupported_public_key_type"
    except Exception:
        return False, "invalid_signature"


def _get_native_jwt_key():
    """加载或生成持久化的 RS256 签名密钥，用于签发经 oauth2-proxy 离线验签的原生 Passkey JWT"""
    global _native_jwt_private_key, _native_jwt_kid
    with _native_jwt_lock:
        if _native_jwt_private_key is not None and _native_jwt_kid is not None:
            return _native_jwt_private_key, _native_jwt_kid
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key_path = "/tmp/test_native_jwt_key.pem" if _in_test_env() else NATIVE_JWT_KEY_FILE
        if os.path.exists(key_path):
            with open(key_path, "rb") as kf:
                priv = serialization.load_pem_private_key(kf.read(), password=None, backend=default_backend())
        else:
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
            os.makedirs(os.path.dirname(key_path), exist_ok=True)
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, pem)
            finally:
                os.close(fd)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass

        pub_der = priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _native_jwt_private_key = priv
        _native_jwt_kid = hashlib.sha256(pub_der).hexdigest()[:16]
        return _native_jwt_private_key, _native_jwt_kid


def _native_jwt_issuer_url():
    return f"http://127.0.0.1:{int(WEB_PORT or 8088)}/native-auth"


def _get_native_jwks():
    priv, kid = _get_native_jwt_key()
    nums = priv.public_key().public_numbers()
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {
        "keys": [
            {
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": kid,
                "n": _b64url_encode(n_bytes),
                "e": _b64url_encode(e_bytes),
            }
        ]
    }


def _mint_native_access_token(user_id, username, email=None, ttl=NATIVE_ACCESS_TOKEN_TTL):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    priv, kid = _get_native_jwt_key()
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    payload = {
        "iss": _native_jwt_issuer_url(),
        "sub": str(user_id),
        "aud": GLOBAL_NATIVE_PASSKEY_CLIENT_ID,
        "preferred_username": str(username),
        "email": str(email or username),
        "email_verified": True,
        "iat": now,
        "exp": now + int(ttl),
        "amr": ["hwk", "uv"],
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def _mint_native_refresh_token(user_id, username, email=None, ttl=NATIVE_REFRESH_TOKEN_TTL):
    now = int(time.time())
    body = {
        "v": 1,
        "sub": str(user_id),
        "u": str(username),
        "e": str(email or username),
        "iat": now,
        "exp": now + int(ttl),
        "jti": secrets.token_hex(12),
    }
    p_b64 = _b64url_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    mac = hmac.new(str(app.secret_key).encode("utf-8"), f"native-rt|{p_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"nrt1.{p_b64}.{_b64url_encode(mac)}"


def _verify_native_refresh_token(token):
    if not token or not isinstance(token, str) or not token.startswith("nrt1."):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    _, p_b64, sig_b64 = parts
    expected = _b64url_encode(
        hmac.new(str(app.secret_key).encode("utf-8"), f"native-rt|{p_b64}".encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected):
        return None
    try:
        payload = json.loads(_b64_decode_any(p_b64).decode("utf-8"))
    except Exception:
        return None
    if int(payload.get("exp") or 0) < int(time.time()):
        return None
    return payload


def _find_keycloak_webauthn_credential(cred_id_bytes):
    """在 Keycloak 已启用用户的 webauthn-passwordless 凭据中精确匹配 credentialId"""
    users, code, _ = _fetch_all_keycloak_items("users")
    if code != 200 or not isinstance(users, list):
        return None, None
    for u in users:
        if not u.get("enabled", True):
            continue
        uid = u.get("id")
        if not uid:
            continue
        creds, ccode, _ = call_keycloak_api(f"users/{uid}/credentials", "GET")
        if ccode != 200 or not isinstance(creds, list):
            continue
        for c in creds:
            ctype = str(c.get("type") or "").lower()
            if "webauthn" not in ctype:
                continue
            cd_raw = c.get("credentialData")
            try:
                cd = json.loads(cd_raw) if isinstance(cd_raw, str) else cd_raw
                if not isinstance(cd, dict):
                    continue
                stored_id_b = _b64_decode_any(cd.get("credentialId", ""))
                if hmac.compare_digest(stored_id_b, cred_id_bytes):
                    return u, cd
            except Exception:
                continue
    return None, None


def sync_apple_aasa_config(apps=None, reload_nginx=True, target_domain=None):
    """通用管理指定域名（默认 Keycloak 域名）下的 /.well-known/apple-app-site-association（独立 aasa.conf）"""
    _, _, kc_public_url = get_keycloak_admin_credentials()
    kc_host = (target_domain or urlparse(kc_public_url or "").hostname or "").strip().lower()
    if not kc_host or not is_valid_domain(kc_host):
        return False, "未配置有效的目标域名"

    if apps is None:
        cfg = _read_json_file_safe(CONFIG_FILE) if os.path.exists(CONFIG_FILE) else {}
        apps = cfg.get("apple_webcredentials_apps") or []
    clean_apps = []
    for item in apps:
        s = str(item or "").strip()
        if _APPLE_APP_ID_RE.fullmatch(s) and s not in clean_apps:
            clean_apps.append(s)

    root_conf = get_proxy_conf_path(kc_host)
    if not root_conf:
        return False, f"未找到域名 {kc_host} 的 OpenResty 反代目录"
    aasa_conf = os.path.join(os.path.dirname(root_conf), "aasa.conf")
    lua_host_dir, lua_container_dir = _get_site_lua_paths(kc_host, root_conf)
    aasa_json_host = os.path.join(lua_host_dir, "apple-app-site-association.json")
    aasa_json_container = f"{lua_container_dir}/apple-app-site-association.json"

    if not clean_apps:
        removed = False
        if os.path.exists(aasa_conf):
            os.remove(aasa_conf)
            removed = True
        if os.path.exists(aasa_json_host):
            try:
                os.remove(aasa_json_host)
            except OSError:
                pass
        if removed and reload_nginx:
            reload_openresty()
        return True, "已清理 AASA 配置"

    payload = json.dumps({"webcredentials": {"apps": clean_apps}}, ensure_ascii=True, separators=(",", ":"))
    os.makedirs(lua_host_dir, exist_ok=True)
    _atomic_write_text_file(aasa_json_host, payload + "\n", mode=0o644)

    content = (
        "# Apple Associated Domains (Passkey webcredentials) — 静态文件提供，兼容 1Panel Go Nginx 解析器\n"
        "location = /.well-known/apple-app-site-association {\n"
        "    default_type application/json;\n"
        '    add_header Cache-Control "public, max-age=300";\n'
        '    add_header X-Content-Type-Options "nosniff";\n'
        f"    alias {aasa_json_container};\n"
        "}\n"
    )
    directory = os.path.dirname(aasa_conf)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=directory, prefix=".aasa-", delete=False) as tf:
        tmp_path = tf.name
        tf.write(content)
        tf.flush()
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, aasa_conf)
    if reload_nginx and not reload_openresty():
        return False, "OpenResty 重载失败"
    log(f"已同步 Apple Passkey AASA 配置至 {kc_host} (apps={len(clean_apps)})")
    return True, aasa_conf


def sync_all_apple_aasa_configs(reload_nginx=True):
    """聚合全部 Apple Passkey OIDC 客户端与全局配置，批量同步各关联域名的 aasa.conf"""
    domain_apps = defaultdict(list)

    # 1. 兼容 config.json 全局配置（挂载至 Keycloak 主机名与真实 rpId）
    cfg = _read_json_file_safe(CONFIG_FILE) if os.path.exists(CONFIG_FILE) else {}
    _, _, kc_public_url = get_keycloak_admin_credentials()
    kc_host = (urlparse(kc_public_url or "").hostname or "").strip().lower()
    rp_id = _get_effective_webauthn_rp_id()
    for app_id in (cfg.get("apple_webcredentials_apps") or []):
        s = str(app_id or "").strip()
        if _APPLE_APP_ID_RE.fullmatch(s):
            for d in filter(None, {kc_host, rp_id}):
                if s not in domain_apps[d]:
                    domain_apps[d].append(s)

    # 2. 聚合所有「应用 -> Apple Passkey」客户端声明的 App ID 与关联域名
    for _, meta in (load_oidc_clients() or {}).items():
        if not isinstance(meta, dict):
            continue
        app_id = str(meta.get("apple_app_id") or "").strip()
        if not _APPLE_APP_ID_RE.fullmatch(app_id):
            continue
        domains = meta.get("aasa_domains") or ([rp_id] if rp_id else [])
        for d in domains:
            dl = str(d or "").strip().lower()
            if is_valid_domain(dl) and app_id not in domain_apps[dl]:
                domain_apps[dl].append(app_id)

    # 2.5 聚合站点配置中勾选了 apple_passkey 且填写了 apple_bundle_id / apple_app_id 的条目
    global_team, _ = _extract_primary_apple_app(cfg)
    for site_dom, site_cfg in (load_data() or {}).items():
        if not isinstance(site_cfg, dict) or not site_cfg.get("apple_passkey"):
            continue
        bundle_id = str(site_cfg.get("apple_bundle_id") or "").strip()
        app_id = f"{global_team}.{bundle_id}" if (global_team and bundle_id) else str(site_cfg.get("apple_app_id") or "").strip()
        if not _APPLE_APP_ID_RE.fullmatch(app_id):
            continue
        for d in filter(None, {site_dom, kc_host, rp_id}):
            if is_valid_domain(d) and app_id not in domain_apps[d]:
                domain_apps[d].append(app_id)

    synced = []
    external = []
    # 确保即使全局配置被清空，kc_host / rp_id 上的旧 aasa.conf 也能被正确清理
    target_domains = set(domain_apps.keys())
    for d in filter(None, {kc_host, rp_id}):
        if is_valid_domain(d):
            target_domains.add(d)
    for d in sorted(target_domains):
        apps_list = domain_apps.get(d, [])
        ok, _ = sync_apple_aasa_config(apps=apps_list, reload_nginx=False, target_domain=d)
        if ok:
            synced.append(d)
        elif apps_list:
            external.append(d)

    if synced and reload_nginx:
        reload_openresty()
    return True, {"synced_domains": synced, "external_domains": external}


@app.route('/native-auth/.well-known/openid-configuration', methods=['GET'])
def native_auth_openid_config():
    issuer = _native_jwt_issuer_url()
    return jsonify({
        "issuer": issuer,
        "jwks_uri": f"{issuer}/jwks.json",
        "id_token_signing_alg_values_supported": ["RS256"],
        "subject_types_supported": ["public"],
        "response_types_supported": ["id_token"],
    })


@app.route('/native-auth/jwks.json', methods=['GET'])
def native_auth_jwks():
    return jsonify(_get_native_jwks())


@app.route('/native-auth/passkey/options', methods=['POST'])
def native_passkey_options():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return jsonify({"success": False, "error": "请求过于频繁，请稍后再试"}), 429

    rp_id = _get_effective_webauthn_rp_id()
    if not rp_id:
        return jsonify({"success": False, "error": "服务端未配置 Keycloak 域名或 Passkey rpId"}), 503

    challenge = _b64url_encode(secrets.token_bytes(32))
    challenge_id = secrets.token_urlsafe(24)
    now = time.time()
    site_host = (request.headers.get("Host") or "").split(":")[0].strip().lower()

    with _native_challenges_lock:
        expired = [k for k, v in _native_challenges.items() if v["exp"] < now]
        for k in expired:
            _native_challenges.pop(k, None)
        if len(_native_challenges) >= 2048:
            oldest = min(_native_challenges, key=lambda k: _native_challenges[k]["exp"])
            _native_challenges.pop(oldest, None)
        _native_challenges[challenge_id] = {
            "challenge": challenge,
            "rp_id": rp_id,
            "exp": now + NATIVE_CHALLENGE_TTL,
            "site_host": site_host,
        }

    return jsonify({
        "challenge_id": challenge_id,
        "challenge": challenge,
        "rp_id": rp_id,
        "timeout_ms": NATIVE_CHALLENGE_TTL * 1000,
        "user_verification": "required",
    })


@app.route('/native-auth/passkey/verify', methods=['POST'])
def native_passkey_verify():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return jsonify({"success": False, "error": "认证尝试过于频繁，请稍后再试"}), 429

    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"success": False, "error": "请求格式错误"}), 400

    challenge_id = str(body.get("challenge_id") or "").strip()
    cred_id_b64 = str(body.get("credential_id") or "").strip()
    client_data_b64 = str(body.get("client_data_json") or "").strip()
    auth_data_b64 = str(body.get("authenticator_data") or "").strip()
    sig_b64 = str(body.get("signature") or "").strip()

    if not all([challenge_id, cred_id_b64, client_data_b64, auth_data_b64, sig_b64]):
        _record_fail(client_ip)
        return jsonify({"success": False, "error": "缺少 Passkey 断言参数"}), 400

    with _native_challenges_lock:
        entry = _native_challenges.pop(challenge_id, None)
    if not entry or entry["exp"] < time.time():
        _record_fail(client_ip)
        return jsonify({"success": False, "error": "Passkey 挑战已过期，请重试"}), 401

    try:
        cred_id_bytes = _b64_decode_any(cred_id_b64)
    except Exception:
        _record_fail(client_ip)
        return jsonify({"success": False, "error": "credential_id 格式非法"}), 400

    user_obj, cred_data = _find_keycloak_webauthn_credential(cred_id_bytes)
    if not user_obj or not cred_data:
        _record_fail(client_ip)
        return jsonify({"success": False, "error": "未找到匹配的 Passkey 凭据或账号已停用"}), 401

    ok, reason = _verify_webauthn_assertion(
        rp_id=entry["rp_id"],
        expected_challenge=entry["challenge"],
        client_data_b64=client_data_b64,
        auth_data_b64=auth_data_b64,
        sig_b64=sig_b64,
        public_key_b64=cred_data.get("credentialPublicKey", ""),
    )
    if not ok:
        _record_fail(client_ip)
        log(f"原生 Passkey 验签失败 (ip={client_ip}, reason={reason})")
        return jsonify({"success": False, "error": f"Passkey 签名校验失败（{reason}）"}), 401

    _reset_fail(client_ip)
    uid = user_obj.get("id")
    username = user_obj.get("username") or ""
    email = user_obj.get("email") or username

    access_token = _mint_native_access_token(uid, username, email)
    refresh_token = _mint_native_refresh_token(uid, username, email)
    log(f"原生 Passkey 认证通过: user={username} (ip={client_ip})")
    return jsonify({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": NATIVE_ACCESS_TOKEN_TTL,
        "username": username,
    })


@app.route('/native-auth/passkey/refresh', methods=['POST'])
def native_passkey_refresh():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return jsonify({"success": False, "error": "请求过于频繁"}), 429

    body = request.get_json(silent=True) or {}
    rt = str((body if isinstance(body, dict) else {}).get("refresh_token") or "").strip()
    payload = _verify_native_refresh_token(rt)
    if not payload:
        _record_fail(client_ip)
        return jsonify({"success": False, "error": "刷新令牌无效或已过期"}), 401

    uid = payload.get("sub")
    user_obj, code, _ = call_keycloak_api(f"users/{uid}", "GET")
    if code != 200 or not isinstance(user_obj, dict) or not user_obj.get("enabled", True):
        return jsonify({"success": False, "error": "账号已被停用或删除"}), 401

    username = user_obj.get("username") or payload.get("u") or ""
    email = user_obj.get("email") or payload.get("e") or username
    return jsonify({
        "access_token": _mint_native_access_token(uid, username, email),
        "refresh_token": _mint_native_refresh_token(uid, username, email),
        "token_type": "Bearer",
        "expires_in": NATIVE_ACCESS_TOKEN_TTL,
        "username": username,
    })


if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', '0') == '1'
    init_background_startup_checks()
    if debug_mode:
        app.run(host='0.0.0.0', port=WEB_PORT, debug=True, threaded=True)
    else:
        from waitress import serve
        serve(app, host='0.0.0.0', port=WEB_PORT, threads=32)
