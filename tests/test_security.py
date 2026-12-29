import os
import sys
import unittest
import json
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import (
    is_valid_domain,
    is_valid_target_host,
    encrypt_val,
    decrypt_val,
    _is_trusted_proxy_ip,
    get_root_domain,
    CIPHER_AVAILABLE
)

class SecurityRegressionTestSuite(unittest.TestCase):

    def test_domain_validation(self):
        """验证 S7: 域名白名单格式正则防路径遍历"""
        # 合法域名
        self.assertTrue(is_valid_domain("example.com"))
        self.assertTrue(is_valid_domain("sub.example.com"))
        self.assertTrue(is_valid_domain("a-b.c-d.org"))
        self.assertTrue(is_valid_domain("my-site-123.abab.pw"))

        # 恶意/非法域名（路径遍历、注入、特殊字符）
        self.assertFalse(is_valid_domain("../evil.com"))
        self.assertFalse(is_valid_domain("example.com/../../etc/passwd"))
        self.assertFalse(is_valid_domain("example.com; rm -rf /"))
        self.assertFalse(is_valid_domain("example.com\\test"))
        self.assertFalse(is_valid_domain("example.com\n\r"))
        self.assertFalse(is_valid_domain(""))
        self.assertFalse(is_valid_domain(None))
        self.assertFalse(is_valid_domain("   "))

    def test_target_host_validation(self):
        """验证 S8 / N3: 后端目标主机格式校验（支持 IPv4, IPv6, localhost, 域名，拒绝注入）"""
        # 合法目标主机
        self.assertTrue(is_valid_target_host("127.0.0.1"))
        self.assertTrue(is_valid_target_host("192.168.1.100"))
        self.assertTrue(is_valid_target_host("10.0.0.5"))
        self.assertTrue(is_valid_target_host("localhost"))
        self.assertTrue(is_valid_target_host("internal.local"))
        self.assertTrue(is_valid_target_host("api.backend.service"))
        # IPv6
        self.assertTrue(is_valid_target_host("::1"))
        self.assertTrue(is_valid_target_host("[::1]"))
        self.assertTrue(is_valid_target_host("2001:db8::1"))
        self.assertTrue(is_valid_target_host("[2001:db8::1]"))

        # 注入攻击/非法字符
        self.assertFalse(is_valid_target_host("127.0.0.1; proxy_pass http://evil.com;"))
        self.assertFalse(is_valid_target_host("127.0.0.1\nserver { listen 80; }"))
        self.assertFalse(is_valid_target_host("127.0.0.1\r\n"))
        self.assertFalse(is_valid_target_host("127.0.0.1 { dangerous }"))
        self.assertFalse(is_valid_target_host("127.0.0.1 $remote_addr"))
        self.assertFalse(is_valid_target_host("127.0.0.1 evil"))
        self.assertFalse(is_valid_target_host(""))
        self.assertFalse(is_valid_target_host(None))

    def test_trusted_proxy_ip(self):
        """验证 S6 / N2 / #09: 默认仅信任本地回环地址，私网地址仅在 trusted_proxies 显式配置后受信"""
        import app as kam_app
        from unittest.mock import patch

        with patch.object(kam_app, "TRUSTED_PROXIES", []):
            self.assertTrue(_is_trusted_proxy_ip("127.0.0.1"))
            self.assertTrue(_is_trusted_proxy_ip("::1"))
            # 未显式配置时，私网和公网地址一律不受信，防止内网/容器伪造 XFF 绕过防爆破
            self.assertFalse(_is_trusted_proxy_ip("10.0.0.1"))
            self.assertFalse(_is_trusted_proxy_ip("192.168.1.1"))
            self.assertFalse(_is_trusted_proxy_ip("172.20.0.2"))
            self.assertFalse(_is_trusted_proxy_ip("8.8.8.8"))
            self.assertFalse(_is_trusted_proxy_ip("1.1.1.1"))
            self.assertFalse(_is_trusted_proxy_ip("43.108.18.47"))

        with patch.object(kam_app, "TRUSTED_PROXIES", ["10.0.0.1", "172.20.0.0/16"]):
            self.assertTrue(_is_trusted_proxy_ip("10.0.0.1"))
            self.assertTrue(_is_trusted_proxy_ip("172.20.0.2"))
            self.assertFalse(_is_trusted_proxy_ip("192.168.1.1"))
            self.assertFalse(_is_trusted_proxy_ip("8.8.8.8"))

    def test_password_encryption_and_config_keys(self):
        """验证 N1: 密码加密与配置字典兼容读取"""
        test_pass = "MySecureP@ssw0rd!2026"
        enc = encrypt_val(test_pass)
        self.assertNotEqual(enc, test_pass)
        self.assertEqual(decrypt_val(enc), test_pass)

        # 验证同时从 console_password 或 admin_password 中读取
        cfg1 = {"console_password": enc}
        cfg2 = {"admin_password": enc}
        cfg3 = {"console_password": enc, "admin_password": enc}

        pwd1 = cfg1.get("console_password", "") or cfg1.get("admin_password", "")
        pwd2 = cfg2.get("console_password", "") or cfg2.get("admin_password", "")
        pwd3 = cfg3.get("console_password", "") or cfg3.get("admin_password", "")

        self.assertEqual(decrypt_val(pwd1), test_pass)
        self.assertEqual(decrypt_val(pwd2), test_pass)
        self.assertEqual(decrypt_val(pwd3), test_pass)

    def test_real_load_config_integration(self):
        """验证 N1 集成测试：调用真实的 load_config()，验证仅写 admin_password 或 console_password 均能正确加载 ADMIN_PASSWORD"""
        import tempfile
        import app

        original_config_file = app.CONFIG_FILE
        test_pass = "IntegrationTestP@ss2026"
        enc_pass = encrypt_val(test_pass)

        # 场景 1: 仅配置 admin_password (模拟向导写入)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tf:
            json.dump({"admin_password": enc_pass, "keycloak_password": ""}, tf)
            tmp_path1 = tf.name

        try:
            app.CONFIG_FILE = tmp_path1
            app.ADMIN_PASSWORD = ""
            app.load_config()
            self.assertEqual(app.ADMIN_PASSWORD, test_pass)
        finally:
            if os.path.exists(tmp_path1):
                os.remove(tmp_path1)

        # 场景 2: 仅配置 console_password (模拟旧版或设置页写入)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tf:
            json.dump({"console_password": enc_pass, "keycloak_password": ""}, tf)
            tmp_path2 = tf.name

        try:
            app.CONFIG_FILE = tmp_path2
            app.ADMIN_PASSWORD = ""
            app.load_config()
            self.assertEqual(app.ADMIN_PASSWORD, test_pass)
        finally:
            if os.path.exists(tmp_path2):
                os.remove(tmp_path2)

        # 场景 3: 明文写入触发自动加密
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tf:
            json.dump({"console_password": test_pass, "keycloak_password": ""}, tf)
            tmp_path3 = tf.name

        try:
            app.CONFIG_FILE = tmp_path3
            app.ADMIN_PASSWORD = ""
            app.load_config()
            self.assertEqual(app.ADMIN_PASSWORD, test_pass)
            # 验证文件已被加密回写
            with open(tmp_path3, 'r') as f:
                saved_cfg = json.load(f)
            self.assertTrue(saved_cfg.get('console_password', '').startswith('gAAAA') or not CIPHER_AVAILABLE)
        finally:
            if os.path.exists(tmp_path3):
                os.remove(tmp_path3)
            app.CONFIG_FILE = original_config_file

    def test_root_domain_extraction(self):
        """验证 A6: 根域名自适应提取"""
        self.assertEqual(get_root_domain("ips.abab.pw"), ".abab.pw")
        self.assertEqual(get_root_domain("app.service.example.org"), ".example.org")
        self.assertEqual(get_root_domain("example.com"), ".example.com")

    def test_path_b_sso_port_routing(self):
        """验证路径 B (#07): 纯 Passkey 站点分流至 4181，纯密码站点物理隔离至 4182，混合站点分流至 4180"""
        from app import get_domain_sso_port, GLOBAL_SSO_PORT, GLOBAL_PASSKEY_SSO_PORT, GLOBAL_PASSWORD_SSO_PORT

        # 纯 Passkey 站点 (仅 Passkey，无密码)
        pure_passkey_site = {"allow_passkey": True, "allow_password": False}
        self.assertEqual(get_domain_sso_port(pure_passkey_site), GLOBAL_PASSKEY_SSO_PORT)
        self.assertEqual(get_domain_sso_port(pure_passkey_site), 4181)

        # 混合站点 (同时允许 Passkey 和密码)
        hybrid_site = {"allow_passkey": True, "allow_password": True}
        self.assertEqual(get_domain_sso_port(hybrid_site), GLOBAL_SSO_PORT)
        self.assertEqual(get_domain_sso_port(hybrid_site), 4180)

        # 纯密码站点 (仅密码，独立物理隔离至 4182 password-only-browser 流)
        password_only_site = {"allow_passkey": False, "allow_password": True}
        self.assertEqual(get_domain_sso_port(password_only_site), GLOBAL_PASSWORD_SSO_PORT)
        self.assertEqual(get_domain_sso_port(password_only_site), 4182)

        # 默认缺省值
        default_site = {}
        self.assertEqual(get_domain_sso_port(default_site), GLOBAL_SSO_PORT)

    def test_oidc_endpoints_and_validation(self):
        """验证 OIDC 模块端点生成与安全保留字/格式规则"""
        from app import get_standard_oidc_endpoints, SYSTEM_RESERVED_CLIENT_IDS
        import re

        endpoints = get_standard_oidc_endpoints()
        self.assertIn("issuer", endpoints)
        self.assertIn("discovery_url", endpoints)
        self.assertIn("authorization_endpoint", endpoints)
        self.assertIn("token_endpoint", endpoints)
        self.assertIn("userinfo_endpoint", endpoints)
        self.assertTrue(endpoints["discovery_url"].endswith("/.well-known/openid-configuration"))

        # 验证保留名保护
        self.assertIn("admin-cli", SYSTEM_RESERVED_CLIENT_IDS)
        self.assertIn("realm-management", SYSTEM_RESERVED_CLIENT_IDS)

        # 验证 client_id 正则
        pattern = r'^[a-zA-Z0-9_-]{2,50}$'
        self.assertTrue(bool(re.match(pattern, "wordpress")))
        self.assertTrue(bool(re.match(pattern, "my_gitlab_app")))
        self.assertFalse(bool(re.match(pattern, "a")))
        self.assertFalse(bool(re.match(pattern, "bad id with space")))
        self.assertFalse(bool(re.match(pattern, "bad/slash")))
        self.assertFalse(bool(re.match(pattern, "inject;drop")))

    def test_decrypt_val_fallback_and_plaintext(self):
        """验证解密明文透传与损坏密文在 fallback_empty=True 时安全回退为空串"""
        self.assertEqual(decrypt_val("plain-secret"), "plain-secret")
        if CIPHER_AVAILABLE:
            bad_token = "gAAAAABinvalid_corrupted_token_payload_1234567890"
            self.assertEqual(decrypt_val(bad_token, fallback_empty=True), "")

    def test_csrf_json_array_and_login_username(self):
        """验证 JSON 数组请求体不触发 500 崩溃，且自定义管理员名时拒绝硬编码 admin"""
        import app as kam_app
        from unittest.mock import patch

        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_USERNAME", "custom_ops"), \
             patch.object(kam_app, "KEYCLOAK_ADMIN", "kc_ops"), \
             patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"):
            with client.session_transaction() as sess:
                sess["logged_in"] = True
                sess["user"] = "custom_ops"
                sess["csrf_token"] = "valid-token"

            res_csrf = client.post(
                "/api/ssl/import",
                data=json.dumps([{"primary_domain": "a.com"}]),
                content_type="application/json"
            )
            self.assertEqual(res_csrf.status_code, 403)

            client.post("/logout")
            res_login_bad = client.post(
                "/login",
                data={"username": "admin", "password": "StrongPass!23"},
                follow_redirects=False
            )
            self.assertEqual(res_login_bad.status_code, 200)
            self.assertIn("用户名或密码错误", res_login_bad.get_data(as_text=True))

            res_init = client.post(
                "/api/init_password",
                data=json.dumps({"password": "NewPassword123", "password_confirm": "NewPassword123"}),
                content_type="application/json"
            )
            self.assertEqual(res_init.status_code, 409)

    def test_ensure_global_sso_pure_passkey_routing_and_pagination(self):
        """验证新建纯 Passkey 站点正确分流到 global-sso-passkey 且 Keycloak 分页不截断"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        recorded_calls = []

        def fake_ensure_client(client_id, flow_id, secret_cfg_key, target_domains, extra_domain=None, extra_ssl_enabled=None):
            recorded_calls.append((client_id, list(target_domains), extra_domain))
            return True, "", "dummy-secret"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = os.path.join(tmpdir, "config.json")
            with patch.object(kam_app, "CONFIG_FILE", tmp_cfg), \
                 patch.object(kam_app, "setup_keycloak_adaptive_sso_flow", return_value={"hybrid": "f1", "passkey_only": "f2"}), \
                 patch.object(kam_app, "load_data", return_value={}), \
                 patch.object(kam_app, "_ensure_specific_sso_client", side_effect=fake_ensure_client), \
                 patch.object(kam_app, "_ensure_single_sso_container", return_value=(True, "")), \
                 patch.object(kam_app, "get_all_cookie_and_whitelist_domains", return_value=(".example.com", "*.example.com")):
                ok, err = kam_app.ensure_global_sso_container(
                    extra_domain="pk.example.com",
                    extra_ssl_enabled=True,
                    extra_allow_passkey=True,
                    extra_allow_password=False
                )
                self.assertTrue(ok, err)
                by_cid = {cid: (domains, extra) for cid, domains, extra in recorded_calls}
                self.assertNotIn("pk.example.com", by_cid[kam_app.GLOBAL_SSO_CLIENT_ID][0])
                self.assertIsNone(by_cid[kam_app.GLOBAL_SSO_CLIENT_ID][1])
                self.assertIn("pk.example.com", by_cid[kam_app.GLOBAL_PASSKEY_SSO_CLIENT_ID][0])
                self.assertEqual(by_cid[kam_app.GLOBAL_PASSKEY_SSO_CLIENT_ID][1], "pk.example.com")

        # 验证分页拉取超过 100 名用户时不被截断
        users_page_1 = [{"username": f"u{i}", "enabled": True, "attributes": {"allowed_sites": ["*"]}} for i in range(200)]
        users_page_2 = [{"username": "restricted_u", "enabled": True, "attributes": {"allowed_sites": ["other.com"]}},
                        {"username": "u201", "enabled": True, "attributes": {"allowed_sites": ["app.example.com"]}}]

        def fake_call_kc(endpoint, method="GET", json_data=None, params=None):
            if endpoint == "users" and params:
                return (users_page_1 if params.get("first", 0) == 0 else users_page_2), 200, ""
            return [], 200, ""

        with patch.object(kam_app, "call_keycloak_api", side_effect=fake_call_kc), \
             patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "http://127.0.0.1:8080")):
            all_allowed, allowed_list = kam_app.get_allowed_users_for_domain("app.example.com")
            self.assertFalse(all_allowed)
            self.assertIn("u201", allowed_list)
            self.assertNotIn("restricted_u", allowed_list)

    def test_settings_checkbox_uncheck_and_shared_guards(self):
        """验证 /settings 取消勾选 cloudflare_proxied 正确保存为 False，且 Passkey 共享资源受保护"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tf:
            json.dump({"cloudflare_proxied": True}, tf)
            tmp_cfg = tf.name

        orig_cfg = kam_app.CONFIG_FILE
        try:
            kam_app.CONFIG_FILE = tmp_cfg
            kam_app._save_settings_from_dict({"has_cloudflare_proxied_field": "1"})
            with open(tmp_cfg, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertFalse(saved["cloudflare_proxied"])
        finally:
            kam_app.CONFIG_FILE = orig_cfg
            if os.path.exists(tmp_cfg):
                os.remove(tmp_cfg)

        with patch.object(kam_app, "run_cmd_args") as mock_cmd:
            kam_app.delete_keycloak_client(kam_app.GLOBAL_PASSKEY_SSO_CLIENT_ID)
            kam_app.stop_oauth2_container(kam_app.GLOBAL_PASSKEY_SSO_CONTAINER)
            mock_cmd.assert_not_called()

    def test_settings_apple_team_and_bundle_id(self):
        """验证全局 Apple Team ID 设置回显/校验/持久化，以及站点级 iOS Bundle ID 自动拼接并同步 AASA"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = os.path.join(tmpdir, "config.json")
            proxy_dir = os.path.join(tmpdir, "sites", "sso.example.com", "proxy")
            os.makedirs(proxy_dir, exist_ok=True)
            root_conf = os.path.join(proxy_dir, "root.conf")
            aasa_conf = os.path.join(proxy_dir, "aasa.conf")

            # 1. 兼容旧版仅存 apple_webcredentials_apps 的配置，GET /settings 与 GET / 自动回显全局 Team ID
            with open(tmp_cfg, "w", encoding="utf-8") as f:
                json.dump({"apple_webcredentials_apps": ["A1B2C3D4E5.com.example.old"]}, f)

            orig_cfg = kam_app.CONFIG_FILE
            try:
                kam_app.CONFIG_FILE = tmp_cfg
                client = kam_app.app.test_client()
                with client.session_transaction() as sess:
                    sess["logged_in"] = True
                    sess["user"] = "admin"
                    sess["csrf_token"] = "tok-apple"

                with patch.object(kam_app, "ADMIN_PASSWORD", "test-pass"):
                    resp_get = client.get("/settings")
                    self.assertEqual(resp_get.status_code, 200)
                    body = resp_get.get_data(as_text=True)
                    self.assertIn('value="A1B2C3D4E5"', body)
                    self.assertNotIn('id="apple_bundle_id_input"', body)

                    resp_home = client.get("/")
                    self.assertEqual(resp_home.status_code, 200)
                    home_body = resp_home.get_data(as_text=True)
                    self.assertIn('id="set_apple_team_id"', home_body)
                    self.assertIn('value="A1B2C3D4E5"', home_body)
                    self.assertIn('id="add_apple_bundle_id"', home_body)
                    self.assertIn('id="modalAppleBundleId"', home_body)

                # 2. 保存全局 Team ID（小写自动转大写），结合站点级 apple_bundle_id 自动拼接并同步 AASA
                site_data = {
                    "app1.example.com": {"apple_passkey": True, "apple_bundle_id": "com.example.app1"},
                    "app2.example.com": {"apple_passkey": True, "apple_bundle_id": "com.example.app2"},
                }
                with patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://sso.example.com")), \
                     patch.object(kam_app, "_get_effective_webauthn_rp_id", return_value="sso.example.com"), \
                     patch.object(kam_app, "get_proxy_conf_path", return_value=root_conf), \
                     patch.object(kam_app, "load_data", return_value=site_data), \
                     patch.object(kam_app, "load_oidc_clients", return_value={}):
                    kam_app._save_settings_from_dict({"apple_team_id": "ab12cd34ef"})
                    with open(tmp_cfg, "r", encoding="utf-8") as f:
                        saved = json.load(f)
                    self.assertEqual(saved["apple_team_id"], "AB12CD34EF")
                    self.assertTrue(os.path.exists(aasa_conf))
                    with open(aasa_conf, "r", encoding="utf-8") as af:
                        aasa_txt = af.read()
                    self.assertIn("alias ", aasa_txt)
                    self.assertNotIn("return 200 '{", aasa_txt)
                    lua_host_dir, _ = kam_app._get_site_lua_paths("sso.example.com", root_conf)
                    with open(os.path.join(lua_host_dir, "apple-app-site-association.json"), "r", encoding="utf-8") as jf:
                        aasa_json_txt = jf.read()
                    self.assertIn("AB12CD34EF.com.example.app1", aasa_json_txt)
                    self.assertIn("AB12CD34EF.com.example.app2", aasa_json_txt)

                    # 验证站点级解析：支持纯 Bundle ID 自动拼接，也兼容完整 TeamID.BundleID
                    b1, a1, e1 = kam_app._resolve_site_apple_app_id("com.example.app3")
                    self.assertIsNone(e1)
                    self.assertEqual((b1, a1), ("com.example.app3", "AB12CD34EF.com.example.app3"))
                    b2, a2, e2 = kam_app._resolve_site_apple_app_id("ZY98XW76VU.com.other.app")
                    self.assertIsNone(e2)
                    self.assertEqual((b2, a2), ("com.other.app", "ZY98XW76VU.com.other.app"))

                    # 3. 非法 Team ID 拦截
                    with self.assertRaises(ValueError):
                        kam_app._save_settings_from_dict({"apple_team_id": "SHORT"})
            finally:
                kam_app.CONFIG_FILE = orig_cfg

    def test_403_root_causes_prevention(self):
        """验证认证后 403 根因修复：admin角色放行、大小写不敏感、API失败不覆写配置、新建用户触发同步、api_list脱敏"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        users_sample = [
            {"username": "Alice", "enabled": True, "attributes": {"allowed_sites": ["App.Example.com"]}},
            {"username": "ops_admin", "enabled": True, "attributes": {"allowed_sites": ["other.com"]}},
            {"username": "Bob", "enabled": True, "attributes": {"allowed_sites": ["other.com"]}},
        ]

        def fake_kc(endpoint, method="GET", json_data=None, params=None):
            if endpoint == "users":
                return users_sample, 200, ""
            if endpoint == "roles/admin/users":
                return [{"username": "ops_admin"}], 200, ""
            return [], 200, ""

        with patch.object(kam_app, "call_keycloak_api", side_effect=fake_kc), \
             patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("SuperAdmin", "pw", "https://auth.example.com")):
            all_ok, allowed = kam_app.get_allowed_users_for_domain("app.example.com")
            self.assertFalse(all_ok)
            self.assertIn("alice", allowed)
            self.assertIn("ops_admin", allowed)
            self.assertIn("superadmin", allowed)
            self.assertNotIn("bob", allowed)

        # Keycloak 失败时 sync_all_sites_permissions 必须直接中止，不得调用 update_nginx_config
        with patch.object(kam_app, "load_data", return_value={"app.example.com": {"proxy_enabled": True}}), \
             patch.object(kam_app, "_fetch_all_keycloak_items", return_value=(None, 500, "down")), \
             patch.object(kam_app, "update_nginx_config") as mock_upd:
            self.assertFalse(kam_app.sync_all_sites_permissions())
            mock_upd.assert_not_called()

        # 验证 /api/list 剔除了旧密钥字段但保留 nginx_config
        sample_data = {"app.example.com": {"client_secret": "sec", "cookie_secret": "csec", "nginx_config": "cfg", "oauth_port": 4180}}
        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
             patch.object(kam_app, "load_data", return_value=sample_data):
            with client.session_transaction() as sess:
                sess["logged_in"] = True
                sess["user"] = kam_app.ADMIN_USERNAME
                sess["csrf_token"] = "tok"
            res = client.get("/api/list")
            self.assertEqual(res.status_code, 200)
            body = json.loads(res.get_data(as_text=True))
            site = body["app.example.com"]
            self.assertNotIn("client_secret", site)
            self.assertNotIn("cookie_secret", site)
            self.assertEqual(site.get("nginx_config"), "cfg")

        # 验证生成的 Nginx 配置包含 /oauth2/auth 大缓冲区、Lua string.lower 与 OIDC_EMAIL_CLAIM
        with tempfile.TemporaryDirectory() as tmpdir:
            conf_file = os.path.join(tmpdir, "root.conf")
            with patch.object(kam_app, "get_proxy_conf_path", return_value=conf_file), \
                 patch.object(kam_app, "load_data", return_value={"app.example.com": {}}), \
                 patch.object(kam_app, "get_allowed_users_for_domain", return_value=(False, ["alice"])), \
                 patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")), \
                 patch.object(kam_app, "reload_openresty", return_value=True):
                conf_txt = kam_app.update_nginx_config("app.example.com", 4180, "127.0.0.1", 8080, True, True)
                self.assertNotIn("_by_lua_block", conf_txt)
                self.assertNotIn('""', conf_txt)
                self.assertNotIn("clear_content_length.lua", conf_txt)
                self.assertIn("proxy_set_header Content-Length 0;", conf_txt)
                self.assertIn("set_by_lua_file $real_proto", conf_txt)
                self.assertIn("rewrite_by_lua_file", conf_txt)
                self.assertIn("access_by_lua_file", conf_txt)
                self.assertIn("location = /oauth2/auth", conf_txt)
                self.assertIn("proxy_buffer_size 128k;", conf_txt)
                self.assertIn("client_max_body_size 0;", conf_txt)
                with open(os.path.join(tmpdir, "lua", "access_control.lua"), "r", encoding="utf-8") as lf:
                    self.assertIn("string.lower", lf.read())
                with open(os.path.join(tmpdir, "lua", "clear_auth_headers.lua"), "r", encoding="utf-8") as lf:
                    clr_lua = lf.read()
                    self.assertIn('"X-Original-URL"', clr_lua)
                    self.assertIn('"X-Forwarded-Preferred-Username"', clr_lua)
                    self.assertIn("ngx.req.clear_header", clr_lua)

    def test_bypass_hardening_empty_sites_proxy_isolation_and_logout(self):
        """验证绕过防护：空 allowed_sites 拒绝访问、冲突 proxy/*.conf 隔离与回滚、停用/删号即时 logout"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        # 1. 显式设置 allowed_sites=[] 必须拒绝访问，不得反转成 *
        users_empty_sites = [
            {"username": "revoked_user", "enabled": True, "attributes": {"allowed_sites": []}},
            {"username": "normal_user", "enabled": True, "attributes": {}},
        ]

        def fake_kc(endpoint, method="GET", json_data=None, params=None):
            if endpoint == "users":
                return users_empty_sites, 200, ""
            if endpoint == "roles/admin/users":
                return [], 200, ""
            return [], 200, ""

        with patch.object(kam_app, "call_keycloak_api", side_effect=fake_kc), \
             patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")):
            all_ok, allowed = kam_app.get_allowed_users_for_domain("app.example.com")
            self.assertFalse(all_ok)
            self.assertNotIn("revoked_user", allowed)
            self.assertIn("normal_user", allowed)

        # 2. 同级冲突 proxy/*.conf 自动隔离，并在 update_nginx_config 失败时还原
        with tempfile.TemporaryDirectory() as tmpdir:
            root_conf = os.path.join(tmpdir, "root.conf")
            conflict_conf = os.path.join(tmpdir, "legacy-bypass.conf")
            with open(conflict_conf, "w", encoding="utf-8") as f:
                f.write("location / { proxy_pass http://127.0.0.1:9999; }")

            with patch.object(kam_app, "ONEPANEL_API_KEY", ""), \
                 patch.object(kam_app, "ensure_openresty_site_conf"), \
                 patch.object(kam_app, "get_proxy_conf_path", return_value=root_conf), \
                 patch.object(kam_app, "_audit_1panel_site_security"):
                with patch.object(kam_app, "update_nginx_config", return_value="ok_conf"):
                    res = kam_app.create_nginx_auth("app.example.com", 4180, "127.0.0.1", 8080)
                    self.assertEqual(res, "ok_conf")
                    self.assertFalse(os.path.exists(conflict_conf))
                    self.assertTrue(os.path.exists(conflict_conf + ".kam-disabled"))

                # 恢复冲突文件并测试失败回滚
                os.replace(conflict_conf + ".kam-disabled", conflict_conf)
                with patch.object(kam_app, "update_nginx_config", return_value=None):
                    res_fail = kam_app.create_nginx_auth("app.example.com", 4180, "127.0.0.1", 8080)
                    self.assertIsNone(res_fail)
                    self.assertTrue(os.path.exists(conflict_conf))

        # 3. 停用或删除用户时立即吊销 Keycloak 会话 (logout)
        kc_calls = []

        def fake_user_ops(endpoint, method="GET", json_data=None, params=None):
            kc_calls.append((endpoint, method))
            if endpoint == "users/u-123" and method == "GET":
                return {"id": "u-123", "username": "bob"}, 200, ""
            return {}, 204, ""

        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
             patch.object(kam_app, "call_keycloak_api", side_effect=fake_user_ops), \
             patch.object(kam_app, "sync_all_sites_permissions", return_value=True):
            with client.session_transaction() as sess:
                sess["logged_in"] = True
                sess["user"] = kam_app.ADMIN_USERNAME
                sess["csrf_token"] = "tok"

            res_dis = client.post("/api/users/u-123/toggle", data={"enabled": "false", "_csrf_token": "tok"})
            self.assertEqual(res_dis.status_code, 200)
            self.assertIn(("users/u-123/logout", "POST"), kc_calls)

            kc_calls.clear()
            res_del = client.post("/api/users/u-123/delete", data={"_csrf_token": "tok"})
            self.assertEqual(res_del.status_code, 200)
            self.assertIn(("users/u-123/logout", "POST"), kc_calls)
            self.assertLess(kc_calls.index(("users/u-123/logout", "POST")), kc_calls.index(("users/u-123", "DELETE")))

    def test_oidc_client_crud_standards_and_sorting(self):
        """验证 OIDC 应用 CRUD 符合标准：password_only支持、ROPC禁用、+与##注销白名单、大小写规范化与系统前置排序"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        endpoints = kam_app.get_standard_oidc_endpoints()
        for key in ("issuer", "discovery_url", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint"):
            self.assertIn(key, endpoints)

        # 1. 验证 URI 解析与注销白名单规则
        r_uris, origins, logout_attr, err = kam_app._parse_oidc_client_uris("https://blog.example.com/cb", "")
        self.assertIsNone(err)
        self.assertEqual(r_uris, ["https://blog.example.com/cb"])
        self.assertEqual(origins, ["https://blog.example.com"])
        self.assertEqual(logout_attr, "+")

        _, _, logout_plus, err_plus = kam_app._parse_oidc_client_uris("https://blog.example.com/cb", "+")
        self.assertIsNone(err_plus)
        self.assertEqual(logout_plus, "+")

        _, _, logout_multi, err_multi = kam_app._parse_oidc_client_uris(
            "https://blog.example.com/cb",
            "https://blog.example.com/logout1##https://blog.example.com/logout2"
        )
        self.assertIsNone(err_multi)
        self.assertEqual(logout_multi, "https://blog.example.com/logout1##https://blog.example.com/logout2")

        _, _, _, err_cross = kam_app._parse_oidc_client_uris("https://blog.example.com/cb", "https://evil.com/logout")
        self.assertIsNotNone(err_cross)

        # 2. 验证创建/更新/列表接口行为
        with tempfile.TemporaryDirectory() as tmpdir:
            meta_file = os.path.join(tmpdir, "oidc_clients.json")
            created_payloads = []
            updated_payloads = []
            flows = [
                {"id": "flow-hybrid", "alias": "global-sso-browser"},
                {"id": "flow-pk", "alias": "passkey-only-browser"},
                {"id": "flow-pw", "alias": "password-only-browser"},
            ]
            kc_clients = [
                {"id": "sys-1", "clientId": kam_app.GLOBAL_SSO_CLIENT_ID, "name": "Global SSO", "publicClient": False, "redirectUris": ["https://a.com/*"], "webOrigins": ["https://a.com"], "authenticationFlowBindingOverrides": {"browser": "flow-hybrid"}, "attributes": {}},
                {"id": "app-old", "clientId": "old_app", "name": "Old App", "publicClient": False, "redirectUris": ["https://old.com/cb"], "webOrigins": ["https://old.com"], "authenticationFlowBindingOverrides": {"browser": "flow-pw"}, "attributes": {"post.logout.redirect.uris": "+"}},
            ]

            def fake_fetch_all(endpoint, params=None):
                if endpoint == "clients":
                    return kc_clients, 200, ""
                return [], 200, ""

            def fake_call_kc(endpoint, method="GET", json_data=None, params=None):
                if endpoint == "authentication/flows" and method == "GET":
                    return flows, 200, ""
                if endpoint == "clients" and method == "GET":
                    cid = (params or {}).get("clientId")
                    return [c for c in kc_clients if c.get("clientId") == cid], 200, ""
                if endpoint == "clients" and method == "POST":
                    created_payloads.append(json_data)
                    new_obj = dict(json_data)
                    new_obj["id"] = f"id-{json_data['clientId']}"
                    kc_clients.append(new_obj)
                    return {"id": new_obj["id"]}, 201, ""
                if endpoint.startswith("clients/") and endpoint.endswith("/client-secret") and method == "GET":
                    return {"value": "mock-secret"}, 200, ""
                if endpoint.startswith("clients/") and method == "PUT":
                    updated_payloads.append(json_data)
                    return {}, 204, ""
                return {}, 200, ""

            client = kam_app.app.test_client()
            with patch.object(kam_app, "OIDC_CLIENTS_FILE", meta_file), \
                 patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
                 patch.object(kam_app, "_fetch_all_keycloak_items", side_effect=fake_fetch_all), \
                 patch.object(kam_app, "call_keycloak_api", side_effect=fake_call_kc):
                with client.session_transaction() as sess:
                    sess["logged_in"] = True
                    sess["user"] = kam_app.ADMIN_USERNAME
                    sess["csrf_token"] = "tok"

                # 创建含大写 client_id 且 auth_method=password_only、注销白名单=+
                res_create = client.post("/api/oidc/clients", data={
                    "_csrf_token": "tok",
                    "name": "Wiki App",
                    "client_id": "MyWiki",
                    "auth_method": "password_only",
                    "redirect_uris": "https://wiki.example.com/callback",
                    "post_logout_redirect_uris": "+",
                })
                self.assertEqual(res_create.status_code, 200)
                body_create = json.loads(res_create.get_data(as_text=True))
                self.assertTrue(body_create["success"])
                self.assertEqual(body_create["client_id"], "mywiki")
                self.assertEqual(len(created_payloads), 1)
                self.assertFalse(created_payloads[0]["directAccessGrantsEnabled"])
                self.assertEqual(created_payloads[0]["authenticationFlowBindingOverrides"]["browser"], "flow-pw")
                self.assertEqual(created_payloads[0]["attributes"]["post.logout.redirect.uris"], "+")

                # 更新应用，提交多条注销地址
                res_upd = client.put("/api/oidc/clients/MyWiki", data={
                    "_csrf_token": "tok",
                    "name": "Wiki App Updated",
                    "auth_method": "hybrid",
                    "redirect_uris": "https://wiki.example.com/callback",
                    "post_logout_redirect_uris": "https://wiki.example.com/out1\nhttps://wiki.example.com/out2",
                })
                self.assertEqual(res_upd.status_code, 200)
                self.assertFalse(updated_payloads[0]["directAccessGrantsEnabled"])
                self.assertEqual(updated_payloads[0]["authenticationFlowBindingOverrides"]["browser"], "flow-hybrid")
                self.assertEqual(updated_payloads[0]["attributes"]["post.logout.redirect.uris"], "https://wiki.example.com/out1##https://wiki.example.com/out2")

                # 验证列表排序（系统客户端在前）与 password_only 推断
                res_list = client.get("/api/oidc/clients")
                self.assertEqual(res_list.status_code, 200)
                clients_list = json.loads(res_list.get_data(as_text=True))["clients"]
                self.assertTrue(clients_list[0]["is_system"])
                old_item = next(c for c in clients_list if c["client_id"] == "old_app")
                self.assertEqual(old_item["auth_method"], "password_only")

    def test_audit_fixes_cookie_isolation_nginx_guard_and_sites_revoke(self):
        """验证全方位审计修复：4180/4181 Cookie隔离、Set-Cookie回传与$real_proto、Keycloak故障拒写空403、空站点撤销权限及反斜杠重定向防护"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch

        # 1. 验证反斜杠与双斜杠 Open Redirect 拦截 & 单标签域名拦截
        self.assertEqual(kam_app._safe_redirect_url("/\\evil.com"), "/")
        self.assertEqual(kam_app._safe_redirect_url("//evil.com"), "/")
        self.assertEqual(kam_app._safe_redirect_url("/#users"), "/#users")
        self.assertFalse(kam_app.is_valid_domain("intranet"))
        self.assertTrue(kam_app.is_valid_target_host("gitea-backend"))

        # 2. 验证 4180 / 4181 / 4182 三路容器使用独立 Cookie 名称且通过 --env-file 下发
        captured_envs = {}

        def fake_run_cmd(args, input_text=None):
            if len(args) >= 3 and args[0] == "docker" and args[1] == "run":
                ef_idx = args.index("--env-file") + 1
                with open(args[ef_idx], "r", encoding="utf-8") as ef:
                    captured_envs[args[args.index("--name") + 1]] = ef.read()
                return 0, "cid", ""
            return 1, "", ""

        with patch.object(kam_app, "run_cmd_args", side_effect=fake_run_cmd), \
             patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")), \
             patch("socket.create_connection"):
            ok4180, _ = kam_app._ensure_single_sso_container(
                kam_app.GLOBAL_SSO_CONTAINER, kam_app.GLOBAL_SSO_CLIENT_ID, "s1", 4180, "csec", ".example.com", "*.example.com", True
            )
            ok4181, _ = kam_app._ensure_single_sso_container(
                kam_app.GLOBAL_PASSKEY_SSO_CONTAINER, kam_app.GLOBAL_PASSKEY_SSO_CLIENT_ID, "s2", 4181, "csec", ".example.com", "*.example.com", True
            )
            ok4182, _ = kam_app._ensure_single_sso_container(
                kam_app.GLOBAL_PASSWORD_SSO_CONTAINER, kam_app.GLOBAL_PASSWORD_SSO_CLIENT_ID, "s3", 4182, "csec", ".example.com", "*.example.com", True
            )
            self.assertTrue(ok4180)
            self.assertTrue(ok4181)
            self.assertTrue(ok4182)
            self.assertIn("OAUTH2_PROXY_COOKIE_NAME=_auth_sso\n", captured_envs[kam_app.GLOBAL_SSO_CONTAINER])
            self.assertIn("OAUTH2_PROXY_COOKIE_NAME=_auth_sso_pk\n", captured_envs[kam_app.GLOBAL_PASSKEY_SSO_CONTAINER])
            self.assertIn("OAUTH2_PROXY_COOKIE_NAME=_auth_sso_pw\n", captured_envs[kam_app.GLOBAL_PASSWORD_SSO_CONTAINER])
            self.assertIn("OAUTH2_PROXY_COOKIE_CSRF_PER_REQUEST=false", captured_envs[kam_app.GLOBAL_SSO_CONTAINER])
            self.assertIn("OAUTH2_PROXY_PASS_ACCESS_TOKEN=false", captured_envs[kam_app.GLOBAL_SSO_CONTAINER])

        # 3. 验证 Keycloak API 故障时 update_nginx_config 绝不把空 allowed={} 写入 root.conf
        with tempfile.TemporaryDirectory() as tmpdir:
            conf_file = os.path.join(tmpdir, "root.conf")
            with open(conf_file, "w", encoding="utf-8") as f:
                f.write("# existing working config")
            with patch.object(kam_app, "get_proxy_conf_path", return_value=conf_file), \
                 patch.object(kam_app, "load_data", return_value={"app.example.com": {}}), \
                 patch.object(kam_app, "_fetch_all_keycloak_items", return_value=(None, 500, "timeout")):
                res_conf = kam_app.update_nginx_config("app.example.com", 4180, "127.0.0.1", 8080, True, True)
                self.assertIsNone(res_conf)
                with open(conf_file, "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), "# existing working config")

            # 正常返回含 + 号用户名时，无损写入 Lua 且包含多片 Set-Cookie 回传、子资源拦截与 email 兜底
            with patch.object(kam_app, "get_proxy_conf_path", return_value=conf_file), \
                 patch.object(kam_app, "load_data", return_value={"app.example.com": {}}), \
                 patch.object(kam_app, "get_allowed_users_for_domain", return_value=(False, ["alice+ops@example.com"])), \
                 patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")), \
                 patch.object(kam_app, "reload_openresty", return_value=True):
                good_conf = kam_app.update_nginx_config("app.example.com", 4180, "127.0.0.1", 8080, True, True)
                self.assertNotIn("_by_lua_block", good_conf)
                self.assertIn("auth_request_set $auth_cookie $upstream_http_set_cookie;", good_conf)
                self.assertIn("auth_request_set $auth_cookies_b64 $upstream_http_x_auth_set_cookies;", good_conf)
                self.assertIn("header_filter_by_lua_file", good_conf)
                self.assertIn("set_by_lua_file $real_proto", good_conf)
                self.assertIn("$real_proto", good_conf)
                lua_dir = os.path.join(tmpdir, "lua")
                with open(os.path.join(lua_dir, "access_control.lua"), "r", encoding="utf-8") as lf:
                    acl_lua = lf.read()
                    self.assertIn('["alice+ops@example.com"] = true', acl_lua)
                    self.assertIn("ngx.var.email", acl_lua)
                with open(os.path.join(lua_dir, "oauth2_auth_cookie_encode.lua"), "r", encoding="utf-8") as lf:
                    self.assertIn("X-Auth-Set-Cookies", lf.read())
                with open(os.path.join(lua_dir, "login_redirect.lua"), "r", encoding="utf-8") as lf:
                    self.assertIn("is_subresource", lf.read())

        # 4. 验证 api_users_update_sites 传空或 __none__ 时撤销全部站点权限，且响应头为 application/json
        saved_user_payloads = []

        def fake_sites_kc(endpoint, method="GET", json_data=None, params=None):
            if endpoint == "users/u-1" and method == "GET":
                return {"id": "u-1", "username": "guest", "attributes": {"allowed_sites": ["*"]}}, 200, ""
            if endpoint == "users/u-1" and method == "PUT":
                saved_user_payloads.append(json_data)
                return {}, 204, ""
            return {}, 200, ""

        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
             patch.object(kam_app, "call_keycloak_api", side_effect=fake_sites_kc), \
             patch.object(kam_app, "ensure_keycloak_user_profile_allowed_sites"), \
             patch.object(kam_app, "sync_all_sites_permissions", return_value=True):
            with client.session_transaction() as sess:
                sess["logged_in"] = True
                sess["user"] = kam_app.ADMIN_USERNAME
                sess["csrf_token"] = "tok"
            res_revoke = client.post("/api/users/u-1/sites", data={"sites": "", "_csrf_token": "tok"})
            self.assertEqual(res_revoke.status_code, 200)
            self.assertIn("application/json", res_revoke.content_type)
            body_rev = json.loads(res_revoke.get_data(as_text=True))
            self.assertTrue(body_rev["success"])
            self.assertEqual(body_rev["allowed_sites"], [])
            self.assertEqual(saved_user_payloads[-1]["attributes"]["allowed_sites"], ["__none__"])

            # 验证 __none__ 在 get_allowed_users_for_domain 中严格拒绝访问
            all_ok, allowed_u = kam_app.get_allowed_users_for_domain(
                "app.example.com",
                users_data=[{"username": "guest", "enabled": True, "attributes": {"allowed_sites": ["__none__"]}}],
                admin_role_users=set()
            )
            self.assertFalse(all_ok)
            self.assertNotIn("guest", allowed_u)

        # 5. 验证损坏的 data.json 不会被 save_data({}) 覆盖抹空
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            tf.write("{corrupted_json_content")
            bad_data_path = tf.name
        orig_data_file = kam_app.DATA_FILE
        try:
            kam_app.DATA_FILE = bad_data_path
            with self.assertRaises(RuntimeError):
                kam_app.save_data({})
        finally:
            kam_app.DATA_FILE = orig_data_file
            for p in (bad_data_path,):
                if os.path.exists(p):
                    os.remove(p)
            import glob as _glob
            for bp in _glob.glob(bad_data_path + ".corrupt.*.bak"):
                os.remove(bp)

    def test_audit_gap_closures_pw_pool_ssl_sync_kcadm_singleflight_and_oidc_atomic(self):
        """验证剩余 9 项缺口全闭环：纯密码 4182 后端流隔离、SSL 导入落盘重载、kcadm stdin 传密、用户批量角色反查、OIDC 原子并发写"""
        import tempfile
        import threading
        import app as kam_app
        from unittest.mock import patch

        # 1. #07 验证存在纯密码站点时，ensure_global_sso_container 同步 global-sso-password(password_only流) 并启动 4182
        client_calls = []
        container_calls = []

        def fake_ensure_client(client_id, flow_id, secret_cfg_key, target_domains, extra_domain=None, extra_ssl_enabled=None):
            client_calls.append((client_id, flow_id, list(target_domains), extra_domain))
            return True, "", f"sec-{client_id}"

        def fake_ensure_container(container_name, client_id, client_secret, port, *args, **kwargs):
            container_calls.append((container_name, client_id, port))
            return True, ""

        with tempfile.TemporaryDirectory() as tmpdir_cfg:
            tmp_cfg = os.path.join(tmpdir_cfg, "config.json")
            with patch.object(kam_app, "CONFIG_FILE", tmp_cfg), \
                 patch.object(kam_app, "setup_keycloak_adaptive_sso_flow", return_value={"hybrid": "fh", "passkey_only": "fpk", "password_only": "fpw"}), \
                 patch.object(kam_app, "load_data", return_value={"pw.example.com": {"allow_passkey": False, "allow_password": True, "ssl_enabled": True}}), \
                 patch.object(kam_app, "_ensure_specific_sso_client", side_effect=fake_ensure_client), \
                 patch.object(kam_app, "_ensure_single_sso_container", side_effect=fake_ensure_container), \
                 patch.object(kam_app, "get_all_cookie_and_whitelist_domains", return_value=(".example.com", "*.example.com")):
                ok, err = kam_app.ensure_global_sso_container()
                self.assertTrue(ok, err)
                pw_client_call = next(c for c in client_calls if c[0] == kam_app.GLOBAL_PASSWORD_SSO_CLIENT_ID)
                self.assertEqual(pw_client_call[1], "fpw")
                self.assertIn("pw.example.com", pw_client_call[2])
                self.assertIn((kam_app.GLOBAL_PASSWORD_SSO_CONTAINER, kam_app.GLOBAL_PASSWORD_SSO_CLIENT_ID, 4182), container_calls)

        # 2. #14 验证 _sync_imported_certs_to_openresty 通配符匹配写入 fullchain.pem/privkey.pem 并触发 reload_openresty
        with tempfile.TemporaryDirectory() as tmpdir:
            proxy_dir = os.path.join(tmpdir, "app.example.com", "proxy")
            os.makedirs(proxy_dir, exist_ok=True)
            proxy_conf = os.path.join(proxy_dir, "root.conf")
            with patch.object(kam_app, "load_data", return_value={"app.example.com": {"ssl_enabled": True, "ssl_id": 9}}), \
                 patch.object(kam_app, "get_proxy_conf_path", return_value=proxy_conf), \
                 patch.object(kam_app, "reload_openresty", return_value=True) as mock_reload:
                updated = kam_app._sync_imported_certs_to_openresty([{
                    "ssl_id": 99,
                    "patterns": ["*.example.com"],
                    "pem": "CERT_PEM_DATA",
                    "private_key": "PRIV_KEY_DATA"
                }])
                self.assertEqual(updated, ["app.example.com"])
                mock_reload.assert_called_once()
                ssl_dir = os.path.join(tmpdir, "app.example.com", "ssl")
                with open(os.path.join(ssl_dir, "fullchain.pem"), "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), "CERT_PEM_DATA")
                with open(os.path.join(ssl_dir, "privkey.pem"), "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), "PRIV_KEY_DATA")

        # 3. #19 验证 _kcadm_login 不在命令行参数中暴露 --password 或明文密码，改由 stdin 传递
        recorded_cmd = {}
        def fake_kcadm_run(args, input_text=None):
            recorded_cmd["args"] = list(args)
            recorded_cmd["input_text"] = input_text
            return 0, "", ""

        with patch.object(kam_app, "run_cmd_args", side_effect=fake_kcadm_run):
            kam_app._kcadm_login("kcadmin", "TopSecret#99")
            self.assertNotIn("--password", recorded_cmd["args"])
            self.assertNotIn("TopSecret#99", " ".join(recorded_cmd["args"]))
            self.assertEqual(recorded_cmd["input_text"], "TopSecret#99\n")

        # 4. #18 验证 /api/users 在 >5 用户时使用批量角色反查消除 N+1 单用户 role-mappings 请求
        sample_users = [{"id": f"u{i}", "username": f"user{i}", "email": f"u{i}@a.com", "enabled": True, "attributes": {}} for i in range(8)]
        role_mapping_calls = []

        def fake_kc_bulk(endpoint, method="GET", json_data=None, params=None):
            if endpoint == "users":
                return sample_users, 200, ""
            if endpoint == "roles":
                return [{"name": "admin"}, {"name": "viewer"}], 200, ""
            if endpoint == "roles/admin/users":
                return [{"id": "u0"}], 200, ""
            if endpoint == "roles/viewer/users":
                return [{"id": "u1"}], 200, ""
            if endpoint.endswith("/credentials"):
                return [{"type": "password"}], 200, ""
            if endpoint.endswith("/role-mappings/realm"):
                role_mapping_calls.append(endpoint)
                return [], 200, ""
            return [], 200, ""

        kam_app.invalidate_users_cache()
        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
             patch.object(kam_app, "call_keycloak_api", side_effect=fake_kc_bulk), \
             patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("super", "pw", "https://auth.example.com")):
            with client.session_transaction() as sess:
                sess["logged_in"] = True
                sess["user"] = kam_app.ADMIN_USERNAME
                sess["csrf_token"] = "tok"
            res_u = client.get("/api/users?force=true")
            self.assertEqual(res_u.status_code, 200)
            self.assertIn("application/json", res_u.content_type)
            u_body = json.loads(res_u.get_data(as_text=True))
            self.assertTrue(u_body["success"])
            self.assertEqual(len(role_mapping_calls), 0)
            u0 = next(x for x in u_body["users"] if x["id"] == "u0")
            self.assertTrue(u0["is_admin"])
            self.assertIn("admin", u0["roles"])

        # 5. #20 验证 _update_oidc_clients_atomic 多线程并发写入不丢更新
        with tempfile.TemporaryDirectory() as tmpdir:
            oidc_file = os.path.join(tmpdir, "oidc_clients.json")
            with patch.object(kam_app, "OIDC_CLIENTS_FILE", oidc_file):
                def _worker(idx):
                    kam_app._update_oidc_clients_atomic(lambda m: m.__setitem__(f"client_{idx}", {"name": f"App {idx}"}))
                threads = [threading.Thread(target=_worker, args=(i,)) for i in range(12)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                final_meta = kam_app.load_oidc_clients()
                self.assertEqual(len(final_meta), 12)

    def test_ssl_certificates_error_propagation_and_sse_headers(self):
        """验证 1Panel API 不可用时 /api/ssl/certificates 明确返回错误、v2 版本偏好缓存以及 /api/logs 无 hop-by-hop 头"""
        import app as kam_app
        from unittest.mock import patch, MagicMock

        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"):
            with client.session_transaction() as sess:
                sess["logged_in"] = True
                sess["user"] = kam_app.ADMIN_USERNAME
                sess["csrf_token"] = "tok"

            # 1. 模拟 1panel-agent 超时 (call_1panel_api 返回 None) -> 必须返回 success=False 而非静默空列表
            with patch.object(kam_app, "ONEPANEL_API_KEY", "dummy-key"), \
                 patch.object(kam_app, "call_1panel_api", return_value=None):
                res = client.get("/api/ssl/certificates")
                self.assertEqual(res.status_code, 200)
                body = json.loads(res.get_data(as_text=True))
                self.assertFalse(body["success"])
                self.assertIn("1panel-agent", body["error"])

            # 2. 模拟 1Panel 返回非 200 业务码 -> 返回明确错误
            with patch.object(kam_app, "ONEPANEL_API_KEY", "dummy-key"), \
                 patch.object(kam_app, "call_1panel_api", return_value={"code": 500, "message": "internal error"}):
                res = client.get("/api/ssl/certificates")
                body = json.loads(res.get_data(as_text=True))
                self.assertFalse(body["success"])
                self.assertIn("internal error", body["error"])

            # 3. 验证 call_1panel_api 降级至 /api/v2/ 后缓存版本偏好，第二次调用直接命中 /api/v2/
            requested_urls = []
            def fake_request(method, url, **kwargs):
                requested_urls.append(url)
                resp = MagicMock()
                if "/api/v1/" in url:
                    resp.status_code = 200
                    resp.text = "<!DOCTYPE html><html>Access Temporarily Unavailable</html>"
                else:
                    resp.status_code = 200
                    resp.text = '{"code":200,"data":{"items":[]}}'
                    resp.json.return_value = {"code": 200, "data": {"items": []}}
                return resp

            with patch.object(kam_app, "ONEPANEL_API_KEY", "dummy-key"), \
                 patch.object(kam_app, "ONEPANEL_PORT", 10232), \
                 patch.object(kam_app, "_ONEPANEL_API_VERSION_PREF", None), \
                 patch.object(kam_app._HTTP_SESSION, "request", side_effect=fake_request):
                r1 = kam_app.call_1panel_api("/api/v1/websites/ssl/search", "POST", {"page": 1, "pageSize": 10})
                r2 = kam_app.call_1panel_api("/api/v1/websites/ssl/search", "POST", {"page": 1, "pageSize": 10})
                self.assertEqual(r1["code"], 200)
                self.assertEqual(r2["code"], 200)
                self.assertEqual(len(requested_urls), 3)
                self.assertIn("/api/v1/", requested_urls[0])
                self.assertIn("/api/v2/", requested_urls[1])
                self.assertIn("/api/v2/", requested_urls[2])

            # 4. 验证 /api/logs 不包含 PEP 3333 禁用的 Connection 响应头
            res_logs = client.get("/api/logs", buffered=False)
            try:
                self.assertEqual(res_logs.status_code, 200)
                self.assertNotIn("Connection", res_logs.headers)
            finally:
                res_logs.close()

            # 5. 验证 toggle_nginx_ssl 遇到旧版 _by_lua_block 配置时自动迁移为 *_by_lua_file，避免 1Panel parser panic
            import tempfile
            with tempfile.TemporaryDirectory() as tmpdir:
                site_dir = os.path.join(tmpdir, "build.example.com")
                proxy_dir = os.path.join(site_dir, "proxy")
                os.makedirs(proxy_dir, exist_ok=True)
                legacy_conf = os.path.join(proxy_dir, "root.conf")
                with open(legacy_conf, "w", encoding="utf-8") as f:
                    f.write("location / {\n    set_by_lua_block $real_proto {\n        return 'https'\n    }\n}\n")

                def fake_1panel(ep, method="POST", payload=None):
                    if ep == "/api/v1/websites/search":
                        return {"code": 200, "data": {"items": [{"id": 19, "primaryDomain": "build.example.com"}]}}
                    if ep == "/api/v1/websites/19/https":
                        with open(legacy_conf, "r", encoding="utf-8") as rf:
                            self.assertNotIn("_by_lua_block", rf.read())
                        return {"code": 200, "data": {}}
                    return {"code": 200, "data": {"items": []}}

                with patch.object(kam_app, "get_proxy_conf_path", return_value=legacy_conf), \
                     patch.object(kam_app, "load_data", return_value={"build.example.com": {"oauth_port": 4181, "target_host": "127.0.0.1", "target_port": 8080, "auth_enabled": True, "proxy_enabled": True}}), \
                     patch.object(kam_app, "save_data"), \
                     patch.object(kam_app, "get_allowed_users_for_domain", return_value=(True, ["*"])), \
                     patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")), \
                     patch.object(kam_app, "reload_openresty", return_value=True), \
                     patch.object(kam_app, "call_1panel_api", side_effect=fake_1panel):
                    self.assertTrue(kam_app.toggle_nginx_ssl("build.example.com", True, ssl_id=21))
                    self.assertTrue(os.path.exists(os.path.join(site_dir, "lua", "real_proto.lua")))

            # 6. 验证 /api/domain/<domain>/target 正确持久化 target_host 和 target_port 到 data.json
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_data = os.path.join(tmpdir, "data.json")
                with open(tmp_data, "w", encoding="utf-8") as df:
                    json.dump({"build.example.com": {"target_host": "10.0.0.1", "target_port": 8080, "port": 8080, "oauth_port": 4181, "auth_enabled": True, "proxy_enabled": True}}, df)
                with patch.object(kam_app, "DATA_FILE", tmp_data), \
                     patch.object(kam_app, "update_nginx_config", return_value="location / { proxy_pass http://10.0.0.2:9090; }"), \
                     patch.object(kam_app, "_audit_1panel_site_security"):
                    res_t = client.post(
                        "/api/domain/build.example.com/target",
                        data={"target_host": "10.0.0.2", "target_port": "9090", "_csrf_token": "tok"}
                    )
                    self.assertEqual(res_t.status_code, 200)
                    body_t = json.loads(res_t.get_data(as_text=True))
                    self.assertTrue(body_t["success"])
                    saved_d = kam_app.load_data()
                    self.assertEqual(saved_d["build.example.com"]["target_host"], "10.0.0.2")
                    self.assertEqual(saved_d["build.example.com"]["target_port"], 9090)

            # 7. 验证站点 bypass_paths 免认证路径生成（如 /m/ 与 /ota-file/）且拒绝根路径/oauth2/注入字符
            with tempfile.TemporaryDirectory() as tmpdir:
                conf_file = os.path.join(tmpdir, "root.conf")
                site_cfg = {
                    "build.example.com": {
                        "allow_passkey": True,
                        "allow_password": False,
                        "bypass_paths": [
                            {"path": "/m/", "pass_request_body": False},
                            {"path": "/ota-file/", "buffering": False, "read_timeout": 600},
                            "/",
                            "/oauth2/evil",
                            "/bad;return 200;"
                        ]
                    }
                }
                with patch.object(kam_app, "get_proxy_conf_path", return_value=conf_file), \
                     patch.object(kam_app, "load_data", return_value=site_cfg), \
                     patch.object(kam_app, "get_allowed_users_for_domain", return_value=(True, ["*"])), \
                     patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")), \
                     patch.object(kam_app, "reload_openresty", return_value=True):
                    bp_conf = kam_app.update_nginx_config("build.example.com", 4181, "127.0.0.1", 25535, True, True)
                    self.assertIn("location ^~ /m/ {", bp_conf)
                    self.assertIn("location ^~ /ota-file/ {", bp_conf)
                    self.assertIn("auth_request off;", bp_conf)
                    self.assertIn("proxy_pass http://127.0.0.1:25535;", bp_conf)
                    self.assertIn("proxy_buffering off;", bp_conf)
                    self.assertIn("proxy_read_timeout 600s;", bp_conf)
                    self.assertNotIn("location ^~ /oauth2/evil", bp_conf)
                    self.assertNotIn("/bad;return 200;", bp_conf)
                    self.assertNotIn("_by_lua_block", bp_conf)
                    self.assertNotIn('""', bp_conf)

            # 8. 验证 /api/domain/<domain>/bypass_paths 通用免认证路径校验与持久化接口
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_data = os.path.join(tmpdir, "data.json")
                with open(tmp_data, "w", encoding="utf-8") as df:
                    json.dump({"app.example.com": {"target_host": "127.0.0.1", "target_port": 8080, "oauth_port": 4180, "auth_enabled": True, "proxy_enabled": True}}, df)
                with patch.object(kam_app, "DATA_FILE", tmp_data), \
                     patch.object(kam_app, "update_nginx_config", return_value="location ^~ /webhook/ { auth_request off; }") as mock_upd:
                    # 拒绝根路径 /
                    r_bad1 = client.post(
                        "/api/domain/app.example.com/bypass_paths",
                        data={"bypass_paths": json.dumps([{"path": "/"}]), "_csrf_token": "tok"}
                    )
                    self.assertEqual(r_bad1.status_code, 400)
                    # 拒绝 /oauth2 保留路径
                    r_bad2 = client.post(
                        "/api/domain/app.example.com/bypass_paths",
                        data={"bypass_paths": "/oauth2/sign_in", "_csrf_token": "tok"}
                    )
                    self.assertEqual(r_bad2.status_code, 400)
                    # 合法保存
                    valid_bp = [
                        {"path": "/webhook/", "pass_request_body": False},
                        {"path": "/public/", "buffering": False, "read_timeout": 300}
                    ]
                    r_ok = client.post(
                        "/api/domain/app.example.com/bypass_paths",
                        data={"bypass_paths": json.dumps(valid_bp), "_csrf_token": "tok"}
                    )
                    self.assertEqual(r_ok.status_code, 200)
                    body_ok = json.loads(r_ok.get_data(as_text=True))
                    self.assertTrue(body_ok["success"])
                    self.assertEqual(body_ok["bypass_paths"], valid_bp)
                    self.assertEqual(kam_app.load_data()["app.example.com"]["bypass_paths"], valid_bp)
                    mock_upd.assert_called_once()

    def test_persistent_session_custom_ttl_redis_store_and_idempotent_sso(self):
        """验证持久化 Flask 会话、自定义免登录天数 (1~365)、Redis Session Store 注入与配置未变跳过重建"""
        import tempfile
        import app as kam_app
        from unittest.mock import patch
        from datetime import timedelta

        client = kam_app.app.test_client()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = os.path.join(tmpdir, "config.json")
            with open(tmp_cfg, "w", encoding="utf-8") as cf:
                json.dump({"web_port": 8088, "session_ttl_days": 14, "console_username": "admin", "console_password": "StrongPass!23"}, cf)

            with patch.object(kam_app, "CONFIG_FILE", tmp_cfg):
                kam_app.load_config()
                self.assertEqual(kam_app.SESSION_TTL_DAYS, 14)
                self.assertEqual(kam_app.app.permanent_session_lifetime, timedelta(days=14))

                # 1. 登录响应下发的 session 与 csrf_token Cookie 均须具备持久过期属性 (Expires/Max-Age)
                res_login = client.post("/login", data={"username": "admin", "password": "StrongPass!23"})
                self.assertEqual(res_login.status_code, 302)
                set_cookies = res_login.headers.getlist("Set-Cookie")
                sess_ck = next((c for c in set_cookies if c.startswith("session=")), "")
                csrf_ck = next((c for c in set_cookies if c.startswith("csrf_token=")), "")
                self.assertTrue("Expires=" in sess_ck or "Max-Age=" in sess_ck, sess_ck)
                self.assertTrue("Max-Age=" in csrf_ck or "Expires=" in csrf_ck, csrf_ck)

                # 2. 通过 /api/settings 自定义修改免登录天数为 60 天，且拒绝越界值 0 / 500
                with client.session_transaction() as sess:
                    sess["logged_in"] = True
                    sess["user"] = "admin"
                    sess["csrf_token"] = "tok"

                r_bad = client.post("/api/settings", data={"session_ttl_days": "500", "_csrf_token": "tok"})
                self.assertEqual(r_bad.status_code, 400)

                r_ok = client.post("/api/settings", data={"session_ttl_days": "60", "_csrf_token": "tok"})
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(kam_app.SESSION_TTL_DAYS, 60)
                self.assertEqual(kam_app.app.permanent_session_lifetime, timedelta(days=60))

                # 3. 验证 _ensure_single_sso_container 正确写入 Redis Session Store + 自定义 COOKIE_EXPIRE，且配置无变化时跳过重建
                captured_envs = []
                captured_hash = []
                def fake_run(args, input_text=None):
                    if args[:3] == ["docker", "inspect", "--format"]:
                        if "{{.State.Running}}" in args[3]:
                            if captured_hash:
                                return 0, f"true|{captured_hash[0]}", ""
                            return 1, "", ""
                        return 1, "", ""
                    if args[:2] == ["docker", "run"]:
                        for i, a in enumerate(args):
                            if a == "--label" and args[i + 1].startswith("kam.config.hash="):
                                captured_hash.append(args[i + 1].split("=", 1)[1])
                            if a == "--env-file":
                                with open(args[i + 1], "r", encoding="utf-8") as ef:
                                    captured_envs.append(ef.read())
                        return 0, "cid", ""
                    return 0, "", ""

                import socket as _sock
                class _DummyConn:
                    def __enter__(self): return self
                    def __exit__(self, *a): pass

                with patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pw", "https://auth.example.com")), \
                     patch.object(kam_app, "run_cmd_args", side_effect=fake_run), \
                     patch.object(_sock, "create_connection", return_value=_DummyConn()):
                    ok1, err1 = kam_app._ensure_single_sso_container(
                        "oauth2-proxy-sso", "global-sso", "sec", 4180, "csec", ".example.com", "*.example.com",
                        cookie_secure=True, session_ttl_days=14,
                        redis_url="redis://127.0.0.1:6389", redis_password="rpwd"
                    )
                    self.assertTrue(ok1, err1)
                    self.assertEqual(len(captured_envs), 1)
                    self.assertIn("OAUTH2_PROXY_SESSION_STORE_TYPE=redis", captured_envs[0])
                    self.assertIn("OAUTH2_PROXY_REDIS_CONNECTION_URL=redis://127.0.0.1:6389", captured_envs[0])
                    self.assertIn("OAUTH2_PROXY_COOKIE_EXPIRE=336h", captured_envs[0])
                    self.assertIn("OAUTH2_PROXY_COOKIE_REFRESH=6h", captured_envs[0])

                    # 第二次相同配置调用 -> 哈希命中，跳过重建（captured_envs 仍为 1）
                    ok2, err2 = kam_app._ensure_single_sso_container(
                        "oauth2-proxy-sso", "global-sso", "sec", 4180, "csec", ".example.com", "*.example.com",
                        cookie_secure=True, session_ttl_days=14,
                        redis_url="redis://127.0.0.1:6389", redis_password="rpwd"
                    )
                    self.assertTrue(ok2, err2)
                    self.assertEqual(len(captured_envs), 1)

                # 4. 验证 /api/domain/<domain>/auth_methods 正常切换纯 Passkey / 混合认证且不触发 NameError
                tmp_data = os.path.join(tmpdir, "data.json")
                with open(tmp_data, "w", encoding="utf-8") as df:
                    json.dump({"ble.example.com": {"target_host": "127.0.0.1", "target_port": 8080, "oauth_port": 4180, "auth_enabled": True, "proxy_enabled": True, "allow_passkey": True, "allow_password": True}}, df)
                with patch.object(kam_app, "DATA_FILE", tmp_data), \
                     patch.object(kam_app, "sync_site_policy_to_keycloak_theme"), \
                     patch.object(kam_app, "ensure_global_sso_container", return_value=(True, "")), \
                     patch.object(kam_app, "update_nginx_config", return_value="location ^~ /oauth2/ { proxy_pass http://127.0.0.1:4181; }"):
                    r_am = client.post(
                        "/api/domain/ble.example.com/auth_methods",
                        data={"allow_passkey": "true", "allow_password": "false", "_csrf_token": "tok"}
                    )
                    self.assertEqual(r_am.status_code, 200)
                    am_body = json.loads(r_am.get_data(as_text=True))
                    self.assertTrue(am_body["success"])
                    self.assertEqual(am_body["oauth_port"], 4181)

    def test_five_audit_hardening_fixes(self):
        """验证 5 项全量审计隐患修复：SSL 后台绑定前兼容迁移、1Panel v2 审计路径、detail.html 免认证路径、全局安全 JSON 解析、无重复全局函数"""
        import inspect
        import re
        import app as kam_app

        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        # 1. #1 _ssl_background_worker 在调用 websites/{ws_id}/https 前必须调用 _ensure_1panel_parser_compatible_proxy_conf
        ssl_worker_src = inspect.getsource(kam_app._ssl_background_worker)
        self.assertIn("_ensure_1panel_parser_compatible_proxy_conf", ssl_worker_src)
        self.assertLess(
            ssl_worker_src.index("_ensure_1panel_parser_compatible_proxy_conf"),
            ssl_worker_src.index("/https")
        )

        # 2. #4 _audit_1panel_site_security 必须覆盖 1Panel v2 默认路径 /opt/1panel/www/conf.d
        audit_src = inspect.getsource(kam_app._audit_1panel_site_security)
        self.assertIn("/opt/1panel/www/conf.d", audit_src)

        # 3. #2 templates/detail.html 包含免认证路径编辑与保存逻辑且不包含私有业务硬编码
        with open(os.path.join(base_dir, "templates", "detail.html"), "r", encoding="utf-8") as f:
            detail_html = f.read()
        self.assertIn("pageBypassPathsList", detail_html)
        self.assertIn("savePageBypassPathsAjax", detail_html)
        self.assertNotIn("ota-file", detail_html)

        # 4. #3 前端 JS 与关键模板禁止残留裸 .json() 调用，统一通过 safeParseJsonResponse 解析
        for rel_path in (
            os.path.join("static", "js", "abit.js"),
            os.path.join("templates", "index.html"),
            os.path.join("templates", "detail.html"),
            os.path.join("templates", "add.html"),
        ):
            with open(os.path.join(base_dir, rel_path), "r", encoding="utf-8") as f:
                content = f.read()
            bare_json = re.findall(r"\b\w+\.json\(\)", content)
            self.assertEqual(bare_json, [], f"{rel_path} still has bare .json() calls: {bare_json}")

        # 5. #5 templates/index.html 不再与 abit.js 重复定义全局函数
        with open(os.path.join(base_dir, "templates", "index.html"), "r", encoding="utf-8") as f:
            index_html = f.read()
        for fn in ("getCsrfToken", "openAddDomainModal", "closeAddDomainModal"):
            self.assertIsNone(
                re.search(rf"\bfunction\s+{fn}\s*\(", index_html),
                f"index.html should not duplicate global function {fn}"
            )

    def test_native_public_oidc_and_discovery_support(self):
        """验证通用原生客户端能力: RFC 8252 自定义 Scheme、Public PKCE、JWT Bearer 参数与 .well-known 发现端点"""
        import tempfile
        from unittest.mock import patch
        import app as kam_app

        # 1. RFC 8252 自定义回调 Scheme 校验
        self.assertTrue(kam_app._is_safe_native_redirect_uri("keycloak-auth-native://auth/callback"))
        self.assertTrue(kam_app._is_safe_native_redirect_uri("com.example.app://oauth/cb"))
        self.assertFalse(kam_app._is_safe_native_redirect_uri("javascript://alert(1)"))
        self.assertFalse(kam_app._is_safe_native_redirect_uri("data://text/html,hi"))
        self.assertFalse(kam_app._is_safe_native_redirect_uri("file:///etc/passwd"))
        self.assertFalse(kam_app._is_safe_native_redirect_uri("myapp://cb/*"))
        self.assertFalse(kam_app._is_safe_native_redirect_uri("https://example.com/cb"))

        uris, origins, logout_attr, err = kam_app._parse_oidc_client_uris(
            "com.example.app://auth/callback", "+", allow_custom_schemes=True
        )
        self.assertIsNone(err)
        self.assertEqual(uris, ["com.example.app://auth/callback"])
        self.assertEqual(origins, [])
        self.assertEqual(logout_attr, "+")

        _, _, _, err_disallowed = kam_app._parse_oidc_client_uris(
            "com.example.app://auth/callback", "+", allow_custom_schemes=False
        )
        self.assertIsNotNone(err_disallowed)

        # 2. 验证 oauth2-proxy --env-file 携带 SKIP_JWT_BEARER_TOKENS 与 EXTRA_JWT_ISSUERS
        captured_env_text = []

        def fake_run_cmd(args):
            if args[:2] == ["docker", "inspect"]:
                return 1, "", "not found"
            if args[:2] == ["docker", "run"] and "--env-file" in args:
                ef = args[args.index("--env-file") + 1]
                with open(ef, "r", encoding="utf-8") as f:
                    captured_env_text.append(f.read())
            return 0, "cid", ""

        with patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pwd", "https://sso.example.com")), \
             patch.object(kam_app, "run_cmd_args", side_effect=fake_run_cmd), \
             patch("socket.create_connection"):
            ok, err_msg = kam_app._ensure_single_sso_container(
                container_name="oauth2-proxy-passkey-sso",
                client_id="global-sso-passkey",
                client_secret="sec",
                port=4181,
                cookie_secret="csec",
                cookie_domains_str=".example.com",
                safe_whitelist=".example.com",
                cookie_secure=True,
                extra_jwt_audiences=["global-native-passkey"],
            )
            self.assertTrue(ok, err_msg)
            self.assertTrue(captured_env_text)
            self.assertIn("OAUTH2_PROXY_SKIP_JWT_BEARER_TOKENS=true", captured_env_text[0])
            self.assertIn(
                "OAUTH2_PROXY_EXTRA_JWT_ISSUERS=https://sso.example.com/realms/master=global-native-passkey",
                captured_env_text[0],
            )

        # 3. 验证 OpenResty 配置生成公开的 /.well-known/auth-client.json（纯 Passkey 站点映射 global-native-passkey）
        with tempfile.TemporaryDirectory() as tmpdir:
            conf_path = os.path.join(tmpdir, "root.conf")
            fake_data = {
                "app.example.com": {
                    "allow_passkey": True,
                    "allow_password": False,
                    "auth_enabled": True,
                    "proxy_enabled": True,
                }
            }
            with patch.object(kam_app, "get_proxy_conf_path", return_value=conf_path), \
                 patch.object(kam_app, "load_data", return_value=fake_data), \
                 patch.object(kam_app, "get_allowed_users_for_domain", return_value=(True, [])), \
                 patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pwd", "https://sso.example.com")):
                written = kam_app.update_nginx_config(
                    domain="app.example.com",
                    oauth_port=4181,
                    target_host="127.0.0.1",
                    target_port=8080,
                    auth_enabled=True,
                    proxy_enabled=True,
                    reload_nginx=False,
                )
            self.assertIsNotNone(written)
            self.assertIn("location = /.well-known/auth-client.json", written)
            self.assertIn("alias ", written)
            self.assertNotIn("return 200 '{", written)
            lua_host_dir, _ = kam_app._get_site_lua_paths("app.example.com", conf_path)
            with open(os.path.join(lua_host_dir, "auth-client.json"), "r", encoding="utf-8") as jf:
                meta = json.load(jf)
            self.assertEqual(meta["issuer"], "https://sso.example.com/realms/master")
            self.assertEqual(meta["client_id"], "global-native-passkey")
            self.assertEqual(meta["auth_mode"], "passkey_only")
            self.assertEqual(meta["pkce"], "S256")
            self.assertEqual(meta["redirect_uri"], kam_app.DEFAULT_NATIVE_REDIRECT_URI)
            self.assertNotIn("secret", json.dumps(meta).lower())

        # 4. 验证创建 Public PKCE OIDC 客户端并自动挂载 audience mapper
        with tempfile.TemporaryDirectory() as tmpdir:
            meta_file = os.path.join(tmpdir, "oidc_clients.json")
            created_clients = []
            created_mappers = []
            flows = [{"id": "flow-pk", "alias": "passkey-only-browser"}]

            def fake_call_kc(endpoint, method="GET", json_data=None, params=None):
                if endpoint == "authentication/flows" and method == "GET":
                    return flows, 200, ""
                if endpoint == "clients" and method == "GET":
                    cid = (params or {}).get("clientId")
                    return [c for c in created_clients if c.get("clientId") == cid], 200, ""
                if endpoint == "clients" and method == "POST":
                    obj = dict(json_data)
                    obj["id"] = "uuid-native-1"
                    created_clients.append(obj)
                    return {"id": "uuid-native-1"}, 201, ""
                if endpoint.endswith("/protocol-mappers/models") and method == "GET":
                    return [], 200, ""
                if endpoint.endswith("/protocol-mappers/models") and method == "POST":
                    created_mappers.append(json_data)
                    return {}, 201, ""
                return {}, 200, ""

            client = kam_app.app.test_client()
            with patch.object(kam_app, "OIDC_CLIENTS_FILE", meta_file), \
                 patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
                 patch.object(kam_app, "call_keycloak_api", side_effect=fake_call_kc):
                with client.session_transaction() as sess:
                    sess["logged_in"] = True
                    sess["user"] = kam_app.ADMIN_USERNAME
                    sess["csrf_token"] = "tok"
                res = client.post("/api/oidc/clients", data={
                    "_csrf_token": "tok",
                    "name": "Mobile Native",
                    "client_id": "mobile-native",
                    "auth_method": "passkey_only",
                    "public_client": "true",
                    "redirect_uris": "com.example.mobile://auth/callback",
                    "post_logout_redirect_uris": "+",
                })
                self.assertEqual(res.status_code, 200)
                body = json.loads(res.get_data(as_text=True))
                self.assertTrue(body["success"])
                self.assertEqual(body["client_secret"], "")
                self.assertTrue(created_clients[0]["publicClient"])
                self.assertEqual(created_clients[0]["attributes"]["pkce.code.challenge.method"], "S256")
                self.assertEqual(len(created_mappers), 1)
                self.assertEqual(created_mappers[0]["protocolMapper"], "oidc-audience-mapper")
                self.assertEqual(created_mappers[0]["config"]["included.client.audience"], "mobile-native")

    def test_headless_native_passkey_webauthn_jwks_and_aasa(self):
        """验证纯原生 Passkey 端到端密码学链路：COSE ES256 验签、防重放、RS256 JWT + JWKS、Refresh 撤销与 Apple AASA"""
        import base64
        import hashlib
        import tempfile
        from unittest.mock import patch
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        import app as kam_app

        # 1. 生成真实 EC P-256 密钥对并编码为标准 WebAuthn COSE_Key CBOR
        priv_ec = ec.generate_private_key(ec.SECP256R1(), default_backend())
        nums = priv_ec.public_key().public_numbers()
        x_b = nums.x.to_bytes(32, "big")
        y_b = nums.y.to_bytes(32, "big")
        # CBOR Map(5): {1: 2, 3: -7, -1: 1, -2: x_b, -3: y_b}
        cose_cbor = (
            b"\xa5"
            b"\x01\x02"
            b"\x03\x26"
            b"\x20\x01"
            b"\x21\x58\x20" + x_b +
            b"\x22\x58\x20" + y_b
        )
        cose_b64 = base64.b64encode(cose_cbor).decode("ascii")
        cred_id_raw = b"test-apple-passkey-id-01"
        cred_id_b64url = kam_app._b64url_encode(cred_id_raw)
        rp_id = "sso.example.com"

        fake_user = {"id": "uid-pk-1", "username": "alice", "email": "alice@example.com", "enabled": True}
        fake_creds = [{
            "id": "cred-rec-1",
            "type": "webauthn-passwordless",
            "credentialData": json.dumps({
                "credentialId": base64.b64encode(cred_id_raw).decode("ascii"),
                "credentialPublicKey": cose_b64,
                "counter": 1,
            }),
        }]

        def fake_fetch_all(endpoint, params=None):
            if endpoint == "users":
                return [fake_user], 200, ""
            return [], 200, ""

        def fake_call_kc(endpoint, method="GET", json_data=None, params=None):
            if endpoint == "users/uid-pk-1/credentials":
                return fake_creds, 200, ""
            if endpoint == "users/uid-pk-1":
                return fake_user, 200, ""
            return {}, 200, ""

        client = kam_app.app.test_client()
        with patch.object(kam_app, "ADMIN_PASSWORD", "StrongPass!23"), \
             patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pwd", f"https://{rp_id}")), \
             patch.object(kam_app, "_fetch_all_keycloak_items", side_effect=fake_fetch_all), \
             patch.object(kam_app, "call_keycloak_api", side_effect=fake_call_kc):

            # A. 获取挑战
            opt_res = client.post("/native-auth/passkey/options", json={})
            self.assertEqual(opt_res.status_code, 200)
            opts = json.loads(opt_res.get_data(as_text=True))
            self.assertEqual(opts["rp_id"], rp_id)
            challenge = opts["challenge"]
            challenge_id = opts["challenge_id"]

            # B. 模拟 Apple ASAuthorizationPlatformPublicKeyCredentialAssertion 生成真实签名
            client_data = json.dumps({
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": f"https://{rp_id}",
            }).encode("utf-8")
            auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([0x05]) + (1).to_bytes(4, "big")
            sig = priv_ec.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))

            verify_payload = {
                "challenge_id": challenge_id,
                "credential_id": cred_id_b64url,
                "client_data_json": kam_app._b64url_encode(client_data),
                "authenticator_data": kam_app._b64url_encode(auth_data),
                "signature": kam_app._b64url_encode(sig),
            }
            v_res = client.post("/native-auth/passkey/verify", json=verify_payload)
            self.assertEqual(v_res.status_code, 200, v_res.get_data(as_text=True))
            v_body = json.loads(v_res.get_data(as_text=True))
            self.assertEqual(v_body["username"], "alice")
            jwt_tok = v_body["access_token"]
            rt_tok = v_body["refresh_token"]

            # C. 防重放：同一 challenge_id 第二次提交必须被拒 (401)
            replay_res = client.post("/native-auth/passkey/verify", json=verify_payload)
            self.assertEqual(replay_res.status_code, 401)

            # D. 使用 /native-auth/jwks.json 公钥验证签发的 RS256 JWT
            oid_res = client.get("/native-auth/.well-known/openid-configuration")
            self.assertEqual(oid_res.status_code, 200)
            jwks_res = client.get("/native-auth/jwks.json")
            self.assertEqual(jwks_res.status_code, 200)
            jwk = json.loads(jwks_res.get_data(as_text=True))["keys"][0]
            pub_rsa = rsa.RSAPublicNumbers(
                int.from_bytes(kam_app._b64_decode_any(jwk["e"]), "big"),
                int.from_bytes(kam_app._b64_decode_any(jwk["n"]), "big"),
            ).public_key(default_backend())
            h_part, p_part, s_part = jwt_tok.split(".")
            pub_rsa.verify(
                kam_app._b64_decode_any(s_part),
                f"{h_part}.{p_part}".encode("ascii"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            claims = json.loads(kam_app._b64_decode_any(p_part).decode("utf-8"))
            self.assertEqual(claims["preferred_username"], "alice")
            self.assertEqual(claims["aud"], kam_app.GLOBAL_NATIVE_PASSKEY_CLIENT_ID)

            # E. Refresh 正常换票 & 账号停用后即时失效
            rf_res = client.post("/native-auth/passkey/refresh", json={"refresh_token": rt_tok})
            self.assertEqual(rf_res.status_code, 200)
            fake_user["enabled"] = False
            rf_disabled = client.post("/native-auth/passkey/refresh", json={"refresh_token": rt_tok})
            self.assertEqual(rf_disabled.status_code, 401)

        # 2. 验证 Apple AASA 独立文件生成与非法 AppID 过滤（使用 alias 静态 JSON，不含内联花括号）
        with tempfile.TemporaryDirectory() as tmpdir:
            proxy_dir = os.path.join(tmpdir, "proxy")
            os.makedirs(proxy_dir, exist_ok=True)
            kc_root = os.path.join(proxy_dir, "root.conf")
            with patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pwd", f"https://{rp_id}")), \
                 patch.object(kam_app, "get_proxy_conf_path", return_value=kc_root):
                ok_aasa, aasa_path = kam_app.sync_apple_aasa_config(
                    apps=["ABCD123456.com.example.app", "bad-id;injection"],
                    reload_nginx=False,
                )
                self.assertTrue(ok_aasa)
                with open(aasa_path, "r", encoding="utf-8") as af:
                    aasa_conf = af.read()
                self.assertIn("location = /.well-known/apple-app-site-association", aasa_conf)
                self.assertIn("alias ", aasa_conf)
                self.assertNotIn("return 200 '{", aasa_conf)
                lua_host_dir, _ = kam_app._get_site_lua_paths(rp_id, kc_root)
                with open(os.path.join(lua_host_dir, "apple-app-site-association.json"), "r", encoding="utf-8") as jf:
                    aasa_json = jf.read()
                self.assertIn("ABCD123456.com.example.app", aasa_json)
                self.assertNotIn("bad-id", aasa_json)

        # 3. 验证「域名 -> 添加认证/详情弹窗」的 apple_passkey 勾选开关精准控制反代注入与真实 rpId 读取
        with tempfile.TemporaryDirectory() as tmpdir:
            proxy_dir = os.path.join(tmpdir, "proxy")
            os.makedirs(proxy_dir, exist_ok=True)
            conf_path = os.path.join(proxy_dir, "root.conf")
            with patch.object(kam_app, "call_keycloak_api", return_value=({"webAuthnPolicyPasswordlessRpId": "example.com"}, 200, "")):
                self.assertEqual(kam_app._get_effective_webauthn_rp_id(force_refresh=True), "example.com")
            for enabled_flag in (False, True):
                fake_sites = {
                    "ci.example.com": {
                        "allow_passkey": True,
                        "allow_password": False,
                        "apple_passkey": enabled_flag,
                        "auth_enabled": True,
                        "proxy_enabled": True,
                    }
                }
                with patch.object(kam_app, "get_proxy_conf_path", return_value=conf_path), \
                     patch.object(kam_app, "load_data", return_value=fake_sites), \
                     patch.object(kam_app, "get_allowed_users_for_domain", return_value=(True, [])), \
                     patch.object(kam_app, "get_keycloak_admin_credentials", return_value=("admin", "pwd", "https://sso.example.com")), \
                     patch.object(kam_app, "_get_effective_webauthn_rp_id", return_value="example.com"):
                    written = kam_app.update_nginx_config(
                        domain="ci.example.com",
                        oauth_port=4181,
                        target_host="127.0.0.1",
                        target_port=8080,
                        auth_enabled=True,
                        proxy_enabled=True,
                        reload_nginx=False,
                    )
                self.assertIn("alias ", written)
                self.assertNotIn("return 200 '{", written)
                lua_host_dir, _ = kam_app._get_site_lua_paths("ci.example.com", conf_path)
                with open(os.path.join(lua_host_dir, "auth-client.json"), "r", encoding="utf-8") as jf:
                    discovery_json = jf.read()
                if enabled_flag:
                    self.assertIn("location ^~ /native-auth/passkey/", written)
                    self.assertIn('"native_passkey"', discovery_json)
                else:
                    self.assertNotIn("location ^~ /native-auth/passkey/", written)
                    self.assertNotIn('"native_passkey"', discovery_json)

if __name__ == '__main__':
    unittest.main()
