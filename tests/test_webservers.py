import pytest

from vetgate.languages.config.webservers import analyze, looks_like_webserver


def rules(text: str, name: str = "site.conf") -> list[str]:
    return [f["rule"] for f in analyze(name, text)]


@pytest.mark.parametrize("text,rule", [
    ("<Directory /var/www>\n  Options Indexes FollowSymLinks\n</Directory>\n", "WEBSERVER_DIR_LISTING"),
    ("TraceEnable On\n", "WEBSERVER_TRACE_ENABLED"),
    ("ServerTokens Full\n", "WEBSERVER_VERSION_DISCLOSURE"),
    ("ServerSignature On\n", "WEBSERVER_VERSION_DISCLOSURE"),
    ("<Directory />\n  Require all granted\n</Directory>\n", "WEBSERVER_ROOT_OPEN"),
    ("<Location /server-status>\n  SetHandler server-status\n</Location>\n", "WEBSERVER_STATUS_EXPOSED"),
    ("ProxyRequests On\n", "WEBSERVER_OPEN_PROXY"),
    ("SSLProtocol all -SSLv2\n", "WEBSERVER_WEAK_TLS"),
    ("SSLProtocol +TLSv1 +TLSv1.2\n", "WEBSERVER_WEAK_TLS"),
    ("SSLCipherSuite HIGH:RC4:!aNULL\n", "WEBSERVER_WEAK_TLS"),
    ("Header set Access-Control-Allow-Origin \"*\"\n", "WEBSERVER_CORS_WILDCARD"),
    ("php_flag display_errors on\n", "WEBSERVER_DEBUG_ERRORS"),
    ("server {\n  location / {\n    autoindex on;\n  }\n}\n", "WEBSERVER_DIR_LISTING"),
    ("server {\n  server_tokens on;\n}\n", "WEBSERVER_VERSION_DISCLOSURE"),
    ("server {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n", "WEBSERVER_WEAK_TLS"),
    ("server {\n  ssl_ciphers HIGH:RC4;\n}\n", "WEBSERVER_WEAK_TLS"),
    ("server {\n  location /files {\n    alias /srv/files/;\n  }\n}\n", "WEBSERVER_PATH_TRAVERSAL"),
    ("server {\n  location /p {\n    proxy_pass http://$arg_host;\n  }\n}\n", "WEBSERVER_OPEN_PROXY"),
    ("server {\n  location /s {\n    stub_status;\n  }\n}\n", "WEBSERVER_STATUS_EXPOSED"),
    ("server {\n  add_header Access-Control-Allow-Origin $http_origin;\n}\n", "WEBSERVER_CORS_WILDCARD"),
])
def test_rule_fires(text, rule):
    assert rule in rules(text)


@pytest.mark.parametrize("text", [
    "<Directory /var/www>\n  Options -Indexes +FollowSymLinks\n</Directory>\n",
    "TraceEnable Off\nServerTokens Prod\nServerSignature Off\n",
    "<Directory />\n  Require all denied\n</Directory>\n",
    "<Location /server-status>\n  SetHandler server-status\n  Require ip 127.0.0.1\n</Location>\n",
    "ProxyRequests Off\nSSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n",
    "SSLCipherSuite HIGH:!aNULL:!MD5:!RC4\n",
    "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  server_tokens off;\n  autoindex off;\n}\n",
    "server {\n  location /files/ {\n    alias /srv/files/;\n  }\n}\n",
    "server {\n  location /p {\n    proxy_pass http://backend;\n  }\n}\n",
    "server {\n  location /s {\n    stub_status;\n    allow 127.0.0.1;\n    deny all;\n  }\n}\n",
])
def test_safe_config_is_quiet(text):
    assert rules(text) == []


def test_unrelated_conf_is_not_a_webserver_file():
    assert not looks_like_webserver("sysctl.conf", "net.ipv4.ip_forward = 1\nvm.swappiness = 10\n")
    assert looks_like_webserver(".htaccess", "")


def _iis(text: str, name: str = "web.config") -> list[str]:
    from vetgate.languages.config import webconfig
    return [f["rule"] for f in webconfig.analyze(name, text)]


def test_iis_rules_fire():
    assert "WEBSERVER_DEBUG_ERRORS" in _iis('<system.web><customErrors mode="Off" /></system.web>')
    assert "WEBSERVER_DIR_LISTING" in _iis('<directoryBrowse enabled="true" />')
    assert "WEBSERVER_VALIDATION_DISABLED" in _iis('<pages enableViewStateMac="false" />')
    assert "WEBSERVER_HARDCODED_KEY" in _iis('<machineKey validationKey="AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12" decryption="AES" />')
    assert "WEBSERVER_SESSION_IN_URL" in _iis('<sessionState cookieless="UseUri" />')


def test_iis_safe_values_are_quiet():
    assert not _iis('<customErrors mode="RemoteOnly" /><directoryBrowse enabled="false" />'
                    '<machineKey validationKey="AutoGenerate,IsolateApps" /><sessionState cookieless="UseCookies" />')
    assert not _iis('<compilation debug="true" />', "web.Debug.config")
