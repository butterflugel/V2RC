import base64
import html
import ipaddress
import json
import os
import random
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
from bs4 import BeautifulSoup

CONFIG_REGEX = re.compile(
    r"(?<![A-Za-z0-9])(?:vmess|vless|trojan|ss|hysteria2|hy2|hysteria|socks)://[^\s<>\"'`]+"
)
DATA_DIR = Path("data")
CHANNELS_FILE = Path("channels.json")
MIHOMO_BIN = os.environ.get("MIHOMO_BIN", "mihomo")
MAX_CONFIGS_PER_SOURCE = 300
MAX_PAGES_PER_CHANNEL = 15
REQUEST_TIMEOUT = 30
TEST_URL = "https://www.gstatic.com/generate_204"
TEST_TIMEOUT_MS = 6000
TEST_WORKERS = 64
BATCH_SIZE = 500
TRAILING_CHARS = ".,);'\"}>"
TELEGRAM_HOSTS = {"t.me", "telegram.me"}
HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Accept-Language": "en-US,en;q=0.5",
}


def decode_b64(value: str) -> str:
    value = "".join(value.split()).replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")


def clean_link(link: str) -> str:
    return html.unescape(link.strip()).rstrip(TRAILING_CHARS)


def extract_links(text: str) -> list[str]:
    return [clean_link(item) for item in CONFIG_REGEX.findall(text)]


def is_true(value) -> bool:
    return str(value).lower() in {"1", "true"}


def add_transport(proxy: dict, network: str, header: str, host: str, path: str, service: str, mode: str) -> None:
    network = (network or "tcp").lower()
    if network in {"tcp", "raw", "none"}:
        if header == "http":
            proxy["network"] = "http"
            proxy["http-opts"] = {"path": [path or "/"]}
            if host:
                proxy["http-opts"]["headers"] = {"Host": host.split(",")}
    elif network in {"ws", "httpupgrade"}:
        options = {"path": path or "/"}
        if host:
            options["headers"] = {"Host": host}
        early = re.search(r"[?&]ed=(\d+)", options["path"])
        if early:
            options["path"] = re.sub(r"[?&]ed=\d+", "", options["path"]) or "/"
            if network == "ws":
                options["max-early-data"] = int(early.group(1))
                options["early-data-header-name"] = "Sec-WebSocket-Protocol"
        if network == "httpupgrade":
            options["v2ray-http-upgrade"] = True
        proxy["network"] = "ws"
        proxy["ws-opts"] = options
    elif network == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": service or path}
    elif network in {"h2", "http"}:
        proxy["network"] = "h2"
        proxy["h2-opts"] = {"path": path or "/"}
        if host:
            proxy["h2-opts"]["host"] = host.split(",")
    elif network == "xhttp" and proxy["type"] == "vless":
        proxy["network"] = "xhttp"
        proxy["xhttp-opts"] = {"path": path or "/", "mode": mode or "auto"}
        if host:
            proxy["xhttp-opts"]["host"] = host
    else:
        raise ValueError("unsupported transport")


def parse_vmess(link: str) -> dict:
    data = json.loads(decode_b64(link.split("://", 1)[1].split("#", 1)[0]))
    proxy = {
        "type": "vmess",
        "server": data["add"],
        "port": int(data["port"]),
        "uuid": data["id"],
        "alterId": int(data.get("aid") or 0),
        "cipher": data.get("scy") or "auto",
        "udp": True,
    }
    host = data.get("host") or ""
    if data.get("tls") in {"tls", True}:
        proxy["tls"] = True
        proxy["servername"] = data.get("sni") or host or data["add"]
        proxy["skip-cert-verify"] = is_true(data.get("insecure")) or is_true(data.get("allowInsecure"))
        if data.get("alpn"):
            proxy["alpn"] = data["alpn"].split(",")
        if data.get("fp"):
            proxy["client-fingerprint"] = data["fp"]
    path = data.get("path") or ""
    add_transport(proxy, data.get("net"), data.get("type"), host, path, path, "")
    return proxy


def parse_ss(link: str) -> dict:
    body = link.split("://", 1)[1].split("#", 1)[0]
    if "@" not in body:
        encoded, _, query = body.partition("?")
        body = decode_b64(urllib.parse.unquote(encoded.rstrip("/")))
        userinfo, address = body.rsplit("@", 1)
        parsed = urllib.parse.urlsplit(f"ss://x@{address}?{query}")
    else:
        parsed = urllib.parse.urlsplit("ss://" + body)
        userinfo = parsed.netloc.rsplit("@", 1)[0]
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            userinfo = decode_b64(userinfo)
    method, password = userinfo.split(":", 1)
    method = method.lower()
    proxy = {
        "type": "ss",
        "server": parsed.hostname,
        "port": parsed.port,
        "cipher": {"chacha20-poly1305": "chacha20-ietf-poly1305"}.get(method, method),
        "password": password,
        "udp": True,
    }
    plugin = dict(urllib.parse.parse_qsl(parsed.query)).get("plugin")
    if plugin:
        name, *items = plugin.split(";")
        options = dict(item.partition("=")[::2] for item in items)
        if name in {"obfs-local", "simple-obfs"}:
            proxy["plugin"] = "obfs"
            proxy["plugin-opts"] = {"mode": options.get("obfs", "http"), "host": options.get("obfs-host", "")}
        elif name == "v2ray-plugin":
            proxy["plugin"] = "v2ray-plugin"
            proxy["plugin-opts"] = {
                "mode": "websocket",
                "tls": "tls" in options,
                "host": options.get("host", ""),
                "path": options.get("path", "/"),
            }
        else:
            raise ValueError("unsupported plugin")
    return proxy


def parse_url(link: str) -> dict:
    parsed = urllib.parse.urlsplit(link)
    scheme = parsed.scheme.lower()
    query = dict(urllib.parse.parse_qsl(parsed.query))
    userinfo = urllib.parse.unquote(parsed.netloc.rsplit("@", 1)[0]) if "@" in parsed.netloc else ""
    proxy = {"type": scheme, "server": parsed.hostname, "port": parsed.port, "udp": True}
    insecure = is_true(query.get("allowInsecure")) or is_true(query.get("insecure"))
    sni = query.get("sni") or query.get("peer") or ""
    if scheme == "socks":
        proxy["type"] = "socks5"
        if userinfo:
            if ":" not in userinfo:
                userinfo = decode_b64(userinfo)
            proxy["username"], proxy["password"] = userinfo.split(":", 1)
        return proxy
    if not userinfo:
        if scheme != "hysteria":
            raise ValueError("missing credentials")
    if scheme in {"hysteria2", "hy2"}:
        proxy.update({"type": "hysteria2", "password": userinfo, "skip-cert-verify": insecure})
        if sni:
            proxy["sni"] = sni
        if query.get("obfs") not in {None, "", "none"}:
            proxy["obfs"] = query["obfs"]
            proxy["obfs-password"] = query.get("obfs-password", "")
        if query.get("mport"):
            proxy["ports"] = query["mport"]
        return proxy
    if scheme == "hysteria":
        proxy.update({
            "auth-str": query.get("auth", userinfo),
            "up": query.get("upmbps", "10"),
            "down": query.get("downmbps", "50"),
            "protocol": query.get("protocol", "udp"),
            "skip-cert-verify": insecure,
        })
        if sni:
            proxy["sni"] = sni
        if query.get("alpn"):
            proxy["alpn"] = query["alpn"].split(",")
        if query.get("obfsParam"):
            proxy["obfs"] = query["obfsParam"]
        return proxy
    security = query.get("security", "tls" if scheme == "trojan" else "none").lower()
    if security not in {"tls", "reality", "none", ""}:
        raise ValueError("unsupported security")
    host = query.get("host", "")
    if scheme == "vless":
        proxy["uuid"] = userinfo
        if query.get("flow"):
            proxy["flow"] = query["flow"]
        if query.get("encryption") not in {None, "", "none"}:
            proxy["encryption"] = query["encryption"]
        if security in {"tls", "reality"}:
            proxy["tls"] = True
            proxy["servername"] = sni or host or parsed.hostname
    elif scheme == "trojan":
        if security == "none":
            raise ValueError("trojan requires tls")
        proxy["password"] = userinfo
        proxy["sni"] = sni or host or parsed.hostname
    else:
        raise ValueError("unsupported scheme")
    if security in {"tls", "reality"}:
        proxy["skip-cert-verify"] = insecure
        if query.get("alpn"):
            proxy["alpn"] = query["alpn"].split(",")
        if query.get("fp") or security == "reality":
            proxy["client-fingerprint"] = query.get("fp") or "chrome"
    if security == "reality":
        proxy["reality-opts"] = {"public-key": query["pbk"], "short-id": query.get("sid", "")}
    add_transport(
        proxy,
        query.get("type"),
        query.get("headerType"),
        host,
        query.get("path", ""),
        query.get("serviceName", ""),
        query.get("mode", ""),
    )
    return proxy


def parse_config(link: str) -> dict | None:
    try:
        scheme = link.split("://", 1)[0].lower()
        parser = {"vmess": parse_vmess, "ss": parse_ss}.get(scheme, parse_url)
        proxy = parser(link)
        server = str(proxy["server"] or "").strip("[]")
        if not server or server.lower() == "localhost" or not 0 < proxy["port"] < 65536:
            return None
        try:
            if not ipaddress.ip_address(server).is_global:
                return None
        except ValueError:
            pass
        proxy["server"] = server
        return proxy
    except Exception:
        return None


def rename_config(link: str, name: str) -> str:
    scheme, body = link.split("://", 1)
    if scheme.lower() == "vmess":
        data = json.loads(decode_b64(body.split("#", 1)[0]))
        data["ps"] = name
        encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return "vmess://" + base64.b64encode(encoded).decode("ascii")
    return link.split("#", 1)[0] + "#" + urllib.parse.quote(name)


def unique_configs(links: list[str]) -> dict[str, tuple[str, dict]]:
    configs = {}
    for link in links:
        proxy = parse_config(link)
        if proxy is None:
            continue
        key = json.dumps(proxy, sort_keys=True, default=str)
        configs.setdefault(key, (link, proxy))
        if len(configs) >= MAX_CONFIGS_PER_SOURCE:
            break
    return configs


def fetch(url: str) -> str | None:
    for _ in range(3):
        try:
            response = requests.get(url, headers=HEADERS, timeout=REQUEST_TIMEOUT)
        except requests.RequestException:
            continue
        if response.status_code == 200:
            return response.content.decode("utf-8", errors="replace")
        if response.status_code != 429:
            return None
        time.sleep(30)
    return None


def scrape_channel(username: str) -> list[str] | None:
    base_url = f"https://telegram.me/s/{username}"
    next_url = base_url
    previous_oldest = None
    links = []
    for page in range(MAX_PAGES_PER_CHANNEL):
        time.sleep(random.uniform(1.5, 3.0))
        content = fetch(next_url)
        if not content or "tgme_widget_message" not in content:
            return links if page else None
        soup = BeautifulSoup(content, "lxml")
        for line_break in soup.find_all("br"):
            line_break.replace_with("\n")
        for node in reversed(soup.select(".tgme_widget_message_text")):
            links.extend(extract_links(node.get_text()))
        if len(unique_configs(links)) >= MAX_CONFIGS_PER_SOURCE:
            break
        ids = []
        for message in soup.select("[data-post]"):
            suffix = message["data-post"].rsplit("/", 1)[-1]
            if suffix.isdigit():
                ids.append(int(suffix))
        if not ids or (previous_oldest is not None and min(ids) >= previous_oldest):
            break
        previous_oldest = min(ids)
        next_url = f"{base_url}?before={previous_oldest}"
    return links


def scrape_raw(url: str) -> list[str] | None:
    content = fetch(url)
    if content is None:
        return None
    if "://" not in content:
        try:
            content = decode_b64(content)
        except ValueError:
            return None
    return extract_links(content)


def scrape_source(url: str) -> list[str] | None:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.hostname in TELEGRAM_HOSTS:
        username = parsed.path.strip("/").removeprefix("s/")
        return scrape_channel(username) if username else None
    return scrape_raw(url.strip())


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_config(path: Path, items: list[tuple[str, dict]], port: int) -> None:
    config = {
        "external-controller": f"127.0.0.1:{port}",
        "log-level": "silent",
        "ipv6": True,
        "proxies": [{**proxy, "name": f"p{index}"} for index, (_, proxy) in enumerate(items)],
        "rules": ["MATCH,DIRECT"],
    }
    path.write_text(json.dumps(config), encoding="utf-8")


def loadable(items: list[tuple[str, dict]], workdir: Path) -> list[tuple[str, dict]]:
    if not items:
        return []
    path = workdir / "check.yaml"
    write_config(path, items, free_port())
    result = subprocess.run(
        [MIHOMO_BIN, "-t", "-d", str(workdir), "-f", str(path)],
        capture_output=True,
        timeout=60,
    )
    if result.returncode == 0:
        return items
    if len(items) == 1:
        return []
    middle = len(items) // 2
    return loadable(items[:middle], workdir) + loadable(items[middle:], workdir)


def wait_for_controller(process: subprocess.Popen, base_url: str, session: requests.Session) -> None:
    for _ in range(100):
        if process.poll() is not None:
            break
        try:
            if session.get(f"{base_url}/version", timeout=1).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(0.2)
    raise RuntimeError("mihomo did not start")


def test_batch(items: list[tuple[str, dict]], workdir: Path) -> set[str]:
    items = loadable(items, workdir)
    if not items:
        return set()
    port = free_port()
    path = workdir / "run.yaml"
    write_config(path, items, port)
    base_url = f"http://127.0.0.1:{port}"
    session = requests.Session()
    session.trust_env = False
    process = subprocess.Popen(
        [MIHOMO_BIN, "-d", str(workdir), "-f", str(path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def check(index: int) -> str | None:
        try:
            response = requests.get(
                f"{base_url}/proxies/p{index}/delay",
                params={"url": TEST_URL, "timeout": TEST_TIMEOUT_MS, "expected": 204},
                timeout=TEST_TIMEOUT_MS / 1000 + 5,
            )
            if response.ok and response.json().get("delay", 0) > 0:
                return items[index][0]
        except (requests.RequestException, ValueError):
            pass
        return None

    try:
        wait_for_controller(process, base_url, session)
        with ThreadPoolExecutor(TEST_WORKERS) as pool:
            healthy = {key for key in pool.map(check, range(len(items))) if key}
        if process.poll() is not None:
            raise RuntimeError("mihomo stopped during testing")
        return healthy
    finally:
        process.kill()
        process.wait()


def test_configs(configs: dict[str, dict]) -> set[str]:
    items = list(configs.items())
    healthy = set()
    with tempfile.TemporaryDirectory() as directory:
        for start in range(0, len(items), BATCH_SIZE):
            healthy |= test_batch(items[start:start + BATCH_SIZE], Path(directory))
    return healthy


def atomic_write(path: Path, content: str) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def load_sources() -> dict[str, str]:
    sources = json.loads(CHANNELS_FILE.read_text(encoding="utf-8"))
    if not isinstance(sources, dict) or not sources:
        raise SystemExit("channels.json must contain a non-empty object")
    for name, url in sources.items():
        if not re.fullmatch(r"[\w.-]+", name) or not isinstance(url, str):
            raise SystemExit(f"Invalid source: {name}")
    return sources


def main() -> None:
    sources = load_sources()
    DATA_DIR.mkdir(exist_ok=True)
    collected = {}
    for name, url in sources.items():
        print(f"Collecting {name}")
        links = scrape_source(url)
        if links is None:
            previous = DATA_DIR / f"{name}.txt"
            links = extract_links(previous.read_text(encoding="utf-8")) if previous.exists() else []
            print(f"  Fetch failed, rechecking {len(links)} saved configs")
        collected[name] = unique_configs(links)
        print(f"  {len(collected[name])} unique configs")

    candidates = {key: proxy for configs in collected.values() for key, (_, proxy) in configs.items()}
    print(f"Testing {len(candidates)} configs")
    healthy = test_configs(candidates)
    if not healthy:
        raise SystemExit("No healthy configs found, data left unchanged")

    for name, configs in collected.items():
        outfile = DATA_DIR / f"{name}.txt"
        lines = [rename_config(link, name) for key, (link, _) in configs.items() if key in healthy]
        if lines:
            atomic_write(outfile, "\n".join(lines) + "\n")
        else:
            outfile.unlink(missing_ok=True)
        print(f"{name}: {len(lines)} healthy")

    for outfile in DATA_DIR.glob("*.txt"):
        if outfile.stem not in sources:
            outfile.unlink()


if __name__ == "__main__":
    main()
