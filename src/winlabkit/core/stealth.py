# winlabkit/core/stealth.py

"""Resolve zerofs.link download URLs through Cloudflare Turnstile.

Launches a real Chrome instance with a stealth extension (patches injected via
Manifest V3 content script in MAIN world, invisible to CDP detection), connects
Playwright for minimal interaction, and uses human-like mouse movement to pass
Turnstile's behavioral checks.

Requires the ``headless`` dependency group (``playwright``).
"""

from __future__ import annotations

# Built-in imports
import json
import os
import random
import re
import shutil
import socket
import subprocess
import tempfile
import time

# External library imports
from loguru import logger

_MANIFEST_JSON = json.dumps(
    {
        "manifest_version": 3,
        "name": "Stealth",
        "version": "1.0",
        "content_scripts": [
            {
                "matches": ["<all_urls>"],
                "js": ["stealth.js"],
                "run_at": "document_start",
                "all_frames": True,
                "world": "MAIN",
            }
        ],
    },
    indent=2,
)

_STEALTH_JS = r"""
(() => {
    Object.defineProperty(navigator, 'webdriver', {
        get: () => undefined,
        configurable: true,
    });
    try { delete Object.getPrototypeOf(navigator).webdriver; } catch {}

    if (!window.chrome) window.chrome = {};
    if (!window.chrome.app) {
        window.chrome.app = {
            isInstalled: false,
            InstallState:  {DISABLED:'disabled',INSTALLED:'installed',NOT_INSTALLED:'not_installed'},
            RunningState:  {CANNOT_RUN:'cannot_run',READY_TO_RUN:'ready_to_run',RUNNING:'running'},
            getDetails:    function(){ return null; },
            getIsInstalled:function(){ return false; },
            installState:  function(){ return 'not_installed'; },
        };
    }
    if (!window.chrome.csi) {
        window.chrome.csi = function(){
            return { onloadT:Date.now(), startE:Date.now(), pageT:performance.now(), tran:15 };
        };
    }
    if (!window.chrome.loadTimes) {
        window.chrome.loadTimes = function(){
            const t = Date.now()/1000;
            return {
                commitLoadTime:t, connectionInfo:'h2', finishDocumentLoadTime:t+0.1,
                finishLoadTime:t+0.2, firstPaintAfterLoadTime:0, firstPaintTime:t+0.05,
                navigationType:'Other', npnNegotiatedProtocol:'h2', requestTime:t-0.5,
                startLoadTime:t-0.5, wasAlternateProtocolAvailable:false,
                wasFetchedViaSpdy:true, wasNpnNegotiated:true,
            };
        };
    }

    const origQuery = navigator.permissions.query.bind(navigator.permissions);
    navigator.permissions.query = function(params){
        if(params.name === 'notifications')
            return Promise.resolve({state: Notification.permission});
        return origQuery(params);
    };

    const purgePatterns = [
        /^cdc_/,  /^__cdc_/,  /^__playwright/,  /^__pw_/,
        /^_playwrightRecorder/,
    ];
    for (const prop of Object.getOwnPropertyNames(window)) {
        if (purgePatterns.some(r => r.test(prop))) {
            try { delete window[prop]; } catch {}
        }
    }
    for (const prop of Object.getOwnPropertyNames(document)) {
        if (/^cdc_|^\$cdc_/.test(prop)) {
            try { delete document[prop]; } catch {}
        }
    }

    const nativeToString = Function.prototype.toString;
    const maskedFns = new WeakMap();
    function mask(fn, name) {
        maskedFns.set(fn, `function ${name || ''}() { [native code] }`);
    }
    mask(navigator.permissions.query, 'query');
    Function.prototype.toString = function() {
        if (maskedFns.has(this)) return maskedFns.get(this);
        return nativeToString.call(this);
    };
    mask(Function.prototype.toString, 'toString');

    if (navigator.hardwareConcurrency < 2)
        Object.defineProperty(navigator,'hardwareConcurrency',{get:()=>8});
    if (!navigator.deviceMemory || navigator.deviceMemory < 2)
        Object.defineProperty(navigator,'deviceMemory',{get:()=>8});
    Object.defineProperty(navigator,'languages',{get:()=>['en-US','en'],configurable:true});
    if (!navigator.connection) {
        Object.defineProperty(navigator,'connection',{
            get:()=>({downlink:10,effectiveType:'4g',rtt:50,saveData:false,onchange:null}),
            configurable:true,
        });
    }
})();
"""

_BLOCKED_DOMAINS = [
    "255md.com",
    "al5sm.com",
    "doubleclick.net",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "analytics.google.com",
    "region1.analytics.google.com",
    "handsomeone.site",
    "nodecalvio.xyz",
    "ad.doubleclick.net",
    "stats.g.doubleclick.net",
    "www.googletagmanager.com",
]

_CHROME_PATHS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]


def _find_chrome() -> str:
    """Locate the Chrome executable."""
    for path in _CHROME_PATHS:
        if os.path.isfile(path):
            return path
    raise FileNotFoundError("Google Chrome Not Found; Install It Or Use --iso With A Local File")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _build_extension(base_dir: str) -> str:
    ext_dir = os.path.join(base_dir, "stealth_ext")
    os.makedirs(ext_dir, exist_ok=True)
    with open(os.path.join(ext_dir, "manifest.json"), "w") as fh:
        fh.write(_MANIFEST_JSON)
    with open(os.path.join(ext_dir, "stealth.js"), "w") as fh:
        fh.write(_STEALTH_JS)
    return ext_dir


def _launch_chrome(chrome_path: str, port: int, user_data_dir: str, ext_dir: str) -> subprocess.Popen[bytes]:
    args = [
        chrome_path,
        f"--remote-debugging-port={port}",
        f"--user-data-dir={user_data_dir}",
        f"--load-extension={ext_dir}",
        "--disable-blink-features=AutomationControlled",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-popup-blocking",
        "--disable-background-networking",
        "--disable-client-side-phishing-detection",
        "--disable-sync",
        "--disable-default-apps",
        "--mute-audio",
        "--disable-hang-monitor",
        "--disable-domain-reliability",
        "--disable-component-update",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--disable-ipc-flooding-protection",
        "--password-store=basic",
        "--force-color-profile=srgb",
        "--window-size=1920,1080",
        "--window-position=-32000,-32000",
        "about:blank",
    ]
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = 6  # SW_MINIMIZE
    return subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        startupinfo=startupinfo,
    )


def _wait_for_debugger(port: int, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.3)
    raise TimeoutError(f"Chrome Debugger Did Not Start On Port {port} Within {timeout}s")


def _bezier_curve(
    start: tuple[float, float],
    end: tuple[float, float],
    steps: int = 25,
) -> list[tuple[float, float]]:
    dx = end[0] - start[0]
    dy = end[1] - start[1]
    cp1 = (
        start[0] + dx * random.uniform(0.2, 0.4) + random.uniform(-40, 40),
        start[1] + dy * random.uniform(0.0, 0.3) + random.uniform(-30, 30),
    )
    cp2 = (
        start[0] + dx * random.uniform(0.6, 0.8) + random.uniform(-40, 40),
        start[1] + dy * random.uniform(0.7, 1.0) + random.uniform(-30, 30),
    )
    points = []
    for i in range(steps + 1):
        t = i / steps
        u = 1 - t
        x = u**3 * start[0] + 3 * u**2 * t * cp1[0] + 3 * u * t**2 * cp2[0] + t**3 * end[0]
        y = u**3 * start[1] + 3 * u**2 * t * cp1[1] + 3 * u * t**2 * cp2[1] + t**3 * end[1]
        points.append((x, y))
    return points


def _human_click(page: object, x: float, y: float) -> None:
    """Move the mouse along a Bezier curve then click."""
    start_x = random.uniform(200, 800)
    start_y = random.uniform(200, 600)
    page.mouse.move(start_x, start_y)  # type: ignore[union-attr]
    time.sleep(random.uniform(0.1, 0.3))
    points = _bezier_curve((start_x, start_y), (x, y), steps=random.randint(20, 35))
    for px, py in points:
        page.mouse.move(px, py)  # type: ignore[union-attr]
        time.sleep(random.uniform(0.005, 0.02))
    time.sleep(random.uniform(0.05, 0.2))
    page.mouse.click(x, y)  # type: ignore[union-attr]


def _click_turnstile(page: object) -> bool:
    """Locate and click the Turnstile checkbox. Returns True on success."""
    for attempt in range(4):
        iframe_el = page.query_selector("iframe[src*='challenges.cloudflare.com']")  # type: ignore[union-attr]
        if iframe_el:
            box = iframe_el.bounding_box()
            if box:
                _human_click(page, box["x"] + 28, box["y"] + box["height"] / 2)
                logger.debug("Clicked Turnstile Checkbox (Attempt {})", attempt + 1)
                return True
        container = page.query_selector(".cf-turnstile")  # type: ignore[union-attr]
        if container:
            box = container.bounding_box()
            if box:
                _human_click(page, box["x"] + 28, box["y"] + box["height"] / 2)
                logger.debug("Clicked Turnstile Container (Attempt {})", attempt + 1)
                return True
        time.sleep(random.uniform(2.0, 4.0))
    return False


def _wait_turnstile_solved(page: object, timeout: float = 90.0) -> bool:
    """Wait for the Turnstile token or enabled download button."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        token = page.evaluate(  # type: ignore[union-attr]
            """(() => {
                const el = document.querySelector('#turnstile-token')
                        || document.querySelector('[name="cf-turnstile-response"]');
                return el ? el.value : '';
            })()"""
        )
        if token:
            logger.debug("Turnstile Solved (Token Length: {})", len(token))
            return True
        btn_enabled = page.evaluate(  # type: ignore[union-attr]
            """(() => {
                const btn = document.querySelector('#download-btn');
                return btn && !btn.disabled;
            })()"""
        )
        if btn_enabled:
            logger.debug("Download Button Enabled")
            return True
        time.sleep(1.5)
    return False


def _click_download(page: object, captured: list[dict]) -> None:
    """Click the download button, retrying up to 3 times."""
    for click_attempt in range(3):
        download_btn = page.query_selector("#download-btn")  # type: ignore[union-attr]
        if download_btn:
            box = download_btn.bounding_box()
            if box:
                _human_click(page, box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
            else:
                download_btn.click()
        else:
            page.click("button:has-text('Download')")  # type: ignore[union-attr]
        resp_deadline = time.monotonic() + 10
        while time.monotonic() < resp_deadline:
            if captured:
                return
            time.sleep(0.5)
        logger.debug("Download Click Retry {}/3", click_attempt + 2)
        time.sleep(random.uniform(1.0, 2.0))


def resolve_zerofs_url(zerofs_url: str, *, timeout: float = 120.0) -> str:
    """Resolve a zerofs.link page to its direct download URL.

    Requires Google Chrome installed locally and ``playwright`` in the
    environment (the ``headless`` dependency group).

    Args:
        zerofs_url: A ``https://zerofs.link/f/...`` page URL.
        timeout: Maximum seconds for the entire resolution attempt.

    Returns:
        Direct HTTPS download URL (typically Cloudflare R2 storage).

    Raises:
        ImportError: Playwright is not installed.
        FileNotFoundError: Google Chrome is not installed.
        TimeoutError: Turnstile did not solve within *timeout*.
        RuntimeError: Could not capture the download URL.
    """
    from playwright.sync_api import sync_playwright

    chrome_path = _find_chrome()
    debug_port = _find_free_port()
    base_dir = tempfile.mkdtemp(prefix="winlabkit-stealth-")
    ext_dir = _build_extension(base_dir)
    user_data_dir = os.path.join(base_dir, "profile")
    os.makedirs(user_data_dir, exist_ok=True)
    chrome_proc: subprocess.Popen[bytes] | None = None
    download_url: str | None = None

    try:
        logger.info("Resolving Zerofs URL Via Stealth Browser")
        chrome_proc = _launch_chrome(chrome_path, debug_port, user_data_dir, ext_dir)
        _wait_for_debugger(debug_port)

        with sync_playwright() as pw:
            browser = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{debug_port}")
            context = browser.contexts[0]
            page = context.pages[0] if context.pages else context.new_page()

            def block_ads(route: object) -> None:
                route.abort()  # type: ignore[union-attr]

            for domain in _BLOCKED_DOMAINS:
                page.route(f"**://{domain}/**", block_ads)  # type: ignore[arg-type]
                page.route(f"**://*.{domain}/**", block_ads)  # type: ignore[arg-type]

            captured_responses: list[dict[str, str]] = []

            def handle_response(response: object) -> None:
                url = response.url  # type: ignore[union-attr]
                method = response.request.method  # type: ignore[union-attr]
                if method == "POST" and "zerofs.link" in url:
                    try:
                        text = response.text()  # type: ignore[union-attr]
                        if text:
                            try:
                                body = json.loads(text)
                                if isinstance(body, dict) and "url" in body:
                                    captured_responses.append(body)
                            except json.JSONDecodeError:
                                if "http" in text:
                                    captured_responses.append({"raw": text})
                    except Exception:
                        pass

            page.on("response", handle_response)  # type: ignore[arg-type]

            logger.debug("Navigating To {}", zerofs_url)
            page.goto(zerofs_url, wait_until="domcontentloaded", timeout=30_000)  # type: ignore[union-attr]
            time.sleep(random.uniform(2.5, 4.0))

            try:
                page.wait_for_selector(  # type: ignore[union-attr]
                    "iframe[src*='challenges.cloudflare.com']", timeout=15_000
                )
            except Exception:
                logger.debug("Turnstile Iframe Not Found, Proceeding Anyway")

            time.sleep(random.uniform(1.0, 2.0))
            _click_turnstile(page)

            if not _wait_turnstile_solved(page, timeout=min(timeout, 90.0)):
                raise TimeoutError("Turnstile Did Not Solve Within The Timeout")

            time.sleep(random.uniform(1.0, 2.0))
            _click_download(page, captured_responses)

            for resp in captured_responses:
                url_val = resp.get("url")
                if url_val:
                    download_url = url_val
                    break
                raw = resp.get("raw")
                if raw:
                    match = re.search(r"https?://[^\s\"'<>]+", raw)
                    if match:
                        download_url = match.group(0)
                        break

            if not download_url:
                download_url = page.evaluate(  # type: ignore[union-attr]
                    r"""(() => {
                        for (const a of document.querySelectorAll('a[href]')) {
                            const h = a.href;
                            if (h && (h.includes('r2.cloudflarestorage.com')
                                      || h.includes('blob.core.windows.net')
                                      || h.includes('.iso')))
                                return h;
                        }
                        return null;
                    })()"""
                )

            browser.close()

    finally:
        if chrome_proc:
            try:
                chrome_proc.terminate()
                chrome_proc.wait(timeout=5)
            except Exception:
                import contextlib

                with contextlib.suppress(Exception):
                    chrome_proc.kill()
        shutil.rmtree(base_dir, ignore_errors=True)

    if not download_url:
        raise RuntimeError("Could Not Capture The Download URL From Zerofs")
    logger.info("Resolved Download URL: {}...{}", download_url[:60], download_url[-20:])
    return download_url
