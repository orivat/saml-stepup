import os, time, hmac, hashlib, base64, struct
from playwright.sync_api import sync_playwright

# Base32 secret of alice's OTP credential — provide it via the environment:
#   OTP_SECRET=<base32 secret> python3 e2e-test.py
SECRET = os.environ["OTP_SECRET"]
def totp():
    key = base64.b32decode(SECRET)
    d = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    off = d[-1] & 0x0F
    return str((struct.unpack(">I", d[off:off+4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)
def window(): return int(time.time()) // 30
last_used = [None]

def kc(page):
    for _ in range(15):
        page.wait_for_load_state(); page.wait_for_timeout(800)
        if "localhost:8181" in page.url and "saml2" not in page.url:
            return page.content()
        if page.locator("#password").count():
            if page.locator("#username").count(): page.fill("#username", "alice")
            page.fill("#password", "alice123"); page.click("#kc-login"); continue
        if page.locator("#otp").count():
            # never reuse a time window's code (KC 26 code-reuse prevention)
            w = window()
            if last_used[0] == w:
                page.wait_for_timeout((30 - int(time.time()) % 30) * 1000 + 500)
            last_used[0] = window()
            page.fill("#otp", totp()); page.click("#kc-login"); continue
    return page.content()

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_context().new_page()
    page.goto("http://localhost:8181/")
    b = kc(page)
    print("PHASE 1 (login):", "Hello" in b)
    page.goto("http://localhost:8181/sensitive/transfer")
    b = kc(page)
    print("PHASE 2 (step-up): transfer form =", "Transfer funds" in b, "| MFA msg =", "verified MFA" in b)
    print("  final url:", page.url)
    page.screenshot(path="/tmp/phase2.png")
    if page.locator("button[type=submit]").count():
        page.click("button[type=submit]")
        page.wait_for_timeout(2000)
        b = page.content()
        print("PHASE 3 (transfer):", "Money transferred" in b)
        page.screenshot(path="/tmp/phase3.png")
    browser.close()
