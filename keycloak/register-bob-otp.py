#!/usr/bin/env python3
"""
Register an OTP credential for `bob` (requiredActions includes CONFIGURE_TOTP)
by driving a clean headless Chrome through the Keycloak account console, then
run the SAML step-up flow end-to-end against the Spring Boot app.

Note: Keycloak generates a NEW OTP secret on every setup-page load, so the QR
code on the page must be decoded in the same browser session.

Usage:  python3 register-bob-otp.py
Requires: playwright, opencv-python-headless (for QR decoding)
"""
import os, time, re, base64, hmac, hashlib, struct, sys
from playwright.sync_api import sync_playwright
import cv2
import numpy as np

USERNAME, PASSWORD = "bob", "bob123"

def totp(secret):
    """secret: base32 string (as in the otpauth:// QR URL)"""
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    d = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    off = d[-1] & 0x0F
    return str((struct.unpack(">I", d[off:off + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)

def qr_secret(page):
    """Decode the QR code on the Keycloak OTP setup page -> base32 secret."""
    src = page.get_attribute("#kc-totp-secret-qr-code", "src")
    png = base64.b64decode(src.split(",", 1)[1])
    img = cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_COLOR)
    data, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
    m = re.search(r"[?&]secret=([A-Z2-7]+)", data)
    if not m:
        raise RuntimeError(f"could not extract secret from QR: {data!r}")
    return m.group(1)

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_context().new_page()
    page.goto("http://localhost:8080/realms/stepup/account")

    # 1. login form
    page.wait_for_selector("#username", timeout=15000)
    page.fill("#username", USERNAME)
    page.fill("#password", PASSWORD)
    page.click("#kc-login")
    page.wait_for_load_state()
    time.sleep(1.5)

    # 2. OTP setup page? (only if bob has no OTP credential / CONFIGURE_TOTP pending)
    if page.locator("#kc-totp-secret-qr-code").count():
        # decode the QR of THIS page, compute the code, submit
        secret = qr_secret(page)
        print("OTP secret (base32, from QR):", secret)
        page.wait_for_selector("#totp", timeout=10000)
        page.fill("#totp", totp(secret))
        page.click("#saveTOTPBtn")
        page.wait_for_load_state()
        time.sleep(1.5)
        ok = "required-action" not in page.url and "totp" not in page.url.lower()
        print("PHASE 0 (OTP registration):", "OK" if ok else "FAILED", "-", page.url[:80])
        if not ok:
            page.screenshot(path="/tmp/bob-otp-failed.png")
            sys.exit(1)
    else:
        # OTP already registered: we need the existing secret to generate codes.
        # It must be provided via OTP_SECRET (base32, as printed by a previous run
        # or as shown in the authenticator app).
        secret = os.environ.get("OTP_SECRET")
        if not secret:
            print("OTP is already registered for bob, but OTP_SECRET (base32) is not set.")
            print("Re-run with:  OTP_SECRET=<base32 secret> python3 register-bob-otp.py")
            print("(the secret was printed by the run that performed the registration,")
            print(" e.g. JZIEMMJTGR3FEU3NHFRTI42QNJ2HQ5LX)")
            sys.exit(1)
        print("Using existing OTP secret from OTP_SECRET env")

    # 3. the real test: plain SAML login first, then the step-up
    page.goto("http://localhost:8181/")
    for _ in range(15):
        page.wait_for_load_state()
        time.sleep(0.8)
        if "localhost:8181" in page.url and "saml2" not in page.url:
            break
        if page.locator("#password").count():
            if page.locator("#username").count():
                page.fill("#username", USERNAME)
            page.fill("#password", PASSWORD)
            page.click("#kc-login")
            continue
        if page.locator("#otp").count():
            page.fill("#otp", totp(secret))
            page.click("#kc-login")
            time.sleep(31)  # fresh code window for any subsequent OTP prompt
            continue
    print("PHASE 1 (plain login):", "Hello" in page.content(), "-", page.url)

    # 4. step-up: sensitive page -> ForceAuthn + loa:2 -> re-authenticate
    page.goto("http://localhost:8181/sensitive/transfer")
    for _ in range(15):
        page.wait_for_load_state()
        time.sleep(0.8)
        if "localhost:8181" in page.url and "saml2" not in page.url:
            break
        if page.locator("#password").count():
            if page.locator("#username").count():
                page.fill("#username", USERNAME)
            page.fill("#password", PASSWORD)
            page.click("#kc-login")
            continue
        if page.locator("#otp").count():
            page.fill("#otp", totp(secret))
            page.click("#kc-login")
            time.sleep(31)  # fresh code window (KC code-reuse prevention)
            continue

    body = page.content()
    print("PHASE 1 (login + step-up): transfer form =", "Transfer funds" in body,
          "| MFA msg =", "verified MFA" in body)
    print("  final url:", page.url)
    page.screenshot(path="/tmp/bob-phase1.png")

    if page.locator("button[type=submit]").count():
        page.click("button[type=submit]")
        page.wait_for_timeout(2000)
        body = page.content()
        print("PHASE 2 (transfer):", "Money transferred" in body)
        page.screenshot(path="/tmp/bob-phase2.png")

    browser.close()
    print("\nOTP secret for your own authenticator app:", secret)
