# SAML Step-Up Authentication Example

A Spring Boot 3 / Spring Security 6 service-provider example demonstrating
**SAML step-up authentication** against a real Keycloak 26 IdP:

1. A user logs in via SAML SSO (username/password **and** OTP, since this
   realm's flow always applies MFA).
2. When they open a sensitive page, the application sends a new
   `AuthnRequest` with `ForceAuthn="true"` and a requested MFA
   `AuthnContextClassRef` (`urn:keycloak:loa:2`) to the IdP.
3. Keycloak honors `ForceAuthn` — it shows **"Please re-authenticate to
   continue"** (password, remembered username, then a fresh OTP).
4. The application records a step-up timestamp in the session, valid for a
   configurable window (default 300 s) and consumed after one use.

Verified end-to-end (see `keycloak/e2e-test.py`): login → step-up prompt →
OTP re-entry → sensitive form → sensitive action succeeds.

## Build & run

```bash
mvn -U spring-boot:run -Dspring-boot.run.arguments="--server.port=8181"
```

> `-U` is needed once because OpenSAML artifacts are not on Maven Central —
> the Shibboleth repository is declared in `pom.xml` (see below).

The app listens on `http://localhost:8181`.

## Keycloak setup (realm `stepup`)

The complete realm definition is in [`keycloak/stepup-realm.json`](keycloak/stepup-realm.json).
Import it via Admin CLI:

```bash
/opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 --realm master --user admin
/opt/keycloak/bin/kcadm.sh create realms -f keycloak/stepup-realm.json
```

For local testing over plain HTTP, **both** realms must have `sslRequired=none`.
The `stepup` realm already sets `"sslRequired": "none"` in the import file,
but the `master` realm cannot be configured via import — set it explicitly
(otherwise the admin console shows "HTTPS required" and its OIDC auth
requests fail with 400):

```bash
/opt/keycloak/bin/kcadm.sh update realms/master -s sslRequired=none
```

> If Keycloak runs in a container, prefix the commands with
> `podman exec keycloak` (or `docker exec keycloak`) — e.g.
> `podman exec keycloak /opt/keycloak/bin/kcadm.sh update realms/master -s sslRequired=none`.
> Also note: without a mounted data volume, a re-created container starts
> with an **empty database** — re-import the realm (and re-extract the
> signing certificate) after re-creating the container.

The realm contains:

- **`browser-loa` flow** — username/password, then a conditional subflow that
  requires an OTP when LOA level 2 is requested
  (`Condition - Level of Assurance`, `loa-condition-level: 2`).
- **SAML client** `http://localhost:8181` with
  `saml.server.signature=true` + `saml.assertion.signature=true`
  (Spring Security requires signed responses/assertions) and
  `saml.client.signature=false` (unsigned AuthnRequests for simplicity).
- **User `alice`** — password `alice123`. Use any authenticator app
  (Google Authenticator, FreeOTP, ...) to register and generate OTP codes.

Only `alice` comes with the realm import. Any additional test user — e.g.
`bob` — **must be created manually** (and the OTP must be configured
manually too), see the next two sections.

### Creating the user `bob` manually

`bob` is **not** part of the realm import. Create him with the Admin CLI
(after `kcadm.sh config credentials`, or prefixed with `podman exec keycloak`
when Keycloak runs in a container):

```bash
/opt/keycloak/bin/kcadm.sh create users -r stepup \
  -s username=bob -s enabled=true \
  -s firstName=Bob -s lastName=Doe -s email=bob@example.com

/opt/keycloak/bin/kcadm.sh set-password -r stepup \
  --username bob --new-password bob123
```

(Alternatively: Admin console → realms/stepup → Users → *Create new user*,
then set the password under *Credentials*.)

### Configuring bob's OTP manually

The realm requires MFA, so **bob needs an OTP credential before he can log
in**. Register it manually via the Keycloak account console:

1. Open **`http://localhost:8080/realms/stepup/account`**
   (use `localhost`, **not** `127.0.0.1` — cookies are hostname-scoped and
   a mismatch causes 401s / "unexpected error" pages in the console).
2. Sign in with **bob / bob123**.
3. You are asked to **set up an OTP authenticator** — scan the QR code with
   Google Authenticator / FreeOTP / ... and confirm with the 6-digit code.

Notes:

- The 6-digit **one-time code** is what you type at login; the secret behind
  the QR code is what the app stores — never type the secret itself into the
  "one-time code" field (it will be rejected).
- Keycloak generates a **new secret on every setup-page load** — if the
  registration is interrupted, start over; the previously scanned QR is stale.
- Alternatively, `keycloak/register-bob-otp.py` automates the registration
  with a headless browser (it decodes the QR code, registers the OTP and
  prints the base32 secret) and then runs the whole SAML step-up flow:

  ```bash
  python3 keycloak/register-bob-otp.py          # register OTP + test
  OTP_SECRET=<base32 secret> python3 keycloak/register-bob-otp.py   # OTP already registered
  ```

  (requires `pip install --user playwright opencv-python-headless`)

If you re-import the realm, **re-extract the realm's signing certificate**
(each import generates a new key) into
`src/main/resources/idp-certificate.pem`:

```bash
curl -s http://localhost:8080/realms/stepup/protocol/saml/descriptor \
  | python3 -c "import sys,re; c=re.search(r'<ds:X509Certificate>([^<]+)', sys.stdin.read()).group(1); \
print('-----BEGIN CERTIFICATE-----'); [print(c[i:i+64]) for i in range(0,len(c),64)]; print('-----END CERTIFICATE-----')" \
  > src/main/resources/idp-certificate.pem
```

For local testing Keycloak must accept plain HTTP:
`kcadm.sh update realms/stepup -s sslRequired=none`.

## Flow

The complete request-by-request flow. Note that several steps are HTTP
**POST**s even though the user only "clicks a link": both the login form
submission to Keycloak and the delivery of the SAML Response use the SAML
**HTTP-POST binding** (an auto-submitted HTML form posted from Keycloak to
the SP). A browser network capture therefore shows a POST to
`/login/saml2/sso/myidp` — that is the IdP handing back the signed
response, not the application being called directly.

### 1. Initial login (`GET /`)

```
GET  http://localhost:8181/
     -> 302 redirect to Keycloak with an AuthnRequest
        (requested context: urn:keycloak:loa:1)
GET  Keycloak login page
POST http://localhost:8080/realms/stepup/login-actions/authenticate
     user submits username/password + OTP code (HTML form -> POST)
     Keycloak authenticates and builds the signed SAML Response
POST http://localhost:8181/login/saml2/sso/myidp
     auto-submitted form carrying the SAMLResponse (HTTP-POST binding):
     signed <samlp:Response> + signed <saml:Assertion>
     Spring Security validates the signatures, stores the authentication
GET  http://localhost:8181/ (redirect after successful authentication)
```

### 2. Sensitive page — step-up required (`GET /sensitive/transfer`)

```
GET  http://localhost:8181/sensitive/transfer
     no fresh step-up in session -> controller throws StepUpRequiredException
     -> redirect to /saml2/authenticate/myidp?stepup=true
     -> AuthnRequest with ForceAuthn="true" + requested context
        urn:keycloak:loa:2; session marked STEPUP_PENDING
POST http://localhost:8080/realms/stepup/protocol/saml
     AuthnRequest delivered to Keycloak (HTTP-POST binding)
     Keycloak honors ForceAuthn: "Please re-authenticate to continue"
POST http://localhost:8080/realms/stepup/login-actions/authenticate
     user re-enters password + an OTP code from a NEW 30-second window
POST http://localhost:8181/login/saml2/sso/myidp
     signed SAML Response answering the step-up request
     success handler sees the session was marked STEPUP_PENDING
     -> STEPUP_AUTHENTICATED_AT stored in session
GET  http://localhost:8181/sensitive/transfer
     transfer form shown ("Authenticated as ... with verified MFA")
```

### 3. Sensitive action (`POST /sensitive/transfer`)

```
POST http://localhost:8181/sensitive/transfer
     allowed only while the step-up timestamp is fresh (default 300 s);
     the step-up is consumed after one use -> a second action
     triggers the whole step-up dance of section 2 again
```

Note: Keycloak has OTP **code-reuse prevention** — the same 6-digit code
cannot be used twice, so a step-up immediately after a login needs a code
from the *next* 30-second window.

## Key code points

- `SecurityConfig#authenticationRequestResolver` — decides per-request:
  plain login requests `urn:keycloak:loa:1`; step-up requests
  (`?stepup=true`) get `ForceAuthn=true` + `urn:keycloak:loa:2`, and mark
  the session (`STEPUP_PENDING`).
- `SecurityConfig` success handler — stamps the step-up timestamp when the
  assertion answers a step-up request (or carries the MFA AuthnContext —
  some IdPs don't echo `AuthnContextClassRef` in SAML assertions, Keycloak
  being one of them).
- `StepUpService` — validity window / one-time-use logic.
- `StepUpController` — gates `/sensitive/**` and triggers the step-up.
- `templates/transfer.html` — includes the CSRF token (Spring Security's
  default CSRF protection applies to the POST).

## Manual test steps (browser)

Before running the test, **alice must have an OTP authenticator registered**.
If she hasn't yet (fresh realm import without the pre-configured OTP
credential), do this first:

**Step 1 — register OTP for alice:**

1. Open the Keycloak account console:
   `http://localhost:8080/realms/stepup/account`
2. Sign in with **alice / alice123**. On first login you will be asked to
   **set up an OTP authenticator** (required action `CONFIGURE_TOTP`).
3. Scan the QR code with any authenticator app (Google Authenticator,
   FreeOTP, ...) and confirm with a 6-digit code.

Then run the actual step-up test:

(bob works the same way, provided you created him and registered his OTP
manually as described above — **bob / bob123**.)

4. Open **http://localhost:8181/sensitive/transfer** (the app must be
   running, see *Build & run* above).
5. You are redirected to Keycloak and asked to log in with
   **alice / alice123** plus an OTP code. After successful login you land
   on the transfer form, which states:
   *"Authenticated as alice with verified MFA."*
6. Fill in an amount and click **Transfer** — the action succeeds:
   *"Money transferred by alice after verified MFA."*
   (The step-up is consumed after one use.)
7. Re-open **http://localhost:8181/sensitive/transfer** — because the
   step-up is no longer fresh, the app sends a new `AuthnRequest` with
   `ForceAuthn="true"` + `urn:keycloak:loa:2` and Keycloak shows
   **"Please re-authenticate to continue"**: you must re-enter your
   password and an OTP code **from a new 30-second window** (Keycloak
   rejects reused codes). After re-authentication you are back on the
   transfer form.

The same flow is automated in `keycloak/e2e-test.py` (Playwright, drives a
real Chrome against a real Keycloak).

## Troubleshooting (encountered & solved during development)

| Symptom | Fix |
|---|---|
| OpenSAML artifacts not found in central | Shibboleth repo added to `pom.xml`, run once with `mvn -U` |
| `HTTPS required` at Keycloak | `sslRequired=none` on the affected realm — the `stepup` realm sets it in the import file, but `master` needs `kcadm.sh update realms/master -s sslRequired=none` (the admin console lives in master) |
| `Invalid requester` | Keycloak requires signed AuthnRequests by default → `saml.client.signature=false` on the client |
| `response or assertions is unsigned` | `saml.server.signature=true` + `saml.assertion.signature=true` on the client |
| `Invalid signature` after realm re-import | re-extract the realm certificate (new key per import) |
| OTP `Invalid authenticator code` on rapid re-login | Keycloak code-reuse prevention — use a code from a fresh time window |
