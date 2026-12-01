# keycloak-altcha

Keycloak authenticators that require an [ALTCHA](https://altcha.org/) proof-of-work challenge to be
solved on the login page and the forgot-password page.

- **No secret key, no outbound calls by default.** Keycloak issues the challenge and keeps it in
  the current authentication session. Each challenge is single use: it is removed on every check,
  whether the check passes or not.
- **No third-party service by default.** Only the ALTCHA browser widget (npm `altcha` 3.x) is used.
  The server-side check is implemented in this repository and has no ALTCHA server-library
  dependency.
- **Optional GateCHA server.** Point the widget at your own
  [GateCHA](https://gatecha.org/) instance and give Keycloak its API key. The browser fetches the
  challenge from GateCHA, and Keycloak posts the solved payload to GateCHA's verify endpoint.
- **Configurable in the admin console** (or through the Admin REST API), separately for login and
  password reset.

## Compatibility

| | |
|---|---|
| Keycloak | 26.8.x (built and integration-tested against the version in `pom.xml`) |
| Java | 21 |
| Widget | `altcha` 3.x, ALTCHA v2 challenges (`SHA-256`, uint32 counter) in the built-in mode, v1 challenges with a GateCHA server |

## What it provides

| Provider id | Replaces built-in step | Flow |
|---|---|---|
| `altcha-username-password-form` | Username Password Form (`auth-username-password-form`) | browser |
| `altcha-reset-credential-choose-user` | Choose User (`reset-credentials-choose-user`) | reset credentials |

Both extend the built-in classes and only add the ALTCHA check in front; everything else behaves
like the built-in step. A failed check logs an event with error `invalid_captcha` (`LOGIN_ERROR` or
`RESET_PASSWORD_ERROR`) and shows the message `altchaFailed`. A passed check adds the detail
`altcha=passed` to the event the request ends with (`LOGIN`, `LOGIN_ERROR` for a wrong password,
`SEND_RESET_PASSWORD`, ...), so captcha pass and fail counts can be read from the realm's events. A
login that finishes in a later request (OTP, required actions) does not carry the detail. A failed
check is not a failed login: it does not count towards brute-force lockout of any user, so a wrong
or missing ALTCHA cannot be used to lock an account. Passkey sign-ins (conditional WebAuthn UI) do not check a password and
skip the ALTCHA check.

## Build

```bash
mvn -B verify
# without a local JDK:
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v "$PWD":/w -w /w \
  maven:3.9-eclipse-temurin-21 mvn -B -Dmaven.repo.local=/w/.m2 verify
```

`mvn verify` also checks formatting (Spotless with palantir-java-format) and member order
(Checkstyle `DeclarationOrder`). `mvn spotless:apply` fixes the formatting. For local checks before
each commit, and a `git blame` that skips the formatting commit:

```bash
pre-commit install
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

The jar is `target/keycloak-altcha-<version>.jar`. Released jars and their `.sha256` files are
attached to the [GitHub releases](https://github.com/allen0099/keycloak-altcha/releases).

## Install and enable

1. Copy the jar into Keycloak's `providers/` directory and restart (run `kc.sh build` first if you
   use an optimized image). Nothing changes until a flow uses the new steps. Keycloak logs
   `KC-SERVICES0047` warnings at startup; see [Upgrading](#upgrading).
2. Copy the built-in flows, swap the steps, and bind the copies to the realm. With `kcadm.sh`:

   ```bash
   REALM=myrealm
   kcadm.sh create authentication/flows/browser/copy -r "$REALM" -b '{"newName":"browser altcha"}'
   kcadm.sh create "authentication/flows/reset%20credentials/copy" -r "$REALM" \
     -b '{"newName":"reset credentials altcha"}'

   # In "browser altcha forms" (the copied forms subflow): delete auth-username-password-form,
   # add altcha-username-password-form, set it REQUIRED and raise it back to the first position.
   kcadm.sh get "authentication/flows/browser%20altcha/executions" -r "$REALM"   # find the ids
   kcadm.sh delete "authentication/executions/$OLD_ID" -r "$REALM"
   NEW_ID=$(kcadm.sh create "authentication/flows/browser%20altcha%20forms/executions/execution" \
     -r "$REALM" -s provider=altcha-username-password-form -i)
   kcadm.sh update "authentication/flows/browser%20altcha%20forms/executions" -r "$REALM" \
     -b "{\"id\":\"$NEW_ID\",\"requirement\":\"REQUIRED\"}"
   kcadm.sh create "authentication/executions/$NEW_ID/raise-priority" -r "$REALM" -b '{}'  # repeat until first

   # Same in "reset credentials altcha": replace reset-credentials-choose-user with
   # altcha-reset-credential-choose-user, REQUIRED, first position.

   kcadm.sh update "realms/$REALM" -s 'browserFlow=browser altcha' \
     -s 'resetCredentialsFlow=reset credentials altcha'
   ```

   `setup_realm()` in [`src/it/e2e.py`](src/it/e2e.py) does the same through the Admin REST API.
3. Add the widget to your login theme (see [Theme integration](#theme-integration)).

**Rollback:** bind the realm back to the built-in flows. The jar can stay installed.

```bash
kcadm.sh update "realms/$REALM" -s browserFlow=browser -s 'resetCredentialsFlow=reset credentials'
```

## Configuration

Admin console: **Authentication** → open the flow (e.g. `browser altcha`) → gear icon on the ALTCHA
step. Labels and help texts are translated (English and Traditional Chinese bundled).

| Key | Meaning | Default | Allowed |
|---|---|---|---|
| `altchaEnabled` | When `false`, no challenge is issued or checked; the step behaves like the built-in one | `true` | `true`, `false` |
| `altchaDifficulty` | Leading zero hex digits the solution needs; each step multiplies the work by 16 | `4` | `3`, `4` |
| `altchaCost` | SHA-256 iterations per attempt; work grows linearly, for fine tuning | `1` | 1–1000 |
| `altchaTtlSeconds` | How long an issued challenge stays valid | `600` | 60–3600 |
| `altchaServerUrl` | Base URL of a GateCHA server; the browser fetches challenges from it and Keycloak posts the solved payload to it | empty (built-in) | any HTTP(S) URL |
| `altchaApiKey` | GateCHA API key id (`gk_...`), added to the challenge and verify URLs as `apiKey=...` | empty | any string |
| `altchaVerifySecret` | GateCHA verify secret (`gv_...`) of that key; lets GateCHA rate-limit per visitor (see [Rate limits](#rate-limits)). Masked in the console and the Admin REST API | empty | any string |

- With no config saved, the defaults apply and ALTCHA is **on**.
- Missing, unparsable or out-of-range values fall back to the default; they never break logins.
- Login and password reset have **separate** configs (each is attached to its own step).
- Settings are captured when a challenge is issued, so changing them does not break pages that are
  already open.

### GateCHA server

Set `altchaServerUrl` (the base URL of your [GateCHA](https://gatecha.org/) instance) and
`altchaApiKey` (a key id `gk_...` from its dashboard) to let GateCHA issue and check the
challenges. The widget reads the challenge URL from `altchaChallenge` and fetches the challenge
itself; when the form is submitted, Keycloak posts the payload to GateCHA's verify endpoint:

```
GET  {altchaServerUrl}/api/v1/challenge?apiKey=gk_…      (by the browser)
POST {altchaServerUrl}/api/v1/verify?apiKey=gk_…         (by Keycloak, body {"payload": "…"})
```

GateCHA answers the verify request with HTTP 200 and `{"ok": true}` for a solution it accepts and
`{"ok": false}` for one it refuses — a refusal is a normal answer, not an error. Only `ok: true`
passes the check; a transport error, another status code or an unparsable answer fails it.

Before the payload is sent, Keycloak checks it itself: it must be a signed ALTCHA v1 payload (the
format GateCHA issues) whose number solves its challenge, and the challenge must carry an expiry
that is neither in the past nor more than 3600 seconds ahead. The challenge is then recorded in
Keycloak's single-use object store (atomic across a cluster), and only a first use is sent to
GateCHA. GateCHA refuses a challenge it has already consumed as well.

If `altchaServerUrl` is set but `altchaApiKey` is empty, Keycloak logs a warning and keeps issuing
the built-in challenge instead of locking users out. In GateCHA mode `altchaDifficulty`,
`altchaCost` and `altchaTtlSeconds` are ignored; the GateCHA key decides the difficulty and the
challenge lifetime. Keep the key's expiry (`expire_seconds`) at 3600 seconds or less, or Keycloak
rejects the challenge as too long-lived.

For the browser to fetch the challenge, GateCHA has to allow the login page's origin (its
`GATECHA_CORS_ALLOW_ALL` or per-key domain settings). Keycloak has to reach the verify endpoint.

#### Rate limits

GateCHA rate-limits `/api/v1/verify` per source address and API key, 60 calls per minute by default
(`GATECHA_RATE_LIMIT_API`), and answers `429` beyond that, which fails the login. Every verify call
comes from Keycloak, so **without a verify secret all visitors share one budget per Keycloak
node**: a login peak, or someone submitting solved challenges on purpose, locks everybody out.

- Issue the key's **verify secret** (`gv_...`, key page in the GateCHA dashboard or
  `POST /api/admin/keys/{id}/verify-secret`) and set it as `altchaVerifySecret`. Keycloak then sends
  it with the visitor's address (`client_ip`), and GateCHA counts per visitor. GateCHA ignores a wrong
  secret instead of refusing it, so a mistyped one only brings the shared budget back.
- The visitor's address is the one Keycloak sees. Behind a reverse proxy, enable Keycloak's
  [`proxy-headers`](https://www.keycloak.org/server/reverseproxy) option, or every visitor still
  looks like the proxy. The proxy must then **overwrite** `X-Forwarded-For` (or `Forwarded`) rather
  than append to what the client sent, or a client can pick a new address for every request.
- Payloads that are malformed, unsolved, expired or already used are refused by Keycloak without a
  call, so they do not spend the budget; each call costs the sender a solved challenge.

**The step fails closed.** While GateCHA is unreachable, the widget cannot fetch a challenge and
Keycloak cannot verify a payload, so nobody can log in or reset a password through a flow with
this step. Keycloak waits up to 8 seconds (3 s connect, 5 s response) for the verify call on every
submit. Run GateCHA with the same availability as Keycloak, or clear `altchaServerUrl` to fall back
to the built-in challenge during an outage.

The widget 3.x solves GateCHA's v1 challenges: it recognises a challenge in the v1 format
(`challenge`, `salt`, `maxNumber`, `signature`), solves it with a string counter and submits the
v1 payload (`algorithm`, `challenge`, `number`, `salt`, `signature`) that GateCHA expects.

CI runs the end-to-end test against a real GateCHA server too (`--gatecha-url`, see
[Testing](#testing)): challenge URL, solve, replay, tampering, parallel submits, a challenge lifetime
over one hour, an unreachable server, and the verify secret.

### Admin REST API

The settings are an ordinary authenticator config.

```bash
# The ALTCHA execution's "authenticationConfig" field holds the config id, if one was saved
kcadm.sh get "authentication/flows/browser%20altcha/executions" -r "$REALM"

# No config yet: create one
#   POST /admin/realms/{realm}/authentication/executions/{executionId}/config
kcadm.sh create "authentication/executions/$EXECUTION_ID/config" -r "$REALM" \
  -b '{"alias":"altcha-login","config":{"altchaDifficulty":"4","altchaCost":"2"}}'

# Change it. PUT replaces the whole config: keys you leave out go back to their defaults.
kcadm.sh update "authentication/config/$CONFIG_ID" -r "$REALM" -b \
  '{"id":"'"$CONFIG_ID"'","alias":"altcha-login","config":{"altchaEnabled":"true","altchaDifficulty":"4","altchaCost":"2","altchaTtlSeconds":"600"}}'

# Or delegate challenges to your own GateCHA server:
kcadm.sh update "authentication/config/$CONFIG_ID" -r "$REALM" -b \
  '{"id":"'"$CONFIG_ID"'","alias":"altcha-login","config":{"altchaEnabled":"true","altchaServerUrl":"https://captcha.example.com","altchaApiKey":"gk_..."}}'
```

`kcadm.sh get ... --fields config` does not expand map values and shows the config as empty; use a
plain `get` to see it.

### Deployment automation

Administrators tune these settings in the console, so automation must not reset them:

- **Never create, overwrite or delete the ALTCHA authenticator configs** from deployment scripts.
  Rely on the built-in defaults instead.
- Install the jar, create the flows **only if they do not exist**, and bind them. Do not recreate
  an existing flow: that creates new executions and detaches the configs saved on the old ones.

## Theme integration

The jar issues and checks challenges; the login theme renders the widget.

- The challenge JSON — or, with a GateCHA server, the challenge URL — is the template attribute
  **`altchaChallenge`**, set on `login.ftl` and `login-reset-password.ftl` only. It is **absent**
  when ALTCHA is disabled or the flow does not use these steps; render no widget then. With
  Keycloakify it appears in `kcContext.altchaChallenge`. The attribute holds the challenge JSON in
  the built-in mode and the challenge URL in the GateCHA mode, never both at once; the widget's
  `challenge` attribute accepts either form, so the markup below works in both modes.
- The widget must sit inside the form and submit its payload in the field **`altcha`**:

  ```html
  <!-- FreeMarker; with a bundler: import "altcha"; -->
  <#if altchaChallenge??>
    <altcha-widget challenge="${altchaChallenge}" name="altcha" auto="onload"></altcha-widget>
  </#if>
  ```

  ```tsx
  // Keycloakify / React
  import "altcha";
  {kcContext.altchaChallenge && (
    <altcha-widget challenge={kcContext.altchaChallenge} name="altcha" auto="onload" />
  )}
  ```

- The widget uses Web Crypto, so it only works in a secure context: **HTTPS** (or `localhost`).
- Error message key: **`altchaFailed`**. English and Traditional Chinese (`zh_TW`) translations are
  bundled in the jar (`theme-resources/messages`); a theme can override them.

## Security notes

- Proof of work raises the cost of automated submissions; it does not stop a determined attacker.
  Keep Keycloak's brute-force detection on and rate-limit the login endpoints at the proxy.
- A challenge is valid once, until it expires. In the built-in mode it is also bound to one
  authentication session, so solving a challenge from an older page fails; a GateCHA challenge is
  not bound to a session. Replaying a solved payload fails in both modes. Parallel submissions of one solution
  are caught too: an accepted solution is also recorded in Keycloak's single-use object store,
  which is atomic across a cluster.
- With a GateCHA server, the API key in the authenticator config is public and sent to the browser
  anyway, and the HMAC secret of the GateCHA key stays in GateCHA. The optional verify secret is
  stored in the authenticator config (masked in the console and the Admin REST API); it only lets
  Keycloak report visitor addresses to GateCHA.

## Upgrading

- `Authenticator` is an internal Keycloak SPI, so Keycloak logs `KC-SERVICES0047` at startup, and
  these classes extend built-in ones. **Retest login and password reset on every Keycloak
  upgrade.** CI runs the end-to-end test against the Keycloak version in `pom.xml`, and Dependabot
  bumps that version.
- The built-in challenge format is ALTCHA v2 as solved by widget 3.x. A widget major upgrade must
  keep solving v2 `SHA-256` challenges (`AltchaTest` and `src/it/e2e.py` solve exactly like the
  widget) and, for GateCHA, v1 challenges (only `GatechaLiveTest` checks those).

## Measured solve times

Desktop Chromium, 16 cores: difficulty 4, cost 1 takes about 0.15–0.3 s; difficulty 5 took 5–6 s,
which is why it is not offered. Phones have fewer and slower cores: measure on real devices before
raising the cost.

## Testing

- `mvn verify` runs the unit tests and the formatting and member-order checks.
- `GatechaLiveTest` solves and verifies a challenge against a running GateCHA server. It is skipped
  unless both variables are set:

  ```bash
  GATECHA_URL=https://captcha.example.com GATECHA_API_KEY=gk_... mvn test -Dtest=GatechaLiveTest
  ```

- [`src/it/e2e.py`](src/it/e2e.py) (Python 3, standard library only) drives the real login and
  forgot-password flows over HTTP, solving challenges like the widget does:

  ```bash
  docker run -d --name kc -p 127.0.0.1:8080:8080 \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    -v "$PWD/target/keycloak-altcha-<version>.jar:/opt/keycloak/providers/keycloak-altcha.jar:ro" \
    -v "$PWD/src/it/theme/altcha-e2e:/opt/keycloak/themes/altcha-e2e:ro" \
    "quay.io/keycloak/keycloak:$(mvn -B -q help:evaluate -Dexpression=keycloak.version -DforceStdout)" start-dev
  python3 src/it/e2e.py full --base-url http://127.0.0.1:8080 --admin-user admin --admin-password admin
  ```

  With a GateCHA server running, add `--gatecha-url http://127.0.0.1:8081 --gatecha-admin-password
  ...`: the test creates API keys through GateCHA's admin API and runs the login step against it
  (see the `integration` job in `.github/workflows/ci.yml`; both containers use host networking so
  the script and Keycloak reach GateCHA at the same URL).

  `full` creates a throwaway realm (default `altcha-e2e`, refused if it exists, deleted afterwards
  unless `--keep`) with a test-only theme from `src/it/theme`. `smoke` is read-only and checks an
  existing deployment, including Keycloakify themes:

  ```bash
  python3 src/it/e2e.py smoke --base-url https://sso.example.org --realm myrealm \
    --redirect-uri https://sso.example.org/realms/myrealm/account/ \
    [--username alice --password ...] [--resolve sso.example.org:443:192.0.2.10]
  ```

## Releasing

Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
[release-please](https://github.com/googleapis/release-please) keeps a release PR open that bumps
the version in `pom.xml` and updates `CHANGELOG.md`. Merging it tags `vX.Y.Z`, creates the GitHub
release, and attaches `keycloak-altcha-X.Y.Z.jar` and its `.sha256`.

- Before 1.0.0, `feat` bumps the minor version, `fix` the patch version, and breaking changes the
  minor version.
- Release PRs are opened with `GITHUB_TOKEN`, so they do not trigger CI by themselves. They only
  change the version and changelog of a commit that already passed CI on `main`, and the release job
  runs `mvn verify` again at the tag. To run CI on the release PR anyway, start the **CI** workflow
  manually on the release-please branch.

## License

[Apache License 2.0](LICENSE)
