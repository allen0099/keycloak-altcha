# Security policy

## Supported versions

Only the [latest release](https://github.com/allen0099/keycloak-altcha/releases/latest) receives
security fixes. Upgrade to it before reporting.

## Reporting a vulnerability

Report it privately through
[GitHub's private vulnerability reporting](https://github.com/allen0099/keycloak-altcha/security/advisories/new).
Do not open a public issue or pull request.

Please include:

- the plugin version, the Keycloak version, and whether the built-in mode or a GateCHA server is
  used;
- what an attacker can do (for example, get past the captcha, replay a solution, lock users out)
  and the steps or a request sequence that shows it.

This is a project maintained in spare time: reports are answered on a best-effort basis. Once a
fix is released, the advisory is published with credit to the reporter, unless they ask otherwise.

## Scope

In scope: the challenge issuing and checking in this repository, its GateCHA integration, and its
documentation (for example a README instruction that leads to an insecure setup).

Report these upstream instead:

- the ALTCHA browser widget: [altcha-org/altcha](https://github.com/altcha-org/altcha);
- GateCHA: [gatecha-org/gatecha](https://github.com/gatecha-org/gatecha);
- Keycloak itself: [keycloak/keycloak](https://github.com/keycloak/keycloak/security/policy).

Proof of work raises the cost of automated submissions and does not stop a determined attacker
(see [Security notes](README.md#security-notes)); solving challenges at scale alone is not a
vulnerability.
