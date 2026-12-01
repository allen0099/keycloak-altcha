# Contributing

Thanks for helping. Bug reports, fixes and documentation improvements are welcome.

- **Bugs:** open an issue with the bug report form. Include the Keycloak and plugin versions and
  whether the built-in mode or a GateCHA server is used.
- **Security problems:** do not open an issue; see [SECURITY.md](SECURITY.md).
- **New features or larger changes:** open an issue first and describe what you want to change,
  so the approach can be agreed on before you write code. The plugin is deliberately small: no
  server-side ALTCHA library, one optional external server.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development

You need Java 21 and Maven, or Docker (see [Build](README.md#build)).

```bash
mvn verify              # unit tests, formatting (Spotless) and member order (Checkstyle)
mvn spotless:apply      # fix the formatting
pre-commit install      # run the same checks before every commit
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

Changes to the login or password-reset steps need the end-to-end test as well. It drives a real
Keycloak, and a GateCHA server for the GateCHA mode; see [Testing](README.md#testing) and the
`integration` job in `.github/workflows/ci.yml`. CI runs both on every pull request.

## Pull requests

- Keep one change per pull request, with tests that fail without it.
- Update `README.md` when behaviour, configuration or the theme contract changes.
- Use a [Conventional Commits](https://www.conventionalcommits.org/) title, for example
  `fix: ...` or `feat: ...`. Pull requests are squash-merged and the title becomes the commit
  message, which [release-please](https://github.com/googleapis/release-please) turns into the
  changelog and the next version (see [Releasing](README.md#releasing)).
- Do not bump the version or edit `CHANGELOG.md`; release-please does that.
- Dependency updates come from Renovate; there is no need to open pull requests for them.
