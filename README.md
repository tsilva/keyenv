<p align="center">
  <img src="https://raw.githubusercontent.com/tsilva/keyenv/main/logo.png" alt="keyenv" width="320" />
  <br />
  <!-- repo-tagline:start -->
  <strong>🔐 Keep secrets in Keychain, inject on demand 🔐</strong>
  <!-- repo-tagline:end -->
</p>

<p align="center">
  <a href="https://github.com/tsilva/keyenv/actions/workflows/ci.yml"><img src="https://github.com/tsilva/keyenv/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status" /></a>
  <a href="https://pypi.org/project/keyenv-macos/"><img src="https://badge.fury.io/py/keyenv-macos.svg" alt="PyPI version" /></a>
  <a href="https://github.com/tsilva/keyenv/blob/main/pyproject.toml"><img src="https://badgen.net/badge/python/3.11%2B/blue" alt="Python 3.11 or newer" /></a>
  <a href="https://github.com/tsilva/keyenv/blob/main/LICENSE"><img src="https://badgen.net/badge/license/MIT/blue" alt="MIT license" /></a>
</p>

`keyenv` stores development credentials in the macOS login Keychain and
supplies them to a command you explicitly launch. It previews the project,
operation, and selected secret names before accessing stored values.

## Quickstart

Requires macOS, Python 3.11+, and uv.

```bash
uv tool install keyenv-macos
keyenv --help
```


Create a value-free `.keyenv.toml` in your project's root:

```toml
[keyenv]
version = 1

[secrets.OPENROUTER_API_KEY]
account = "my-project/OPENROUTER_API_KEY"
required = true
```

From that project, authorize the account, enter its value through the hidden
prompt, and launch your application:

```bash
keyenv authorize OPENROUTER_API_KEY
keyenv set OPENROUTER_API_KEY
keyenv doctor
keyenv run -- pnpm dev
```

Commit the manifest, but keep credential values out of it and dotenv files.
Your application reads the injected values through its normal environment API.

`keyenv doctor` checks the manifest and dotenv assignments without reading
Keychain. See [usage](https://github.com/tsilva/keyenv/blob/main/docs/usage.md)
for approval prompts, profiles, and background launches. See
[development](https://github.com/tsilva/keyenv/blob/main/docs/development.md)
for source installation and offline checks.

## Architecture

![keyenv architecture](https://raw.githubusercontent.com/tsilva/keyenv/main/architecture.png)

## License

[MIT License](https://github.com/tsilva/keyenv/blob/main/LICENSE).
