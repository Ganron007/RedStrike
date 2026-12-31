# Contributing

Read [`docs/SETUP.md`](docs/SETUP.md) and [`docs/SECURITY.md`](docs/SECURITY.md) first.

- Do not commit `scope.yaml`, `.env`, API keys, SSH private keys, or engagement passwords.
- Keep the version in `pyproject.toml` equal to `redstrike/__init__.py`.
- `ruff check .`, `mypy redstrike`, `node --check redstrike/ui/dist/app.js`, and `pytest -q` must pass (CI installs `.[dev,mcp]`, runs Playwright browser tests, and builds the tracked-source wheel).
- Do not tag or upload to PyPI until the operator asks. See [`docs/RELEASE.md`](docs/RELEASE.md).

The public import is `redstrike`.
