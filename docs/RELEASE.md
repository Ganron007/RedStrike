# Release

Current version lives in **both** `pyproject.toml` and `redstrike/__init__.py` (keep them equal).

Do not tag or upload to PyPI until the operator asks. Clean-download deployment
certification is a mandatory final gate before any public v1 tag; deployment
tests must pass before release, not afterward.

## Public-tree checklist (run before a GitHub push)

1. `ruff check .`
2. `mypy redstrike`
3. `node --check redstrike/ui/dist/app.js`
4. `pytest -q`
5. `redstrike check` — core must be `ok`
6. README version badge matches `pyproject.toml`
7. Secret scan on **tracked** files: no lab IPs, no private SSH keys, no live API keys, no real passwords
8. `scope.yaml` is gitignored and untracked
9. Docs: [SETUP.md](SETUP.md) + [SECURITY.md](SECURITY.md) still match the CLIs

GitHub Actions (`.github/workflows/ci.yml`) runs the same static gates (`ruff check .`,
`mypy redstrike`, `node --check redstrike/ui/dist/app.js`, Playwright Chromium install,
`pytest -q`) plus a `tracked-source-wheel` job that builds and smoke-tests a wheel from
tracked source only.

## GitHub tag (operator)

```bash
git tag -a v0.6.0 -m "RedStrike 0.6.0"
git push origin v0.6.0
```

Create the GitHub release from that tag.

## PyPI (optional, operator)

Distribution name: `redstrike`. No trusted publisher is configured yet.

```bash
pip install build twine
python -m build
twine check dist/*
# twine upload dist/*   # only with credentials the operator provides
```

Do not commit `dist/` or `.pypirc`.
