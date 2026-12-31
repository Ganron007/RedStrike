"""`redstrike ui` — launch the API (if needed) and open the cockpit browser tab (11.1)."""

from __future__ import annotations

import argparse
import ipaddress
import threading
import time
import webbrowser
from urllib.parse import urlsplit

from redstrike.core.config import RuntimeConfig


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_api_bind(api: str) -> tuple[str, int]:
    """Return (host, port) from an API base URL, including IPv6 literals."""
    parsed = urlsplit(api)
    host = parsed.hostname or "127.0.0.1"
    if parsed.port is not None:
        port = parsed.port
    elif parsed.scheme == "https":
        port = 443
    else:
        port = 8890
    return host, port


def _default_rate_limit_db() -> str:
    return RuntimeConfig.from_env().effective_rate_limit_db()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="redstrike ui",
        description="Open the RedStrike cockpit (serves the API if it is not already running).",
    )
    parser.add_argument("--api", default="http://127.0.0.1:8890", help="API base URL")
    parser.add_argument("--scope", default=None)
    parser.add_argument("--profile", default=None)
    parser.add_argument("--ungated", action="store_true")
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    args = parser.parse_args(argv)

    base = args.api.rstrip("/")
    host, port = _parse_api_bind(base)
    config = RuntimeConfig.from_env(
        api_key=args.api_key if args.api_key is not None else None,
        ungated=True if args.ungated else None,
    )
    effective_api_key = config.api_key
    if not _is_loopback_host(host) and not effective_api_key:
        parser.error(
            "Non-loopback API URL requires --api-key or REDSTRIKE_API_KEY environment variable"
        )
    rate_limit_db = config.effective_rate_limit_db()

    import urllib.error
    import urllib.request

    def _up() -> bool:
        try:
            urllib.request.urlopen(base + "/health", timeout=2)
            return True
        except (urllib.error.URLError, OSError):
            return False

    if not _up():
        def _serve() -> None:
            import uvicorn

            from redstrike.api.server import create_app

            app = create_app(
                scope_path=args.scope,
                api_key=effective_api_key,
                profile=args.profile,
                ungated=config.ungated,
                rate_limit_db=rate_limit_db,
            )
            uvicorn.run(app, host=host, port=port, log_level="warning")

        threading.Thread(target=_serve, daemon=True).start()
        for _ in range(50):
            if _up():
                break
            time.sleep(0.2)

    if not args.no_browser:
        webbrowser.open(base + "/ui/")
    print(f"cockpit: {base}/ui/  (Ctrl-C to stop the embedded API)")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    main()
