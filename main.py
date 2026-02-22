#!/usr/bin/env python3
"""
RxShield - Secure Digital Prescription System

Main entry point for CLI and Web GUI interfaces.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
Module: ST6051CEM Practical Cryptography
"""
from __future__ import annotations

import sys
from typing import List

# Load environment variables from .env (if present) before anything else
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv not installed; env vars must be set manually

def _run_cli(args: List[str]) -> int:
    """Runs the existing command-line interface logic."""
    try:
        from ui.cli import run_cli
    except ModuleNotFoundError as exc:
        print(f"Import error: {exc}. Ensure 'ui' is a package.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Failed to initialize CLI: {exc}", file=sys.stderr)
        return 1

    try:
        return int(run_cli(args))
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else (0 if code is None else 1)
    except Exception as exc:
        print(f"CLI error: {exc}", file=sys.stderr)
        return 1

def _run_web(host: str = "127.0.0.1", port: int = 8000) -> int:
    """
    Starts the FastAPI web server. 
    Requires ui/web_app.py with a FastAPI instance named 'app'.
    """
    try:
        import uvicorn
        print(f"Starting RxShield Web Portal at http://{host}:{port}")
        # 'reload=True' is recommended for development; set to False for final submission.
        uvicorn.run("ui.web_app:app", host=host, port=port, reload=True)
        return 0
    except ImportError:
        print("Error: FastAPI or Uvicorn not installed. Run 'pip install -r requirements.txt'.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Web server failed: {exc}", file=sys.stderr)
        return 1

def main() -> int:
    """
    Entry point for RxShield:
      - No arguments -> Starts the Web GUI (Default)
      - --web        -> Starts the Web GUI
      - [command]    -> Runs the CLI (e.g., 'python main.py user list')
    """
    args = sys.argv[1:]

    # Force Web GUI if requested explicitly
    if args and args[0].lower() in {"web", "--web"}:
        return _run_web()

    # If other arguments exist, treat as CLI command
    if args:
        return _run_cli(args)

    # Default behavior: Start the Web interface
    return _run_web()

if __name__ == "__main__":
    raise SystemExit(main())