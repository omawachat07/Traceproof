#!/usr/bin/env python3
"""TraceProof Local Platform Launcher.

Manages prerequisite verification, local-first binding checks,
backend FastAPI daemon, and Vite frontend dev server lifecycle.
Provides graceful shutdown and least-privilege Windows diagnostics.
"""

import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
DB_PATH = PROJECT_ROOT / "traceproof.db"


def print_banner():
    banner = r"""
  =============================================================
     TraceProof -- Security Operations Platform (Local-First)
  =============================================================
    """
    print(banner)


def check_prerequisites():
    """Verify system prerequisites: Python version, Node.js, and directory structure."""
    print("[1/5] Checking environment prerequisites...")

    # Python version check (>= 3.10 required, 3.12+ recommended)
    py_ver = sys.version_info
    print(f"      Python: {py_ver.major}.{py_ver.minor}.{py_ver.micro} (AMD64)")
    if py_ver.major < 3 or (py_ver.major == 3 and py_ver.minor < 10):
        print("[-] ERROR: Python 3.10 or higher is required.")
        sys.exit(1)

    # Node.js check
    node_path = shutil.which("node")
    if not node_path:
        print("[-] ERROR: Node.js is not found in PATH. Please install Node.js 18+.")
        sys.exit(1)

    npm_path = shutil.which("npm")
    if not npm_path:
        print("[-] ERROR: npm is not found in PATH.")
        sys.exit(1)

    # Frontend node_modules check
    node_modules = FRONTEND_DIR / "node_modules"
    if not node_modules.exists():
        print("      Installing frontend dependencies (npm install)...")
        res = subprocess.run([npm_path, "install"], cwd=FRONTEND_DIR, shell=True)
        if res.returncode != 0:
            print("[-] ERROR: Failed to install frontend dependencies.")
            sys.exit(1)

    print("      [+] Python and Node.js prerequisites satisfied.")


def check_database():
    """Verify SQLite database accessibility, migrations, and local administrator state."""
    print("[2/5] Initializing local SQLite repository...")
    try:
        from traceproof.storage.repository import EventRepository
        from traceproof.auth.service import AuthService
        repo = EventRepository(DB_PATH)
        auth_svc = AuthService(repo)
        status = auth_svc.get_bootstrap_status()

        cursor = repo.conn.cursor()
        cursor.execute("SELECT user_id, is_active FROM users WHERE role = 'admin' LIMIT 1;")
        admin_row = cursor.fetchone()
        if admin_row:
            if status.get("must_change"):
                print("      [!] Administrator 'admin' requires first-login password change via web console.")
            else:
                print("      [+] Local administrator account active.")
        else:
            print("      [i] Notice: No local administrator account initialized yet.")
            print("          To set up your initial password, run: python -m traceproof admin init")
        repo.close()
        print(f"      [+] Storage initialized cleanly at {DB_PATH.name}")
    except Exception as e:
        print(f"[-] ERROR initializing database: {e}")
        sys.exit(1)


def check_windows_collector_permissions():
    """Diagnose Windows Event Log collector access without requiring administrator privileges."""
    print("[3/5] Inspecting local Windows Event Log channels...")
    try:
        from traceproof.collector.windows import WindowsEventCollector
        collector = WindowsEventCollector()
        status = collector.check_channels()
        accessible = sum(1 for c in status.values() if c.get("accessible"))
        print(f"      [+] Channels accessible under current token: {accessible}/{len(status)}")
        for ch_name, ch_stat in status.items():
            state = "OK" if ch_stat.get("accessible") else "RESTRICTED"
            print(f"          - {ch_name:40s} : [{state}] ({ch_stat.get('status')})")
        if accessible < len(status):
            print("      [i] Note: To access restricted Security channel without Admin rights:")
            print('          powershell: net localgroup "Event Log Readers" $env:USERNAME /add')
    except Exception as e:
        print(f"      [!] Warning: Windows collector diagnostic skipped: {e}")


def launch_services():
    """Launch FastAPI backend and Vite frontend bound strictly to local loopback (127.0.0.1)."""
    print("[4/5] Launching backend and frontend services (127.0.0.1)...")

    # FastAPI backend
    backend_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "traceproof.api.app:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
        "--log-level",
        "warning",
    ]

    # Vite frontend
    npm_path = shutil.which("npm") or "npm"
    frontend_cmd = f'"{npm_path}" run dev -- --host 127.0.0.1 --port 5173'

    py_dir = str(Path(sys.executable).parent)
    dlls_dir = str(Path(sys.executable).parent / "DLLs")
    backend_env = dict(
        os.environ,
        PATH=f"{py_dir};{dlls_dir};" + os.environ.get("PATH", ""),
        TRACEPROOF_ENV="development",
        TRACEPROOF_OPERATING_MODE=os.environ.get("TRACEPROOF_OPERATING_MODE", "local_monitoring"),
    )

    backend_proc = subprocess.Popen(
        backend_cmd,
        cwd=PROJECT_ROOT,
        env=backend_env,
    )

    frontend_proc = subprocess.Popen(
        frontend_cmd,
        cwd=FRONTEND_DIR,
        shell=True,
    )

    print("[5/5] Services successfully initialized!")
    print("\n  -------------------------------------------------------------")
    print("  [>] TraceProof Web UI : http://127.0.0.1:5173")
    print("  [+] REST API Backend  : http://127.0.0.1:8000/api/v1/health")
    print("  [*] API Documentation : http://127.0.0.1:8000/docs")
    print("  -------------------------------------------------------------")
    print("  Press Ctrl+C to stop all services cleanly.\n")

    def handle_exit(signum, frame):
        print("\n[*] Received shutdown signal. Terminating TraceProof processes...")
        try:
            frontend_proc.terminate()
            backend_proc.terminate()
            frontend_proc.wait(timeout=5)
            backend_proc.wait(timeout=5)
        except Exception:
            frontend_proc.kill()
            backend_proc.kill()
        print("[+] All services stopped cleanly. Goodbye.")
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)
    signal.signal(signal.SIGTERM, handle_exit)

    # Monitor processes
    while True:
        time.sleep(1)
        if backend_proc.poll() is not None:
            print("[-] Backend process terminated unexpectedly.")
            frontend_proc.terminate()
            break
        if frontend_proc.poll() is not None:
            print("[-] Frontend process terminated unexpectedly.")
            backend_proc.terminate()
            break


def main():
    import argparse
    parser = argparse.ArgumentParser(description="TraceProof Local Platform Launcher")
    parser.add_argument("--setup-admin", action="store_true", help="Launch interactive local administrator password initialization")
    parser.add_argument("--reset-admin", action="store_true", help="Launch interactive local administrator password rotation")
    args = parser.parse_args()

    print_banner()

    if args.setup_admin or args.reset_admin:
        from traceproof.cli import handle_admin
        action = "init" if args.setup_admin else "reset-password"
        admin_args = argparse.Namespace(
            command="admin",
            admin_action=action,
            username="admin",
            password=None,
            no_must_change=False,
            must_change=False,
            db=str(DB_PATH),
        )
        handle_admin(admin_args)
        return

    check_prerequisites()
    check_database()
    check_windows_collector_permissions()
    launch_services()


if __name__ == "__main__":
    main()
