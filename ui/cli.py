#!/usr/bin/env python3
"""
RxShield - Command Line Interface

Role-based CLI for Admin, Doctor, and Pharmacist operations. Supports user
management, PKI operations, prescription signing/verification, and audit logs.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Dict

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from .auth import ROLE_ADMIN, ROLE_DOCTOR, ROLE_PHARMACIST, UserStore
from .workflows import Workflows

# Global rich console instance
console = Console()
# Separate stderr console for audit/diagnostic messages so stdout stays clean
# (important for `doctor template > file.json` and similar redirections)
err_console = Console(stderr=True)

# Medical Blue - RxShield primary accent color
MEDICAL_BLUE = "#005eb8"


def _clear_screen() -> None:
    # Requirement: erase current CLI output (does NOT touch audit logs)
    if not sys.stdout.isatty():
        return
    try:
        os.system("cls" if os.name == "nt" else "clear")
    except Exception:
        # fallback ANSI
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def _read_password_masked(prompt: str) -> str:
    """
    Read a password from stdin, showing '*' for each character typed.

    - Windows: uses msvcrt.getwch()
    - POSIX : uses termios + tty.setraw()
    - Fallback: getpass.getpass() if stdin/stdout aren't TTYs
    """
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        # Non-interactive environment; don't attempt raw terminal operations.
        return getpass.getpass(prompt)

    sys.stdout.write(prompt)
    sys.stdout.flush()

    buf: list[str] = []

    if os.name == "nt":
        # Windows
        import msvcrt  # type: ignore

        while True:
            ch = msvcrt.getwch()

            # Enter
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                return "".join(buf)

            # Ctrl+C
            if ch == "\x03":
                sys.stdout.write("\n")
                sys.stdout.flush()
                raise KeyboardInterrupt

            # Backspace
            if ch in ("\b", "\x7f"):
                if buf:
                    buf.pop()
                    # erase last '*'
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue

            # Ignore special keys (arrows, function keys)
            if ch in ("\x00", "\xe0"):
                _ = msvcrt.getwch()
                continue

            # Printable chars
            if ch.isprintable():
                buf.append(ch)
                sys.stdout.write("*")
                sys.stdout.flush()

    else:
        # POSIX (Linux/macOS)
        import termios
        import tty

        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            while True:
                ch = sys.stdin.read(1)

                # Enter
                if ch in ("\r", "\n"):
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return "".join(buf)

                # Ctrl+C
                if ch == "\x03":
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise KeyboardInterrupt

                # Backspace (varies by terminal)
                if ch in ("\x7f", "\b"):
                    if buf:
                        buf.pop()
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
                    continue

                # Printable chars
                if ch.isprintable():
                    buf.append(ch)
                    sys.stdout.write("*")
                    sys.stdout.flush()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _read_password(prompt: str) -> str:
    # Replaces getpass.getpass() so CLI shows **** while typing
    return _read_password_masked(prompt)


def _load_payload(path: Path) -> Dict[str, Any]:
    """
    Load JSON payload from file, tolerating common Windows/PowerShell encodings.
    """
    import json

    last_err: Exception | None = None
    for enc in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            return json.loads(path.read_text(encoding=enc))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            last_err = e
            continue

    raise ValueError(
        f"Failed to parse JSON payload at '{path}'. "
        f"Save as UTF-8 or ensure valid JSON. Last error: {last_err}"
    )


def _dump_payload(obj: Any) -> str:
    import json
    return json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True)


def _require_role(actual_role: str, allowed: set[str]) -> None:
    if actual_role not in allowed:
        raise SystemExit(f"Access denied for role '{actual_role}'. Required: {', '.join(sorted(allowed))}.")


def _ephemeral_log_callback(log_data: Dict[str, Any]) -> None:
    """
    Catches the plaintext broadcast from database.py before encryption
    and prints it to stderr as an ephemeral session log with rich colors.
    Writing to stderr keeps stdout clean so `doctor template > file.json` works.
    """
    op = log_data.get("operation", "N/A")
    st = log_data.get("status", "N/A")
    details = log_data.get("details") or ""
    
    if st == "SUCCESS":
        status_text = "[bold green]SUCCESS[/bold green]"
    else:
        status_text = "[bold red]FAIL[/bold red]"
    
    err_console.print(f"  [dim][Session Audit][/dim] {status_text} [cyan]{op}[/cyan]: {details}")


def _rename_user_files(old_username: str, new_username: str, role: str) -> None:
    """Rename certificate and key files when username changes."""
    if role == ROLE_DOCTOR:
        pairs = [
            (Path(f"certs/doctors/{old_username}.crt"), Path(f"certs/doctors/{new_username}.crt")),
            (Path(f"vault/doctors/{old_username}.key.enc"), Path(f"vault/doctors/{new_username}.key.enc")),
        ]
    elif role == ROLE_PHARMACIST:
        pairs = [
            (Path(f"certs/pharmacists/{old_username}.crt"), Path(f"certs/pharmacists/{new_username}.crt")),
            (Path(f"vault/pharmacists/{old_username}.key.enc"), Path(f"vault/pharmacists/{new_username}.key.enc")),
        ]
    else:
        pairs = []

    for old_path, new_path in pairs:
        if old_path.exists():
            os.rename(old_path, new_path)
            console.print(f"  [dim]Renamed:[/dim] {old_path} -> {new_path}")


def run_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="rxshield",
        description="RxShield CLI - Secure Healthcare Prescription System"
    )
    parser.add_argument(
        "--user",
        default=os.environ.get("RXSHIELD_USER"),
        help="Username (from vault/users.json). Falls back to RXSHIELD_USER env var."
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("RXSHIELD_PASSWORD"),
        help="Password. Falls back to RXSHIELD_PASSWORD env var (omit to be prompted)."
    )
    parser.add_argument("--clear", action="store_true", help="Clear the terminal on start")

    sub = parser.add_subparsers(dest="cmd", required=True)

    # -------- user commands --------
    p_user = sub.add_parser("user", help="User management")
    s_user = p_user.add_subparsers(dest="user_cmd", required=True)

    s_user.add_parser("list", help="List users (no login changes)")

    p_add = s_user.add_parser("add", help="Add user (admin-only)")
    p_add.add_argument("--username", required=True)
    p_add.add_argument("--role", required=True, choices=[ROLE_DOCTOR, ROLE_PHARMACIST])
    p_add.add_argument("--must-change", action="store_true", help="Force change password on first login")
    p_add.add_argument("--temp-password", default=None, help="Temp password (omit to prompt)")

    p_passwd = s_user.add_parser("passwd", help="Change/reset password")
    p_passwd.add_argument("--username", required=True, help="Target username")
    p_passwd.add_argument("--must-change", action="store_true", help="(admin) Force change on next login")
    p_passwd.add_argument("--new-password", default=None, help="New password (omit to prompt)")

    p_unlock = s_user.add_parser("unlock", help="Unlock user (admin-only)")
    p_unlock.add_argument("--username", required=True)

    # NEW: update-email command
    p_update_email = s_user.add_parser("update-email", help="Update recovery email for a user")
    p_update_email.add_argument("--username", required=True, help="Target username")
    p_update_email.add_argument("--email", required=True, help="Recovery email address")

    # NEW: request-otp command
    p_request_otp = s_user.add_parser("request-otp", help="Request OTP for password recovery")
    p_request_otp.add_argument("--username", required=True, help="Target username")
    p_request_otp.add_argument("--email", required=True, help="Email to send OTP to")

    # NEW: reset-otp command
    p_reset_otp = s_user.add_parser("reset-otp", help="Reset password using OTP")
    p_reset_otp.add_argument("--username", required=True, help="Target username")
    p_reset_otp.add_argument("--otp", required=True, help="6-digit OTP code")
    p_reset_otp.add_argument("--new-password", default=None, help="New password (omit to prompt)")

    # NEW: rename command
    p_rename = s_user.add_parser("rename", help="Rename a user (admin-only)")
    p_rename.add_argument("--old-username", required=True, help="Current username")
    p_rename.add_argument("--new-username", required=True, help="New username")

    # NEW: delete command
    p_delete = s_user.add_parser("delete", help="Delete a user (admin-only)")
    p_delete.add_argument("--username", required=True, help="Username to delete")

    # -------- admin pki --------
    p_admin = sub.add_parser("admin", help="PKI administration (admin-only)")
    s_admin = p_admin.add_subparsers(dest="admin_cmd", required=True)

    p_init = s_admin.add_parser("init-ca", help="Initialize Root CA")
    p_init.add_argument("--cn", required=True, help="CA common name")
    p_init.add_argument("--validity-days", type=int, default=3650)
    p_init.add_argument("--ca-passphrase", default=None)

    p_issue_d = s_admin.add_parser("issue-doctor", help="Issue doctor certificate")
    p_issue_d.add_argument("--cn", required=True)
    p_issue_d.add_argument("--validity-days", type=int, default=825)
    p_issue_d.add_argument("--ca-passphrase", default=None)
    p_issue_d.add_argument("--doctor-key-passphrase", default=None)

    p_issue_p = s_admin.add_parser("issue-pharmacist", help="Issue pharmacist certificate")
    p_issue_p.add_argument("--cn", required=True)
    p_issue_p.add_argument("--validity-days", type=int, default=825)
    p_issue_p.add_argument("--ca-passphrase", default=None)
    p_issue_p.add_argument("--pharmacist-key-passphrase", default=None)

    p_revoke = s_admin.add_parser("revoke", help="Revoke certificate")
    p_revoke.add_argument("--serial", required=True, help="Certificate serial (hex)")
    p_revoke.add_argument("--reason", default=None)

    # View encrypted audit logs
    p_view = s_admin.add_parser("view-logs", help="Verify and decrypt audit logs")
    p_view.add_argument("--ca-passphrase", default=None)

    # -------- doctor --------
    p_doc = sub.add_parser("doctor", help="Doctor operations (doctor-only)")
    s_doc = p_doc.add_subparsers(dest="doctor_cmd", required=True)

    s_doc.add_parser("template", help="Print prescription JSON template")

    p_sign = s_doc.add_parser("sign-encrypt", help="Sign + encrypt payload -> .rxp")
    p_sign.add_argument("--payload", required=True, type=Path)
    p_sign.add_argument("--doctor-cert", required=True, type=Path)
    p_sign.add_argument("--doctor-key", required=True, type=Path)
    p_sign.add_argument("--doctor-key-passphrase", default=None)
    p_sign.add_argument("--pharm-cert", required=True, type=Path)
    p_sign.add_argument("--otp", default=None, help="6-digit OTP (omit to generate)")
    p_sign.add_argument("--outdir", default="prescriptions")

    p_export = s_doc.add_parser("export-patient", help="Export .rxp + OTP artifact for patient")
    p_export.add_argument("--rxp", required=True, type=Path)
    p_export.add_argument("--otp", required=True)
    p_export.add_argument("--outdir", required=True, type=Path)
    p_export.add_argument("--format", choices=["rxp", "pdf"], default="rxp", help="Export format")

    # -------- pharmacist --------
    p_ph = sub.add_parser("pharmacist", help="Pharmacist operations (pharmacist-only)")
    s_ph = p_ph.add_subparsers(dest="pharm_cmd", required=True)

    p_v = s_ph.add_parser("verify", help="Verify .rxp (cert+signature+replay+OTP)")
    p_v.add_argument("--rxp", required=True, type=Path)
    p_v.add_argument("--otp", required=True)
    p_v.add_argument("--max-age", type=int, default=86400)
    p_v.add_argument("--no-replay-db", action="store_true", help="Disable nonce registry enforcement")
    p_v.add_argument("--allow-multi-redeem", action="store_true", help="Disable single redemption enforcement")

    p_d = s_ph.add_parser("decrypt", help="Verify + decrypt payload")
    p_d.add_argument("--rxp", required=True, type=Path)
    p_d.add_argument("--otp", required=True)
    p_d.add_argument("--pharm-key", required=True, type=Path)
    p_d.add_argument("--pharm-key-passphrase", default=None)

    p_r = s_ph.add_parser("redeem", help="Verify + decrypt + mark redeemed (single dispense)")
    p_r.add_argument("--rxp", required=True, type=Path)
    p_r.add_argument("--otp", required=True)
    p_r.add_argument("--pharm-key", required=True, type=Path)
    p_r.add_argument("--pharm-key-passphrase", default=None)

    args = parser.parse_args(argv)

    if args.clear:
        _clear_screen()

    # Check for required --user (with env fallback)
    if not args.user:
        console.print("[bold red]Error:[/bold red] --user is required (or set RXSHIELD_USER env var)")
        return 2

    store = UserStore(Path("vault/users.json"))
    wf = Workflows()
    
    # Register the ephemeral logging callback directly with the database manager
    wf.db.register_audit_callback(_ephemeral_log_callback)

    # Bridge auth events to encrypted audit logs
    def _auth_audit_callback(operation: str, status: str, username: str, details: str | None) -> None:
        wf.db.log_audit(
            actor_role=username,
            operation=operation,
            status=status,
            details=details,
        )
    store.register_audit_callback(_auth_audit_callback)

    # Handle OTP-based password reset without requiring current password
    if args.cmd == "user" and args.user_cmd == "reset-otp":
        target = args.username
        otp_code = args.otp
        new_pw = args.new_password or _read_password("New password: ")
        
        # Validate new password
        ok_p, msg_p = store.validate_password_strength(new_pw)
        if not ok_p:
            console.print(f"[bold red]Error:[/bold red] {msg_p}")
            return 1
        
        # Verify OTP
        ok_otp, msg_otp = store.verify_otp(target, otp_code)
        if not ok_otp:
            console.print(f"[bold red]Error:[/bold red] {msg_otp}")
            return 1
        
        # Set new password
        target_role = store.get_role(target) or ROLE_DOCTOR
        store.set_password(username=target, password=new_pw, role=target_role, must_change_password=False)
        
        # Flag for new certificate since old vault cannot be decrypted
        store.set_requires_new_cert(target, True)
        
        console.print(Panel(
            "[bold green]Password reset successful![/bold green]\n\n"
            "[yellow]Note:[/yellow] Your old vault keys cannot be recovered.\n"
            "A new certificate will need to be issued by an administrator.",
            title="OTP Reset Complete",
            border_style="green"
        ))
        return 0

    # Handle request-otp without requiring current password authentication
    if args.cmd == "user" and args.user_cmd == "request-otp":
        target = args.username
        email = args.email.strip()
        
        if not email or "@" not in email:
            console.print("[bold red]Error:[/bold red] Invalid email address.")
            return 1
        
        # Check if user exists
        if target not in store.list_users():
            console.print("[bold red]Error:[/bold red] User not found.")
            return 1
        
        # Generate and store OTP
        code = str(secrets.randbelow(900000) + 100000)  # guaranteed 6 digits
        
        with console.status("[bold green]Generating OTP and sending email...[/bold green]"):
            try:
                store.set_otp(target, code)
                wf.send_recovery_email(email, code)
            except Exception as e:
                console.print(f"[bold red]Error:[/bold red] {e}")
                return 1
        
        console.print(Panel(
            f"[bold green]OTP sent to {email}[/bold green]\n\n"
            "The code expires in [yellow]60 seconds[/yellow].\n"
            f"Use: [cyan]rxshield --user {target} user reset-otp --username {target} --otp <code> --new-password <pw>[/cyan]",
            title="OTP Requested",
            border_style="cyan"
        ))
        return 0

    password = args.password if args.password is not None else _read_password("Password: ")
    ok, role_or_msg = store.verify(args.user, password)
    if not ok:
        console.print(f"[bold red]Authentication failed:[/bold red] {role_or_msg}")
        return 2
    role = role_or_msg

    # Must-change enforcement for ALL roles:
    must_change = store.requires_password_change(args.user)
    is_self_passwd = (args.cmd == "user" and args.user_cmd == "passwd" and args.username == args.user)
    if must_change and not is_self_passwd:
        console.print("[bold yellow]Password change required before any other action.[/bold yellow]")
        console.print(f"Run: [cyan]rxshield --user {args.user} user passwd --username {args.user}[/cyan]")
        return 3

    try:
        # ---------- dispatch ----------
        if args.cmd == "user":
            if args.user_cmd == "list":
                _require_role(role, {ROLE_ADMIN})
                table = Table(
                    title=f"[bold {MEDICAL_BLUE}]RxShield Users[/bold {MEDICAL_BLUE}]",
                    show_header=True,
                    header_style=f"bold {MEDICAL_BLUE}",
                    border_style=MEDICAL_BLUE
                )
                table.add_column("Username", style="cyan", justify="left", min_width=20)
                table.add_column("Role", style="green", justify="center")
                table.add_column("Status", justify="center")
                table.add_column("Email", style="dim", justify="left")
                
                for u in store.list_users():
                    u_role = store.get_role(u) or "unknown"
                    mc = "[yellow]must-change[/yellow]" if store.requires_password_change(u) else "[green]active[/green]"
                    locked, remaining = store.is_locked(u)
                    if locked:
                        if remaining == -1:
                            mc = "[bold red]PERM-LOCKED[/bold red]"
                        else:
                            mc = f"[red]locked ({remaining}s)[/red]"
                    email = store.get_email(u) or "-"
                    
                    role_color = {"admin": "red", "doctor": "blue", "pharmacist": "magenta"}.get(u_role, "white")
                    table.add_row(u, f"[{role_color}]{u_role}[/{role_color}]", mc, email)
                
                console.print(table)
                return 0

            if args.user_cmd == "add":
                _require_role(role, {ROLE_ADMIN})
                new_pw = args.temp_password or _read_password("Temp password: ")
                store.create_user(
                    username=args.username,
                    password=new_pw,
                    role=args.role,
                    must_change_password=bool(args.must_change),
                )
                console.print(f"[bold green]Created user:[/bold green] {args.username} ([cyan]{args.role}[/cyan])")
                return 0

            if args.user_cmd == "unlock":
                _require_role(role, {ROLE_ADMIN})
                store.unlock_user(username=args.username)
                console.print(f"[bold green]Unlocked user:[/bold green] {args.username}")
                return 0

            if args.user_cmd == "passwd":
                target = args.username
                new_pw = args.new_password or _read_password("New password: ")

                if target == args.user:
                    # Self-service change: MUST verify old password first
                    old_pw = _read_password("Current password: ")
                    ok_update, msg_update = store.update_credentials(
                        username=target,
                        old_password=old_pw,
                        new_password=new_pw,
                    )
                    if not ok_update:
                        console.print(f"[bold red]Error:[/bold red] {msg_update}")
                        return 1
                    console.print(f"[bold green]Password updated (self).[/bold green]")
                    return 0

                # Admin reset for others
                _require_role(role, {ROLE_ADMIN})
                target_role = store.get_role(target) or ROLE_DOCTOR
                store.set_password(
                    username=target,
                    password=new_pw,
                    role=target_role,
                    must_change_password=bool(args.must_change),
                )
                console.print(f"[bold green]Password updated for:[/bold green] {target}")
                return 0

            if args.user_cmd == "update-email":
                target = args.username
                email = args.email.strip()
                
                # Users can update their own email, admins can update any
                if target != args.user:
                    _require_role(role, {ROLE_ADMIN})
                
                if not email or "@" not in email:
                    console.print("[bold red]Error:[/bold red] Invalid email address.")
                    return 1
                
                store.set_email(target, email)
                console.print(f"[bold green]Recovery email updated for:[/bold green] {target} -> [cyan]{email}[/cyan]")
                return 0

            if args.user_cmd == "rename":
                _require_role(role, {ROLE_ADMIN})
                old_username = args.old_username
                new_username = args.new_username
                
                # Get role before rename
                target_role = store.get_role(old_username)
                if not target_role:
                    console.print(f"[bold red]Error:[/bold red] User '{old_username}' not found.")
                    return 1
                
                with console.status(f"[bold green]Renaming user {old_username} -> {new_username}...[/bold green]"):
                    # Rename in user store
                    store.rename_user(old_username, new_username)
                    
                    # Rename certificate and key files
                    _rename_user_files(old_username, new_username, target_role)
                
                console.print(f"[bold green]User renamed:[/bold green] {old_username} -> [cyan]{new_username}[/cyan]")
                return 0

            if args.user_cmd == "delete":
                _require_role(role, {ROLE_ADMIN})
                target = args.username
                
                if target.lower() == "admin":
                    console.print("[bold red]Error:[/bold red] Cannot delete the admin user.")
                    return 1
                
                store.delete_user(target)
                console.print(f"[bold green]User deleted:[/bold green] {target}")
                return 0

        if args.cmd == "admin":
            _require_role(role, {ROLE_ADMIN})

            if args.admin_cmd == "init-ca":
                ca_pass = args.ca_passphrase or _read_password("CA passphrase: ")
                
                with console.status("[bold green]Initializing Root CA (RSA-4096)...[/bold green]"):
                    cert_path, key_path = wf.init_root_ca(
                        ca_common_name=args.cn,
                        ca_passphrase=ca_pass,
                        validity_days=args.validity_days,
                        actor_role="Admin",
                    )
                
                console.print(Panel(
                    f"[bold green]Root CA initialized successfully![/bold green]\n\n"
                    f"[cyan]Certificate:[/cyan] {cert_path}\n"
                    f"[cyan]Key (encrypted):[/cyan] {key_path}",
                    title="CA Initialized",
                    border_style="green"
                ))
                return 0

            if args.admin_cmd == "issue-doctor":
                ca_pass = args.ca_passphrase or _read_password("CA passphrase: ")
                doc_pass = args.doctor_key_passphrase or _read_password("Doctor key passphrase: ")
                
                with console.status(f"[bold green]Issuing doctor certificate for '{args.cn}'...[/bold green]"):
                    cert_path, key_path, serial = wf.issue_doctor_cert(
                        doctor_common_name=args.cn,
                        ca_passphrase=ca_pass,
                        doctor_key_passphrase=doc_pass,
                        actor_role="Admin",
                    )
                
                console.print(Panel(
                    f"[bold green]Doctor certificate issued![/bold green]\n\n"
                    f"[cyan]Serial:[/cyan] {serial}\n"
                    f"[cyan]Certificate:[/cyan] {cert_path}\n"
                    f"[cyan]Key (encrypted):[/cyan] {key_path}",
                    title="Certificate Issued",
                    border_style="blue"
                ))
                return 0

            if args.admin_cmd == "issue-pharmacist":
                ca_pass = args.ca_passphrase or _read_password("CA passphrase: ")
                ph_pass = args.pharmacist_key_passphrase or _read_password("Pharmacist key passphrase: ")
                
                with console.status(f"[bold green]Issuing pharmacist certificate for '{args.cn}'...[/bold green]"):
                    cert_path, key_path, serial = wf.issue_pharmacist_cert(
                        pharmacist_common_name=args.cn,
                        ca_passphrase=ca_pass,
                        pharmacist_key_passphrase=ph_pass,
                        actor_role="Admin",
                    )
                
                console.print(Panel(
                    f"[bold green]Pharmacist certificate issued![/bold green]\n\n"
                    f"[cyan]Serial:[/cyan] {serial}\n"
                    f"[cyan]Certificate:[/cyan] {cert_path}\n"
                    f"[cyan]Key (encrypted):[/cyan] {key_path}",
                    title="Certificate Issued",
                    border_style="magenta"
                ))
                return 0

            if args.admin_cmd == "revoke":
                wf.revoke_cert(cert_serial=args.serial, reason=args.reason, actor_role="Admin")
                console.print(f"[bold green]Revoked certificate:[/bold green] serial={args.serial}")
                return 0

            if args.admin_cmd == "view-logs":
                ca_pass = args.ca_passphrase or _read_password("CA passphrase: ")
                console.print("[dim]Verifying hash chain and decrypting logs...[/dim]")
                
                try:
                    with console.status("[bold green]Decrypting audit logs...[/bold green]"):
                        logs = wf.admin_read_audit_logs(ca_passphrase=ca_pass, actor_role="Admin")
                    
                    if not logs:
                        console.print("[yellow]No audit logs found.[/yellow]")
                        return 0
                    
                    table = Table(
                        title=f"[bold {MEDICAL_BLUE}]Audit Logs (Decrypted)[/bold {MEDICAL_BLUE}]",
                        show_header=True,
                        header_style=f"bold {MEDICAL_BLUE}",
                        border_style=MEDICAL_BLUE,
                        show_lines=True
                    )
                    table.add_column("ID", style="dim", justify="right", width=4)
                    table.add_column("Timestamp", style="cyan", justify="left", min_width=20)
                    table.add_column("Operation", style="yellow", justify="left")
                    table.add_column("Status", justify="center")
                    table.add_column("Actor", style="blue", justify="center")
                    table.add_column("Details", style="dim", justify="left", max_width=40)
                    
                    for log in logs:
                        log_id = str(log.get("id", ""))
                        timestamp = log.get("timestamp", "")[:19]  # Truncate for display
                        operation = log.get("operation", "N/A")
                        status = log.get("status", "N/A")
                        actor = str(log.get("actor_role") or "N/A")
                        
                        # Build details string
                        details_parts = []
                        if log.get("prescription_uuid"):
                            details_parts.append(f"Rx:{log['prescription_uuid'][:8]}...")
                        if log.get("cert_serial"):
                            details_parts.append(f"Cert:{log['cert_serial'][:12]}...")
                        if log.get("details"):
                            details_parts.append(log["details"][:30])
                        details = " | ".join(details_parts) if details_parts else "-"
                        
                        # Color status
                        if status == "SUCCESS":
                            status_display = "[green]SUCCESS[/green]"
                        else:
                            status_display = "[red]FAIL[/red]"
                        
                        table.add_row(log_id, timestamp, operation, status_display, actor, details)
                    
                    console.print(table)
                    console.print(f"\n[dim]Total entries: {len(logs)}[/dim]")
                    
                except Exception as e:
                    console.print(f"[bold red]Error:[/bold red] Failed to read audit logs: {e}")
                    return 1
                return 0

        if args.cmd == "doctor":
            _require_role(role, {ROLE_DOCTOR})

            if args.doctor_cmd == "template":
                # Use plain print() so `doctor template > file.json` produces
                # clean UTF-8 JSON without any ANSI escape codes.
                print(_dump_payload(wf.payload_template()))
                return 0

            if args.doctor_cmd == "sign-encrypt":
                otp = args.otp or wf.generate_otp()
                doc_key_pass = args.doctor_key_passphrase or _read_password("Doctor key passphrase: ")
                payload = _load_payload(args.payload)
                
                with console.status("[bold green]Signing with RSA-PSS and encrypting with AES-256-GCM...[/bold green]"):
                    pkg, out_path = wf.doctor_sign_encrypt(
                        payload=payload,
                        doctor_cert_path=args.doctor_cert,
                        doctor_key_enc_path=args.doctor_key,
                        doctor_key_passphrase=doc_key_pass,
                        pharmacist_cert_path=args.pharm_cert,
                        otp_code=otp,
                        actor_role="Doctor",
                        out_dir=args.outdir,
                    )
                
                console.print(Panel(
                    f"[bold green]Prescription package created![/bold green]\n\n"
                    f"[cyan]Path:[/cyan] {out_path}\n"
                    f"[cyan]UUID:[/cyan] {pkg.prescription_uuid}\n"
                    f"[cyan]Nonce:[/cyan] {pkg.nonce}\n"
                    f"[cyan]Issued:[/cyan] {pkg.issued_at}\n"
                    f"[yellow]OTP:[/yellow] [bold]{otp}[/bold]",
                    title="Prescription Signed & Encrypted",
                    border_style="green"
                ))
                return 0

            if args.doctor_cmd == "export-patient":
                export_format = getattr(args, "format", "rxp")
                res = wf.doctor_export_for_patient(
                    rxp_path=args.rxp,
                    otp_code=args.otp,
                    export_dir=args.outdir,
                    actor_role="Doctor",
                    export_format=export_format,
                )
                console.print(Panel(
                    f"[bold green]Export created![/bold green]\n\n"
                    f"[cyan]UUID:[/cyan] {res.prescription_uuid}\n"
                    f"[cyan]Format:[/cyan] {res.export_format}\n"
                    f"[cyan]File:[/cyan] {res.rxp_copy_path}\n"
                    f"[cyan]Directory:[/cyan] {res.export_dir}",
                    title="Patient Export",
                    border_style="cyan"
                ))
                return 0

        if args.cmd == "pharmacist":
            _require_role(role, {ROLE_PHARMACIST})

            if args.pharm_cmd == "verify":
                pkg = wf.pharmacist_verify(
                    rxp_path=args.rxp,
                    otp_code=args.otp,
                    actor_role="Pharmacist",
                    max_age_seconds=args.max_age,
                    enforce_nonce_registry=not args.no_replay_db,
                    enforce_single_redemption=not args.allow_multi_redeem,
                )
                console.print(Panel(
                    f"[bold green]Verification OK![/bold green]\n\n"
                    f"[cyan]UUID:[/cyan] {pkg.prescription_uuid}\n"
                    f"[cyan]Nonce:[/cyan] {pkg.nonce}\n"
                    f"[cyan]Issued:[/cyan] {pkg.issued_at}",
                    title="Prescription Verified",
                    border_style="green"
                ))
                return 0

            if args.pharm_cmd == "decrypt":
                ph_pass = args.pharm_key_passphrase or _read_password("Pharmacist key passphrase: ")
                payload = wf.pharmacist_decrypt(
                    rxp_path=args.rxp,
                    pharmacist_key_enc_path=args.pharm_key,
                    pharmacist_key_passphrase=ph_pass,
                    otp_code=args.otp,
                    actor_role="Pharmacist",
                )
                console.print(_dump_payload(payload))
                return 0

            if args.pharm_cmd == "redeem":
                ph_pass = args.pharm_key_passphrase or _read_password("Pharmacist key passphrase: ")
                payload = wf.pharmacist_redeem(
                    rxp_path=args.rxp,
                    pharmacist_key_enc_path=args.pharm_key,
                    pharmacist_key_passphrase=ph_pass,
                    otp_code=args.otp,
                    actor_role="Pharmacist",
                )
                console.print("[bold green]Prescription redeemed successfully![/bold green]\n")
                console.print(_dump_payload(payload))
                return 0

        raise SystemExit("Unhandled command.")

    except SystemExit as exc:
        # argparse & role errors
        if isinstance(exc.code, int):
            return exc.code
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1
