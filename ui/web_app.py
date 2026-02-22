#!/usr/bin/env python3
"""
RxShield - FastAPI Web Application

Web-based GUI for Admin, Doctor, and Pharmacist roles. Provides secure session
management, role-based access control, and interactive prescription workflows.

Author: Pawan Kumar Sah (https://github.com/Pawansah584)
License: MIT
"""
from __future__ import annotations

import os
import json
import secrets
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Form, HTTPException, Depends, status, UploadFile, File, BackgroundTasks
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from ui.auth import UserStore, ROLE_ADMIN, ROLE_DOCTOR, ROLE_PHARMACIST
from ui.workflows import Workflows
from core.exceptions import CryptoError, PKIError

import asyncio

app = FastAPI(title="RxShield Secure Healthcare Portal")
wf = Workflows()
store = UserStore(Path("vault/users.json"))


# Bridge auth events to encrypted audit logs
def _auth_audit_callback(operation: str, status: str, username: str, details: str | None) -> None:
    wf.db.log_audit(
        actor_role=username,
        operation=operation,
        status=status,
        details=details,
    )

store.register_audit_callback(_auth_audit_callback)


def _find_rxp_by_uuid(uuid_str: str) -> Path:
    """Locate a .rxp file in prescriptions/ whose JSON contains the given UUID."""
    prescriptions_dir = Path("prescriptions")
    if not prescriptions_dir.exists():
        raise FileNotFoundError("No prescriptions directory found.")
    uuid_clean = uuid_str.strip()
    for f in sorted(prescriptions_dir.glob("*.rxp"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if data.get("prescription_uuid") == uuid_clean:
                return f
        except Exception:
            continue
    raise FileNotFoundError(f"No prescription found with UUID: {uuid_clean}")


async def _delayed_delete(path: Path, delay: int = 90) -> None:
    """Delete a file after `delay` seconds (used as a FastAPI BackgroundTask)."""
    await asyncio.sleep(delay)
    try:
        if path.exists():
            path.unlink()
    except Exception:
        pass

templates = Jinja2Templates(directory="ui/templates")
app.mount("/static", StaticFiles(directory="ui/static"), name="static")

# Paths exempt from the forced-password-change wall
_PW_CHANGE_BYPASS = {
    "/", "/login", "/logout",
    "/change-password",
    "/request-password-otp", "/reset-password-with-otp",
    "/update-email",
    "/forgot/request-otp", "/forgot/reset",
}

@app.middleware("http")
async def enforce_password_change(request: Request, call_next):
    """Block all protected routes until the user changes a temporary password."""
    path = request.url.path
    if path.startswith("/static") or path in _PW_CHANGE_BYPASS:
        return await call_next(request)
    # SessionMiddleware is added after this decorator (outermost), so session is populated
    session = request.scope.get("session", {})
    if session.get("must_change_pw"):
        from starlette.responses import RedirectResponse as _RR
        return _RR("/change-password", status_code=303)
    return await call_next(request)

# SessionMiddleware must be added AFTER @app.middleware so it wraps outermost
# and populates request.scope["session"] before our middleware reads it.
app.add_middleware(SessionMiddleware, secret_key="rxshield-secure-session-key")

def get_current_user(request: Request):
    user = request.session.get("user")
    return user if user else None

@app.get("/", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})

@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ok, role_or_msg = store.verify(username, password)
    if not ok:
        return templates.TemplateResponse("login.html", {"request": request, "error": role_or_msg})
    
    request.session["user"] = username
    request.session["role"] = role_or_msg

    if store.requires_password_change(username):
        request.session["must_change_pw"] = True
        return RedirectResponse(url="/change-password", status_code=status.HTTP_303_SEE_OTHER)

    request.session["must_change_pw"] = False
    return RedirectResponse(url=f"/{role_or_msg}", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/?msg=LoggedOut", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/change-password", response_class=HTMLResponse)
async def change_password_page(request: Request, user=Depends(get_current_user)):
    if not user: return RedirectResponse("/")
    # Forced change: render the dedicated minimal modal page so the user
    # cannot navigate to any dashboard feature before setting a new password.
    if request.session.get("must_change_pw"):
        return templates.TemplateResponse("force_change_password.html", {
            "request": request,
            "username": user,
            "role": request.session.get("role", ""),
        })
    # Normal (voluntary) change from the settings panel inside the dashboard.
    return templates.TemplateResponse("dashboard.html", {
        "request": request, "user": user, "session": request.session,
        "show_pw_change": True,
        "user_email": store.get_email(user) or "",
        "force_pw_change": False,
    })

@app.post("/change-password")
async def change_password(
    request: Request,
    old_pw: str = Form(None),
    new_pw: str = Form(...),
    confirm_pw: str = Form(...),
    user=Depends(get_current_user)
):
    if not user: raise HTTPException(status_code=403)

    is_forced = bool(request.session.get("must_change_pw"))
    role = request.session.get("role")

    def _error(msg: str):
        if is_forced:
            return templates.TemplateResponse("force_change_password.html", {
                "request": request,
                "username": user,
                "role": role,
                "error": msg,
            })
        return templates.TemplateResponse("dashboard.html", {
            "request": request, "user": user, "session": request.session,
            "error": msg, "show_pw_change": True,
        })

    if new_pw != confirm_pw:
        return _error("Passwords do not match.")

    ok, msg = store.validate_password_strength(new_pw)
    if not ok:
        return _error(msg)

    # For non-forced changes, require old password for vault re-encryption
    if not is_forced and old_pw:
        ok_v, _ = store.verify(user, old_pw)
        if not ok_v:
            return _error("Current password is incorrect.")
        # Re-encrypt vault keys with new password if applicable
        try:
            wf.reencrypt_user_vault(user, role, old_pw, new_pw)
        except Exception:
            pass  # Vault may not exist for all users

    store.set_password(username=user, password=new_pw, role=role, must_change_password=False)
    wf.db.log_audit(
        actor_role=(role.capitalize() if role else "System"),
        operation="CHANGE_PASSWORD",
        status="SUCCESS",
        details=f"User '{user}' successfully changed their password.",
    )
    request.session["must_change_pw"] = False
    return RedirectResponse(url=f"/{role}?msg=PasswordUpdated", status_code=status.HTTP_303_SEE_OTHER)

@app.post("/update-username")
async def update_username(
    request: Request,
    password: str = Form(...),
    new_username: str = Form(...),
    user=Depends(get_current_user)
):
    if not user:
        raise HTTPException(status_code=403)

    # Verify current password
    ok, _ = store.verify(user, password)
    if not ok:
        return templates.TemplateResponse("dashboard.html", {
            "request": request, "user": user, "session": request.session,
            "show_pw_change": True, "username_error": "Incorrect password."
        })

    # Validate new username
    ok_u, msg_u = store.validate_username(new_username)
    if not ok_u:
        return templates.TemplateResponse("dashboard.html", {
            "request": request, "user": user, "session": request.session,
            "show_pw_change": True, "username_error": msg_u
        })

    if new_username == user:
        return templates.TemplateResponse("dashboard.html", {
            "request": request, "user": user, "session": request.session,
            "show_pw_change": True, "username_error": "New username is the same as current."
        })

    old_username = user
    role = request.session.get("role")

    # Rename role-specific files if they exist
    try:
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

        store.rename_user(old_username, new_username)
    except Exception as e:
        return templates.TemplateResponse("dashboard.html", {
            "request": request, "user": user, "session": request.session,
            "show_pw_change": True, "username_error": f"Rename failed: {e}"
        })

    wf.db.log_audit(
        actor_role=(role.capitalize() if role else "System"),
        operation="UPDATE_USERNAME",
        status="SUCCESS",
        details=f"User '{old_username}' renamed to '{new_username}'.",
    )
    request.session["user"] = new_username
    return RedirectResponse(url=f"/{role}?msg=UsernameUpdated", status_code=status.HTTP_303_SEE_OTHER)

@app.post("/update-email")
async def update_email(
    request: Request,
    recovery_email: str = Form(...),
    user=Depends(get_current_user)
):
    if not user:
        raise HTTPException(status_code=403)
    email = recovery_email.strip().lower()
    if not email or "@" not in email:
        return JSONResponse({"status": "error", "message": "Invalid email address."})
    try:
        store.set_email(user, email)
        role = request.session.get("role")
        wf.db.log_audit(
            actor_role=(role.capitalize() if role else "System"),
            operation="UPDATE_EMAIL",
            status="SUCCESS",
            details=f"User '{user}' updated their recovery email.",
        )
        return JSONResponse({"status": "success", "message": "Recovery email saved."})
    except Exception as e:
        return JSONResponse({"status": "error", "message": str(e)})

@app.post("/request-password-otp")
async def request_password_otp(
    request: Request,
    recovery_email: str = Form(...),
    user=Depends(get_current_user)
):
    if not user:
        raise HTTPException(status_code=403)
    code = str(secrets.randbelow(900000) + 100000)  # guaranteed 6 digits
    try:
        store.set_otp(user, code)
        wf.send_recovery_email(recovery_email.strip(), code)
        role = request.session.get("role")
        wf.db.log_audit(
            actor_role=(role.capitalize() if role else "System"),
            operation="REQUEST_OTP",
            status="SUCCESS",
            details=f"User '{user}' requested a password-reset OTP.",
        )
    except Exception as e:
        err_str = str(e)
        if "535" in err_str or "BadCredentials" in err_str or "Username and Password" in err_str:
            msg = "SMTP authentication failed. Make sure RXSHIELD_SMTP_PASS is a Gmail App Password (not your regular password). Generate one at myaccount.google.com → Security → App Passwords."
        elif "534" in err_str or "less secure" in err_str.lower():
            msg = "Gmail blocked the login. Enable 2-Step Verification on your Google account, then create an App Password."
        else:
            msg = "Could not send OTP. Check your SMTP settings in .env."
        return JSONResponse({"status": "error", "message": msg})
    return JSONResponse({"status": "success", "message": "OTP sent to your email."})

# ── PRE-LOGIN FORGOT PASSWORD ENDPOINTS (no session required) ──────────────

@app.post("/forgot/request-otp")
async def forgot_request_otp(
    request: Request,
    username: str = Form(...),
    recovery_email: str = Form(...),
):
    """Pre-login: verify username + recovery email match, then email a reset OTP."""
    username = username.strip()
    email = recovery_email.strip().lower()
    if not username or not email or "@" not in email:
        return JSONResponse({"status": "error", "message": "Please provide a valid username and email."})
    # Generic error to avoid username enumeration
    _generic_err = JSONResponse({"status": "error", "message": "No account with that username and email combination was found."})
    if username not in store.list_users():
        return _generic_err
    stored_email = store.get_email(username)
    if not stored_email or stored_email.lower() != email:
        return _generic_err
    code = str(secrets.randbelow(900000) + 100000)
    try:
        store.set_otp(username, code)
        wf.send_recovery_email(email, code)
        wf.db.log_audit(
            actor_role=username,
            operation="FORGOT_PASSWORD_OTP",
            status="SUCCESS",
            details=f"Pre-login password-reset OTP requested for user '{username}'.",
        )
    except Exception as e:
        err_str = str(e)
        if "535" in err_str or "BadCredentials" in err_str or "Username and Password" in err_str:
            msg = "SMTP authentication failed. Make sure RXSHIELD_SMTP_PASS is a Gmail App Password."
        elif "534" in err_str or "less secure" in err_str.lower():
            msg = "Gmail blocked the login. Enable 2-Step Verification and create an App Password."
        else:
            msg = "Could not send OTP. Check your SMTP settings."
        return JSONResponse({"status": "error", "message": msg})
    return JSONResponse({"status": "success", "message": "OTP sent to your recovery email."})


@app.post("/forgot/reset")
async def forgot_reset_password(
    request: Request,
    username: str = Form(...),
    otp_code: str = Form(...),
    new_pw: str = Form(...),
    confirm_pw: str = Form(...),
):
    """Pre-login: verify OTP for username, then reset password."""
    username = username.strip()
    if not username:
        return JSONResponse({"status": "error", "message": "Username is required."})
    if new_pw != confirm_pw:
        return JSONResponse({"status": "error", "message": "Passwords do not match."})
    ok_p, msg_p = store.validate_password_strength(new_pw)
    if not ok_p:
        return JSONResponse({"status": "error", "message": msg_p})
    ok_otp, msg_otp = store.verify_otp(username, otp_code.strip())
    if not ok_otp:
        return JSONResponse({"status": "error", "message": msg_otp})
    role = store.get_role(username)
    if not role:
        return JSONResponse({"status": "error", "message": "User not found."})
    store.set_password(username=username, password=new_pw, role=role, must_change_password=False)
    store.set_requires_new_cert(username, True)
    wf.db.log_audit(
        actor_role=username,
        operation="FORGOT_PASSWORD_RESET",
        status="SUCCESS",
        details=f"User '{username}' reset their password via pre-login OTP flow.",
    )
    return JSONResponse({
        "status": "success",
        "message": "Password reset successfully. Please log in with your new password.",
    })


@app.post("/reset-password-with-otp")
async def reset_password_with_otp(
    request: Request,
    otp_code: str = Form(...),
    new_pw: str = Form(...),
    confirm_pw: str = Form(...),
    user=Depends(get_current_user)
):
    if not user:
        raise HTTPException(status_code=403)
    if new_pw != confirm_pw:
        return JSONResponse({"status": "error", "message": "Passwords do not match."})
    ok_p, msg_p = store.validate_password_strength(new_pw)
    if not ok_p:
        return JSONResponse({"status": "error", "message": msg_p})
    ok_otp, msg_otp = store.verify_otp(user, otp_code.strip())
    if not ok_otp:
        return JSONResponse({"status": "error", "message": msg_otp})
    role = request.session.get("role")
    store.set_password(username=user, password=new_pw, role=role, must_change_password=False)
    # Flag user for new certificate issuance since old vault cannot be decrypted
    store.set_requires_new_cert(user, True)
    wf.db.log_audit(
        actor_role=(role.capitalize() if role else "System"),
        operation="RESET_PASSWORD_OTP",
        status="SUCCESS",
        details=f"User '{user}' successfully reset their password via OTP.",
    )
    request.session["must_change_pw"] = False
    return JSONResponse({
        "status": "success",
        "message": "Password updated. Note: You may need a new certificate issued since your old vault is no longer accessible.",
        "redirect_url": f"/{role}",
        "requires_new_cert": True
    })

# --- API ROUTE: UUID LOOKUP FROM QR SCAN ---
@app.get("/api/find-rxp")
async def find_rxp_by_uuid(uuid: str, user=Depends(get_current_user)):
    """Look up a .rxp file on the server by prescription UUID (used by QR/barcode scan)."""
    if not user:
        return JSONResponse(status_code=403, content={"error": "Unauthorized"})
    uuid_clean = uuid.strip()
    if not uuid_clean:
        return JSONResponse({"found": False, "message": "UUID is empty."})
    try:
        rxp_path = _find_rxp_by_uuid(uuid_clean)
        return JSONResponse({"found": True, "filename": rxp_path.name, "uuid": uuid_clean})
    except FileNotFoundError:
        return JSONResponse({"found": False, "message": f"No prescription found for UUID: {uuid_clean}"})


@app.get("/api/get-rxp/{uuid}")
async def get_rxp_file(uuid: str, user=Depends(get_current_user)):
    """Serve a .rxp file by UUID so the browser can load it into the pharmacist form."""
    if not user:
        return JSONResponse(status_code=403, content={"error": "Unauthorized"})
    try:
        rxp_path = _find_rxp_by_uuid(uuid.strip())
        return FileResponse(
            path=str(rxp_path),
            media_type="application/octet-stream",
            filename=rxp_path.name,
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Prescription not found.")


# --- API ROUTE FOR LIVE ACTIVITY LOGS ---
@app.get("/api/live-logs")
async def get_live_logs(request: Request, user=Depends(get_current_user)):
    """Provides the live ephemeral activity logs to the dashboard sidebar.
    
    Role-based filtering:
    - Admin: sees ALL activities (full audit trail)
    - Doctor: sees only their own signing/export activities
    - Pharmacist: sees only their own verification activities
    """
    if not user: return JSONResponse(status_code=403, content={"error": "Unauthorized"})
    
    role = request.session.get("role")
    all_logs = wf.get_live_logs()
    
    # Admin sees everything
    if role == ROLE_ADMIN:
        return JSONResponse(content={"logs": all_logs})
    
    # Doctor and Pharmacist see only their own activities
    filtered_logs = [
        log for log in all_logs 
        if log.get("actor_role") == user
    ]
    
    return JSONResponse(content={"logs": filtered_logs})

# --- ADMIN ROUTES ---
@app.get("/admin", response_class=HTMLResponse)
async def admin_dashboard(request: Request, user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: return RedirectResponse("/")
    return templates.TemplateResponse("dashboard.html", {
        "request": request, "user": user, "session": request.session, "users_list": store.list_users()
    })

@app.post("/admin/create-user")
async def create_user(request: Request, new_username: str = Form(...), new_password: str = Form(...), new_role: str = Form(...), must_change: bool = Form(False), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        store.create_user(username=new_username.strip(), password=new_password, role=new_role, must_change_password=must_change)
        wf.db.log_audit(
            actor_role="Admin",
            operation="CREATE_USER",
            status="SUCCESS",
            details=f"Created new {new_role} user: {new_username.strip()}",
        )
        return RedirectResponse(url="/admin?msg=UserCreated", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/admin/reset-password")
async def reset_password(request: Request, target_user: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        role = store.get_role(target_user)
        store.set_password(username=target_user, password="RxShieldTemp123!", role=role, must_change_password=True)
        wf.db.log_audit(
            actor_role="Admin",
            operation="ADMIN_RESET_PASSWORD",
            status="SUCCESS",
            details=f"Admin reset password for user '{target_user}' (role: {role}).",
        )
        return RedirectResponse(url="/admin?msg=ResetSuccess", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/admin/delete-user")
async def delete_user(request: Request, target_user: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        store.delete_user(target_user)
        wf.db.log_audit(
            actor_role="Admin",
            operation="DELETE_USER",
            status="SUCCESS",
            details=f"Admin deleted user '{target_user}'.",
        )
        return {"status": "success", "message": f"{target_user} removed!"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/admin/remove-user")
async def remove_user(request: Request, username: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN:
        raise HTTPException(status_code=403)
    if username.strip().lower() == "admin":
        return JSONResponse({"status": "error", "message": "Cannot remove the admin account."})
    try:
        store.delete_user(username.strip())
        wf.db.log_audit(
            actor_role="Admin",
            operation="DELETE_USER",
            status="SUCCESS",
            details=f"Admin removed user '{username.strip()}'.",
        )
        return JSONResponse({"status": "success", "message": "User removed"})
    except Exception as e:
        return JSONResponse({"status": "error", "message": str(e)})

@app.post("/admin/init-ca")
async def init_ca(request: Request, cn: str = Form(...), password: str = Form(...), days: int = Form(3650), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        wf.init_root_ca(ca_common_name=cn, ca_passphrase=password, validity_days=days, actor_role="Admin")
        return RedirectResponse(url="/admin?msg=CAInit", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/admin/issue-cert")
async def issue_certificate(request: Request, ee_cn: str = Form(...), ca_pass: str = Form(...), ee_pass: str = Form(...), ee_type: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        if ee_type == "doctor": wf.issue_doctor_cert(ee_cn, ca_pass, ee_pass, actor_role="Admin")
        else: wf.issue_pharmacist_cert(ee_cn, ca_pass, ee_pass, actor_role="Admin")
        return RedirectResponse(url="/admin?msg=CertIssued", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/admin/revoke-cert")
async def revoke_certificate(request: Request, serial: str = Form(...), reason: str = Form(None), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        # Protection: Block Root CA revocation
        from cryptography import x509
        root_ca_path = Path("certs/root_ca.crt")
        if root_ca_path.exists():
            root_cert = x509.load_pem_x509_certificate(root_ca_path.read_bytes())
            root_serial = format(root_cert.serial_number, "X")
            if serial.upper() == root_serial.upper():
                return JSONResponse(
                    status_code=400,
                    content={"status": "error", "message": "Cannot revoke Root CA - this would invalidate the entire PKI trust chain. Root CA must remain trusted for all certificates to work."}
                )
        
        wf.revoke_cert(cert_serial=serial, reason=reason, actor_role="Admin")
        return RedirectResponse(url="/admin?msg=CertRevoked", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.get("/api/list-certificates")
async def list_certificates_api(request: Request, user=Depends(get_current_user)):
    """List all issued certificates with their serial numbers for Admin revocation UI."""
    if not user or request.session.get("role") != ROLE_ADMIN:
        raise HTTPException(status_code=403)
    
    from cryptography import x509
    certificates = []
    
    # Check Root CA
    root_ca_path = Path("certs/root_ca.crt")
    if root_ca_path.exists():
        try:
            cert_pem = root_ca_path.read_bytes()
            cert = x509.load_pem_x509_certificate(cert_pem)
            cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
            serial_hex = format(cert.serial_number, "X")
            not_after = cert.not_valid_after_utc.strftime("%Y-%m-%d") if hasattr(cert, 'not_valid_after_utc') else str(cert.not_valid_after)[:10]
            certificates.append({
                "name": cn,
                "type": "Root CA",
                "serial": serial_hex,
                "expires": not_after,
                "path": str(root_ca_path)
            })
        except Exception:
            pass
    
    # Check Doctor certificates
    doctors_dir = Path("certs/doctors")
    if doctors_dir.exists():
        for cert_file in doctors_dir.glob("*.crt"):
            try:
                cert_pem = cert_file.read_bytes()
                cert = x509.load_pem_x509_certificate(cert_pem)
                cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
                serial_hex = format(cert.serial_number, "X")
                not_after = cert.not_valid_after_utc.strftime("%Y-%m-%d") if hasattr(cert, 'not_valid_after_utc') else str(cert.not_valid_after)[:10]
                certificates.append({
                    "name": cn,
                    "type": "Doctor",
                    "serial": serial_hex,
                    "expires": not_after,
                    "path": str(cert_file)
                })
            except Exception:
                pass
    
    # Check Pharmacist certificates
    pharmacists_dir = Path("certs/pharmacists")
    if pharmacists_dir.exists():
        for cert_file in pharmacists_dir.glob("*.crt"):
            try:
                cert_pem = cert_file.read_bytes()
                cert = x509.load_pem_x509_certificate(cert_pem)
                cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
                serial_hex = format(cert.serial_number, "X")
                not_after = cert.not_valid_after_utc.strftime("%Y-%m-%d") if hasattr(cert, 'not_valid_after_utc') else str(cert.not_valid_after)[:10]
                certificates.append({
                    "name": cn,
                    "type": "Pharmacist",
                    "serial": serial_hex,
                    "expires": not_after,
                    "path": str(cert_file)
                })
            except Exception:
                pass
    
    return JSONResponse({"certificates": certificates})

@app.post("/admin/get-logs")
async def get_audit_logs(request: Request, ca_password: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_ADMIN: raise HTTPException(status_code=403)
    try:
        logs = wf.admin_read_audit_logs(ca_passphrase=ca_password, actor_role="Admin")
        return {"status": "success", "logs": logs}
    except Exception as e:
        return {"status": "error", "message": str(e)}

# --- DOCTOR ROUTES ---
@app.get("/doctor", response_class=HTMLResponse)
async def doctor_dashboard(request: Request, user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_DOCTOR: return RedirectResponse("/")
    return templates.TemplateResponse("dashboard.html", {
        "request": request, "user": user, "session": request.session,
        "template": wf.payload_template(),
        "template_json": json.dumps(wf.payload_template(), indent=4)
    })

@app.get("/api/prescription-template")
async def prescription_template_api(user=Depends(get_current_user)):
    if not user: raise HTTPException(status_code=403)
    return JSONResponse(wf.payload_template())

@app.get("/api/list-pharmacists")
async def list_pharmacists_api(user=Depends(get_current_user)):
    """List all pharmacists who have issued certificates."""
    if not user: raise HTTPException(status_code=403)
    pharmacists = []
    for username in store.list_users():
        if store.get_role(username) == ROLE_PHARMACIST:
            cert_path = Path(f"certs/pharmacists/{username}.crt")
            if cert_path.exists():
                pharmacists.append({"username": username, "cert_path": str(cert_path)})
    return JSONResponse(pharmacists)

@app.post("/doctor/sign")
async def sign_prescription(request: Request, payload: str = Form(...), doc_key_pass: str = Form(...), otp: str = Form(...), pharmacist: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_DOCTOR: raise HTTPException(status_code=403)
    try:
        pharmacist_cert = Path(f"certs/pharmacists/{pharmacist}.crt")
        if not pharmacist_cert.exists():
            return {"status": "error", "message": f"Certificate not found for pharmacist: {pharmacist}"}
        pkg, out_path = wf.doctor_sign_encrypt(
            payload=json.loads(payload), doctor_cert_path=Path(f"certs/doctors/{user}.crt"), 
            doctor_key_enc_path=Path(f"vault/doctors/{user}.key.enc"), doctor_key_passphrase=doc_key_pass,
            pharmacist_cert_path=pharmacist_cert, otp_code=otp, actor_role="Doctor"
        )
        return {"status": "success", "message": f"RxP Created: {out_path}", "uuid": pkg.prescription_uuid}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/doctor/export")
async def export_for_patient(
    request: Request,
    background_tasks: BackgroundTasks,
    rxp_uuid: str = Form(...),
    otp: str = Form(...),
    export_format: str = Form("rxp"),
    user=Depends(get_current_user),
):
    if not user or request.session.get("role") != ROLE_DOCTOR:
        raise HTTPException(status_code=403)
    try:
        rxp_path = _find_rxp_by_uuid(rxp_uuid)
        res = wf.doctor_export_for_patient(
            rxp_path=rxp_path,
            otp_code=otp,
            actor_role="Doctor",
            export_format=export_format,
        )
        output_path = res.rxp_copy_path
        if export_format == "pdf":
            media_type = "application/pdf"
        else:
            media_type = "application/octet-stream"
        filename = output_path.name
        # Schedule the exported file for deletion 90 s after it's been served
        background_tasks.add_task(_delayed_delete, output_path, 90)
        return FileResponse(
            path=str(output_path),
            media_type=media_type,
            filename=filename,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except FileNotFoundError as e:
        return JSONResponse({"status": "error", "message": str(e)})
    except Exception as e:
        return JSONResponse({"status": "error", "message": str(e)})

# --- PHARMACIST ROUTES ---
@app.get("/pharmacist", response_class=HTMLResponse)
async def pharmacist_dashboard(request: Request, user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_PHARMACIST: return RedirectResponse("/")
    return templates.TemplateResponse("dashboard.html", {
        "request": request, "user": user, "session": request.session
    })

@app.post("/pharmacist/process")
async def process_prescription(request: Request, rxp_file: UploadFile = File(...), otp: str = Form(...), pharm_pass: Optional[str] = Form(None), action: str = Form(...), user=Depends(get_current_user)):
    if not user or request.session.get("role") != ROLE_PHARMACIST: raise HTTPException(status_code=403)
    temp_path = Path(f"temp_{rxp_file.filename}")
    with open(temp_path, "wb") as f: f.write(await rxp_file.read())
    try:
        if action == "verify":
            pkg = wf.pharmacist_verify(rxp_path=temp_path, otp_code=otp, actor_role="Pharmacist")
            return {"status": "success", "message": "Verification Passed", "uuid": pkg.prescription_uuid}
        
        key_path = Path(f"vault/pharmacists/{user}.key.enc")
        if action == "decrypt":
            payload = wf.pharmacist_decrypt(temp_path, key_path, pharm_pass, otp, actor_role="Pharmacist")
            return {"status": "success", "payload": payload}
        else:
            payload = wf.pharmacist_redeem(temp_path, key_path, pharm_pass, otp, actor_role="Pharmacist")
            return {"status": "success", "message": "Redeemed Successfully", "payload": payload}
    except Exception as e:
        return {"status": "error", "message": str(e)}
    finally:
        if temp_path.exists(): os.remove(temp_path)