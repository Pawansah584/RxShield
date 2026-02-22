/**
 * RxShield - Client-side Authentication Assistant
 * Matches requirements in ui/auth.py
 */
/**
 * Confirm and remove a user via the admin API.
 * Called by the Remove button in the Verified Personnel list.
 */
function confirmRemoveUser(username) {
    if (!window.confirm(`Do you want to remove ${username}?`)) return;

    fetch('/admin/remove-user', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'username=' + encodeURIComponent(username)
    })
    .then(function(res) { return res.json(); })
    .then(function(data) {
        if (data.status === 'success') {
            window.alert(username + ' removed!');
            window.location.reload();
        } else {
            window.alert('Error: ' + data.message);
        }
    })
    .catch(function(err) {
        console.error(err);
        window.alert('Network error occurred');
    });
}

document.addEventListener('DOMContentLoaded', () => {
    const passwordInput = document.querySelector('input[type="password"]');
    const loginForm = document.querySelector('form');

    if (passwordInput) {
        // Create strength meter element dynamically
        const meterContainer = document.createElement('div');
        meterContainer.id = 'password-strength-meter';
        meterContainer.innerHTML = `
            <div class="meter-bar" style="height: 5px; background: #eee; margin-top: 5px; border-radius: 3px;">
                <div id="strength-fill" style="height: 100%; width: 0%; transition: 0.3s; border-radius: 3px;"></div>
            </div>
            <small id="strength-text" style="font-size: 0.75rem; color: #666;"></small>
        `;
        passwordInput.parentNode.appendChild(meterContainer);

        passwordInput.addEventListener('input', () => {
            const val = passwordInput.value;
            let score = 0;
            let msg = "";

            if (val.length >= 8) score++;
            if (/[A-Z]/.test(val)) score++;
            if (/[a-z]/.test(val)) score++;
            if (/[0-9]/.test(val)) score++;
            if (/[^A-Za-z0-9]/.test(val)) score++;

            const fill = document.getElementById('strength-fill');
            const text = document.getElementById('strength-text');

            const colors = ['#d32f2f', '#f57c00', '#fbc02d', '#388e3c', '#00a39b'];
            const labels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Excellent (Secure)'];

            fill.style.width = `${(score / 5) * 100}%`;
            fill.style.backgroundColor = colors[score - 1] || '#eee';
            text.innerText = labels[score - 1] || 'Enter a strong password';
            text.style.color = colors[score - 1] || '#666';
        });
    }

    // ========== USERNAME VALIDATION ==========
    const usernameForm = document.getElementById('update-username-form');
    const usernameInput = document.getElementById('new-username-input');
    const usernameMsg = document.getElementById('username-validation-msg');

    const USERNAME_REGEX = /^[A-Za-z0-9_.-]{3,32}$/;
    const BLOCKED_CHARS = /[\/\\:*?"<>|]/;

    function validateUsername(value) {
        if (!value) return 'Username cannot be empty.';
        if (BLOCKED_CHARS.test(value)) return 'Username contains illegal characters (/ \\ : * ? " < > |).';
        if (!USERNAME_REGEX.test(value)) return 'Username must be 3–32 chars: letters, digits, _ . - only.';
        return null;
    }

    if (usernameInput && usernameMsg) {
        usernameInput.addEventListener('input', function() {
            const err = validateUsername(this.value.trim());
            if (err) {
                usernameMsg.textContent = err;
                usernameMsg.style.display = 'block';
                this.style.borderColor = '#dc2626';
            } else {
                usernameMsg.style.display = 'none';
                this.style.borderColor = '';
            }
        });
    }

    if (usernameForm) {
        usernameForm.addEventListener('submit', function(e) {
            const val = usernameInput ? usernameInput.value.trim() : '';
            const err = validateUsername(val);
            if (err) {
                e.preventDefault();
                usernameMsg.textContent = err;
                usernameMsg.style.display = 'block';
                if (usernameInput) usernameInput.style.borderColor = '#dc2626';
            }
        });
    }

    // Forgot Password link → show OTP email section
    var forgotLink = document.getElementById('forgot-pw-link');
    if (forgotLink) {
        forgotLink.addEventListener('click', function(e) {
            e.preventDefault();
            _rxShowSection('otp-email-section');
        });
    }
    // Back link → return to normal change-password form
    var backToLink = document.getElementById('back-to-pw-link');
    if (backToLink) {
        backToLink.addEventListener('click', function(e) {
            e.preventDefault();
            clearInterval(window._rxOtpTimer);
            _rxShowSection('pw-change-section');
        });
    }
});

/* =====================================================
   OTP RECOVERY FLOW — Global functions (onclick safe)
   ===================================================== */
window._rxOtpTimer = null;
window._rxOtpEmail = '';

function _rxShowSection(id) {
    ['pw-change-section', 'otp-email-section', 'otp-reset-section'].forEach(function(sid) {
        var el = document.getElementById(sid);
        if (el) el.style.display = sid === id ? 'block' : 'none';
    });
}

function _rxStartTimer() {
    var secs = 60;
    var display  = document.getElementById('otp-countdown-display');
    var resendTxt = document.getElementById('otp-resend-timer');
    var resendBtn = document.getElementById('otp-resend-btn');
    if (resendBtn) resendBtn.disabled = true;
    clearInterval(window._rxOtpTimer);
    window._rxOtpTimer = setInterval(function() {
        secs--;
        var m = Math.floor(secs / 60);
        var s = (secs % 60).toString().padStart(2, '0');
        var fmt = m + ':' + s;
        if (display)   { display.textContent = fmt; display.style.color = secs <= 30 ? '#dc2626' : '#fbbf24'; }
        if (resendTxt) resendTxt.textContent = fmt;
        if (secs <= 0) {
            clearInterval(window._rxOtpTimer);
            if (display)   { display.textContent = 'Expired'; display.style.color = '#dc2626'; }
            if (resendTxt) resendTxt.textContent = '0:00';
            if (resendBtn) resendBtn.disabled = false;
        }
    }, 1000);
}

function rxRequestOtp() {
    var emailEl = document.getElementById('otp-email-input');
    var errEl   = document.getElementById('otp-email-error');
    var email   = emailEl ? emailEl.value.trim() : '';
    if (!email || !email.includes('@')) {
        if (errEl) { errEl.textContent = 'Please enter a valid email address.'; errEl.style.display = 'block'; }
        return;
    }
    if (errEl) errEl.style.display = 'none';
    window._rxOtpEmail = email;
    var btn = document.getElementById('send-otp-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Sending\u2026'; }

    fetch('/request-password-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'recovery_email=' + encodeURIComponent(email)
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fas fa-paper-plane"></i> Send OTP'; }
        if (data.status === 'success') {
            _rxShowSection('otp-reset-section');
            _rxStartTimer();
        } else {
            if (errEl) { errEl.textContent = data.message; errEl.style.display = 'block'; }
        }
    })
    .catch(function() {
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fas fa-paper-plane"></i> Send OTP'; }
        if (errEl) { errEl.textContent = 'Network error. Please try again.'; errEl.style.display = 'block'; }
    });
}

function rxResendOtp() {
    var resetErr = document.getElementById('otp-reset-error');
    var btn = document.getElementById('otp-resend-btn');
    if (btn) btn.disabled = true;

    fetch('/request-password-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'recovery_email=' + encodeURIComponent(window._rxOtpEmail)
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.status === 'success') {
            _rxStartTimer();
            if (resetErr) {
                resetErr.textContent = '\u2713 New OTP sent!';
                resetErr.style.color = '#10b981';
                resetErr.style.display = 'block';
                setTimeout(function() { resetErr.style.display = 'none'; resetErr.style.color = '#dc2626'; }, 3000);
            }
        } else {
            if (resetErr) { resetErr.textContent = data.message; resetErr.style.color = '#dc2626'; resetErr.style.display = 'block'; }
            if (btn) btn.disabled = false;
        }
    })
    .catch(function() { if (btn) btn.disabled = false; });
}

function rxResetWithOtp() {
    var code      = (document.getElementById('otp-code-input')  || {}).value || '';
    var newPw     = (document.getElementById('otp-new-pw')      || {}).value || '';
    var confirmPw = (document.getElementById('otp-confirm-pw')  || {}).value || '';
    var errEl     = document.getElementById('otp-reset-error');

    if (!code || code.length !== 6) {
        if (errEl) { errEl.textContent = 'Please enter the 6-digit OTP.'; errEl.style.display = 'block'; }
        return;
    }
    if (!newPw || newPw !== confirmPw) {
        if (errEl) { errEl.textContent = 'Passwords do not match.'; errEl.style.display = 'block'; }
        return;
    }
    if (errEl) errEl.style.display = 'none';

    var btn = document.getElementById('otp-reset-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Verifying\u2026'; }

    fetch('/reset-password-with-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'otp_code=' + encodeURIComponent(code) +
              '&new_pw=' + encodeURIComponent(newPw) +
              '&confirm_pw=' + encodeURIComponent(confirmPw)
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fas fa-shield-halved"></i> Reset Password'; }
        if (data.status === 'success') {
            clearInterval(window._rxOtpTimer);
            if (window.RxToast) {
                window.RxToast.success('Password updated successfully!', 'Done');
            }
            setTimeout(function() {
                window.location.href = data.redirect_url || window.location.pathname;
            }, 800);
        } else {
            if (errEl) { errEl.textContent = data.message; errEl.style.display = 'block'; }
        }
    })
    .catch(function() {
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fas fa-shield-halved"></i> Reset Password'; }
        if (errEl) { errEl.textContent = 'Network error. Please try again.'; errEl.style.display = 'block'; }
    });
}

function _rxTogglePw(inputId, iconEl) {
    var inp = document.getElementById(inputId);
    if (!inp) return;
    var isHidden = inp.type === 'password';
    inp.type = isHidden ? 'text' : 'password';
    var icon = iconEl.querySelector('i');
    if (icon) {
        icon.className = isHidden ? 'fas fa-eye-slash' : 'fas fa-eye';
    }
}

function _rxCheckPwMatch() {
    var newPw     = (document.getElementById('otp-new-pw')     || {}).value || '';
    var confirmPw = (document.getElementById('otp-confirm-pw') || {}).value || '';
    var hint      = document.getElementById('otp-pw-match-hint');
    if (!hint) return;
    if (!confirmPw) { hint.style.display = 'none'; return; }
    if (newPw === confirmPw) {
        hint.textContent = '\u2713 Passwords match';
        hint.style.color = '#22c55e';
    } else {
        hint.textContent = '\u2717 Passwords do not match';
        hint.style.color = '#ef4444';
    }
    hint.style.display = 'block';
}

function rxSaveEmail() {
    var emailEl = document.getElementById('recovery-email-field');
    var msgEl   = document.getElementById('recovery-email-msg');
    var email   = emailEl ? emailEl.value.trim() : '';
    if (!email || !email.includes('@')) {
        if (msgEl) { msgEl.textContent = 'Please enter a valid email address.'; msgEl.style.color = '#dc2626'; }
        return;
    }
    fetch('/update-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'recovery_email=' + encodeURIComponent(email)
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (msgEl) {
            msgEl.textContent = data.message;
            msgEl.style.color  = data.status === 'success' ? '#10b981' : '#dc2626';
        }
    })
    .catch(function() {
        if (msgEl) { msgEl.textContent = 'Network error.'; msgEl.style.color = '#dc2626'; }
    });
}