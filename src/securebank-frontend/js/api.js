/* ═══════════════════════════════════════════════════════════════
   api.js — Backend communication layer
   ════════════════════════════════════════════════════════════════
   All requests to the Backend pass through here
   To connect Backend — change API_BASE only
═══════════════════════════════════════════════════════════════ */

// 🔌 ═══════════════════════════════════════════════════════════
//    Main configuration point — change this when connecting Backend
// ═══════════════════════════════════════════════════════════════
const API_BASE = window.ENV?.API_URL || 'http://localhost:5000/api';

// Token stored in memory only — more secure than localStorage
let _accessToken = null;
let _refreshTimer = null;

// ═══════════════════════════════════════════════════════════════
// Main function — all requests pass through here
// ═══════════════════════════════════════════════════════════════
async function apiRequest(method, endpoint, body = null, requiresAuth = true) {
  const headers = { 'Content-Type': 'application/json' };

  // Recover token from sessionStorage if lost from memory (on page navigation)
  if (!_accessToken) {
    _accessToken = sessionStorage.getItem('_token');
  }

  // Attach JWT automatically with every request
  if (requiresAuth && _accessToken) {
    headers['Authorization'] = `Bearer ${_accessToken}`;
  }

  const options = { method, headers, credentials: 'include' };
  if (body) options.body = JSON.stringify(body);

  let res;
  try {
    res = await fetch(`${API_BASE}${endpoint}`, options);
  } catch {
    throw { status: 0, message: 'No server connection' };
  }

  // Token expired → refresh automatically
  // But don't refresh if request is mfa/verify since 401 here = wrong code, not expired token
  if (res.status === 401 && requiresAuth && !endpoint.includes('mfa/verify')) {
    const refreshed = await _tryRefreshToken();
    if (refreshed) return apiRequest(method, endpoint, body, requiresAuth);
    _handleExpiredSession();
    return;
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw { status: res.status, message: data.error || 'An error occurred' };
  return data;
}

// Refresh Access Token when expired
async function _tryRefreshToken() {
  try {
    const data = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST', credentials: 'include'
    }).then(r => r.json());

    _accessToken = data.accessToken || data.access_token;
    _scheduleRefresh();
    return true;
  } catch {
    return false;
  }
}

// Schedule refresh 1 minute before Token expires
function _scheduleRefresh() {
  clearTimeout(_refreshTimer);
  _refreshTimer = setTimeout(_tryRefreshToken, 14 * 60 * 1000);
}

// Session expired → back to Login page
function _handleExpiredSession() {
  _accessToken = null;
  clearTimeout(_refreshTimer);
  showToast('Session expired — redirecting to sign in', 'warning');
  setTimeout(() => window.location.href = '../index.html', 2000);
}

// Shortcuts for use in pages
const api = {
  get: (ep, auth = true) => apiRequest('GET', ep, null, auth),
  post: (ep, body, auth = true) => apiRequest('POST', ep, body, auth),
  put: (ep, body) => apiRequest('PUT', ep, body),
  del: (ep) => apiRequest('DELETE', ep),
};

// ═══════════════════════════════════════════════════════════════
// Toast — notification messages (used across all pages)
// ═══════════════════════════════════════════════════════════════
function showToast(msg, type = 'info') {
  let wrap = document.getElementById('toast-wrap');
  if (!wrap) {
    wrap = document.createElement('div');
    wrap.id = 'toast-wrap';
    wrap.className = 'toast-wrap';
    document.body.appendChild(wrap);
  }
  const icons = {
    success: 'fa-check-circle',
    danger: 'fa-exclamation-circle',
    warning: 'fa-exclamation-triangle',
    info: 'fa-info-circle'
  };
  const t = document.createElement('div');
  t.className = `toast toast-${type}`;
  t.innerHTML = `<i class="fas ${icons[type]}"></i><span>${msg}</span>`;
  wrap.appendChild(t);
  setTimeout(() => {
    t.style.cssText = 'opacity:0;transform:translateY(8px);transition:all .3s';
    setTimeout(() => t.remove(), 300);
  }, 3500);
}

// ═══════════════════════════════════════════════════════════════
// Toggle Password Visibility
// ═══════════════════════════════════════════════════════════════
function togglePw(inputId, iconId) {
  const inp = document.getElementById(inputId);
  const ico = document.getElementById(iconId);
  if (inp.type === 'password') {
    inp.type = 'text';
    ico.className = 'fas fa-eye-slash eye';
  } else {
    inp.type = 'password';
    ico.className = 'fas fa-eye eye';
  }
}

// ═══════════════════════════════════════════════════════════════
// Format Date
// ═══════════════════════════════════════════════════════════════
function formatDate(iso) {
  return new Date(iso).toLocaleString('en-US', {
    day: 'numeric', month: 'short',
    hour: '2-digit', minute: '2-digit'
  });
}

function formatAmount(amount) {
  return '$' + parseFloat(amount).toLocaleString('en-US', {
    minimumFractionDigits: 2
  });
}
