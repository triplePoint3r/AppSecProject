// ═══════════════════════════════════════════════════════════════
// sidebar.js — Shared sidebar for all internal pages
// ═══════════════════════════════════════════════════════════════

const NAV_CONFIGS = {
  CUSTOMER: [
    { section: 'Main' },
    { id: 'dashboard',    href: 'dashboard.html',    icon: 'fa-home',          label: 'Dashboard' },
    { id: 'transfer',     href: 'transfer.html',      icon: 'fa-exchange-alt',  label: 'Money Transfer' },
    { id: 'transactions', href: 'transactions.html',  icon: 'fa-list-alt',      label: 'Account Statement' },
    { section: 'Account' },
    { id: 'settings',     href: 'settings.html',      icon: 'fa-cog',           label: 'Settings' },
  ],
  MANAGER: [
    { section: 'Administration' },
    { id: 'admin-dashboard',  href: 'admin-dashboard.html',  icon: 'fa-chart-bar', label: 'Admin Center' },
    { id: 'admin-accounts',   href: 'admin-accounts.html',   icon: 'fa-users',     label: 'Account Management' },
    { id: 'audit-logs',       href: 'audit-logs.html',       icon: 'fa-clipboard-list', label: 'Event Log' },
    { section: 'Account' },
    { id: 'settings',         href: 'settings.html',         icon: 'fa-cog',       label: 'Settings' },
  ],
  AUDITOR: [
    { section: 'Auditing' },
    { id: 'audit-logs', href: 'audit-logs.html', icon: 'fa-clipboard-list', label: 'Event Log' },
    { section: 'Account' },
    { id: 'settings',   href: 'settings.html',   icon: 'fa-cog',           label: 'Settings' },
  ],
};

// Build Sidebar
function buildSidebar(activePageId) {
  // Get user data from sessionStorage
  const userStr = sessionStorage.getItem('user');
  if (!userStr) {
    window.location.href = '../index.html';
    return;
  }
  const user = JSON.parse(userStr);

  // Fill user data
  const abbr = user.fullName.split(' ').map(w => w[0]).join('').slice(0, 2);
  document.getElementById('sidebar-avatar').textContent = abbr;
  document.getElementById('sidebar-name').textContent   = user.fullName;
  document.getElementById('sidebar-role').textContent   = user.role;
  document.getElementById('topbar-avatar').textContent  = abbr;
  document.getElementById('topbar-name').textContent    = user.fullName.split(' ')[0];

  // Build navigation menu
  const nav   = document.getElementById('sidebar-nav');
  const items = NAV_CONFIGS[user.role] || NAV_CONFIGS.CUSTOMER;
  nav.innerHTML = '';

  items.forEach(item => {
    if (item.section) {
      nav.innerHTML += `<div class="nav-section">${item.section}</div>`;
    } else {
      const isActive = item.id === activePageId;
      nav.innerHTML += `
        <a class="nav-item ${isActive ? 'active' : ''}" href="${item.href}">
          <i class="fas ${item.icon}"></i> ${item.label}
        </a>`;
    }
  });
}

// Sign Out
async function doLogout() {
  try {
    // ════════════════════════════════════════════════════════════
    // 🔌 API CONNECTION POINT — LOGOUT
    // ════════════════════════════════════════════════════════════
    // Endpoint : POST /api/auth/logout
    // Sends   : {} (JWT in Header)
    // Receives: { message: 'Signed out' }
    // ════════════════════════════════════════════════════════════
    await api.post('/auth/logout', {});
  } catch (_) {
    // Ignore error — sign out locally regardless
  }

  // Clear local data
  _accessToken = null;
  clearTimeout(_refreshTimer);
  sessionStorage.removeItem('user');
  sessionStorage.removeItem('_token');

  showToast('Signed out securely', 'info');
  setTimeout(() => window.location.href = '../index.html', 1000);
}
