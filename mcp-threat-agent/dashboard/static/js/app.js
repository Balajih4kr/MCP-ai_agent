/**
 * app.js – MCP Threat Agent Dashboard
 * Full interactive logic: auth, live polling, charts, views
 */

'use strict';

// ── Config ──────────────────────────────────────────────────────────────────
const API_BASE = window.location.origin.includes(':8080') ? window.location.origin.replace(':8080', ':8000') : window.location.origin;
const API = `${API_BASE}/api/v1`;
const WS_URL = `${API_BASE.replace('http', 'ws')}/ws/events`;
const POLL_MS = 5000;

// ── State ────────────────────────────────────────────────────────────────────
let _token = sessionStorage.getItem('mcp_token') || '';
let _wsConn = null;
let _pollTimer = null;
let _vpnConnected = false;  // Track VPN status

// Chart instances
let _metricChart = null;
let _postureChart = null;
const _metricHistory = { labels: [], cpu: [], mem: [], disk: [] };
const MAX_HISTORY = 40;

// ── Bootstrap ────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    if (_token) showApp();
    else showLogin();

    document.getElementById('login-form').addEventListener('submit', handleLogin);
    document.getElementById('logout-btn').addEventListener('click', handleLogout);

    document.querySelectorAll('.nav-link[data-view]').forEach(link => {
        link.addEventListener('click', e => { e.preventDefault(); switchView(link.dataset.view); });
    });

    document.getElementById('event-severity-filter').addEventListener('change', loadEvents);
    document.getElementById('event-source-filter').addEventListener('change', loadEvents);

    document.getElementById('add-employee-form')?.addEventListener('submit', handleAddEmployee);
});

// ── Auth ─────────────────────────────────────────────────────────────────────
async function handleLogin(e) {
    e.preventDefault();
    const user = document.getElementById('login-user').value.trim();
    const pass = document.getElementById('login-pass').value;
    const errDiv = document.getElementById('login-error');
    errDiv.classList.add('d-none');

    try {
        const body = new URLSearchParams({ username: user, password: pass });
        const res = await fetch(`${API}/auth/token`, { method: 'POST', body });
        if (!res.ok) throw new Error('Authentication failed');
        const data = await res.json();
        _token = data.access_token;
        sessionStorage.setItem('mcp_token', _token);
        showApp();
    } catch (err) {
        errDiv.textContent = err.message;
        errDiv.classList.remove('d-none');
    }
}

function handleLogout() {
    _token = '';
    sessionStorage.removeItem('mcp_token');
    clearInterval(_pollTimer);
    _pollTimer = null;
    if (_wsConn) {
        _wsConn.onclose = null;
        _wsConn.close();
        _wsConn = null;
    }
    // Cleanup charts
    if (_metricChart) { _metricChart.destroy(); _metricChart = null; }
    if (_postureChart) { _postureChart.destroy(); _postureChart = null; }

    document.getElementById('main-app').classList.add('d-none');
    document.getElementById('login-overlay').classList.remove('d-none');
    setAgentStatus('', 'Disconnected');
}

// ── App bootstrap ─────────────────────────────────────────────────────────────
function showLogin() {
    document.getElementById('login-overlay').classList.remove('d-none');
    document.getElementById('main-app').classList.add('d-none');
}

function showApp() {
    document.getElementById('login-overlay').classList.add('d-none');
    document.getElementById('main-app').classList.remove('d-none');
    initCharts();
    connectWebSocket();
    startPolling();
    checkVPNStatus();  // Check VPN on login
    switchView('overview');
}

// ── Navigation ────────────────────────────────────────────────────────────────
function switchView(name) {
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.querySelectorAll('.nav-link[data-view]').forEach(l => l.classList.remove('active'));

    const view = document.getElementById(`view-${name}`);
    if (view) view.classList.add('active');
    document.querySelector(`.nav-link[data-view="${name}"]`)?.classList.add('active');
    document.getElementById('topbar-title').textContent = name.charAt(0).toUpperCase() + name.slice(1);

    // Load data for the activated view
    const loaders = { threats: loadThreats, events: loadEvents, network: loadNetwork, response: loadActions, employees: loadEmployees, notifications: loadNotifications };
    loaders[name]?.();
}

// ── WebSocket ─────────────────────────────────────────────────────────────────
function connectWebSocket() {
    if (_wsConn) return;
    try {
        _wsConn = new WebSocket(WS_URL);
        _wsConn.onopen = () => setAgentStatus('online', 'Agent live');
        _wsConn.onclose = () => { _wsConn = null; setAgentStatus('', 'Reconnecting…'); setTimeout(connectWebSocket, 4000); };
        _wsConn.onerror = () => setAgentStatus('danger', 'WS Error');
        _wsConn.onmessage = msg => {
            const payload = JSON.parse(msg.data);
            if (payload.type === 'event') handleLiveEvent(payload.data);
            if (payload.type === 'status_update') handleStatusUpdate(payload.data);
            if (payload.type === 'internal_notification') handleInternalNotification(payload.data);
        };
    } catch { /* ignore */ }
}

function handleLiveEvent(ev) {
    // Prepend live event to event list if events view is active
    prependEventRow(ev);
}

function handleStatusUpdate(statusData) {
    // Update employee table status dots live
    Object.entries(statusData).forEach(([pubKey, status]) => {
        const row = document.querySelector(`tr[data-pubkey="${pubKey}"]`);
        if (row) {
            const dot = row.querySelector('.status-dot');
            if (dot) dot.className = `status-dot ${status === 'online' ? 'online' : 'offline'}`;
        }
    });
}

// ── Polling ───────────────────────────────────────────────────────────────────
function startPolling() {
    poll(); // immediate first call
    _pollTimer = setInterval(poll, POLL_MS);
}

async function poll() {
    await Promise.allSettled([pollMetrics(), pollThreats()]);
    document.getElementById('last-update').textContent = `Updated ${new Date().toLocaleTimeString()}`;
    // Re-check VPN status periodically
    if (Math.random() < 0.2) checkVPNStatus();  // ~20% chance each poll cycle
}

// ── VPN Status Check ──────────────────────────────────────────────────────────
async function checkVPNStatus() {
    const data = await apiFetch('/vpn/status');
    if (data) {
        _vpnConnected = data.vpn_connected;
        const clientIP = data.client_ip || 'unknown';
        updateVPNIndicator(clientIP);
    }
}

function updateVPNIndicator(clientIP = '10.8.0.x') {
    // Update the nav notification link with VPN lock indicator
    const navNotif = document.getElementById('nav-notifications');
    const personalBar = document.getElementById('vpn-personal-bar');
    const personalStatus = document.getElementById('vpn-personal-status');
    const personalIP = document.getElementById('vpn-personal-ip');

    if (navNotif) {
        let vpnDot = navNotif.querySelector('.vpn-indicator');
        if (!vpnDot) {
            vpnDot = document.createElement('span');
            vpnDot.className = 'vpn-indicator';
            vpnDot.style.cssText = 'margin-left:4px;font-size:0.65rem;';
            navNotif.appendChild(vpnDot);
        }
        if (_vpnConnected) {
            vpnDot.innerHTML = '<i class="bi bi-shield-fill-check" style="color:var(--success)"></i>';
            vpnDot.title = 'VPN Connected';
        } else {
            vpnDot.innerHTML = '<i class="bi bi-shield-lock" style="color:var(--warning)"></i>';
            vpnDot.title = 'VPN Not Connected';
        }
    }

    if (personalBar) {
        personalBar.classList.remove('d-none');
        if (_vpnConnected) {
            personalBar.classList.add('secure');
            personalStatus.innerHTML = '<i class="bi bi-shield-fill-check"></i> SECURE';
            personalIP.textContent = clientIP;
        } else {
            personalBar.classList.remove('secure');
            personalStatus.innerHTML = '<i class="bi bi-shield-lock"></i> UNSECURED';
            personalIP.textContent = clientIP;
        }
    }
}

// ── Metrics ───────────────────────────────────────────────────────────────────
async function pollMetrics() {
    const data = await apiFetch('/metrics');
    if (!data) return;

    updateKPI('kpi-cpu', `${data.cpu_percent?.toFixed(1)}%`, data.cpu_percent, 'kpi-cpu-bar');
    updateKPI('kpi-mem', `${data.mem_percent?.toFixed(1)}%`, data.mem_percent, 'kpi-mem-bar');
    updateKPI('kpi-disk', `${data.disk_percent?.toFixed(1)}%`, data.disk_percent, 'kpi-disk-bar');

    const load = data.load_avg_1m !== undefined
        ? `${data.load_avg_1m.toFixed(2)} / ${data.load_avg_5m.toFixed(2)} / ${data.load_avg_15m.toFixed(2)}`
        : '--';
    document.getElementById('info-load').textContent = load;
    document.getElementById('info-uptime').textContent = formatUptime(data.uptime || 0);

    // Update chart
    const label = new Date().toLocaleTimeString();
    pushHistory(label, data.cpu_percent || 0, data.mem_percent || 0, data.disk_percent || 0);
    updateMetricChart();
}

async function pollThreats() {
    const data = await apiFetch('/threats');
    if (!data) return;

    const score = data.posture?.composite_score ?? 0;
    const sev = data.posture?.severity ?? 'INFO';

    updateKPI('kpi-threat-score', (score * 100).toFixed(0), score * 100, 'kpi-threat-bar');

    const badge = document.getElementById('threat-severity-badge');
    badge.textContent = sev;
    badge.className = 'threat-badge-top ' + sev.toLowerCase();

    const incidents = data.active_incidents || [];
    const tBadge = document.getElementById('threat-badge');
    if (incidents.length > 0) {
        tBadge.textContent = incidents.length;
        tBadge.classList.add('visible');
    } else {
        tBadge.classList.remove('visible');
    }

    updatePostureChart(data.posture?.dimensions || {});
}

// ── Threats view ──────────────────────────────────────────────────────────────
async function loadThreats() {
    const data = await apiFetch('/threats');
    if (!data) return;

    // Incidents table
    const incidents = data.active_incidents || [];
    const container = document.getElementById('incidents-table-container');
    if (!incidents.length) {
        container.innerHTML = '<p class="text-success text-center py-3"><i class="bi bi-shield-check me-2"></i>No active incidents.</p>';
    } else {
        container.innerHTML = `<table class="mc-table">
      <thead><tr><th>ID</th><th>Severity</th><th>Sources</th><th>IPs</th><th>Score</th><th>Events</th><th>Updated</th></tr></thead>
      <tbody>${incidents.map(inc => `
        <tr>
          <td>${inc.id}</td>
          <td><span class="event-sev sev-${inc.severity}">${inc.severity}</span></td>
          <td>${(inc.sources || []).join(', ')}</td>
          <td>${(inc.actor_ips || []).join(', ') || '—'}</td>
          <td>${(inc.composite_score * 100).toFixed(0)}%</td>
          <td>${inc.event_count}</td>
          <td>${new Date(inc.updated_at * 1000).toLocaleTimeString()}</td>
        </tr>`).join('')}
      </tbody></table>`;
    }

    // Posture
    const dims = data.posture?.dimensions || {};
    const pb = document.getElementById('posture-breakdown');
    pb.innerHTML = Object.entries(dims).map(([dim, score]) => {
        const pct = (score * 100).toFixed(1);
        const col = score > .7 ? '#ef4444' : score > .4 ? '#f59e0b' : '#3b82f6';
        return `<div class="posture-row">
      <div class="posture-label"><span>${dim.replace(/_/g, ' ')}</span><span>${pct}%</span></div>
      <div class="posture-bar"><div class="posture-bar-fill" style="width:${pct}%;background:${col}"></div></div>
    </div>`;
    }).join('');
}

// ── Events view ───────────────────────────────────────────────────────────────
async function loadEvents() {
    const sev = document.getElementById('event-severity-filter').value;
    const src = document.getElementById('event-source-filter').value;
    let url = `/events?limit=200`;
    if (sev) url += `&severity=${sev}`;
    if (src) url += `&source=${src}`;

    const data = await apiFetch(url);
    const list = document.getElementById('event-list');
    if (!data?.events?.length) {
        list.innerHTML = '<p class="text-muted text-center py-4">No events found.</p>';
        return;
    }
    list.innerHTML = data.events.map(renderEventRow).join('');
}

function renderEventRow(e) {
    const ipPill = e.data?.remote_ip ? `<span class="badge bg-secondary ms-2" style="font-size:0.65rem">${e.data.remote_ip}</span>` : '';
    return `<div class="event-row">
    <span class="event-sev sev-${e.severity}">${e.severity}</span>
    <div class="event-body">
      <div class="event-type">${e.event_type} <span class="text-muted" style="font-weight:400">— ${e.source}</span> ${ipPill}</div>
      <div class="event-meta">${new Date(e.timestamp * 1000).toLocaleString()} ${e.data?.remote_ip ? '· IP:' + e.data.remote_ip : ''} ${e.data?.pid ? '· PID:' + e.data.pid : ''}</div>
    </div>
    <span class="event-score">${e.threat_score > 0 ? (e.threat_score * 100).toFixed(0) + '%' : ''}</span>
  </div>`;
}

function prependEventRow(ev) {
    const list = document.getElementById('event-list');
    if (!list || list.querySelector('.text-muted')) return;
    const el = document.createElement('div');
    el.innerHTML = renderEventRow(ev);
    list.prepend(el.firstChild);
    // Cap at 500 rows
    while (list.children.length > 500) list.removeChild(list.lastChild);
}

// ── Network view ──────────────────────────────────────────────────────────────
async function loadNetwork() {
    const data = await apiFetch('/network');
    if (!data) return;

    // Connections
    const conns = data.connections || [];
    const ct = document.getElementById('connections-table');
    ct.innerHTML = `<table class="mc-table">
    <thead><tr><th>Local</th><th>Remote IP</th><th>Port</th><th>PID</th></tr></thead>
    <tbody>${conns.slice(0, 50).map(c => `
      <tr>
        <td>${c.local_ip}:${c.local_port}</td>
        <td>${c.remote_ip}</td>
        <td>${c.remote_port}</td>
        <td>${c.pid || '—'}</td>
      </tr>`).join('')}
    </tbody></table>
  ${conns.length > 50 ? `<p class="text-muted small text-end mt-1">…and ${conns.length - 50} more</p>` : ''}`;

    // Blocked IPs
    const blocked = data.blocked_ips || [];
    const bl = document.getElementById('blocked-ips-list');
    if (!blocked.length) {
        bl.innerHTML = '<p class="text-muted text-center py-3">No blocked IPs.</p>';
    } else {
        bl.innerHTML = blocked.map(b => `<div class="ip-chip">
      <div>
        <div>${b.ip}</div>
        <div class="text-muted" style="font-size:.7rem">Expires in ${formatDuration(b.expires_in)}</div>
      </div>
      <div class="ip-chip-actions">
        <button class="btn btn-sm btn-outline-success" onclick="unblockIP('${b.ip}')">Unblock</button>
      </div>
    </div>`).join('');
    }
}

async function blockIPManual() {
    const ip = document.getElementById('block-ip-input').value.trim();
    if (!ip) return;
    await apiFetch('/actions/block', { method: 'POST', body: JSON.stringify({ ip, reason: 'manual' }), headers: { 'Content-Type': 'application/json' } });
    document.getElementById('block-ip-input').value = '';
    setTimeout(loadNetwork, 500);
}

async function unblockIP(ip) {
    await apiFetch('/actions/unblock', { method: 'POST', body: JSON.stringify({ ip }), headers: { 'Content-Type': 'application/json' } });
    setTimeout(loadNetwork, 500);
}

// ── Response view ─────────────────────────────────────────────────────────────
async function loadActions() {
    const data = await apiFetch('/actions');
    const container = document.getElementById('action-log-container');
    const actions = data?.actions || [];
    if (!actions.length) {
        container.innerHTML = '<p class="text-muted text-center py-4">No automated actions taken yet.</p>';
        return;
    }
    container.innerHTML = `<table class="mc-table">
    <thead><tr><th>Time</th><th>Action</th><th>Command</th><th>Status</th><th>Dry Run</th></tr></thead>
    <tbody>${actions.map(a => `
      <tr>
        <td>${new Date(a.timestamp * 1000).toLocaleString()}</td>
        <td>${a.action}</td>
        <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis">${a.cmd}</td>
        <td><span class="event-sev sev-${a.status === 'success' ? 'INFO' : 'HIGH'}">${a.status}</span></td>
        <td>${a.dry_run ? '✓' : '—'}</td>
      </tr>`).join('')}
    </tbody></table>`;
}

// ── Employees view ────────────────────────────────────────────────────────────
async function loadEmployees() {
    const data = await apiFetch('/employees');
    const container = document.getElementById('employees-table-container');
    if (!data || !data.length) {
        container.innerHTML = '<p class="text-muted text-center py-4">No employees registered yet.</p>';
        return;
    }
    container.innerHTML = `<table class="mc-table">
    <thead><tr><th>Status</th><th>ID</th><th>Name</th><th>Email</th><th>WG IP</th><th>Role</th><th>Actions</th></tr></thead>
    <tbody>${data.map(emp => `
      <tr data-pubkey="${emp.public_key}">
        <td><span class="status-dot ${emp.status || 'offline'}"></span></td>
        <td style="font-family:monospace">${emp.id}</td>
        <td>${emp.name}</td>
        <td>${emp.email}</td>
        <td style="font-family:monospace">${emp.wireguard_ip || '—'}</td>
        <td>${emp.role}</td>
        <td>
          <button class="btn btn-sm btn-outline-info me-1" onclick="downloadWGConfig('${emp.id}')" title="Download WG Config">
            <i class="bi bi-download"></i>
          </button>
          <button class="btn btn-sm btn-outline-danger" onclick="deleteEmployee('${emp.id}')">
            <i class="bi bi-trash"></i>
          </button>
        </td>
      </tr>`).join('')}
    </tbody></table>`;
}

async function handleAddEmployee(e) {
    e.preventDefault();
    const btn = e.target.querySelector('button[type="submit"]');
    const oldText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="bi bi-hourglass-split me-1"></i>Adding...';

    const payload = {
        id: document.getElementById('emp-id').value,
        name: document.getElementById('emp-name').value,
        email: document.getElementById('emp-email').value,
        public_key: document.getElementById('emp-pubkey').value,
        wireguard_ip: document.getElementById('emp-wg').value || null,
        role: document.getElementById('emp-role').value
    };

    try {
        const res = await apiFetch('/employees', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (res) {
            document.getElementById('add-employee-form').reset();
            switchView('employees'); // Refresh view
            await loadEmployees();
        } else {
            console.error("Employee addition failed - check server logs.");
        }
    } catch (err) {
        console.error("Error in handleAddEmployee:", err);
    } finally {
        btn.disabled = false;
        btn.innerHTML = oldText;
    }
}

async function deleteEmployee(id) {
    if (!confirm('Remove this team member?')) return;
    await apiFetch(`/employees/${id}`, { method: 'DELETE' });
    loadEmployees();
}

async function downloadWGConfig(empId) {
    try {
        const res = await fetch(`${API}/employees/${empId}/wg-config`, {
            headers: { Authorization: `Bearer ${_token}` }
        });
        if (!res.ok) throw new Error('Failed to fetch config');
        const config = await res.text();

        // Trigger download
        const blob = new Blob([config], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `wg0-${empId}.conf`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    } catch (err) {
        alert('Failed to download WireGuard config: ' + err.message);
    }
}

// ── Notifications view ───────────────────────────────────────────────────────
async function loadNotifications() {
    const data = await apiFetch('/notifications');
    const container = document.getElementById('notifications-container');

    if (!data) {
        container.innerHTML = `<div class="text-muted text-center py-5">
            <i class="bi bi-exclamation-triangle d-block mb-3" style="font-size: 2rem; opacity: 0.3;"></i>
            Failed to load notifications.
        </div>`;
        return;
    }

    // New API returns: { vpn_connected, notifications, vpn_required_count? }
    const vpnConnected = data.vpn_connected;
    const notifications = data.notifications || [];
    const vpnRequiredCount = data.vpn_required_count || 0;
    _vpnConnected = vpnConnected;
    updateVPNIndicator();

    // Update header VPN status text
    const vpnStatusEl = document.getElementById('vpn-status-text');
    const clearBtn = document.getElementById('clear-notif-btn');
    if (vpnStatusEl) {
        if (vpnConnected) {
            vpnStatusEl.innerHTML = '<i class="bi bi-shield-fill-check me-1" style="color:var(--success)"></i>VPN Connected — Full access';
        } else {
            vpnStatusEl.innerHTML = '<i class="bi bi-shield-lock me-1" style="color:var(--warning)"></i>VPN Not Connected — Limited access';
        }
    }
    if (clearBtn) {
        clearBtn.disabled = !vpnConnected;
        clearBtn.title = vpnConnected ? '' : 'VPN required to clear notifications';
    }

    // Build the view header with VPN status
    let vpnBanner = '';
    if (!vpnConnected) {
        vpnBanner = `
            <div class="vpn-gate-banner">
                <div class="vpn-gate-icon">
                    <i class="bi bi-shield-lock-fill"></i>
                </div>
                <div class="vpn-gate-content">
                    <h6 class="mb-1">🔒 VPN Connection Required</h6>
                    <p class="mb-0 small">Connect to <strong>WireGuard VPN</strong> to view <strong>${vpnRequiredCount}</strong> sensitive incident notification${vpnRequiredCount !== 1 ? 's' : ''}.</p>
                    <p class="mb-0 mt-1" style="font-size:0.7rem; color:var(--text-muted);">Only authorized personnel on the VPN subnet (10.8.0.0/24) can access incident details.</p>
                </div>
            </div>`;
    } else {
        vpnBanner = `
            <div class="vpn-connected-banner">
                <i class="bi bi-shield-fill-check me-2"></i>
                <span>VPN Connected — Showing all notifications including sensitive incidents</span>
            </div>`;
    }

    if (!notifications.length && !vpnRequiredCount) {
        container.innerHTML = vpnBanner + `<div class="text-muted text-center py-5">
            <i class="bi bi-bell-slash d-block mb-3" style="font-size: 2rem; opacity: 0.3;"></i>
            No new notifications.
        </div>`;
        updateNotifBadge(0);
        return;
    }

    const unreadCount = notifications.filter(n => !n.read).length;
    updateNotifBadge(unreadCount + vpnRequiredCount);

    const notifHTML = notifications.map(n => `
        <div class="notification-item ${n.read ? 'read' : 'unread'} sev-${(n.severity || 'info').toLowerCase()}">
            <div class="notif-icon">
                <i class="bi bi-${n.severity === 'CRITICAL' ? 'radioactive' : n.severity === 'HIGH' ? 'exclamation-octagon-fill' : 'info-circle-fill'}"></i>
            </div>
            <div class="notif-content">
                <div class="notif-header">
                    <span class="notif-type">${(n.event_type || 'notification').replace(/_/g, ' ')}</span>
                    <span class="notif-time">${new Date((n.timestamp || 0) * 1000).toLocaleString()}</span>
                </div>
                <div class="notif-message">${(n.data && (n.data.message || n.data.reason)) || 'Security event detected'}</div>
                ${vpnConnected && !n.read ? `<button class="btn btn-sm btn-link p-0 mt-1" onclick="markNotifRead('${n.id}')">Mark as read</button>` : ''}
            </div>
        </div>
    `).join('');

    container.innerHTML = vpnBanner + notifHTML;
}

function handleInternalNotification(payload) {
    const data = payload; // data is the notification object
    // Show visual indicator
    document.getElementById('notif-dot').classList.remove('d-none');

    // Update Personal Bar Ticker
    const ticker = document.getElementById('vpn-personal-ticker');
    const bar = document.getElementById('vpn-personal-bar');
    if (ticker && bar) {
        const msg = data.data?.message || data.event_type || "Security alert detected";
        ticker.innerHTML = `<span class="ticker-text text-danger"><i class="bi bi-exclamation-circle-fill me-1"></i>${msg} — ${new Date().toLocaleTimeString()}</span>`;

        // Add alert class for pulse effect
        bar.classList.add('alert');
        setTimeout(() => bar.classList.remove('alert'), 8000);
    }

    // If in notifications view, refresh
    if (document.getElementById('view-notifications').classList.contains('active')) {
        loadNotifications();
    } else {
        // Increment badge
        const badge = document.getElementById('notif-badge');
        const current = parseInt(badge.textContent) || 0;
        updateNotifBadge(current + 1);
    }

    // Play subtle sound or show browser notification (only for VPN users)
    if (_vpnConnected && Notification.permission === "granted") {
        new Notification("Security Alert", {
            body: data.data?.message || "High priority security incident detected.",
            icon: "/static/img/logo.png"
        });
    }
}

function updateNotifBadge(count) {
    const badge = document.getElementById('notif-badge');
    const dot = document.getElementById('notif-dot');
    if (count > 0) {
        badge.textContent = count;
        badge.classList.add('visible');
        dot.classList.remove('d-none');
    } else {
        badge.classList.remove('visible');
        dot.classList.add('d-none');
    }
}

async function markNotifRead(id) {
    const res = await apiFetch(`/notifications/${id}/read`, { method: 'POST' });
    if (res === null) {
        alert('VPN connection required to manage notifications');
        return;
    }
    loadNotifications();
}

async function clearNotifications() {
    if (!_vpnConnected) {
        alert('⚠️ VPN connection required to clear notifications.\n\nPlease connect to WireGuard VPN first.');
        return;
    }
    if (!confirm('Clear all notifications?')) return;
    const res = await apiFetch('/notifications/clear', { method: 'POST' });
    if (res === null) {
        alert('VPN connection required to clear notifications');
        return;
    }
    loadNotifications();
}

async function sendSlackReport() {
    const btn = event.currentTarget;
    const oldText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="bi bi-hourglass-split me-1"></i>Sending…';

    const res = await apiFetch('/report/slack', { method: 'POST' });

    if (res?.status === 'sent') {
        btn.classList.replace('btn-success', 'btn-outline-success');
        btn.innerHTML = '<i class="bi bi-check2-circle me-1"></i>Report Sent';
        setTimeout(() => {
            btn.classList.replace('btn-outline-success', 'btn-success');
            btn.innerHTML = oldText;
            btn.disabled = false;
        }, 3000);
    } else {
        alert('Failed to send report. Ensure Slack webhook is configured in .env');
        btn.disabled = false;
        btn.innerHTML = oldText;
    }
}

// ── Charts ────────────────────────────────────────────────────────────────────
function initCharts() {
    // Destroy existing instances to avoid "Canvas is already in use" error
    if (_metricChart) {
        _metricChart.destroy();
        _metricChart = null;
    }
    if (_postureChart) {
        _postureChart.destroy();
        _postureChart = null;
    }

    const metricCanvas = document.getElementById('chart-metrics');
    const postureCanvas = document.getElementById('chart-posture');
    if (!metricCanvas || !postureCanvas) return;

    // Metric line chart
    const ctx1 = metricCanvas.getContext('2d');
    _metricChart = new Chart(ctx1, {
        type: 'line',
        data: {
            labels: _metricHistory.labels,
            datasets: [
                { label: 'CPU %', data: _metricHistory.cpu, borderColor: '#3b82f6', backgroundColor: 'rgba(59,130,246,.08)', tension: .4, pointRadius: 0, fill: true },
                { label: 'Mem %', data: _metricHistory.mem, borderColor: '#06b6d4', backgroundColor: 'rgba(6,182,212,.06)', tension: .4, pointRadius: 0, fill: true },
                { label: 'Disk %', data: _metricHistory.disk, borderColor: '#a855f7', backgroundColor: 'rgba(168,85,247,.06)', tension: .4, pointRadius: 0, fill: true },
            ]
        },
        options: {
            animation: false, responsive: true, maintainAspectRatio: true,
            plugins: { legend: { labels: { color: '#94a3b8', boxWidth: 12, font: { size: 11 } } } },
            scales: {
                x: { ticks: { color: '#475569', maxTicksLimit: 8, font: { size: 10 } }, grid: { color: 'rgba(255,255,255,.04)' } },
                y: { min: 0, max: 100, ticks: { color: '#475569', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,.04)' } }
            }
        }
    });

    // Posture radar chart
    const ctx2 = postureCanvas.getContext('2d');
    _postureChart = new Chart(ctx2, {
        type: 'radar',
        data: {
            labels: ['Log', 'Network', 'Behavioral', 'Temporal'],
            datasets: [{
                label: 'Threat Score',
                data: [0, 0, 0, 0],
                borderColor: '#ef4444', backgroundColor: 'rgba(239,68,68,.15)',
                pointBackgroundColor: '#ef4444',
            }]
        },
        options: {
            animation: false, responsive: true,
            plugins: { legend: { display: false } },
            scales: {
                r: {
                    min: 0, max: 1,
                    ticks: { stepSize: 0.25, color: '#475569', backdropColor: 'transparent', font: { size: 9 } },
                    grid: { color: 'rgba(255,255,255,.06)' },
                    angleLines: { color: 'rgba(255,255,255,.06)' },
                    pointLabels: { color: '#94a3b8', font: { size: 10 } },
                }
            }
        }
    });
}

function pushHistory(label, cpu, mem, disk) {
    _metricHistory.labels.push(label);
    _metricHistory.cpu.push(cpu);
    _metricHistory.mem.push(mem);
    _metricHistory.disk.push(disk);
    if (_metricHistory.labels.length > MAX_HISTORY) {
        ['labels', 'cpu', 'mem', 'disk'].forEach(k => _metricHistory[k].shift());
    }
}

function updateMetricChart() {
    if (!_metricChart) return;
    _metricChart.data.labels = _metricHistory.labels;
    _metricChart.data.datasets[0].data = _metricHistory.cpu;
    _metricChart.data.datasets[1].data = _metricHistory.mem;
    _metricChart.data.datasets[2].data = _metricHistory.disk;
    _metricChart.update('none');
}

function updatePostureChart(dims) {
    if (!_postureChart) return;
    _postureChart.data.datasets[0].data = [
        dims.log_anomaly || 0,
        dims.network_anomaly || 0,
        dims.behavioral || 0,
        dims.temporal || 0,
    ];
    _postureChart.update('none');
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function updateKPI(valueId, text, pct, barId) {
    const el = document.getElementById(valueId);
    const bar = document.getElementById(barId);
    if (el) el.textContent = text;
    if (bar) bar.style.width = Math.min(pct || 0, 100) + '%';
}

function setAgentStatus(cls, text) {
    const dot = document.getElementById('agent-dot');
    const span = document.getElementById('agent-status-text');
    dot.className = `status-dot ${cls}`;
    span.textContent = text;
}

async function apiFetch(path, opts = {}) {
    const { headers, ...rest } = opts;
    const options = {
        headers: { Authorization: `Bearer ${_token}`, ...headers },
        ...rest,
    };
    try {
        const res = await fetch(`${API}${path}`, options);
        if (res.status === 401) {
            console.warn(`Unauthorized request to ${path} - logging out.`);
            handleLogout();
            return null;
        }
        if (!res.ok) {
            console.error(`API Error: ${res.status} ${res.statusText} on ${path}`);
            return null;
        }
        return await res.json();
    } catch (err) {
        console.error(`Fetch failure on ${path}:`, err);
        return null;
    }
}

function formatUptime(secs) {
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return `${d}d ${h}h ${m}m`;
}

function formatDuration(secs) {
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m`;
    return `${Math.floor(secs / 3600)}h`;
}
