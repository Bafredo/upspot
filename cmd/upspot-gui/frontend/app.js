const api = () => window.go && window.go.main && window.go.main.App;

let currentConfig = null;
let formHydrated = false;

function $(id) { return document.getElementById(id); }

function showToast(msg, isErr = false) {
  const el = $('toast');
  el.textContent = msg;
  el.style.color = isErr ? '#fca5a5' : '#7dd3fc';
  if (msg) {
    setTimeout(() => {
      if (el.textContent === msg) el.textContent = '';
    }, 5000);
  }
}

function setBusy(busy) {
  for (const id of ['btn-start', 'btn-stop', 'btn-restart', 'btn-save-hs', 'btn-save-ttl']) {
    $(id).disabled = busy;
  }
}

function hydrateForm(cfg) {
  currentConfig = cfg;
  const hs = cfg.hotspot || {};
  $('hs-ssid').value = hs.ssid || '';
  $('hs-password').value = hs.password || '';
  $('hs-backend').value = hs.backend || 'auto';
  $('hs-iface').value = hs.interface || '';
  $('hs-upstream').value = hs.upstream || '';
  $('hs-vap-name').value = hs.virtual_ap_name || 'ap0';
  $('hs-band').value = hs.band || 'bg';
  $('hs-channel').value = hs.channel || 6;
  $('hs-subnet').value = hs.subnet_cidr || '10.42.0.0/24';
  $('hs-gateway').value = hs.gateway_ip || '10.42.0.1';
  $('hs-dhcp-start').value = hs.dhcp_range_start || '10.42.0.10';
  $('hs-dhcp-end').value = hs.dhcp_range_end || '10.42.0.250';
  $('hs-auto-share').checked = hs.auto_share_wifi !== false;
  $('hs-virtual-ap').checked = !!hs.virtual_ap;
  $('hs-nat').checked = hs.nat_masquerade !== false;
  $('hs-hidden').checked = !!hs.hidden;

  const ttl = cfg.ttl || {};
  const d = ttl.downstream || {};
  const u = ttl.upstream || {};
  $('down-enabled').checked = d.enabled !== false;
  $('down-mode').value = d.mode || 'increment';
  $('down-inc').value = d.increment_value || 1;
  $('down-fixed').value = d.fixed_ttl || 64;
  $('down-offset').value = d.ttl_offset || 0;

  $('up-enabled').checked = u.enabled !== false;
  $('up-mode').value = u.mode || 'os-match';
  $('up-inc').value = u.increment_value || 1;
  $('up-fixed').value = u.fixed_ttl || 64;
  $('up-offset').value = u.ttl_offset || 0;

  $('ttl-well').value = (ttl.well_accepted_ttls || [64, 128, 255]).join(', ');
  $('ttl-snap').value = ttl.snap_strategy || 'nearest';
  $('ttl-fallback').value = ttl.fallback_ttl || 64;
  $('ttl-driver').value = ttl.driver || 'auto';
  $('ttl-preserve1').checked = ttl.preserve_ttl1 !== false;
  $('ttl-ipv4').checked = ttl.ipv4 !== false;
  $('ttl-ipv6').checked = ttl.ipv6 !== false;
  $('ttl-sniffer').checked = ttl.sniffer_enabled !== false;
  formHydrated = true;
}

function collectConfig() {
  const cfg = structuredClone(currentConfig || {});
  cfg.hotspot = cfg.hotspot || {};
  cfg.hotspot.ssid = $('hs-ssid').value.trim();
  cfg.hotspot.password = $('hs-password').value;
  cfg.hotspot.backend = $('hs-backend').value;
  cfg.hotspot.interface = $('hs-iface').value.trim();
  cfg.hotspot.upstream = $('hs-upstream').value.trim();
  cfg.hotspot.virtual_ap_name = $('hs-vap-name').value.trim() || 'ap0';
  cfg.hotspot.band = $('hs-band').value;
  cfg.hotspot.channel = parseInt($('hs-channel').value, 10) || 6;
  cfg.hotspot.subnet_cidr = $('hs-subnet').value.trim();
  cfg.hotspot.gateway_ip = $('hs-gateway').value.trim();
  cfg.hotspot.dhcp_range_start = $('hs-dhcp-start').value.trim();
  cfg.hotspot.dhcp_range_end = $('hs-dhcp-end').value.trim();
  cfg.hotspot.auto_share_wifi = $('hs-auto-share').checked;
  cfg.hotspot.virtual_ap = $('hs-virtual-ap').checked;
  cfg.hotspot.nat_masquerade = $('hs-nat').checked;
  cfg.hotspot.hidden = $('hs-hidden').checked;

  cfg.ttl = cfg.ttl || {};
  cfg.ttl.downstream = {
    enabled: $('down-enabled').checked,
    mode: $('down-mode').value,
    increment_value: parseInt($('down-inc').value, 10) || 1,
    fixed_ttl: parseInt($('down-fixed').value, 10) || 64,
    ttl_offset: parseInt($('down-offset').value, 10) || 0,
  };
  cfg.ttl.upstream = {
    enabled: $('up-enabled').checked,
    mode: $('up-mode').value,
    increment_value: parseInt($('up-inc').value, 10) || 1,
    fixed_ttl: parseInt($('up-fixed').value, 10) || 64,
    ttl_offset: parseInt($('up-offset').value, 10) || 0,
  };
  cfg.ttl.well_accepted_ttls = $('ttl-well').value
    .split(',')
    .map(s => parseInt(s.trim(), 10))
    .filter(n => !Number.isNaN(n) && n >= 1 && n <= 255);
  cfg.ttl.snap_strategy = $('ttl-snap').value;
  cfg.ttl.fallback_ttl = parseInt($('ttl-fallback').value, 10) || 64;
  cfg.ttl.driver = $('ttl-driver').value;
  cfg.ttl.preserve_ttl1 = $('ttl-preserve1').checked;
  cfg.ttl.ipv4 = $('ttl-ipv4').checked;
  cfg.ttl.ipv6 = $('ttl-ipv6').checked;
  cfg.ttl.sniffer_enabled = $('ttl-sniffer').checked;
  return cfg;
}

function formatDir(d) {
  if (!d || !d.enabled || d.mode === 'passthrough') return 'passthrough';
  if (d.mode === 'increment') return `increment (+${d.increment_value || 1})`;
  if (d.mode === 'fixed') return `fixed (${d.fixed_ttl || 64})`;
  return d.ttl_offset ? `os-match (${d.ttl_offset > 0 ? '+' : ''}${d.ttl_offset})` : 'os-match';
}

function renderDashboard(dash) {
  if (!formHydrated && dash.config) {
    hydrateForm(dash.config);
  }
  const pill = $('status-pill');
  pill.textContent = dash.running ? 'ACTIVE' : 'STOPPED';
  pill.className = 'pill ' + (dash.running ? 'pill-active' : 'pill-stopped');

  $('btn-start').classList.toggle('hidden', dash.running);
  $('btn-restart').classList.toggle('hidden', !dash.running);
  $('btn-stop').classList.toggle('hidden', !dash.running);

  const st = dash.state || {};
  const hs = st.hotspot || dash.config?.hotspot || {};
  $('stat-ssid').textContent = hs.ssid || 'Upspot-AP';

  if (dash.running) {
    $('stat-radio').textContent = `${hs.backend} · ${hs.hotspot_iface}${hs.channel ? ' · ch ' + hs.channel : ''}`;
    $('stat-upstream').textContent = hs.upstream_iface || dash.doctor?.default_upstream || '-';
    $('stat-concurrent').textContent = hs.concurrent_ap ? 'Concurrent Wi-Fi + Hotspot (ap0)' : 'Dedicated AP interface';
    $('stat-down').textContent = formatDir(st.downstream);
    $('stat-up').textContent = formatDir(st.upstream);
    $('stat-driver').textContent = `Netfilter: ${st.driver || 'auto'}`;
  } else {
    $('stat-radio').textContent = 'Hotspot stopped';
    $('stat-upstream').textContent = dash.doctor?.default_upstream || '-';
    $('stat-concurrent').textContent = dash.doctor?.supports_concurrent_ap
      ? 'Hardware ready for concurrent Wi-Fi + AP'
      : 'Single-mode AP';
    $('stat-down').textContent = formatDir(dash.config?.ttl?.downstream);
    $('stat-up').textContent = formatDir(dash.config?.ttl?.upstream);
    $('stat-driver').textContent = `Config: ${dash.config_path}`;
  }

  const clients = st.clients || [];
  $('stat-clients').textContent = `${clients.length} connected device${clients.length === 1 ? '' : 's'}`;
  renderClients(clients, dash.running);

  const doc = dash.doctor || {};
  $('doctor-out').textContent = [
    `Wi-Fi interfaces: ${(doc.wifi_interfaces || []).join(', ') || 'none'}`,
    `Default upstream: ${doc.default_upstream || 'none'}`,
    `AP mode: ${doc.supports_ap} | Concurrent STA+AP: ${doc.supports_concurrent_ap}`,
    `xt_HL kernel module: ${doc.has_xt_hl}`,
    `Binaries: nmcli=${doc.binaries?.nmcli} wpa_supplicant=${doc.binaries?.wpa_supplicant} hostapd=${doc.binaries?.hostapd} dnsmasq=${doc.binaries?.dnsmasq} iptables=${doc.binaries?.iptables}`,
    ...(doc.recommendations || []).map(r => `* ${r}`),
  ].join('\n');

  $('log-out').textContent = dash.log_tail || '(no daemon log yet)';
}

function renderClients(clients, running) {
  const tbody = $('clients-tbody');
  if (!clients.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted center">${
      running ? 'Waiting for connected devices...' : 'Start the hotspot to see live connected devices.'
    }</td></tr>`;
    return;
  }
  tbody.innerHTML = '';
  for (const c of clients) {
    const tr = document.createElement('tr');
    const ip = c.ipv4 || c.ipv6 || '-';
    const obs = c.signals?.observed_ttl ? `${c.signals.observed_ttl}` : (c.signals?.observed_hl ? `v6:${c.signals.observed_hl}` : '-');
    const osBadge = `${c.classification?.os || 'unknown'} (${c.classification?.confidence || 'low'})`;
    tr.innerHTML = `
      <td><code>${escapeHtml(ip)}</code></td>
      <td><code>${escapeHtml(c.mac)}</code><br><small class="muted">${escapeHtml(c.hostname || '-')}</small></td>
      <td><span class="badge">${escapeHtml(osBadge)}</span></td>
      <td>${escapeHtml(obs)}</td>
      <td><code>${escapeHtml(c.downstream?.op)}:${c.downstream?.value ?? 0}</code></td>
      <td><code>${escapeHtml(c.upstream?.op)}:${c.upstream?.value ?? 0}</code></td>
      <td>${c.packets_down || 0} / ${c.packets_up || 0}</td>
      <td><button class="btn btn-secondary btn-sm btn-ov" data-mac="${escapeHtml(c.mac)}" data-ip="${escapeHtml(c.ipv4 || '')}">Force OS</button></td>
    `;
    tbody.appendChild(tr);
  }
  for (const btn of tbody.querySelectorAll('.btn-ov')) {
    btn.addEventListener('click', async () => {
      const osChoice = window.prompt('Force OS for ' + btn.dataset.mac + ' (windows, linux, android, ios, macos, cisco):', 'windows');
      if (!osChoice) return;
      try {
        const updated = await api().AddClientOverride(btn.dataset.mac, btn.dataset.ip, '', osChoice, 0, 0);
        hydrateForm(updated);
        showToast(`Saved override (${osChoice}) for ${btn.dataset.mac}. Click Apply & Restart if active.`);
      } catch (e) {
        showToast(String(e), true);
      }
    });
  }
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

async function refresh() {
  if (!api()) return;
  try {
    const dash = await api().GetDashboard();
    renderDashboard(dash);
  } catch (e) {
    showToast(String(e), true);
  }
}

function wireEvents() {
  for (const tab of document.querySelectorAll('.tab')) {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      tab.classList.add('active');
      $('tab-' + tab.dataset.tab).classList.add('active');
    });
  }

  $('btn-refresh').addEventListener('click', refresh);

  const saveHandler = async () => {
    try {
      setBusy(true);
      const saved = await api().SaveConfig(collectConfig());
      hydrateForm(saved);
      showToast('Configuration saved to ~/.config/upspot/upspot.json');
      await refresh();
    } catch (e) {
      showToast(String(e), true);
    } finally {
      setBusy(false);
    }
  };
  $('btn-save-hs').addEventListener('click', saveHandler);
  $('btn-save-ttl').addEventListener('click', saveHandler);

  $('btn-start').addEventListener('click', async () => {
    try {
      setBusy(true);
      showToast('Starting hotspot...');
      const dash = await api().StartHotspot(collectConfig());
      hydrateForm(dash.config);
      renderDashboard(dash);
      showToast('Hotspot active!');
    } catch (e) {
      showToast(String(e), true);
    } finally {
      setBusy(false);
    }
  });

  $('btn-restart').addEventListener('click', async () => {
    try {
      setBusy(true);
      showToast('Applying changes & restarting...');
      const dash = await api().RestartHotspot(collectConfig());
      hydrateForm(dash.config);
      renderDashboard(dash);
      showToast('Hotspot restarted with new settings.');
    } catch (e) {
      showToast(String(e), true);
    } finally {
      setBusy(false);
    }
  });

  $('btn-stop').addEventListener('click', async () => {
    try {
      setBusy(true);
      showToast('Stopping hotspot...');
      const dash = await api().StopHotspot();
      renderDashboard(dash);
      showToast('Hotspot stopped cleanly.');
    } catch (e) {
      showToast(String(e), true);
    } finally {
      setBusy(false);
    }
  });

  for (const chip of document.querySelectorAll('[data-preset]')) {
    chip.addEventListener('click', async () => {
      try {
        setBusy(true);
        const dash = await api().ApplyQuickPreset(chip.dataset.preset);
        hydrateForm(dash.config);
        renderDashboard(dash);
        showToast(`Applied preset: ${chip.dataset.preset}`);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        setBusy(false);
      }
    });
  }

  $('btn-sim').addEventListener('click', async () => {
    try {
      const ttl = parseInt($('sim-ttl').value, 10) || 0;
      const res = await api().ClassifyPreview(ttl, $('sim-vendor').value, $('sim-host').value, $('down-mode').value, $('up-mode').value);
      $('sim-out').textContent =
        `OS:         ${res.classification.os} (base TTL ${res.classification.base_ttl}, confidence ${res.classification.confidence})\n` +
        `Source:     ${res.classification.source}\n` +
        `Downstream: ${res.downstream.op} ${res.downstream.value} (${res.downstream.reason})\n` +
        `Upstream:   ${res.upstream.op} ${res.upstream.value} (${res.upstream.reason})`;
    } catch (e) {
      $('sim-out').textContent = 'Error: ' + e;
    }
  });
}

window.addEventListener('DOMContentLoaded', () => {
  wireEvents();
  const waitForWails = setInterval(() => {
    if (api()) {
      clearInterval(waitForWails);
      refresh();
      setInterval(refresh, 2500);
    }
  }, 100);
});
