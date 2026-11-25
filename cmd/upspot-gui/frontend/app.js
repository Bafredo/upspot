import { NAV_ICONS, osIcon } from './src/icons.js';
import { renderQRSvg, wifiQRPayload } from './src/qr.js';
import { RateHistory, escapeHtml, formatBytes, formatUptime, renderSparkline } from './src/state.js';

const api = () => window.go && window.go.main && window.go.main.App;

const rates = new RateHistory(28);
let lastDash = null;
let currentConfig = null;
let formHydrated = false;
let activeView = 'overview';
let activeLogTab = 'upspot';
let selectedClientMAC = null;
let wellAcceptedTTLs = [64, 128, 255];

const $ = id => document.getElementById(id);

function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('upspot-theme', theme);
  document.querySelectorAll('#theme-switch .theme-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.themeVal === theme);
  });
}

function showBanner(msg, kind = 'info') {
  const el = $('banner');
  if (!msg) {
    el.classList.add('hidden');
    return;
  }
  el.textContent = msg;
  el.className = `banner banner-${kind}`;
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add('hidden'), 6000);
}

function setBusy(busy) {
  for (const id of ['btn-start', 'btn-stop', 'btn-restart', 'btn-save-hs', 'btn-save-ttl', 'btn-save-osmap']) {
    const el = $(id);
    if (el) el.disabled = busy;
  }
}

function setView(viewName) {
  activeView = viewName;
  const titles = {
    overview: 'Overview',
    devices: 'Connected Devices',
    ttl: 'TTL & OS Rules',
    hotspot: 'Hotspot & Concurrent Wi-Fi',
    tools: 'Simulator, Diagnostics & Logs',
  };
  $('view-title').textContent = titles[viewName] || 'Overview';
  document.querySelectorAll('#nav-list .nav-item').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view').forEach(v => {
    v.classList.toggle('active', v.id === `view-${viewName}`);
  });
}

function populateInterfaceSelects(interfaces, hs) {
  const ifaceSel = $('hs-iface');
  const upSel = $('hs-upstream');
  const curIface = ifaceSel.dataset.pending ?? hs.interface ?? '';
  const curUp = upSel.dataset.pending ?? hs.upstream ?? '';

  const buildOpts = (sel, autoLabel, selectedVal, filterFn) => {
    sel.innerHTML = '';
    const autoOpt = document.createElement('option');
    autoOpt.value = '';
    autoOpt.textContent = autoLabel;
    sel.appendChild(autoOpt);

    let seenSelected = selectedVal === '';
    for (const inf of interfaces || []) {
      if (!filterFn(inf)) continue;
      const opt = document.createElement('option');
      opt.value = inf.name;
      opt.textContent = `${inf.name} (${inf.kind}${inf.is_default ? ', default route' : ''}, ${inf.oper_state || 'unknown'})`;
      if (inf.name === selectedVal) seenSelected = true;
      sel.appendChild(opt);
    }
    if (!seenSelected && selectedVal) {
      const customOpt = document.createElement('option');
      customOpt.value = selectedVal;
      customOpt.textContent = `${selectedVal} (configured)`;
      sel.appendChild(customOpt);
    }
    sel.value = selectedVal;
    delete sel.dataset.pending;
  };

  buildOpts(ifaceSel, 'Auto-detect primary Wi-Fi', curIface, i => i.kind === 'wifi' || i.kind === 'virtual');
  buildOpts(upSel, 'Auto-detect default route', curUp, () => true);
}

function setDirectionUI(prefix, dirCfg) {
  const mode = dirCfg?.mode || (prefix === 'down' ? 'increment' : 'os-match');
  $(`${prefix}-enabled`).checked = dirCfg?.enabled !== false;
  $(`${prefix}-inc`).value = dirCfg?.increment_value || 1;
  $(`${prefix}-fixed`).value = dirCfg?.fixed_ttl || 64;
  $(`${prefix}-offset`).value = dirCfg?.ttl_offset || 0;
  setActiveSeg(prefix, mode);
}

function setActiveSeg(prefix, mode) {
  const seg = $(`${prefix}-mode-seg`);
  seg.dataset.mode = mode;
  seg.querySelectorAll('.seg-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.mode === mode);
  });
  $(`${prefix}-inc-group`).classList.toggle('hidden', mode !== 'increment');
  $(`${prefix}-fixed-group`).classList.toggle('hidden', mode !== 'fixed');
  $(`${prefix}-offset-group`).classList.toggle('hidden', mode !== 'os-match' && mode !== 'fixed');
}

function renderWellChips() {
  const box = $('well-chips');
  box.innerHTML = '';
  for (const val of wellAcceptedTTLs) {
    const chip = document.createElement('span');
    chip.className = 'ttl-chip';
    chip.innerHTML = `<span>${val}</span><button type="button" title="Remove">×</button>`;
    chip.querySelector('button').addEventListener('click', () => {
      if (wellAcceptedTTLs.length <= 1) {
        showBanner('At least one well-accepted TTL must remain.', 'err');
        return;
      }
      wellAcceptedTTLs = wellAcceptedTTLs.filter(v => v !== val);
      renderWellChips();
    });
    box.appendChild(chip);
  }
}

function renderOSMap(osMap) {
  const grid = $('os-map-grid');
  grid.innerHTML = '';
  const entries = Object.entries(osMap || {}).sort((a, b) => a[0].localeCompare(b[0]));
  for (const [osName, val] of entries) {
    const label = document.createElement('label');
    label.className = 'field';
    label.innerHTML = `<span>${escapeHtml(osName)}</span><input type="number" min="1" max="255" data-os-key="${escapeHtml(osName)}" value="${val}" />`;
    grid.appendChild(label);
  }
}

function renderOverridesList(overrides) {
  const box = $('overrides-list');
  if (!overrides || overrides.length === 0) {
    box.innerHTML = `<div class="muted" style="font-size:12px;">No manual overrides configured. Click a device or "+ Add Override".</div>`;
    return;
  }
  box.innerHTML = '';
  overrides.forEach((ov, idx) => {
    const row = document.createElement('div');
    row.className = 'doctor-item';
    const target = ov.match_mac || ov.match_ip || ov.match_hostname || '-';
    const rule = [
      ov.os ? `OS:${ov.os}` : '',
      ov.downstream_ttl ? `Down:${ov.downstream_ttl}` : '',
      ov.upstream_ttl ? `Up:${ov.upstream_ttl}` : '',
    ].filter(Boolean).join(' · ');
    row.innerHTML = `
      <div><code class="mono">${escapeHtml(target)}</code> <span class="muted">→ ${escapeHtml(rule)}</span></div>
      <button type="button" class="btn btn-danger btn-sm">Delete</button>
    `;
    row.querySelector('button').addEventListener('click', async () => {
      try {
        const updated = await api().DeleteClientOverride(idx);
        hydrateForm(updated, lastDash?.interfaces || []);
        showBanner('Override deleted.', 'ok');
      } catch (e) {
        showBanner(String(e), true ? 'err' : 'info');
      }
    });
    box.appendChild(row);
  });
}

function hydrateForm(cfg, interfaces) {
  currentConfig = cfg;
  const hs = cfg.hotspot || {};
  $('hs-ssid').value = hs.ssid || '';
  $('hs-password').value = hs.password || '';
  $('hs-backend').value = hs.backend || 'auto';
  $('hs-iface').dataset.pending = hs.interface || '';
  $('hs-upstream').dataset.pending = hs.upstream || '';
  populateInterfaceSelects(interfaces, hs);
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
  setDirectionUI('down', ttl.downstream);
  setDirectionUI('up', ttl.upstream);
  wellAcceptedTTLs = [...(ttl.well_accepted_ttls || [64, 128, 255])];
  renderWellChips();
  $('ttl-snap').value = ttl.snap_strategy || 'nearest';
  $('ttl-fallback').value = ttl.fallback_ttl || 64;
  $('ttl-driver').value = ttl.driver || 'auto';
  $('ttl-preserve1').checked = ttl.preserve_ttl1 !== false;
  $('ttl-ipv4').checked = ttl.ipv4 !== false;
  $('ttl-ipv6').checked = ttl.ipv6 !== false;
  $('ttl-sniffer').checked = ttl.sniffer_enabled !== false;

  renderOSMap(ttl.os_ttl_map);
  renderOverridesList(ttl.client_overrides);
  updateQRPreview();
  formHydrated = true;
}

function collectConfig() {
  const cfg = structuredClone(currentConfig || {});
  cfg.hotspot = cfg.hotspot || {};
  cfg.hotspot.ssid = $('hs-ssid').value.trim();
  cfg.hotspot.password = $('hs-password').value;
  cfg.hotspot.backend = $('hs-backend').value;
  cfg.hotspot.interface = $('hs-iface').value;
  cfg.hotspot.upstream = $('hs-upstream').value;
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
    mode: $('down-mode-seg').dataset.mode || 'increment',
    increment_value: parseInt($('down-inc').value, 10) || 1,
    fixed_ttl: parseInt($('down-fixed').value, 10) || 64,
    ttl_offset: parseInt($('down-offset').value, 10) || 0,
  };
  cfg.ttl.upstream = {
    enabled: $('up-enabled').checked,
    mode: $('up-mode-seg').dataset.mode || 'os-match',
    increment_value: parseInt($('up-inc').value, 10) || 1,
    fixed_ttl: parseInt($('up-fixed').value, 10) || 64,
    ttl_offset: parseInt($('up-offset').value, 10) || 0,
  };
  cfg.ttl.well_accepted_ttls = [...wellAcceptedTTLs];
  cfg.ttl.snap_strategy = $('ttl-snap').value;
  cfg.ttl.fallback_ttl = parseInt($('ttl-fallback').value, 10) || 64;
  cfg.ttl.driver = $('ttl-driver').value;
  cfg.ttl.preserve_ttl1 = $('ttl-preserve1').checked;
  cfg.ttl.ipv4 = $('ttl-ipv4').checked;
  cfg.ttl.ipv6 = $('ttl-ipv6').checked;
  cfg.ttl.sniffer_enabled = $('ttl-sniffer').checked;
  return cfg;
}

function updateQRPreview() {
  const ssid = $('hs-ssid').value.trim() || 'Upspot-AP';
  const pass = $('hs-password').value;
  const hidden = $('hs-hidden').checked;
  $('wifi-qr').innerHTML = renderQRSvg(wifiQRPayload(ssid, pass, hidden));
  $('qr-ssid-label').textContent = ssid;
  $('qr-sec-badge').textContent = pass ? 'WPA2-PSK' : 'Open Network';
  $('qr-conc-badge').textContent = $('hs-auto-share').checked || $('hs-virtual-ap').checked
    ? 'Concurrent Wi-Fi + AP'
    : 'Dedicated AP';
}

function formatDir(d) {
  if (!d || !d.enabled || d.mode === 'passthrough') return 'passthrough';
  if (d.mode === 'increment') return `increment (+${d.increment_value || 1})`;
  if (d.mode === 'fixed') return `fixed (${d.fixed_ttl || 64})`;
  return d.ttl_offset ? `os-match (${d.ttl_offset > 0 ? '+' : ''}${d.ttl_offset})` : 'os-match';
}

function renderTopology(dash) {
  const st = dash.state || {};
  const hs = st.hotspot || dash.config?.hotspot || {};
  const ttl = dash.running ? st : (dash.config?.ttl || {});
  const clients = st.clients || [];
  const apIface = hs.hotspot_iface || (hs.auto_share_wifi ? 'ap0' : 'wlan');
  const upIface = hs.upstream_iface || dash.doctor?.default_upstream || 'upstream';
  const downTxt = `Down: ${formatDir(ttl.downstream)}`;
  const upTxt = `Up: ${formatDir(ttl.upstream)}`;
  const liveCls = dash.running ? 'topo-link live' : 'topo-link';

  $('topo-ttl1-badge').textContent = (ttl.preserve_ttl1 !== false) ? 'TTL=1 Shield Active' : 'TTL=1 Shield Off';
  $('topo-ttl1-badge').className = 'pill ' + ((ttl.preserve_ttl1 !== false) ? 'pill-accent' : 'pill-muted');

  $('topology-container').innerHTML = `
    <svg class="topology-svg" viewBox="0 0 760 152">
      <line x1="175" y1="76" x2="310" y2="76" class="${liveCls}"/>
      <line x1="450" y1="76" x2="585" y2="76" class="${liveCls}"/>

      <rect x="14" y="34" width="160" height="84" rx="12" fill="var(--subcard)" stroke="var(--border-strong)"/>
      <text x="94" y="62" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">${escapeHtml(clients.length)} Device${clients.length === 1 ? '' : 's'}</text>
      <text x="94" y="83" text-anchor="middle" fill="var(--accent)" font-size="11.5" font-family="monospace">${escapeHtml(apIface)}</text>
      <text x="94" y="102" text-anchor="middle" fill="var(--muted)" font-size="11">${escapeHtml(hs.subnet_cidr || '10.42.0.0/24')}</text>

      <rect x="200" y="36" width="84" height="22" rx="11" fill="var(--accent-soft)"/>
      <text x="242" y="51" text-anchor="middle" fill="var(--accent)" font-size="10.5" font-weight="700">${escapeHtml(upTxt)}</text>
      <rect x="200" y="94" width="84" height="22" rx="11" fill="var(--ok-soft)"/>
      <text x="242" y="109" text-anchor="middle" fill="var(--ok)" font-size="10.5" font-weight="700">${escapeHtml(downTxt)}</text>

      <rect x="310" y="28" width="140" height="96" rx="14" fill="var(--subcard)" stroke="${dash.running ? 'var(--accent)' : 'var(--border-strong)'}" stroke-width="1.8"/>
      <text x="380" y="58" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">Upspot Engine</text>
      <text x="380" y="78" text-anchor="middle" fill="var(--muted)" font-size="11">${escapeHtml(st.driver || dash.config?.ttl?.driver || 'auto')} mangle</text>
      <text x="380" y="98" text-anchor="middle" fill="var(--accent)" font-size="11">${escapeHtml(hs.backend || 'auto')}</text>

      <rect x="470" y="50" width="96" height="22" rx="11" fill="var(--subcard)" stroke="var(--border)"/>
      <text x="518" y="65" text-anchor="middle" fill="var(--muted)" font-size="10.5" font-weight="600">NAT Masquerade</text>

      <rect x="586" y="34" width="160" height="84" rx="12" fill="var(--subcard)" stroke="var(--border-strong)"/>
      <text x="666" y="62" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="700">Upstream Internet</text>
      <text x="666" y="83" text-anchor="middle" fill="var(--ok)" font-size="11.5" font-family="monospace">${escapeHtml(upIface)}</text>
      <text x="666" y="102" text-anchor="middle" fill="var(--muted)" font-size="11">${hs.concurrent_ap ? 'Concurrent STA+AP' : 'Gateway Uplink'}</text>
    </svg>
  `;
}

function renderDashboard(dash) {
  lastDash = dash;
  if (!formHydrated && dash.config) {
    hydrateForm(dash.config, dash.interfaces || []);
  } else if (dash.interfaces) {
    populateInterfaceSelects(dash.interfaces, dash.config?.hotspot || {});
  }

  const st = dash.state || {};
  const hs = st.hotspot || dash.config?.hotspot || {};
  const clients = st.clients || [];

  // Sidebar Power Card
  $('power-dot').className = 'dot' + (dash.running ? ' active' : '');
  $('power-status-text').textContent = dash.running ? 'ACTIVE' : 'STOPPED';
  $('power-uptime').textContent = dash.running ? formatUptime(dash.uptime_sec) : '--';
  $('power-ssid').textContent = hs.ssid || 'Upspot-AP';
  $('power-route').textContent = dash.running
    ? `${hs.hotspot_iface || '-'} → ${hs.upstream_iface || '-'}${hs.concurrent_ap ? ' (STA+AP)' : ''}`
    : 'Ready to start';
  $('btn-start').classList.toggle('hidden', dash.running);
  $('btn-restart').classList.toggle('hidden', !dash.running);
  $('btn-stop').classList.toggle('hidden', !dash.running);
  $('nav-dev-count').textContent = String(clients.length);

  // Rates
  if (dash.running) {
    rates.push(clients);
  } else {
    rates.reset();
  }

  // KPIs
  $('kpi-clients').textContent = String(clients.length);
  $('kpi-clients-sub').textContent = clients.length === 0
    ? 'Waiting for connections'
    : clients.map(c => c.hostname || c.ipv4 || c.mac).slice(0, 2).join(', ');
  $('kpi-down-rate').textContent = `${rates.lastDownRate} pkt/s`;
  $('kpi-down-mode').textContent = formatDir(dash.running ? st.downstream : dash.config?.ttl?.downstream);
  $('kpi-up-rate').textContent = `${rates.lastUpRate} pkt/s`;
  $('kpi-up-mode').textContent = formatDir(dash.running ? st.upstream : dash.config?.ttl?.upstream);
  $('kpi-radio').textContent = dash.running ? `${hs.hotspot_iface}${hs.channel ? ' · Ch ' + hs.channel : ''}` : 'Idle';
  $('kpi-upstream').textContent = dash.running
    ? `Upstream: ${hs.upstream_iface || '-'}`
    : `Default uplink: ${dash.doctor?.default_upstream || '-'}`;

  renderTopology(dash);

  $('spark-down-val').textContent = `${rates.lastDownRate} pkt/s`;
  $('spark-up-val').textContent = `${rates.lastUpRate} pkt/s`;
  $('spark-down').innerHTML = renderSparkline(rates.downPps, 'var(--ok)', 'var(--ok-soft)');
  $('spark-up').innerHTML = renderSparkline(rates.upPps, 'var(--accent)', 'var(--accent-soft)');

  // Highlight active preset card
  const curTTL = dash.running ? st : (dash.config?.ttl || {});
  const dm = curTTL.downstream?.mode;
  const um = curTTL.upstream?.mode;
  let activePreset = '';
  if (dm === 'increment' && um === 'os-match') activePreset = 'default';
  else if (dm === 'os-match' && um === 'os-match') activePreset = 'os-match';
  else if (dm === 'increment' && um === 'increment') activePreset = 'increment';
  document.querySelectorAll('.preset-card').forEach(c => {
    c.classList.toggle('selected', c.dataset.preset === activePreset);
  });

  renderClients(clients, dash.running);
  renderDoctor(dash.doctor || {});
  renderLogs(dash);
}

function renderClients(clients, running) {
  const tbody = $('devices-tbody');
  if (!clients.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted center">${
      running ? 'Hotspot is live — waiting for devices to connect...' : 'Start the hotspot to observe connected devices.'
    }</td></tr>`;
    return;
  }
  tbody.innerHTML = '';
  for (const c of clients) {
    const tr = document.createElement('tr');
    tr.className = 'clickable';
    const osName = c.classification?.os || 'unknown';
    const conf = c.classification?.confidence || 'low';
    const obs = c.signals?.observed_ttl ? `${c.signals.observed_ttl}` : (c.signals?.observed_hl ? `v6:${c.signals.observed_hl}` : '-');
    tr.innerHTML = `
      <td>
        <strong>${escapeHtml(c.hostname || 'Unnamed Device')}</strong><br>
        <code class="muted">${escapeHtml(c.mac)}</code>
      </td>
      <td>
        <code>${escapeHtml(c.ipv4 || '-')}</code>
        ${c.ipv6 ? `<br><small class="muted mono">${escapeHtml(c.ipv6)}</small>` : ''}
      </td>
      <td>
        <span class="os-cell">
          <span class="os-icon">${osIcon(osName)}</span>
          <span><strong>${escapeHtml(osName)}</strong> <small class="muted">(${escapeHtml(conf)})</small></span>
        </span>
      </td>
      <td class="mono">${escapeHtml(obs)}</td>
      <td><span class="pill pill-ok mono">${escapeHtml(c.downstream?.op)}:${c.downstream?.value ?? 0}</span></td>
      <td><span class="pill pill-accent mono">${escapeHtml(c.upstream?.op)}:${c.upstream?.value ?? 0}</span></td>
      <td class="mono">
        ${c.packets_down || 0} / ${c.packets_up || 0}<br>
        <small class="muted">${formatBytes(c.bytes_down)} / ${formatBytes(c.bytes_up)}</small>
      </td>
    `;
    tr.addEventListener('click', () => openClientDrawer(c));
    tbody.appendChild(tr);
  }
  if (selectedClientMAC) {
    const updated = clients.find(c => c.mac === selectedClientMAC);
    if (updated) renderDrawerClient(updated);
  }
}

function openClientDrawer(c) {
  selectedClientMAC = c.mac;
  renderDrawerClient(c);
  $('drawer-backdrop').classList.remove('hidden');
}

function openNewOverrideDrawer() {
  selectedClientMAC = null;
  $('drawer-title').textContent = 'New Client Override';
  $('drawer-body').innerHTML = overrideFormHTML('', '', '', 'windows', 0, 0);
  wireDrawerOverrideForm();
  $('drawer-backdrop').classList.remove('hidden');
}

function renderDrawerClient(c) {
  $('drawer-title').textContent = c.hostname || c.ipv4 || c.mac;
  const sig = c.signals || {};
  $('drawer-body').innerHTML = `
    <div class="subcard">
      <div class="card-title-row" style="margin-bottom:4px;">
        <strong>Identity &amp; Traffic</strong>
        <span class="pill pill-accent">${escapeHtml(c.classification?.os || 'unknown')}</span>
      </div>
      <div class="power-meta">
        <span>MAC: <code class="mono">${escapeHtml(c.mac)}</code></span>
        <span>IPv4: <code class="mono">${escapeHtml(c.ipv4 || '-')}</code></span>
        <span>IPv6: <code class="mono">${escapeHtml(c.ipv6 || '-')}</code></span>
        <span>Downstream: <strong class="mono">${c.packets_down || 0} pkts (${formatBytes(c.bytes_down)})</strong></span>
        <span>Upstream: <strong class="mono">${c.packets_up || 0} pkts (${formatBytes(c.bytes_up)})</strong></span>
      </div>
    </div>

    <div class="subcard">
      <strong>Observed Fingerprint Signals</strong>
      <div class="power-meta">
        <span>Source: <code class="mono">${escapeHtml(c.classification?.source || '-')}</code></span>
        <span>Observed TTL / HL: <code class="mono">${sig.observed_ttl || '-'} / ${sig.observed_hl || '-'}</code></span>
        <span>DHCP Vendor (Opt 60): <code class="mono">${escapeHtml(sig.dhcp_vendor || '-')}</code></span>
        <span>DHCP PRL (Opt 55): <code class="mono">${escapeHtml((sig.dhcp_prl || []).join(',') || '-')}</code></span>
        <span>TCP SYN Win / Opts: <code class="mono">${sig.tcp_window || '-'} ${escapeHtml(sig.tcp_option_tags || '')}</code></span>
      </div>
    </div>

    <div class="subcard">
      <strong>Per-Client TTL Override</strong>
      ${overrideFormHTML(c.mac, c.ipv4 || '', c.hostname || '', c.classification?.os || '', 0, 0)}
    </div>
  `;
  wireDrawerOverrideForm();
}

function overrideFormHTML(mac, ip, host, osVal, downTTL, upTTL) {
  return `
    <div style="display:flex; flex-direction:column; gap:9px;">
      <label class="field">Match MAC
        <input id="ov-mac" type="text" value="${escapeHtml(mac)}" placeholder="aa:bb:cc:dd:ee:ff" />
      </label>
      <label class="field">Match IP (optional)
        <input id="ov-ip" type="text" value="${escapeHtml(ip)}" placeholder="10.42.0.50" />
      </label>
      <label class="field">Match Hostname (optional)
        <input id="ov-host" type="text" value="${escapeHtml(host)}" placeholder="workstation" />
      </label>
      <label class="field">Force OS
        <select id="ov-os">
          <option value="">(auto-detect)</option>
          <option value="windows" ${osVal === 'windows' ? 'selected' : ''}>windows (128)</option>
          <option value="android" ${osVal === 'android' ? 'selected' : ''}>android (64)</option>
          <option value="ios" ${osVal === 'ios' ? 'selected' : ''}>ios (64)</option>
          <option value="macos" ${osVal === 'macos' ? 'selected' : ''}>macos (64)</option>
          <option value="linux" ${osVal === 'linux' ? 'selected' : ''}>linux (64)</option>
          <option value="cisco" ${osVal === 'cisco' ? 'selected' : ''}>cisco (255)</option>
        </select>
      </label>
      <div class="form-grid-2">
        <label class="field">Custom Down TTL
          <input id="ov-down" type="number" min="0" max="255" value="${downTTL || 0}" />
        </label>
        <label class="field">Custom Up TTL
          <input id="ov-up" type="number" min="0" max="255" value="${upTTL || 0}" />
        </label>
      </div>
      <button type="button" id="btn-ov-save" class="btn btn-primary btn-sm">Save Override</button>
    </div>
  `;
}

function wireDrawerOverrideForm() {
  const btn = $('btn-ov-save');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    try {
      const updated = await api().AddClientOverride(
        $('ov-mac').value,
        $('ov-ip').value,
        $('ov-host').value,
        $('ov-os').value,
        parseInt($('ov-down').value, 10) || 0,
        parseInt($('ov-up').value, 10) || 0,
      );
      hydrateForm(updated, lastDash?.interfaces || []);
      closeDrawer();
      showBanner('Saved client override. Click Apply & Restart if hotspot is active.', 'ok');
    } catch (e) {
      showBanner(String(e), 'err');
    }
  });
}

function closeDrawer() {
  selectedClientMAC = null;
  $('drawer-backdrop').classList.add('hidden');
}

function renderDoctor(doc) {
  const items = [
    ['Wi-Fi Interfaces', (doc.wifi_interfaces || []).join(', ') || 'none', (doc.wifi_interfaces || []).length > 0],
    ['Default Upstream', doc.default_upstream || 'none', !!doc.default_upstream],
    ['Concurrent STA+AP', doc.supports_concurrent_ap ? 'Supported' : 'Single-radio', !!doc.supports_concurrent_ap],
    ['Kernel xt_HL', doc.has_xt_hl ? 'Available' : 'Missing', !!doc.has_xt_hl],
    ['wpa_supplicant', doc.binaries?.wpa_supplicant ? 'Ready' : 'Missing', !!doc.binaries?.wpa_supplicant],
    ['hostapd', doc.binaries?.hostapd ? 'Installed' : 'Optional', !!doc.binaries?.hostapd],
    ['dnsmasq', doc.binaries?.dnsmasq ? 'Ready' : 'Missing', !!doc.binaries?.dnsmasq],
    ['iptables / nft', `${doc.binaries?.iptables ? 'OK' : 'No'} / ${doc.binaries?.nft ? 'OK' : 'No'}`, !!doc.binaries?.iptables],
  ];
  $('doctor-grid').innerHTML = items.map(([k, v, ok]) => `
    <div class="doctor-item">
      <span>${escapeHtml(k)}</span>
      <span class="pill ${ok ? 'pill-ok' : 'pill-warn'}">${escapeHtml(v)}</span>
    </div>
  `).join('');
  $('doctor-notes').innerHTML = (doc.recommendations || []).map(r => `<div>• ${escapeHtml(r)}</div>`).join('');
}

function renderLogs(dash) {
  let content = '';
  if (activeLogTab === 'ap') content = dash.ap_log_tail || '(no ap.log output yet)';
  else if (activeLogTab === 'dnsmasq') content = dash.dnsmasq_log_tail || '(no dnsmasq.log output yet)';
  else content = dash.log_tail || '(no upspot.log output yet)';
  $('log-out').textContent = content;
}

async function runSimulation() {
  if (!api()) return;
  try {
    const ttl = parseInt($('sim-ttl').value, 10) || 0;
    const res = await api().ClassifyPreview(
      ttl,
      $('sim-vendor').value,
      $('sim-host').value,
      $('down-mode-seg').dataset.mode || '',
      $('up-mode-seg').dataset.mode || '',
    );
    $('sim-out').textContent =
      `OS:         ${res.classification.os} (base TTL ${res.classification.base_ttl}, confidence ${res.classification.confidence})\n` +
      `Source:     ${res.classification.source}\n` +
      `Downstream: ${res.downstream.op} ${res.downstream.value} (${res.downstream.reason})\n` +
      `Upstream:   ${res.upstream.op} ${res.upstream.value} (${res.upstream.reason})`;
  } catch (e) {
    $('sim-out').textContent = 'Error: ' + e;
  }
}

async function refresh() {
  if (!api()) return;
  try {
    const dash = await api().GetDashboard();
    renderDashboard(dash);
  } catch (e) {
    showBanner(String(e), 'err');
  }
}

function wireUI() {
  // Inject sidebar SVG icons
  document.querySelectorAll('.nav-icon[data-icon]').forEach(el => {
    el.innerHTML = NAV_ICONS[el.dataset.icon] || '';
  });

  // Theme selector
  setTheme(localStorage.getItem('upspot-theme') || 'system');
  document.querySelectorAll('#theme-switch .theme-btn').forEach(btn => {
    btn.addEventListener('click', () => setTheme(btn.dataset.themeVal));
  });

  // Navigation
  document.querySelectorAll('#nav-list .nav-item').forEach(btn => {
    btn.addEventListener('click', () => setView(btn.dataset.view));
  });

  // Refresh & Drawer
  $('btn-refresh').addEventListener('click', refresh);
  $('drawer-close').addEventListener('click', closeDrawer);
  $('drawer-backdrop').addEventListener('click', e => {
    if (e.target === $('drawer-backdrop')) closeDrawer();
  });
  $('btn-add-ov-open').addEventListener('click', openNewOverrideDrawer);

  // Segmented TTL mode controls
  document.querySelectorAll('.seg-btn').forEach(btn => {
    btn.addEventListener('click', () => setActiveSeg(btn.dataset.dir, btn.dataset.mode));
  });
  document.querySelectorAll('.quick-ttl').forEach(btn => {
    btn.addEventListener('click', () => { $(btn.dataset.target).value = btn.dataset.val; });
  });

  // Well-accepted TTL chips
  $('btn-well-add').addEventListener('click', () => {
    const val = parseInt($('well-add-input').value, 10);
    if (Number.isNaN(val) || val < 1 || val > 255) {
      showBanner('Enter a valid TTL between 1 and 255.', 'err');
      return;
    }
    if (!wellAcceptedTTLs.includes(val)) {
      wellAcceptedTTLs = [...wellAcceptedTTLs, val].sort((a, b) => a - b);
      renderWellChips();
    }
    $('well-add-input').value = '';
  });

  // Password show/hide + live QR updates
  $('btn-toggle-pw').addEventListener('click', () => {
    const pw = $('hs-password');
    const show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    $('btn-toggle-pw').textContent = show ? 'Hide' : 'Show';
  });
  for (const id of ['hs-ssid', 'hs-password', 'hs-hidden', 'hs-auto-share', 'hs-virtual-ap']) {
    $(id).addEventListener('input', updateQRPreview);
    $(id).addEventListener('change', updateQRPreview);
  }

  // Save actions
  const saveCfg = async () => {
    try {
      setBusy(true);
      const saved = await api().SaveConfig(collectConfig());
      hydrateForm(saved, lastDash?.interfaces || []);
      showBanner('Configuration saved to ~/.config/upspot/upspot.json', 'ok');
      await refresh();
    } catch (e) {
      showBanner(String(e), 'err');
    } finally {
      setBusy(false);
    }
  };
  $('btn-save-hs').addEventListener('click', saveCfg);
  $('btn-save-ttl').addEventListener('click', saveCfg);

  $('btn-save-osmap').addEventListener('click', async () => {
    try {
      setBusy(true);
      const nextMap = {};
      document.querySelectorAll('#os-map-grid input[data-os-key]').forEach(inp => {
        nextMap[inp.dataset.osKey] = parseInt(inp.value, 10) || 64;
      });
      const saved = await api().UpdateOSTTLMap(nextMap);
      hydrateForm(saved, lastDash?.interfaces || []);
      showBanner('OS-to-TTL mapping saved.', 'ok');
    } catch (e) {
      showBanner(String(e), 'err');
    } finally {
      setBusy(false);
    }
  });

  // Power actions
  $('btn-start').addEventListener('click', async () => {
    try {
      setBusy(true);
      showBanner('Starting hotspot (awaiting authentication if prompted)...', 'info');
      const dash = await api().StartHotspot(collectConfig());
      hydrateForm(dash.config, dash.interfaces || []);
      renderDashboard(dash);
      showBanner('Hotspot is active!', 'ok');
    } catch (e) {
      showBanner(String(e), 'err');
    } finally {
      setBusy(false);
    }
  });

  $('btn-restart').addEventListener('click', async () => {
    try {
      setBusy(true);
      showBanner('Applying changes and restarting hotspot...', 'info');
      const dash = await api().RestartHotspot(collectConfig());
      hydrateForm(dash.config, dash.interfaces || []);
      renderDashboard(dash);
      showBanner('Hotspot restarted with updated configuration.', 'ok');
    } catch (e) {
      showBanner(String(e), 'err');
    } finally {
      setBusy(false);
    }
  });

  $('btn-stop').addEventListener('click', async () => {
    try {
      setBusy(true);
      showBanner('Stopping hotspot...', 'info');
      const dash = await api().StopHotspot();
      renderDashboard(dash);
      showBanner('Hotspot stopped cleanly.', 'ok');
    } catch (e) {
      showBanner(String(e), 'err');
    } finally {
      setBusy(false);
    }
  });

  // Quick presets
  document.querySelectorAll('.preset-card').forEach(btn => {
    btn.addEventListener('click', async () => {
      try {
        setBusy(true);
        const dash = await api().ApplyQuickPreset(btn.dataset.preset);
        hydrateForm(dash.config, dash.interfaces || []);
        renderDashboard(dash);
        showBanner(`Applied profile: ${btn.querySelector('strong').textContent}`, 'ok');
      } catch (e) {
        showBanner(String(e), 'err');
      } finally {
        setBusy(false);
      }
    });
  });

  // Live simulator
  for (const id of ['sim-ttl', 'sim-vendor', 'sim-host']) {
    $(id).addEventListener('input', runSimulation);
  }
  document.querySelectorAll('.sim-sample').forEach(btn => {
    btn.addEventListener('click', () => {
      $('sim-ttl').value = btn.dataset.ttl;
      $('sim-vendor').value = btn.dataset.vendor;
      $('sim-host').value = btn.dataset.host;
      runSimulation();
    });
  });

  // Log tabs
  document.querySelectorAll('#log-tabs .theme-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      activeLogTab = btn.dataset.log;
      document.querySelectorAll('#log-tabs .theme-btn').forEach(b => b.classList.toggle('active', b === btn));
      if (lastDash) renderLogs(lastDash);
    });
  });
}

window.addEventListener('DOMContentLoaded', () => {
  wireUI();
  const wait = setInterval(() => {
    if (api()) {
      clearInterval(wait);
      refresh().then(runSimulation);
      setInterval(refresh, 2000);
    }
  }, 100);
});
