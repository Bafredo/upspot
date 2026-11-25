import GObject from 'gi://GObject';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';

const STATE_PATH = '/run/upspot/state.json';
const CONTROL_SOCK_PATH = '/run/upspot/control.sock';

function configPath() {
    return GLib.build_filenamev([GLib.get_user_config_dir(), 'upspot', 'upspot.json']);
}

function findBinary(name) {
    if (name === 'upspot' && GLib.file_test('/usr/share/polkit-1/actions/com.upspot.policy', GLib.FileTest.EXISTS)) {
        if (GLib.file_test('/usr/local/bin/upspot', GLib.FileTest.IS_EXECUTABLE))
            return '/usr/local/bin/upspot';
    }
    const candidates = [
        GLib.build_filenamev([GLib.get_home_dir(), '.local', 'bin', name]),
        `/usr/local/bin/${name}`,
        `/usr/bin/${name}`,
    ];
    for (const p of candidates) {
        if (GLib.file_test(p, GLib.FileTest.IS_EXECUTABLE))
            return p;
    }
    return GLib.find_program_in_path(name);
}

function readJsonFile(path) {
    try {
        const [ok, bytes] = GLib.file_get_contents(path);
        if (!ok)
            return null;
        const text = new TextDecoder().decode(bytes);
        return JSON.parse(text);
    } catch (_e) {
        return null;
    }
}

function writeJsonFile(path, obj) {
    const dir = GLib.path_get_dirname(path);
    GLib.mkdir_with_parents(dir, 0o755);
    const json = `${JSON.stringify(obj, null, 2)}\n`;
    GLib.file_set_contents(path, json);
}

function isPidAlive(pid) {
    if (!pid || pid <= 0)
        return false;
    return GLib.file_test(`/proc/${pid}`, GLib.FileTest.EXISTS);
}

function hasControlSocket() {
    return GLib.file_test(CONTROL_SOCK_PATH, GLib.FileTest.EXISTS);
}

const UpspotToggle = GObject.registerClass(
class UpspotToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({
            title: 'Upspot Hotspot',
            subtitle: 'Stopped',
            iconName: 'network-wireless-hotspot-symbolic',
            toggleMode: false,
        });

        this._busy = false;
        this._running = false;
        this._state = null;

        this.menu.setHeader('network-wireless-hotspot-symbolic', 'Upspot Hotspot & TTL', 'Concurrent Wi-Fi + Per-Client TTL');

        this._infoItem = new PopupMenu.PopupMenuItem('Status: Stopped', { reactive: false });
        this.menu.addMenuItem(this._infoItem);

        this._isolationItem = new PopupMenu.PopupSwitchMenuItem('Client Isolation', false);
        this._isolationItem.connect('toggled', (_item, state) => this._toggleIsolation(state));
        this.menu.addMenuItem(this._isolationItem);

        this._clientsSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._clientsSection);

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem('TTL Mode'));

        this._presetItems = {};
        const presets = [
            ['default', 'Down +1 · Up OS-Match'],
            ['os-match', 'OS-Match Both (64 / 128 / 255)'],
            ['increment', 'Increment +1 Both'],
        ];
        for (const [key, label] of presets) {
            const item = new PopupMenu.PopupMenuItem(label);
            item.connect('activate', () => this._applyPreset(key));
            this.menu.addMenuItem(item);
            this._presetItems[key] = item;
        }

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const guiItem = new PopupMenu.PopupMenuItem('Open Upspot GUI');
        guiItem.connect('activate', () => this._launchGUI());
        this.menu.addMenuItem(guiItem);

        this.connect('clicked', () => this._onToggleClicked());
        this.refresh();
    }

    refresh() {
        const st = readJsonFile(STATE_PATH);
        const running = !!(st && isPidAlive(st.pid));
        this._running = running;
        this._state = running ? st : null;

        if (!this._busy)
            this.checked = running;

        const cfg = readJsonFile(configPath());
        this._markActivePreset(running ? st : cfg);

        const isoState = running ? !!st.client_isolation : !!cfg?.hotspot?.client_isolation;
        this._isolationItem.setToggleState(isoState);

        if (running) {
            const hs = st.hotspot || {};
            const clients = st.clients || [];
            const cap = st.max_clients > 0 ? `/${st.max_clients}` : '';
            const modeTag = `${st.downstream?.mode || '?'}/${st.upstream?.mode || '?'}`;
            this.subtitle = `${clients.length}${cap} client${clients.length === 1 ? '' : 's'} · ${modeTag}`;
            this._infoItem.label.text =
                `${hs.ssid || 'Upspot'} (${hs.hotspot_iface || '-'} → ${hs.upstream_iface || '-'}${hs.concurrent_ap ? ' [STA+AP]' : ''})`;
            this._rebuildClients(clients);
        } else {
            this.subtitle = 'Stopped';
            this._infoItem.label.text = 'Status: Stopped (click tile to start)';
            this._rebuildClients([]);
        }
        return running;
    }

    _markActivePreset(obj) {
        if (!obj)
            return;
        const ttl = obj.ttl || obj;
        const dm = ttl.downstream?.mode;
        const um = ttl.upstream?.mode;
        let active = '';
        if (dm === 'increment' && um === 'os-match')
            active = 'default';
        else if (dm === 'os-match' && um === 'os-match')
            active = 'os-match';
        else if (dm === 'increment' && um === 'increment')
            active = 'increment';

        for (const [k, item] of Object.entries(this._presetItems)) {
            item.setOrnament(k === active ? PopupMenu.Ornament.DOT : PopupMenu.Ornament.NONE);
        }
    }

    _rebuildClients(clients) {
        this._clientsSection.removeAll();
        if (!clients || clients.length === 0)
            return;

        this._clientsSection.addMenuItem(new PopupMenu.PopupSeparatorMenuItem(`Clients (${clients.length})`));
        for (const c of clients.slice(0, 6)) {
            const name = c.hostname || c.ipv4 || c.mac;
            const os = c.classification?.os || 'unknown';
            const dRule = `${c.downstream?.op || '-'}:${c.downstream?.value ?? 0}`;
            const uRule = `${c.upstream?.op || '-'}:${c.upstream?.value ?? 0}`;
            const pauseLabel = c.paused ? ' [PAUSED]' : '';
            const sub = new PopupMenu.PopupSubMenuMenuItem(`${name} · ${os}${pauseLabel} (${dRule}/${uRule})`);
            sub.add_style_class_name('upspot-client-item');

            const pauseItem = new PopupMenu.PopupMenuItem(c.paused ? 'Resume Internet' : 'Pause Internet');
            pauseItem.connect('activate', () => this._runControl(c.paused ? ['unpause', c.mac] : ['pause', c.mac]));
            sub.menu.addMenuItem(pauseItem);

            const kickItem = new PopupMenu.PopupMenuItem('Kick Device');
            kickItem.connect('activate', () => this._runControl(['kick', c.mac]));
            sub.menu.addMenuItem(kickItem);

            const blockItem = new PopupMenu.PopupMenuItem('Block MAC');
            blockItem.connect('activate', () => this._runControl(['block', c.mac]));
            sub.menu.addMenuItem(blockItem);

            this._clientsSection.addMenuItem(sub);
        }
    }

    _onToggleClicked() {
        if (this._busy)
            return;
        if (this._running)
            this._stopDaemon();
        else
            this._startDaemon();
    }

    _ensureConfig() {
        const path = configPath();
        let cfg = readJsonFile(path);
        if (!cfg) {
            cfg = {
                hotspot: {
                    backend: 'auto',
                    auto_share_wifi: true,
                    ssid: 'Upspot-AP',
                    password: 'upspot1234',
                    band: 'bg',
                    channel: 6,
                    subnet_cidr: '10.42.0.0/24',
                    gateway_ip: '10.42.0.1',
                    dhcp_range_start: '10.42.0.10',
                    dhcp_range_end: '10.42.0.250',
                    enable_ip_forward: true,
                    nat_masquerade: true,
                    max_clients: 0,
                    mac_filter_mode: 'disabled',
                    client_isolation: false,
                },
                ttl: {
                    driver: 'auto',
                    ipv4: true,
                    ipv6: true,
                    preserve_ttl1: true,
                    downstream: { enabled: true, mode: 'increment', increment_value: 1, fixed_ttl: 64, ttl_offset: 0 },
                    upstream: { enabled: true, mode: 'os-match', increment_value: 1, fixed_ttl: 64, ttl_offset: 0 },
                    well_accepted_ttls: [64, 128, 255],
                    snap_strategy: 'nearest',
                    fallback_ttl: 64,
                    sniffer_enabled: true,
                    poll_interval_sec: 2,
                    client_stale_sec: 600,
                },
                state: { dir: '/run/upspot', notifications: true },
            };
            writeJsonFile(path, cfg);
        }
        return path;
    }

    _runControl(args) {
        const bin = findBinary('upspot');
        if (!bin) {
            Main.notify('Upspot', 'upspot CLI binary not found.');
            return;
        }
        try {
            const proc = Gio.Subprocess.new(
                [bin, ...args],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
            );
            proc.communicate_utf8_async(null, null, (p, res) => {
                try {
                    const [, , stderr] = p.communicate_utf8_finish(res);
                    if (!p.get_successful() && stderr)
                        Main.notify('Upspot Error', stderr.trim());
                } catch (e) {
                    Main.notify('Upspot Error', String(e));
                }
                this.refresh();
            });
        } catch (e) {
            Main.notify('Upspot Error', String(e));
        }
    }

    _runPkexec(args, onDone) {
        const bin = findBinary('upspot');
        if (!bin) {
            Main.notify('Upspot', 'upspot CLI binary not found in ~/.local/bin or /usr/local/bin.');
            return;
        }
        this._busy = true;
        this.subtitle = 'Working...';
        try {
            const proc = Gio.Subprocess.new(
                ['pkexec', bin, ...args],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
            );
            proc.communicate_utf8_async(null, null, (p, res) => {
                this._busy = false;
                try {
                    const [, , stderr] = p.communicate_utf8_finish(res);
                    if (!p.get_successful() && stderr && !stderr.includes('Request dismissed'))
                        Main.notify('Upspot Error', stderr.trim());
                } catch (e) {
                    Main.notify('Upspot Error', String(e));
                }
                this.refresh();
                if (onDone)
                    onDone();
            });
        } catch (e) {
            this._busy = false;
            Main.notify('Upspot Error', String(e));
            this.refresh();
        }
    }

    _startDaemon() {
        const cfgPath = this._ensureConfig();
        this._runPkexec(['start', '-replace', '-detach', '-config', cfgPath]);
    }

    _stopDaemon() {
        this._runPkexec(['stop', '-force']);
    }

    _toggleIsolation(enabled) {
        const path = this._ensureConfig();
        const cfg = readJsonFile(path) || {};
        cfg.hotspot = cfg.hotspot || {};
        cfg.hotspot.client_isolation = !!enabled;
        writeJsonFile(path, cfg);

        if (this._running && hasControlSocket()) {
            this._runControl(['reload', '-config', path]);
        } else if (this._running) {
            this._runPkexec(['start', '-replace', '-detach', '-config', path]);
        } else {
            this.refresh();
        }
    }

    _applyPreset(preset) {
        const path = this._ensureConfig();
        const cfg = readJsonFile(path) || {};
        cfg.ttl = cfg.ttl || {};
        cfg.ttl.downstream = cfg.ttl.downstream || { enabled: true, increment_value: 1, fixed_ttl: 64, ttl_offset: 0 };
        cfg.ttl.upstream = cfg.ttl.upstream || { enabled: true, increment_value: 1, fixed_ttl: 64, ttl_offset: 0 };

        if (preset === 'default') {
            cfg.ttl.downstream.enabled = true;
            cfg.ttl.downstream.mode = 'increment';
            cfg.ttl.downstream.increment_value = 1;
            cfg.ttl.upstream.enabled = true;
            cfg.ttl.upstream.mode = 'os-match';
        } else if (preset === 'os-match') {
            cfg.ttl.downstream.enabled = true;
            cfg.ttl.downstream.mode = 'os-match';
            cfg.ttl.upstream.enabled = true;
            cfg.ttl.upstream.mode = 'os-match';
        } else if (preset === 'increment') {
            cfg.ttl.downstream.enabled = true;
            cfg.ttl.downstream.mode = 'increment';
            cfg.ttl.downstream.increment_value = 1;
            cfg.ttl.upstream.enabled = true;
            cfg.ttl.upstream.mode = 'increment';
            cfg.ttl.upstream.increment_value = 1;
        }
        writeJsonFile(path, cfg);

        if (this._running && hasControlSocket()) {
            this._runControl(['reload', '-config', path]);
        } else if (this._running) {
            this._runPkexec(['start', '-replace', '-detach', '-config', path]);
        } else {
            this.refresh();
        }
    }

    _launchGUI() {
        const guiBin = findBinary('upspot-gui');
        if (!guiBin) {
            Main.notify('Upspot', 'upspot-gui binary not found in ~/.local/bin or /usr/local/bin.');
            return;
        }
        try {
            GLib.spawn_async(null, [guiBin], null, GLib.SpawnFlags.SEARCH_PATH, null);
        } catch (e) {
            Main.notify('Upspot Error', String(e));
        }
    }
});

const UpspotIndicator = GObject.registerClass(
class UpspotIndicator extends QuickSettings.SystemIndicator {
    _init() {
        super._init();
        this._indicator = this._addIndicator();
        this._indicator.icon_name = 'network-wireless-hotspot-symbolic';
        this._indicator.visible = false;

        this._toggle = new UpspotToggle();
        this.quickSettingsItems.push(this._toggle);
    }

    refresh() {
        const running = this._toggle.refresh();
        this._indicator.visible = running;
    }

    destroy() {
        this.quickSettingsItems.forEach(item => item.destroy());
        super.destroy();
    }
});

export default class UpspotExtension extends Extension {
    enable() {
        this._indicator = new UpspotIndicator();
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
        this._indicator.refresh();

        this._timerId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 2, () => {
            if (this._indicator)
                this._indicator.refresh();
            return GLib.SOURCE_CONTINUE;
        });
    }

    disable() {
        if (this._timerId) {
            GLib.source_remove(this._timerId);
            this._timerId = 0;
        }
        if (this._indicator) {
            this._indicator.destroy();
            this._indicator = null;
        }
    }
}
