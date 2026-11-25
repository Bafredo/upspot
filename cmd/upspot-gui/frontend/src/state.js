export class RateHistory {
  constructor(maxSamples = 28) {
    this.maxSamples = maxSamples;
    this.downPps = new Array(maxSamples).fill(0);
    this.upPps = new Array(maxSamples).fill(0);
    this.prevTime = null;
    this.prevDown = null;
    this.prevUp = null;
    this.lastDownRate = 0;
    this.lastUpRate = 0;
  }

  push(clients) {
    const now = Date.now();
    let totalDown = 0;
    let totalUp = 0;
    for (const c of clients || []) {
      totalDown += c.packets_down || 0;
      totalUp += c.packets_up || 0;
    }

    if (this.prevTime !== null) {
      const dt = Math.max(0.5, (now - this.prevTime) / 1000);
      const dDown = totalDown >= this.prevDown ? (totalDown - this.prevDown) / dt : 0;
      const dUp = totalUp >= this.prevUp ? (totalUp - this.prevUp) / dt : 0;
      this.lastDownRate = Math.round(dDown);
      this.lastUpRate = Math.round(dUp);
      this.downPps.push(this.lastDownRate);
      this.upPps.push(this.lastUpRate);
      if (this.downPps.length > this.maxSamples) this.downPps.shift();
      if (this.upPps.length > this.maxSamples) this.upPps.shift();
    }

    this.prevTime = now;
    this.prevDown = totalDown;
    this.prevUp = totalUp;
  }

  reset() {
    this.prevTime = null;
    this.prevDown = null;
    this.prevUp = null;
    this.lastDownRate = 0;
    this.lastUpRate = 0;
    this.downPps.fill(0);
    this.upPps.fill(0);
  }
}

export function renderSparkline(values, strokeColor, fillColor) {
  const w = 260;
  const h = 54;
  const max = Math.max(5, ...values);
  const step = w / Math.max(1, values.length - 1);
  const pts = values.map((v, i) => {
    const x = (i * step).toFixed(1);
    const y = (h - 4 - (v / max) * (h - 10)).toFixed(1);
    return `${x},${y}`;
  });
  const line = pts.join(' ');
  const area = `0,${h} ${line} ${w},${h}`;
  return `<svg class="spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
    <polygon points="${area}" fill="${fillColor}" />
    <polyline points="${line}" fill="none" stroke="${strokeColor}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
  </svg>`;
}

export function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatUptime(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h > 0) return `${h}h ${m}m ${r}s`;
  if (m > 0) return `${m}m ${r}s`;
  return `${r}s`;
}

export function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}
