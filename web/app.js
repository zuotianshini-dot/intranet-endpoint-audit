const state = {
  activeTab: 'overview',
  devices: [],
  softwareOffset: 0,
  dataOffset: 0,
  pageSize: 50
};

const TAB_TITLES = {
  overview: '安全总览',
  devices: '客户机管理（终端资产与状态）',
  software: '软件调用记录（进程与窗口追踪）',
  datamigration: '数据迁移追踪（文件 / U盘 / 外发）',
  alerts: '实时告警中心',
  ai: 'AI 行为分析中心',
  settings: '系统与 AI 引擎配置'
};

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return esc(iso);
  // Escaped because unparsable values are echoed back and end up in innerHTML
  return esc(d.toLocaleString('zh-CN', { hour12: false }));
}

function fmtBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b === 0) return '-';
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}

function riskPill(level, score) {
  const map = { low: '低风险', medium: '中风险', high: '高风险', critical: '严重' };
  const label = map[level] || level || '低风险';
  const scoreTxt = score !== undefined ? ` (${score})` : '';
  return `<span class="pill pill-${esc(level || 'low')}">${label}${scoreTxt}</span>`;
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts
  });
  if (res.status === 401 && !url.includes('/auth/')) {
    showLogin();
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function showLogin() {
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('appShell').classList.add('hidden');
}

function showApp(username) {
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('appShell').classList.remove('hidden');
  document.getElementById('currentUserLabel').textContent = username || 'admin';
}

function switchTab(tab) {
  state.activeTab = tab;
  document.getElementById('pageTitle').textContent = TAB_TITLES[tab] || tab;
  document.querySelectorAll('.nav-item').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  document.querySelectorAll('.tab-panel').forEach(p => {
    p.classList.toggle('active', p.id === `tab-${tab}`);
  });
  loadActiveTab();
}

async function loadDevicesFilter() {
  const data = await api('/api/v1/devices');
  state.devices = data.devices || [];

  const globalSel = document.getElementById('globalDeviceFilter');
  const aiSel = document.getElementById('aiTargetDevice');
  const prevGlobal = globalSel.value;
  const prevAi = aiSel.value;

  globalSel.innerHTML = '<option value="">全部客户机</option>' +
    state.devices.map(d => `<option value="${esc(d.device_id)}">${esc(d.hostname)} (${esc(d.username || d.ip_address || d.device_id)})</option>`).join('');
  globalSel.value = prevGlobal;

  aiSel.innerHTML = '<option value="">请选择要分析的客户机...</option><option value="__ALL__">🔍 全网所有客户机批量扫描</option>' +
    state.devices.map(d => `<option value="${esc(d.device_id)}">${esc(d.hostname)} - ${esc(d.username || '未知用户')}</option>`).join('');
  if (prevAi) aiSel.value = prevAi;
}

async function loadOverview() {
  const data = await api('/api/v1/overview');
  const m = data.metrics;
  document.getElementById('kpiDevices').textContent = `${m.online_devices} / ${m.total_devices}`;
  document.getElementById('kpiSoftware').textContent = m.software_24h;
  document.getElementById('kpiData').textContent = m.file_transfer_24h;
  document.getElementById('kpiUsb').textContent = m.usb_24h;
  document.getElementById('kpiRisk').textContent = `${m.high_risk_devices} / ${m.open_alerts}`;

  const badge = document.getElementById('alertBadge');
  badge.textContent = m.open_alerts;
  badge.classList.toggle('hidden', m.open_alerts === 0);

  // Top Apps Bar
  const topApps = data.top_apps || [];
  const maxApp = Math.max(1, ...topApps.map(a => a.count));
  document.getElementById('topAppsChart').innerHTML = topApps.length === 0
    ? '<div class="hint-text">暂无软件调用记录</div>'
    : topApps.map(a => `
      <div class="bar-row">
        <div class="bar-name" title="${esc(a.name)}">${esc(a.name)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((a.count / maxApp) * 100)}%"></div></div>
        <div class="bar-val">${a.count}次</div>
      </div>
    `).join('');

  // Hourly Trend
  const trend = data.hourly_trend || [];
  const maxTrend = Math.max(1, ...trend.map(t => Math.max(t.software_cnt, t.data_cnt)));
  document.getElementById('trendChart').innerHTML = trend.length === 0
    ? '<div class="hint-text">暂无趋势数据</div>'
    : trend.map(t => {
      const h1 = Math.max(4, Math.round((t.software_cnt / maxTrend) * 155));
      const h2 = Math.max(4, Math.round((t.data_cnt / maxTrend) * 155));
      const label = (t.hour_bucket || '').slice(11, 13);
      return `
        <div class="trend-col" title="${esc(t.hour_bucket)} | 软件:${t.software_cnt} 数据迁移:${t.data_cnt}">
          <div class="trend-bars">
            <div class="trend-b1" style="height:${h1}px"></div>
            <div class="trend-b2" style="height:${h2}px"></div>
          </div>
          <div class="trend-lbl">${esc(label)}</div>
        </div>
      `;
    }).join('');

  // Recent Alerts
  const alertData = await api('/api/v1/alerts?status=open');
  const topAlerts = (alertData.alerts || []).slice(0, 6);
  document.getElementById('overviewAlertsTable').innerHTML = topAlerts.length === 0
    ? '<div class="hint-text">当前无未处理告警</div>'
    : `<table class="data-table"><thead><tr><th>级别</th><th>时间</th><th>主机</th><th>告警内容</th></tr></thead><tbody>` +
      topAlerts.map(a => `
        <tr>
          <td>${riskPill(a.severity)}</td>
          <td>${fmtTime(a.event_time)}</td>
          <td>${esc(a.hostname)}</td>
          <td>${esc(a.title)}</td>
        </tr>
      `).join('') + '</tbody></table>';
}

async function loadDevices() {
  const q = document.getElementById('deviceSearch').value.trim();
  const data = await api(`/api/v1/devices?q=${encodeURIComponent(q)}`);
  const rows = data.devices || [];
  document.getElementById('devicesBody').innerHTML = rows.length === 0
    ? '<tr><td colspan="9" class="hint-text">暂未接入客户机，请先启动客户端 Agent</td></tr>'
    : rows.map(d => `
      <tr>
        <td><span class="pill ${d.is_online ? 'pill-online' : 'pill-offline'}">${d.is_online ? '在线' : '离线'}</span></td>
        <td><strong>${esc(d.hostname)}</strong><div class="mono hint-text">${esc(d.device_id)}</div></td>
        <td>${esc(d.username || '-')}</td>
        <td>${esc(d.department || '-')}</td>
        <td class="mono">${esc(d.ip_address || '-')}</td>
        <td>${esc(d.os_version || '-')}</td>
        <td>${fmtTime(d.last_seen)}</td>
        <td>${riskPill(d.risk_level, d.risk_score)}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="inspectDevice('${esc(d.device_id)}', 'software')">看软件</button>
          <button class="btn btn-secondary btn-sm" onclick="inspectDevice('${esc(d.device_id)}', 'datamigration')">看迁移</button>
          <button class="btn btn-primary btn-sm" onclick="inspectDevice('${esc(d.device_id)}', 'ai')">AI分析</button>
        </td>
      </tr>
    `).join('');
}

window.inspectDevice = function(deviceId, targetTab) {
  document.getElementById('globalDeviceFilter').value = deviceId;
  if (targetTab === 'ai') {
    document.getElementById('aiTargetDevice').value = deviceId;
  }
  switchTab(targetTab);
};

async function loadSoftwareEvents() {
  const dev = document.getElementById('globalDeviceFilter').value;
  const hours = document.getElementById('globalHoursFilter').value;
  const q = document.getElementById('softwareSearch').value.trim();
  const et = document.getElementById('softwareEventType').value;

  const url = `/api/v1/events?category=software&device_id=${encodeURIComponent(dev)}&hours=${hours}&q=${encodeURIComponent(q)}&event_type=${encodeURIComponent(et)}&limit=${state.pageSize}&offset=${state.softwareOffset}`;
  const data = await api(url);
  const rows = data.events || [];

  document.getElementById('softwareBody').innerHTML = rows.length === 0
    ? '<tr><td colspan="5" class="hint-text">当前筛选条件下暂无软件调用记录</td></tr>'
    : rows.map(ev => {
      const d = ev.details || {};
      let detailText = '';
      if (ev.event_type === 'window_focus') {
        detailText = `窗口标题: ${d.window_title || '-'} | 停留 ${d.duration_seconds || 0} 秒`;
      } else {
        detailText = d.command_line || d.executable_path || `PID: ${d.pid || '-'}`;
      }
      const typeLabel = ev.event_type === 'process_start' ? '启动调用' : ev.event_type === 'window_focus' ? '前台使用' : '退出';
      return `
        <tr>
          <td class="mono">${fmtTime(ev.event_time)}</td>
          <td><strong>${esc(ev.hostname)}</strong><div class="hint-text">${esc(ev.username || '')}</div></td>
          <td>${typeLabel}</td>
          <td><strong>${esc(ev.target)}</strong></td>
          <td class="mono">${esc(detailText)}</td>
        </tr>
      `;
    }).join('');

  renderPagination('softwarePagination', data.total, state.softwareOffset, next => {
    state.softwareOffset = next;
    loadSoftwareEvents();
  });
}

async function loadDataMigrationEvents() {
  const dev = document.getElementById('globalDeviceFilter').value;
  const hours = document.getElementById('globalHoursFilter').value;
  const q = document.getElementById('dataSearch').value.trim();
  const et = document.getElementById('dataEventType').value;

  // 数据迁移页排除 software 类事件；通过服务端 exclude_category 过滤，保证 total 与实际行数一致
  const baseParam = et
    ? `event_type=${encodeURIComponent(et)}`
    : 'exclude_category=software';
  const url = `/api/v1/events?device_id=${encodeURIComponent(dev)}&hours=${hours}&q=${encodeURIComponent(q)}&${baseParam}&limit=${state.pageSize}&offset=${state.dataOffset}`;
  const data = await api(url);
  const rows = data.events || [];

  document.getElementById('dataBody').innerHTML = rows.length === 0
    ? '<tr><td colspan="5" class="hint-text">当前筛选条件下暂无数据迁移或设备外连记录</td></tr>'
    : rows.map(ev => {
      const d = ev.details || {};
      let sizeOrDetail = '';
      if (ev.event_type === 'file_transfer') {
        sizeOrDetail = `大小: ${fmtBytes(d.file_size_bytes)}` + (d.old_path ? ` | 原路径: ${d.old_path}` : '');
      } else if (ev.event_type === 'usb_event') {
        sizeOrDetail = `卷标: ${d.volume_label || '无'} | 容量: ${d.total_size_mb || 0} MB`;
      } else if (ev.event_type === 'net_transfer_spike') {
        sizeOrDetail = `外发流量: ${fmtBytes(d.bytes_sent)} (${d.upload_mbps || 0} Mbps)`;
      } else if (ev.event_type === 'net_connect') {
        sizeOrDetail = `发起进程: ${d.process_name || '-'} (${d.is_private_ip ? '内网' : '外网'})`;
      }

      const usbBadge = d.is_removable_media ? '<span class="pill pill-usb">U盘迁移</span>' : '';
      return `
        <tr>
          <td class="mono">${fmtTime(ev.event_time)}</td>
          <td><strong>${esc(ev.hostname)}</strong><div class="hint-text">${esc(ev.username || '')}</div></td>
          <td>${esc(ev.event_type)} / ${esc(ev.action)}${usbBadge}</td>
          <td class="mono">${esc(ev.target)}</td>
          <td class="mono">${esc(sizeOrDetail)}</td>
        </tr>
      `;
    }).join('');

  renderPagination('dataPagination', data.total, state.dataOffset, next => {
    state.dataOffset = next;
    loadDataMigrationEvents();
  });
}

function renderPagination(elId, total, offset, onPage) {
  const el = document.getElementById(elId);
  const page = Math.floor(offset / state.pageSize) + 1;
  const maxPage = Math.max(1, Math.ceil(total / state.pageSize));
  el.innerHTML = `
    <span class="hint-text">共 ${total} 条记录 · 第 ${page}/${maxPage} 页</span>
    <button class="btn btn-secondary btn-sm" ${offset <= 0 ? 'disabled' : ''} id="${elId}_prev">上一页</button>
    <button class="btn btn-secondary btn-sm" ${offset + state.pageSize >= total ? 'disabled' : ''} id="${elId}_next">下一页</button>
  `;
  const prevBtn = document.getElementById(`${elId}_prev`);
  const nextBtn = document.getElementById(`${elId}_next`);
  if (prevBtn) prevBtn.onclick = () => onPage(Math.max(0, offset - state.pageSize));
  if (nextBtn) nextBtn.onclick = () => onPage(offset + state.pageSize);
}

async function loadAlerts() {
  const status = document.getElementById('alertStatusFilter').value;
  const data = await api(`/api/v1/alerts?status=${encodeURIComponent(status)}`);
  const rows = data.alerts || [];
  document.getElementById('alertsBody').innerHTML = rows.length === 0
    ? '<tr><td colspan="7" class="hint-text">暂无匹配告警</td></tr>'
    : rows.map(a => `
      <tr>
        <td>${riskPill(a.severity)}</td>
        <td class="mono">${fmtTime(a.event_time)}</td>
        <td><strong>${esc(a.hostname)}</strong><div class="hint-text">${esc(a.username || '')}</div></td>
        <td>${esc(a.title)}</td>
        <td>${esc(a.description)}</td>
        <td>${a.status === 'open' ? '待处置' : '已处置'}</td>
        <td>${a.status === 'open' ? `<button class="btn btn-secondary btn-sm" onclick="resolveAlert(${a.id})">标记已处置</button>` : '-'}</td>
      </tr>
    `).join('');
}

window.resolveAlert = async function(id) {
  await api(`/api/v1/alerts/${id}/resolve`, { method: 'POST' });
  loadAlerts();
  loadOverview();
};

async function loadAiReports() {
  const dev = document.getElementById('globalDeviceFilter').value;
  const data = await api(`/api/v1/ai/reports?device_id=${encodeURIComponent(dev)}`);
  const reports = data.reports || [];
  const container = document.getElementById('aiReportsContainer');

  if (reports.length === 0) {
    container.innerHTML = '<div class="card hint-text">暂无 AI 行为分析报告，请在上方选择客户机并点击“生成 AI 行为分析报告”。</div>';
    return;
  }

  container.innerHTML = reports.map(r => `
    <div class="ai-report-card">
      <div class="ai-report-header">
        <div>
          <strong>${esc(r.hostname)}</strong>
          <span class="hint-text"> · 分析过去 ${r.time_range_hours} 小时 · 生成时间 ${fmtTime(r.created_at)} · 模式: ${esc(r.analyzer_mode)}</span>
        </div>
        <div>${riskPill(r.risk_level, r.risk_score)}</div>
      </div>
      <div class="ai-summary">${esc(r.summary)}</div>
      ${(r.findings || []).length > 0 ? `
        <h4>检测到的异常与行为链</h4>
        ${r.findings.map(f => `
          <div class="finding-item">
            ${riskPill(f.severity)} <strong>${esc(f.title)}</strong>
            <div class="hint-text">${esc(f.detail)}</div>
          </div>
        `).join('')}
      ` : ''}
      ${(r.recommendations || []).length > 0 ? `
        <h4>处置建议</h4>
        <ul>${r.recommendations.map(rec => `<li>${esc(rec)}</li>`).join('')}</ul>
      ` : ''}
    </div>
  `).join('');
}

async function loadSettings() {
  const data = await api('/api/v1/settings/ai');
  const ai = data.ai || {};
  document.getElementById('cfgAiMode').value = ai.mode || 'hybrid';
  document.getElementById('cfgLlmEndpoint').value = ai.llmEndpoint || '';
  document.getElementById('cfgLlmModel').value = ai.llmModel || '';
  document.getElementById('cfgLlmKey').value = ai.llmApiKey || '';
  document.getElementById('cfgWorkStart').value = ai.workHoursStart ?? 8;
  document.getElementById('cfgWorkEnd').value = ai.workHoursEnd ?? 20;
  document.getElementById('cfgBulkWin').value = ai.bulkCopyWindowMinutes ?? 10;
  document.getElementById('cfgBulkCnt').value = ai.bulkCopyThresholdCount ?? 15;
}

async function loadActiveTab() {
  try {
    await loadDevicesFilter();
    if (state.activeTab === 'overview') await loadOverview();
    else if (state.activeTab === 'devices') await loadDevices();
    else if (state.activeTab === 'software') await loadSoftwareEvents();
    else if (state.activeTab === 'datamigration') await loadDataMigrationEvents();
    else if (state.activeTab === 'alerts') await loadAlerts();
    else if (state.activeTab === 'ai') await loadAiReports();
    else if (state.activeTab === 'settings') await loadSettings();
  } catch (err) {
    if (err.message !== 'Unauthorized') console.error(err);
  }
}

// Event Listeners
document.getElementById('loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const errEl = document.getElementById('loginError');
  errEl.classList.add('hidden');
  try {
    const username = document.getElementById('loginUser').value.trim();
    const password = document.getElementById('loginPass').value;
    const res = await api('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    });
    showApp(res.username);
    loadActiveTab();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await api('/api/v1/auth/logout', { method: 'POST' });
  showLogin();
});

document.querySelectorAll('.nav-item').forEach(btn => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

document.getElementById('refreshBtn').addEventListener('click', loadActiveTab);
document.getElementById('globalDeviceFilter').addEventListener('change', () => {
  state.softwareOffset = 0;
  state.dataOffset = 0;
  loadActiveTab();
});
document.getElementById('globalHoursFilter').addEventListener('change', () => {
  state.softwareOffset = 0;
  state.dataOffset = 0;
  loadActiveTab();
});

document.getElementById('deviceSearch').addEventListener('input', loadDevices);
document.getElementById('softwareSearchBtn').addEventListener('click', () => { state.softwareOffset = 0; loadSoftwareEvents(); });
document.getElementById('dataSearchBtn').addEventListener('click', () => { state.dataOffset = 0; loadDataMigrationEvents(); });
document.getElementById('alertStatusFilter').addEventListener('change', loadAlerts);

document.getElementById('runAiBtn').addEventListener('click', async () => {
  const deviceId = document.getElementById('aiTargetDevice').value;
  const hours = Number(document.getElementById('aiHoursSelect').value);
  const statusEl = document.getElementById('aiStatusMsg');
  if (!deviceId) {
    statusEl.textContent = '请先选择要分析的客户机或全网扫描。';
    statusEl.classList.remove('hidden');
    return;
  }
  statusEl.textContent = '正在执行 AI 行为序列分析与基线比对，请稍候...';
  statusEl.classList.remove('hidden');
  try {
    await api('/api/v1/ai/analyze', {
      method: 'POST',
      body: JSON.stringify({ device_id: deviceId, hours })
    });
    statusEl.textContent = 'AI 分析报告已生成！';
    await loadAiReports();
    await loadDevicesFilter();
  } catch (err) {
    statusEl.textContent = `分析失败: ${err.message}`;
  }
});

document.getElementById('aiSettingsForm').addEventListener('submit', async e => {
  e.preventDefault();
  await api('/api/v1/settings/ai', {
    method: 'PUT',
    body: JSON.stringify({
      mode: document.getElementById('cfgAiMode').value,
      llmEndpoint: document.getElementById('cfgLlmEndpoint').value.trim(),
      llmModel: document.getElementById('cfgLlmModel').value.trim(),
      llmApiKey: document.getElementById('cfgLlmKey').value,
      workHoursStart: Number(document.getElementById('cfgWorkStart').value),
      workHoursEnd: Number(document.getElementById('cfgWorkEnd').value),
      bulkCopyWindowMinutes: Number(document.getElementById('cfgBulkWin').value),
      bulkCopyThresholdCount: Number(document.getElementById('cfgBulkCnt').value)
    })
  });
  const tip = document.getElementById('settingsSavedTip');
  tip.classList.remove('hidden');
  setTimeout(() => tip.classList.add('hidden'), 2500);
});

// Boot
(async function init() {
  try {
    const me = await api('/api/v1/auth/me');
    showApp(me.username);
    loadActiveTab();
  } catch {
    showLogin();
  }
})();
