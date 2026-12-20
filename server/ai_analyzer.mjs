const HIGH_RISK_TOOLS = [
  { pattern: /(rclone|filezilla|winscp|flashfxp|ftp\.exe|scp\.exe|curl\.exe|bitsadmin)/i, label: '文件外传/远程传输工具', severity: 'high' },
  { pattern: /(anydesk|todesk|teamviewer|sunlogin|awesun|rustdesk|frpc|ngrok|nps)/i, label: '远程控制或内网穿透工具', severity: 'high' },
  { pattern: /(7z|7za|winrar|rar\.exe|bandizip|tar\.exe)/i, label: '批量打包压缩工具', severity: 'medium' },
  { pattern: /(baidunetdisk|aliyundrive|quark|onedrive|googledrivesync|dropbox|pan\.baidu)/i, label: '网盘同步客户端', severity: 'medium' },
  { pattern: /(mimikatz|procdump|nmap|masscan|psexec)/i, label: '安全敏感/渗透工具', severity: 'critical' }
];

const SENSITIVE_EXTS = new Set([
  '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf',
  '.csv', '.sql', '.db', '.mdb', '.accdb', '.zip', '.rar', '.7z', '.tar', '.gz',
  '.dwg', '.dxf', '.psd', '.cad', '.key', '.pem', '.pfx'
]);

const ARCHIVE_EXTS = new Set(['.zip', '.rar', '.7z', '.tar', '.gz']);

function safeParseJson(str) {
  try {
    return typeof str === 'string' ? JSON.parse(str) : (str || {});
  } catch {
    return {};
  }
}

function getLocalHour(isoTime) {
  const d = new Date(isoTime);
  if (Number.isNaN(d.getTime())) return 12;
  return d.getHours();
}

function isAfterHours(isoTime, aiConfig) {
  const start = Number(aiConfig?.workHoursStart ?? 8);
  const end = Number(aiConfig?.workHoursEnd ?? 20);
  const h = getLocalHour(isoTime);
  return h < start || h >= end;
}

function formatBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/**
 * 实时事件规则评估：在客户端批量上报事件入库时同步触发，生成告警并标记 risk_flag
 */
export function evaluateRealtimeAlerts(db, events, aiConfig) {
  const insertAlert = db.prepare(`
    INSERT INTO alerts (device_id, hostname, username, rule_name, severity, title, description, event_time, created_at, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')
  `);

  const now = new Date().toISOString();
  const flaggedEventIds = new Set();

  for (const ev of events) {
    const details = safeParseJson(ev.details_json || ev.details);
    const target = ev.target || '';
    const et = ev.event_type;
    const action = ev.action || '';

    // 1. USB 插入告警
    if (et === 'usb_event' && action === 'inserted') {
      flaggedEventIds.add(ev.event_id);
      insertAlert.run(
        ev.device_id, ev.hostname, ev.username || '',
        'usb_inserted', 'medium',
        `接入可移动存储设备 (${target})`,
        `主机 ${ev.hostname} 用户 ${ev.username || '未知'} 于 ${ev.event_time} 接入 U 盘/移动硬盘 ${target}（卷标: ${details.volume_label || '无'}，容量: ${details.total_size_mb || 0} MB）`,
        ev.event_time, now
      );
    }

    // 2. 向 U 盘写入/迁移数据
    if (et === 'file_transfer' && details.is_removable_media && (action === 'created' || action === 'changed' || action === 'renamed')) {
      flaggedEventIds.add(ev.event_id);
      insertAlert.run(
        ev.device_id, ev.hostname, ev.username || '',
        'usb_data_migration', 'high',
        `向 U 盘迁移文件: ${details.file_name || target}`,
        `检测到向可移动设备写入文件 ${target}（大小: ${formatBytes(details.file_size_bytes)}），操作: ${action}`,
        ev.event_time, now
      );
    }

    // 3. 高危/敏感软件调用
    if (et === 'process_start') {
      const cmd = `${target} ${details.command_line || ''} ${details.executable_path || ''}`;
      for (const tool of HIGH_RISK_TOOLS) {
        if (tool.pattern.test(cmd)) {
          flaggedEventIds.add(ev.event_id);
          insertAlert.run(
            ev.device_id, ev.hostname, ev.username || '',
            `sensitive_software_${tool.severity}`, tool.severity,
            `调用敏感软件 [${tool.label}]: ${target}`,
            `主机 ${ev.hostname} (${ev.username || ''}) 启动了 ${target}，命令行: ${details.command_line || details.executable_path || target}`,
            ev.event_time, now
          );
          break;
        }
      }
      // 检测 Downloads / Temp / Public 目录运行的非常规程序
      const exePath = String(details.executable_path || '');
      if (/\\(Downloads|Temp|Users\\Public)\\/i.test(exePath)) {
        flaggedEventIds.add(ev.event_id);
        insertAlert.run(
          ev.device_id, ev.hostname, ev.username || '',
          'untrusted_path_exec', 'medium',
          `从临时/下载目录运行程序: ${target}`,
          `程序运行路径位于非标准安装目录: ${exePath}`,
          ev.event_time, now
        );
      }
    }

    // 4. 非工作时间敏感文档/压缩包迁移
    if (et === 'file_transfer' && (action === 'created' || action === 'renamed')) {
      const ext = (details.extension || '').toLowerCase();
      if (SENSITIVE_EXTS.has(ext) && isAfterHours(ev.event_time, aiConfig)) {
        flaggedEventIds.add(ev.event_id);
        insertAlert.run(
          ev.device_id, ev.hostname, ev.username || '',
          'after_hours_file_activity', 'medium',
          `非工作时间创建/迁移敏感文件: ${details.file_name || target}`,
          `在非工作时间 (${ev.event_time}) 创建或重命名敏感格式文件 ${target} (${formatBytes(details.file_size_bytes)})`,
          ev.event_time, now
        );
      }
    }

    // 5. 网络上传流量突增
    if (et === 'net_transfer_spike') {
      const mb = (Number(details.bytes_sent) || 0) / (1024 * 1024);
      if (mb >= 20) {
        flaggedEventIds.add(ev.event_id);
        insertAlert.run(
          ev.device_id, ev.hostname, ev.username || '',
          'network_upload_spike', 'high',
          `检测到网络外发流量突增 (${mb.toFixed(1)} MB)`,
          `主机 ${ev.hostname} 在 ${details.window_seconds || 10} 秒内对外发送数据 ${mb.toFixed(2)} MB（速率 ${details.upload_mbps || 0} Mbps）`,
          ev.event_time, now
        );
      }
    }
  }

  return flaggedEventIds;
}

/**
 * 深度 AI 行为分析引擎：
 * 1) 统计终端最近 N 小时的软件调用画像、数据迁移统计与 14 天历史基线对比
 * 2) 进行时序行为链关联分析（如“打包压缩 -> U盘拷贝/网络外传”泄密链、短时批量拷贝、罕见软件、非工作时间操作）
 * 3) 如配置了内网/OpenAI 兼容 LLM，自动调用大模型生成增强中文审计研判；否则使用内置结构化智能报告
 */
export async function analyzeDeviceBehavior(db, deviceId, hours, aiConfig) {
  const rangeHours = Math.max(1, Math.min(720, Number(hours) || 24));
  const sinceIso = new Date(Date.now() - rangeHours * 3600 * 1000).toISOString();
  const baselineSinceIso = new Date(Date.now() - 14 * 86400 * 1000).toISOString();

  const device = db.prepare('SELECT * FROM devices WHERE device_id = ?').get(deviceId);
  if (!device) {
    throw new Error('Device not found');
  }

  const events = db.prepare(`
    SELECT * FROM events
    WHERE device_id = ? AND event_time >= ?
    ORDER BY event_time ASC
    LIMIT 5000
  `).all(deviceId, sinceIso);

  const baselineProcRows = db.prepare(`
    SELECT target, COUNT(*) as cnt
    FROM events
    WHERE device_id = ? AND event_type = 'process_start' AND event_time >= ? AND event_time < ?
    GROUP BY target
  `).all(deviceId, baselineSinceIso, sinceIso);

  const knownApps = new Set(baselineProcRows.map(r => (r.target || '').toLowerCase()));

  const appCounts = new Map();
  const appFocusSeconds = new Map();
  const fileTransfers = [];
  const usbEvents = [];
  const netSpikes = [];
  const externalConnections = new Map();
  const rareApps = new Map();
  const archiveOps = [];
  const afterHoursEvents = [];
  const riskToolEvents = [];

  let totalBytesMigrated = 0;
  let usbBytesMigrated = 0;
  let usbFileCount = 0;

  for (const ev of events) {
    const details = safeParseJson(ev.details_json);
    const et = ev.event_type;
    const target = ev.target || '';

    if (isAfterHours(ev.event_time, aiConfig)) {
      afterHoursEvents.push(ev);
    }

    if (et === 'process_start') {
      appCounts.set(target, (appCounts.get(target) || 0) + 1);
      if (knownApps.size > 0 && !knownApps.has(target.toLowerCase())) {
        rareApps.set(target, (rareApps.get(target) || 0) + 1);
      }

      const cmd = `${target} ${details.command_line || ''} ${details.executable_path || ''}`;
      for (const tool of HIGH_RISK_TOOLS) {
        if (tool.pattern.test(cmd)) {
          riskToolEvents.push({
            time: ev.event_time,
            app: target,
            label: tool.label,
            severity: tool.severity,
            command_line: details.command_line || details.executable_path || ''
          });
          if (/(7z|winrar|rar|bandizip|tar)/i.test(cmd)) {
            archiveOps.push({ time: ev.event_time, target, detail: details.command_line || target });
          }
          break;
        }
      }
    } else if (et === 'window_focus') {
      const sec = Number(details.duration_seconds) || 0;
      appFocusSeconds.set(target, (appFocusSeconds.get(target) || 0) + sec);
    } else if (et === 'file_transfer') {
      const size = Number(details.file_size_bytes) || 0;
      const ext = (details.extension || '').toLowerCase();
      const isUsb = Boolean(details.is_removable_media);
      if (ev.action === 'created' || ev.action === 'changed' || ev.action === 'renamed') {
        totalBytesMigrated += size;
        if (isUsb) {
          usbBytesMigrated += size;
          usbFileCount += 1;
        }
        if (ARCHIVE_EXTS.has(ext)) {
          archiveOps.push({ time: ev.event_time, target, detail: `生成压缩包 (${formatBytes(size)})` });
        }
      }
      fileTransfers.push({
        time: ev.event_time,
        action: ev.action,
        target,
        size,
        ext,
        isUsb
      });
    } else if (et === 'usb_event') {
      usbEvents.push({
        time: ev.event_time,
        action: ev.action,
        target,
        label: details.volume_label || ''
      });
    } else if (et === 'net_transfer_spike') {
      netSpikes.push({
        time: ev.event_time,
        bytesSent: Number(details.bytes_sent) || 0,
        mbps: Number(details.upload_mbps) || 0
      });
    } else if (et === 'net_connect' && !details.is_private_ip) {
      const key = `${details.process_name || 'unknown'} -> ${target}`;
      externalConnections.set(key, (externalConnections.get(key) || 0) + 1);
    }
  }

  // ===== 行为链 & 异常计算 =====
  const findings = [];
  let riskScore = 0;

  // 链条 1: 压缩归档 + 15分钟内 U 盘操作或网络上传突增
  const chainMatches = [];
  for (const arch of archiveOps) {
    const tArch = new Date(arch.time).getTime();
    const nearbyUsb = fileTransfers.find(f => f.isUsb && Math.abs(new Date(f.time).getTime() - tArch) <= 15 * 60 * 1000);
    const nearbyNet = netSpikes.find(n => Math.abs(new Date(n.time).getTime() - tArch) <= 15 * 60 * 1000);
    if (nearbyUsb || nearbyNet) {
      chainMatches.push({
        archiveTime: arch.time,
        archiveTarget: arch.target,
        exfilType: nearbyUsb ? `U盘拷贝 (${nearbyUsb.target})` : `网络大流量外传 (${formatBytes(nearbyNet.bytesSent)})`,
        exfilTime: nearbyUsb ? nearbyUsb.time : nearbyNet.time
      });
    }
  }
  if (chainMatches.length > 0) {
    riskScore += Math.min(40, 25 + chainMatches.length * 10);
    findings.push({
      type: 'data_exfiltration_chain',
      severity: 'critical',
      title: '疑似“打包压缩后外泄”复合行为链',
      detail: `共检测到 ${chainMatches.length} 次高风险关联链条：例如于 ${chainMatches[0].archiveTime} 发生归档操作（${chainMatches[0].archiveTarget}），随后在 15 分钟内发生 ${chainMatches[0].exfilType}。`
    });
  }

  // 异常 2: 短时间窗口批量数据迁移（滑动窗口检测）
  const windowMs = (Number(aiConfig?.bulkCopyWindowMinutes) || 10) * 60 * 1000;
  const thresholdCnt = Number(aiConfig?.bulkCopyThresholdCount) || 15;
  const copyEvents = fileTransfers.filter(f => f.action === 'created' || f.action === 'renamed');
  let maxWindowCount = 0;
  let maxWindowStart = null;
  let left = 0;
  for (let right = 0; right < copyEvents.length; right++) {
    const tr = new Date(copyEvents[right].time).getTime();
    while (tr - new Date(copyEvents[left].time).getTime() > windowMs) {
      left++;
    }
    const cnt = right - left + 1;
    if (cnt > maxWindowCount) {
      maxWindowCount = cnt;
      maxWindowStart = copyEvents[left].time;
    }
  }
  if (maxWindowCount >= thresholdCnt) {
    riskScore += 22;
    findings.push({
      type: 'bulk_data_migration',
      severity: 'high',
      title: '短时间批量文件创建/迁移峰值',
      detail: `在 ${aiConfig?.bulkCopyWindowMinutes || 10} 分钟时间窗内（起始 ${maxWindowStart}）集中产生 ${maxWindowCount} 次文件创建或迁移操作。`
    });
  }

  // 异常 3: U 盘数据外拷
  if (usbFileCount > 0) {
    riskScore += Math.min(25, 10 + usbFileCount * 2);
    findings.push({
      type: 'usb_exfiltration',
      severity: usbFileCount >= 5 ? 'high' : 'medium',
      title: '可移动存储设备（U盘）文件迁移',
      detail: `周期内向 U 盘写入/修改文件 ${usbFileCount} 次，累计数据量 ${formatBytes(usbBytesMigrated)}。`
    });
  } else if (usbEvents.some(u => u.action === 'inserted')) {
    riskScore += 8;
    findings.push({
      type: 'usb_usage',
      severity: 'low',
      title: '检测到 U 盘接入行为',
      detail: `共有 ${usbEvents.filter(u => u.action === 'inserted').length} 次 U 盘接入记录，未发现新增写入文件。`
    });
  }

  // 异常 4: 敏感/远控/外传软件调用
  if (riskToolEvents.length > 0) {
    const hasCriticalOrHigh = riskToolEvents.some(r => r.severity === 'critical' || r.severity === 'high');
    riskScore += hasCriticalOrHigh ? 22 : 12;
    const uniqueLabels = [...new Set(riskToolEvents.map(r => `${r.app}(${r.label})`))].slice(0, 5);
    findings.push({
      type: 'sensitive_software',
      severity: hasCriticalOrHigh ? 'high' : 'medium',
      title: '调用高风险或外传/远控类软件',
      detail: `检测到 ${riskToolEvents.length} 次敏感工具调用，涉及: ${uniqueLabels.join('、')}。`
    });
  }

  // 异常 5: 非工作时间活跃
  if (afterHoursEvents.length >= 10) {
    riskScore += 12;
    findings.push({
      type: 'after_hours_activity',
      severity: 'medium',
      title: '非工作时间高频终端活动',
      detail: `在非工作时段（${aiConfig?.workHoursEnd ?? 20}:00 至次日 ${aiConfig?.workHoursStart ?? 8}:00）共有 ${afterHoursEvents.length} 条系统与文件行为记录。`
    });
  }

  // 异常 6: 偏离历史基线的罕见软件
  if (rareApps.size > 0) {
    riskScore += Math.min(10, rareApps.size * 3);
    findings.push({
      type: 'baseline_deviation',
      severity: 'low',
      title: '运行偏离历史基线的新增软件',
      detail: `对比过去 14 天基线，新出现 ${rareApps.size} 个未常见程序：${[...rareApps.keys()].slice(0, 6).join('、')}。`
    });
  }

  // 异常 7: 外网大流量突增
  if (netSpikes.length > 0) {
    const totalSpikeBytes = netSpikes.reduce((s, n) => s + n.bytesSent, 0);
    riskScore += Math.min(20, 8 + netSpikes.length * 4);
    findings.push({
      type: 'network_upload_anomaly',
      severity: totalSpikeBytes > 50 * 1024 * 1024 ? 'high' : 'medium',
      title: '网络上行传输突发异常',
      detail: `记录到 ${netSpikes.length} 次短时网络上传峰值，外发总量约 ${formatBytes(totalSpikeBytes)}。`
    });
  }

  riskScore = Math.min(100, riskScore);
  const riskLevel = riskScore >= 75 ? 'critical' : riskScore >= 50 ? 'high' : riskScore >= 25 ? 'medium' : 'low';

  const topApps = [...appCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, count]) => ({
      name,
      launch_count: count,
      focus_seconds: appFocusSeconds.get(name) || 0
    }));

  const topExternalConns = [...externalConnections.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([conn, count]) => ({ conn, count }));

  const stats = {
    total_events: events.length,
    software_launch_count: [...appCounts.values()].reduce((a, b) => a + b, 0),
    unique_software_count: appCounts.size,
    file_transfer_count: fileTransfers.length,
    total_bytes_migrated: totalBytesMigrated,
    usb_insert_count: usbEvents.filter(u => u.action === 'inserted').length,
    usb_file_count: usbFileCount,
    usb_bytes_migrated: usbBytesMigrated,
    after_hours_count: afterHoursEvents.length,
    top_apps: topApps,
    top_external_connections: topExternalConns
  };

  // 生成本地建议与文字总结
  const recommendations = buildLocalRecommendations(riskLevel, findings, stats);
  let summary = buildLocalNarrative(device, rangeHours, riskScore, riskLevel, findings, stats);
  let analyzerMode = 'local_heuristic_ai';

  // 若配置了 LLM 接口且模式允许，调用大模型做深度行为研判
  if ((aiConfig?.mode === 'llm' || aiConfig?.mode === 'hybrid') && aiConfig?.llmEndpoint && aiConfig?.llmModel) {
    try {
      const llmSummary = await callLlmAnalyzer(aiConfig, device, rangeHours, riskScore, riskLevel, findings, stats, fileTransfers.slice(0, 40));
      if (llmSummary) {
        summary = llmSummary;
        analyzerMode = 'hybrid_llm_enhanced';
      }
    } catch (err) {
      summary += `\n\n[注：外部大模型研判调用失败（${err.message}），以上为本地智能行为引擎自动分析结果。]`;
    }
  }

  // 更新设备最新风险评分并落库 AI 报告
  db.prepare('UPDATE devices SET risk_score = ?, risk_level = ? WHERE device_id = ?')
    .run(riskScore, riskLevel, deviceId);

  const createdAt = new Date().toISOString();
  const res = db.prepare(`
    INSERT INTO ai_reports (
      device_id, hostname, time_range_hours, risk_score, risk_level,
      analyzer_mode, summary, findings_json, stats_json, recommendations_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    deviceId, device.hostname, rangeHours, riskScore, riskLevel,
    analyzerMode, summary, JSON.stringify(findings), JSON.stringify(stats), JSON.stringify(recommendations), createdAt
  );

  return {
    id: res.lastInsertRowid,
    device_id: deviceId,
    hostname: device.hostname,
    username: device.username,
    time_range_hours: rangeHours,
    risk_score: riskScore,
    risk_level: riskLevel,
    analyzer_mode: analyzerMode,
    summary,
    findings,
    stats,
    recommendations,
    created_at: createdAt
  };
}

function buildLocalNarrative(device, hours, score, level, findings, stats) {
  const levelMap = { critical: '严重风险', high: '高风险', medium: '中等风险', low: '低风险/正常' };
  const topAppNames = stats.top_apps.slice(0, 5).map(a => `${a.name}(${a.launch_count}次)`).join('、') || '暂无显著软件启动';

  let text = `【AI 终端行为研判报告】主机 ${device.hostname}（当前用户: ${device.username || '未知'}）在过去 ${hours} 小时内的综合风险评分为 ${score}/100（${levelMap[level]}）。\n`;
  text += `1. 软件调用概况：共记录 ${stats.software_launch_count} 次程序启动（涉及 ${stats.unique_software_count} 款软件），高频软件包括：${topAppNames}。\n`;
  text += `2. 数据迁移概况：共捕捉 ${stats.file_transfer_count} 次文件变动（总迁移体积约 ${formatBytes(stats.total_bytes_migrated)}），其中接入 U 盘 ${stats.usb_insert_count} 次、向可移动设备写入文件 ${stats.usb_file_count} 个（约 ${formatBytes(stats.usb_bytes_migrated)}）。\n`;

  if (findings.length === 0) {
    text += `3. 异常分析结论：未发现偏离行为基线的敏感数据迁移、打包外泄链条或高危软件调用，终端整体行为符合常规办公特征。`;
  } else {
    text += `3. 关键异常发现（共 ${findings.length} 项）：\n` + findings.map((f, i) => `   (${i + 1}) [${f.severity.toUpperCase()}] ${f.title}：${f.detail}`).join('\n');
  }
  return text;
}

function buildLocalRecommendations(riskLevel, findings, stats) {
  const recs = [];
  if (findings.some(f => f.type === 'data_exfiltration_chain')) {
    recs.push('立即核查该员工在压缩归档前后的具体文件清单与业务审批记录，确认是否存在未经授权的资料带离行为。');
  }
  if (stats.usb_file_count > 0) {
    recs.push('建议在终端安全策略中核对员工 U 盘使用权限，如非业务必需可对 USB 存储实施只读或白名单管控。');
  }
  if (findings.some(f => f.type === 'sensitive_software')) {
    recs.push('核实所调用的远程控制或文件传输工具是否为 IT 部门批准软件，必要时封禁非授权远程通道。');
  }
  if (findings.some(f => f.type === 'after_hours_activity')) {
    recs.push('关注非工作时段文件操作对应的登录源与本人排班记录，排查账号共享或凭证被盗风险。');
  }
  if (recs.length === 0 || riskLevel === 'low') {
    recs.push('保持常规基线监控即可，当前终端无需额外干预。');
  }
  return recs;
}

async function callLlmAnalyzer(aiConfig, device, hours, score, level, findings, stats, sampleFiles) {
  const prompt = [
    `你是一名企业内网 SOC 安全与员工终端行为审计专家。请根据以下一台 Windows 客户机的真实审计摘要，用简洁专业的中文输出分析报告（包含：行为画像总结、数据迁移与泄露风险研判、处置建议，控制在 400 字以内）：`,
    `- 主机名: ${device.hostname}，用户: ${device.username || '未知'}，IP: ${device.ip_address || '未知'}`,
    `- 分析时间窗: 过去 ${hours} 小时`,
    `- 本地引擎初评分数: ${score}/100 (${level})`,
    `- 高频调用软件: ${JSON.stringify(stats.top_apps)}`,
    `- 外部网络连接: ${JSON.stringify(stats.top_external_connections)}`,
    `- 数据迁移统计: 总文件事件 ${stats.file_transfer_count}，总大小 ${formatBytes(stats.total_bytes_migrated)}，U盘写入 ${stats.usb_file_count} 个 (${formatBytes(stats.usb_bytes_migrated)})`,
    `- 触发的行为链与异常项: ${JSON.stringify(findings)}`,
    `- 代表性文件迁移样本: ${JSON.stringify(sampleFiles.map(f => ({ time: f.time, action: f.action, target: f.target, size: f.size, usb: f.isUsb })))}`
  ].join('\n');

  const headers = { 'Content-Type': 'application/json' };
  if (aiConfig.llmApiKey) {
    headers['Authorization'] = `Bearer ${aiConfig.llmApiKey}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);

  try {
    const resp = await fetch(aiConfig.llmEndpoint, {
      method: 'POST',
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        model: aiConfig.llmModel,
        temperature: 0.2,
        messages: [
          { role: 'system', content: '你是企业内网终端审计与数据防泄密分析专家，回答必须客观、基于证据、条理清晰。' },
          { role: 'user', content: prompt }
        ]
      })
    });

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    return data?.choices?.[0]?.message?.content?.trim() || null;
  } finally {
    clearTimeout(timer);
  }
}
