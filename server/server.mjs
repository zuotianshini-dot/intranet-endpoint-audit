import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanupOldEvents, getSetting, initDatabase, setSetting } from './db.mjs';
import { analyzeDeviceBehavior, evaluateRealtimeAlerts } from './ai_analyzer.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT_DIR, 'web');

export function loadConfig(configPath) {
  const defaultConfig = {
    port: 8080,
    host: '0.0.0.0',
    agentToken: 'change-me-intranet-secret-token',
    adminUsername: 'admin',
    adminPassword: 'Admin@2026',
    sessionSecret: crypto.randomBytes(32).toString('hex'),
    retentionDays: 90,
    ai: {
      mode: 'hybrid',
      llmEndpoint: '',
      llmApiKey: '',
      llmModel: '',
      workHoursStart: 8,
      workHoursEnd: 20,
      bulkCopyThresholdCount: 15,
      bulkCopyWindowMinutes: 10
    }
  };

  if (fs.existsSync(configPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      return {
        ...defaultConfig,
        ...parsed,
        ai: { ...defaultConfig.ai, ...(parsed.ai || {}) }
      };
    } catch (err) {
      console.warn('[WARN] Failed to parse server.config.json, using defaults:', err.message);
    }
  }
  return defaultConfig;
}

export const DEFAULT_AGENT_TOKEN = 'change-me-intranet-secret-token';
export const DEFAULT_ADMIN_PASSWORD = 'Admin@2026';
const PLACEHOLDER_SESSION_SECRET = 'auto-generated-or-custom-hmac-secret-change-in-prod';

/**
 * Session signing secret:
 *  - use the configured value unless it is empty or the well-known placeholder;
 *  - otherwise reuse a random secret persisted in <data dir>/.session_secret so that
 *    logins survive restarts, generating it on first start (file mode 0600).
 */
function resolveSessionSecret(config, dbPath) {
  const configured = typeof config.sessionSecret === 'string' ? config.sessionSecret.trim() : '';
  if (configured && configured !== PLACEHOLDER_SESSION_SECRET) return configured;

  const secretFile = path.join(path.dirname(dbPath), '.session_secret');
  try {
    if (fs.existsSync(secretFile)) {
      const saved = fs.readFileSync(secretFile, 'utf8').trim();
      if (saved.length >= 32) return saved;
    }
    fs.mkdirSync(path.dirname(secretFile), { recursive: true });
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(secretFile, generated, { mode: 0o600 });
    return generated;
  } catch (err) {
    console.warn('[WARN] Could not persist session secret, using an in-memory one (logins reset on restart):', err.message);
    return crypto.randomBytes(32).toString('hex');
  }
}

/** Constant-time comparison of the agent token header. */
function isValidAgentToken(headerValue, expected) {
  if (typeof headerValue !== 'string' || typeof expected !== 'string' || !expected) return false;
  return safeEqualString(headerValue, expected);
}

/** Coerce an untrusted value to a bounded string suitable for SQLite TEXT columns. */
function toText(value, maxLen = 1024) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') {
    try { return JSON.stringify(value).slice(0, maxLen); } catch { return ''; }
  }
  return String(value).slice(0, maxLen);
}

/** Normalise a client-supplied event timestamp to ISO-8601 UTC; fall back to server time. */
function normalizeEventTime(value, fallbackIso) {
  if (typeof value === 'string' || typeof value === 'number') {
    const d = new Date(value);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return fallbackIso;
}

function clampInt(value, def, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin'
};

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        req.resume(); // drain remaining data so the 413 response can be delivered
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        const err = new Error('Invalid JSON');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function signSession(username, secret) {
  const exp = Date.now() + 24 * 3600 * 1000;
  const payload = Buffer.from(JSON.stringify({ u: username, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySession(token, secret) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;

  const expected = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expected);
  // timingSafeEqual 要求等长；长度不同直接拒绝，避免抛出 RangeError 导致 500
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (typeof obj.exp !== 'number' || obj.exp < Date.now()) return null;
    if (typeof obj.u !== 'string') return null;
    return obj;
  } catch {
    return null;
  }
}

// 恒定时间字符串比较，用于密码校验，避免通过响应时间侧信道推测密码
function safeEqualString(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  const len = Math.max(bufA.length, bufB.length, 1);
  const paddedA = Buffer.alloc(len);
  const paddedB = Buffer.alloc(len);
  bufA.copy(paddedA);
  bufB.copy(paddedB);
  return crypto.timingSafeEqual(paddedA, paddedB) && bufA.length === bufB.length;
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const map = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const key = part.slice(0, idx).trim();
      const rawVal = part.slice(idx + 1).trim();
      try {
        map[key] = decodeURIComponent(rawVal);
      } catch {
        map[key] = rawVal;
      }
    }
  }
  return map;
}

export function createAuditServer({ configPath, dbPath } = {}) {
  const resolvedConfigPath = configPath || path.join(__dirname, 'server.config.json');
  const resolvedDbPath = dbPath || path.join(__dirname, 'data', 'audit.db');
  const config = loadConfig(resolvedConfigPath);
  const db = initDatabase(resolvedDbPath);
  config.sessionSecret = resolveSessionSecret(config, resolvedDbPath);

  // 登录失败锁定（内存级，进程重启即清零）：5 次失败后锁定 10 分钟
  const loginAttempts = new Map();
  setInterval(() => {
    for (const [k, v] of loginAttempts) {
      if (v.lockUntil <= Date.now()) loginAttempts.delete(k);
    }
  }, 60 * 1000).unref();

  // Merge DB-stored AI settings if present
  const savedAi = getSetting(db, 'ai_config');
  if (savedAi) {
    config.ai = { ...config.ai, ...savedAi };
  }

  const runCleanup = () => {
    try {
      const deleted = cleanupOldEvents(db, config.retentionDays);
      if (deleted > 0) console.log(`[INFO] Retention cleanup removed ${deleted} old events.`);
    } catch (err) {
      console.error('[ERROR] Cleanup failed:', err.message);
    }
  };
  runCleanup(); // once at startup, so short-lived restarts still honour retention
  // Periodic data retention cleanup every 6 hours
  const cleanupTimer = setInterval(runCleanup, 6 * 3600 * 1000);
  cleanupTimer.unref();

  // Prepared statements for fast 100-client ingestion
  const upsertDeviceStmt = db.prepare(`
    INSERT INTO devices (device_id, hostname, username, ip_address, mac_address, os_version, agent_version, first_seen, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(device_id) DO UPDATE SET
      hostname = COALESCE(NULLIF(excluded.hostname, ''), devices.hostname),
      username = COALESCE(NULLIF(excluded.username, ''), devices.username),
      ip_address = COALESCE(NULLIF(excluded.ip_address, ''), devices.ip_address),
      mac_address = COALESCE(NULLIF(excluded.mac_address, ''), devices.mac_address),
      os_version = COALESCE(NULLIF(excluded.os_version, ''), devices.os_version),
      agent_version = COALESCE(NULLIF(excluded.agent_version, ''), devices.agent_version),
      last_seen = excluded.last_seen
  `);

  const insertEventStmt = db.prepare(`
    INSERT OR IGNORE INTO events (
      event_id, device_id, hostname, username, event_type, category,
      event_time, received_at, target, action, details_json, risk_flag
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;

      // ===== 1. Agent Ingest Endpoints (Token Auth) =====
      if (pathname === '/api/v1/ingest/heartbeat' && req.method === 'POST') {
        if (!isValidAgentToken(req.headers['x-agent-token'], config.agentToken)) {
          return sendJson(res, 401, { error: 'Unauthorized agent token' });
        }
        const body = await readJsonBody(req);
        if (!body.device_id || !body.hostname) {
          return sendJson(res, 400, { error: 'device_id and hostname required' });
        }
        const now = new Date().toISOString();
        upsertDeviceStmt.run(
          toText(body.device_id, 256),
          toText(body.hostname, 256),
          toText(body.username, 256),
          toText(body.ip_address, 64),
          toText(body.mac_address, 64),
          toText(body.os_version, 256),
          toText(body.agent_version, 64),
          now,
          now
        );
        return sendJson(res, 200, { ok: true, server_time: now });
      }

      if (pathname === '/api/v1/ingest/events' && req.method === 'POST') {
        if (!isValidAgentToken(req.headers['x-agent-token'], config.agentToken)) {
          return sendJson(res, 401, { error: 'Unauthorized agent token' });
        }
        const body = await readJsonBody(req);
        const events = Array.isArray(body.events) ? body.events : [];
        if (events.length === 0) {
          return sendJson(res, 200, { ok: true, accepted: 0 });
        }

        const now = new Date().toISOString();

        db.exec('BEGIN');
        try {
          if (body.device_id && body.hostname) {
            upsertDeviceStmt.run(toText(body.device_id, 256), toText(body.hostname, 256), toText(events[0]?.username, 256), '', '', '', '', now, now);
          }

          let inserted = 0;
          // 仅对真正入库的新事件(event_id 此前不存在)触发告警，避免重复上报产生孤儿/重复告警
          const insertedEvents = [];
          for (const rawEv of events) {
            if (!rawEv || typeof rawEv !== 'object' || Array.isArray(rawEv)) continue;
            const ev = rawEv;
            const eventId = toText(ev.event_id, 128) || crypto.randomUUID();
            const devId = toText(ev.device_id, 256) || toText(body.device_id, 256) || 'unknown';
            const host = toText(ev.hostname, 256) || toText(body.hostname, 256) || 'unknown';
            // Always store details as a JSON object so downstream parsers see a consistent shape
            const detailsObj = ev.details && typeof ev.details === 'object' && !Array.isArray(ev.details) ? ev.details : {};
            const detailsJson = JSON.stringify(detailsObj);
            const eventTime = normalizeEventTime(ev.event_time, now);
            const username = toText(ev.username, 256);
            const eventType = toText(ev.event_type, 64) || 'unknown';
            const category = toText(ev.category, 64) || 'general';
            const target = toText(ev.target, 2048);
            const action = toText(ev.action, 64);

            const r = insertEventStmt.run(
              eventId,
              devId,
              host,
              username,
              eventType,
              category,
              eventTime,
              now,
              target,
              action,
              detailsJson,
              0
            );
            if ((r.changes || 0) > 0) {
              inserted += 1;
              // Pass normalised values on to the alert engine
              insertedEvents.push({
                event_id: eventId,
                device_id: devId,
                hostname: host,
                username,
                event_type: eventType,
                category,
                event_time: eventTime,
                target,
                action,
                details: detailsObj
              });
            }
          }

          // 在同一事务内评估告警：既保证原子性（回滚不会遗留告警），又只针对新事件
          const flaggedIds = evaluateRealtimeAlerts(db, insertedEvents, config.ai);
          if (flaggedIds.size > 0) {
            const flagStmt = db.prepare('UPDATE events SET risk_flag = 1 WHERE event_id = ?');
            for (const id of flaggedIds) flagStmt.run(id);
          }

          db.exec('COMMIT');
          return sendJson(res, 200, { ok: true, accepted: inserted, alerts_triggered: flaggedIds.size });
        } catch (err) {
          db.exec('ROLLBACK');
          throw err;
        }
      }

      // ===== 2. Auth Endpoints =====
      if (pathname === '/api/v1/auth/login' && req.method === 'POST') {
        const body = await readJsonBody(req);
        // Lock per client IP + username, so an outsider cannot lock out the real admin
        // just by sending wrong passwords for the admin username.
        const clientIp = req.socket.remoteAddress || 'unknown';
        const attemptKey = `${clientIp}|${toText(body.username, 256)}`;
        const attempts = loginAttempts.get(attemptKey) || { count: 0, lockUntil: 0 };
        if (attempts.lockUntil > Date.now()) {
          return sendJson(res, 429, { error: '登录尝试过于频繁，请稍后再试' });
        }
        if (safeEqualString(body.username, config.adminUsername) && safeEqualString(body.password, config.adminPassword)) {
          loginAttempts.delete(attemptKey);
          const token = signSession(body.username, config.sessionSecret);
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Set-Cookie': `audit_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400`
          });
          res.end(JSON.stringify({ ok: true, username: body.username }));
          return;
        }
        attempts.count += 1;
        if (attempts.count >= 5) {
          attempts.lockUntil = Date.now() + 10 * 60 * 1000;
          attempts.count = 0;
        }
        loginAttempts.set(attemptKey, attempts);
        return sendJson(res, 401, { error: '用户名或密码错误' });
      }

      if (pathname === '/api/v1/auth/logout' && req.method === 'POST') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': 'audit_session=; HttpOnly; Path=/; Max-Age=0'
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (pathname === '/api/v1/auth/me' && req.method === 'GET') {
        const cookies = parseCookies(req);
        const sess = verifySession(cookies.audit_session, config.sessionSecret);
        if (!sess) return sendJson(res, 401, { authenticated: false });
        return sendJson(res, 200, { authenticated: true, username: sess.u });
      }

      // Protect all /api/v1/admin/* or dashboard API routes
      if (pathname.startsWith('/api/v1/')) {
        const cookies = parseCookies(req);
        const bearer = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
        const sess = verifySession(cookies.audit_session || bearer, config.sessionSecret);
        if (!sess) {
          return sendJson(res, 401, { error: '未登录或会话已过期' });
        }
      }

      // ===== 3. Dashboard Overview & Query Endpoints =====
      if (pathname === '/api/v1/overview' && req.method === 'GET') {
        const nowMs = Date.now();
        const onlineCutoff = new Date(nowMs - 2 * 60 * 1000).toISOString();
        const dayCutoff = new Date(nowMs - 24 * 3600 * 1000).toISOString();

        const totalDevices = db.prepare('SELECT COUNT(*) as c FROM devices').get().c;
        const onlineDevices = db.prepare('SELECT COUNT(*) as c FROM devices WHERE last_seen >= ?').get(onlineCutoff).c;
        const highRiskDevices = db.prepare("SELECT COUNT(*) as c FROM devices WHERE risk_level IN ('high', 'critical')").get().c;
        const openAlerts = db.prepare("SELECT COUNT(*) as c FROM alerts WHERE status = 'open'").get().c;
        const events24h = db.prepare('SELECT COUNT(*) as c FROM events WHERE event_time >= ?').get(dayCutoff).c;
        const software24h = db.prepare("SELECT COUNT(*) as c FROM events WHERE event_type = 'process_start' AND event_time >= ?").get(dayCutoff).c;
        const fileTransfer24h = db.prepare("SELECT COUNT(*) as c FROM events WHERE event_type = 'file_transfer' AND event_time >= ?").get(dayCutoff).c;
        const usb24h = db.prepare("SELECT COUNT(*) as c FROM events WHERE event_type = 'usb_event' AND action = 'inserted' AND event_time >= ?").get(dayCutoff).c;

        const topApps = db.prepare(`
          SELECT target as name, COUNT(*) as count
          FROM events
          WHERE event_type = 'process_start' AND event_time >= ?
          GROUP BY target
          ORDER BY count DESC
          LIMIT 8
        `).all(dayCutoff);

        const hourlyTrend = db.prepare(`
          SELECT substr(event_time, 1, 13) || ':00' as hour_bucket,
                 SUM(CASE WHEN category = 'software' THEN 1 ELSE 0 END) as software_cnt,
                 SUM(CASE WHEN category = 'data_migration' THEN 1 ELSE 0 END) as data_cnt
          FROM events
          WHERE event_time >= ?
          GROUP BY hour_bucket
          ORDER BY hour_bucket ASC
        `).all(dayCutoff);

        return sendJson(res, 200, {
          metrics: {
            total_devices: totalDevices,
            online_devices: onlineDevices,
            high_risk_devices: highRiskDevices,
            open_alerts: openAlerts,
            events_24h: events24h,
            software_24h: software24h,
            file_transfer_24h: fileTransfer24h,
            usb_24h: usb24h
          },
          top_apps: topApps,
          hourly_trend: hourlyTrend
        });
      }

      if (pathname === '/api/v1/devices' && req.method === 'GET') {
        const search = (url.searchParams.get('q') || '').trim();
        const onlineCutoff = new Date(Date.now() - 2 * 60 * 1000).toISOString();
        let rows;
        if (search) {
          const like = `%${search}%`;
          rows = db.prepare(`
            SELECT *, CASE WHEN last_seen >= ? THEN 1 ELSE 0 END as is_online
            FROM devices
            WHERE hostname LIKE ? OR username LIKE ? OR ip_address LIKE ? OR department LIKE ?
            ORDER BY risk_score DESC, last_seen DESC
          `).all(onlineCutoff, like, like, like, like);
        } else {
          rows = db.prepare(`
            SELECT *, CASE WHEN last_seen >= ? THEN 1 ELSE 0 END as is_online
            FROM devices
            ORDER BY risk_score DESC, last_seen DESC
          `).all(onlineCutoff);
        }
        return sendJson(res, 200, { devices: rows });
      }

      if (pathname.startsWith('/api/v1/devices/') && req.method === 'PATCH') {
        const deviceId = decodeURIComponent(pathname.slice('/api/v1/devices/'.length));
        const body = await readJsonBody(req);
        db.prepare('UPDATE devices SET department = ? WHERE device_id = ?').run(toText(body.department, 256), deviceId);
        return sendJson(res, 200, { ok: true });
      }

      if (pathname === '/api/v1/events' && req.method === 'GET') {
        const deviceId = url.searchParams.get('device_id') || '';
        const category = url.searchParams.get('category') || '';
        const excludeCategory = url.searchParams.get('exclude_category') || '';
        const eventType = url.searchParams.get('event_type') || '';
        const q = (url.searchParams.get('q') || '').trim();
        const hoursParam = url.searchParams.get('hours');
        const hours = hoursParam === null || hoursParam === '' ? 24 : clampInt(hoursParam, 24, 0, 24 * 3650);
        const limit = clampInt(url.searchParams.get('limit') || 100, 100, 10, 500);
        const offset = clampInt(url.searchParams.get('offset') || 0, 0, 0, 100_000_000);

        const where = [];
        const params = [];

        if (hours > 0) {
          where.push('event_time >= ?');
          params.push(new Date(Date.now() - hours * 3600 * 1000).toISOString());
        }
        if (deviceId) {
          where.push('device_id = ?');
          params.push(deviceId);
        }
        if (category) {
          where.push('category = ?');
          params.push(category);
        }
        if (excludeCategory) {
          // 排除指定分类（如数据迁移页排除 software 类），保证 total 与实际行数一致
          where.push('category != ?');
          params.push(excludeCategory);
        }
        if (eventType) {
          where.push('event_type = ?');
          params.push(eventType);
        }
        if (q) {
          where.push('(target LIKE ? OR hostname LIKE ? OR username LIKE ? OR details_json LIKE ?)');
          const like = `%${q}%`;
          params.push(like, like, like, like);
        }

        const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
        const total = db.prepare(`SELECT COUNT(*) as c FROM events ${whereSql}`).get(...params).c;
        const rows = db.prepare(`
          SELECT * FROM events ${whereSql}
          ORDER BY event_time DESC
          LIMIT ? OFFSET ?
        `).all(...params, limit, offset);

        const parsedRows = rows.map(r => {
          let details = {};
          try { details = JSON.parse(r.details_json || '{}'); } catch {}
          return { ...r, details };
        });

        return sendJson(res, 200, { total, events: parsedRows });
      }

      if (pathname === '/api/v1/alerts' && req.method === 'GET') {
        const status = url.searchParams.get('status') || '';
        const rows = status
          ? db.prepare('SELECT * FROM alerts WHERE status = ? ORDER BY created_at DESC LIMIT 200').all(status)
          : db.prepare('SELECT * FROM alerts ORDER BY created_at DESC LIMIT 200').all();
        return sendJson(res, 200, { alerts: rows });
      }

      if (pathname.startsWith('/api/v1/alerts/') && pathname.endsWith('/resolve') && req.method === 'POST') {
        const id = Number(pathname.split('/')[4]);
        if (!Number.isInteger(id) || id <= 0) {
          return sendJson(res, 400, { error: 'invalid alert id' });
        }
        db.prepare("UPDATE alerts SET status = 'resolved' WHERE id = ?").run(id);
        return sendJson(res, 200, { ok: true });
      }

      // ===== 4. AI Behavior Analysis Endpoints =====
      if (pathname === '/api/v1/ai/analyze' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const hours = clampInt(body.hours || 24, 24, 1, 720);
        if (body.device_id === '__ALL__') {
          const allDevices = db.prepare('SELECT device_id FROM devices').all();
          const reports = [];
          for (const d of allDevices) {
            reports.push(await analyzeDeviceBehavior(db, d.device_id, hours, config.ai));
          }
          return sendJson(res, 200, { reports });
        }
        if (!body.device_id) {
          return sendJson(res, 400, { error: 'device_id is required' });
        }
        let report;
        try {
          report = await analyzeDeviceBehavior(db, toText(body.device_id, 256), hours, config.ai);
        } catch (err) {
          if (err.message === 'Device not found') {
            return sendJson(res, 404, { error: '未找到该客户机' });
          }
          throw err;
        }
        return sendJson(res, 200, { report });
      }

      if (pathname === '/api/v1/ai/reports' && req.method === 'GET') {
        const deviceId = url.searchParams.get('device_id') || '';
        const rows = deviceId
          ? db.prepare('SELECT * FROM ai_reports WHERE device_id = ? ORDER BY created_at DESC LIMIT 50').all(deviceId)
          : db.prepare('SELECT * FROM ai_reports ORDER BY created_at DESC LIMIT 50').all();

        const parseOr = (txt, fallback) => {
          try { return JSON.parse(txt || '') ?? fallback; } catch { return fallback; }
        };
        const reports = rows.map(r => ({
          ...r,
          findings: parseOr(r.findings_json, []),
          stats: parseOr(r.stats_json, {}),
          recommendations: parseOr(r.recommendations_json, [])
        }));
        return sendJson(res, 200, { reports });
      }

      if (pathname === '/api/v1/settings/ai' && req.method === 'GET') {
        return sendJson(res, 200, {
          ai: {
            ...config.ai,
            llmApiKey: config.ai.llmApiKey ? '********' : ''
          }
        });
      }

      if (pathname === '/api/v1/settings/ai' && req.method === 'PUT') {
        const body = await readJsonBody(req);
        const mode = body.mode || config.ai.mode;
        if (!['local', 'llm', 'hybrid'].includes(mode)) {
          return sendJson(res, 400, { error: 'mode 必须是 local / llm / hybrid 之一' });
        }
        const llmEndpoint = toText(body.llmEndpoint ?? config.ai.llmEndpoint, 2048).trim();
        if (llmEndpoint && !/^https?:\/\//i.test(llmEndpoint)) {
          return sendJson(res, 400, { error: 'llmEndpoint 必须以 http:// 或 https:// 开头' });
        }
        const nextAi = {
          ...config.ai,
          mode,
          llmEndpoint,
          llmModel: toText(body.llmModel ?? config.ai.llmModel, 256).trim(),
          workHoursStart: clampInt(body.workHoursStart ?? config.ai.workHoursStart, 8, 0, 23),
          workHoursEnd: clampInt(body.workHoursEnd ?? config.ai.workHoursEnd, 20, 0, 24),
          bulkCopyThresholdCount: clampInt(body.bulkCopyThresholdCount ?? config.ai.bulkCopyThresholdCount, 15, 1, 100000),
          bulkCopyWindowMinutes: clampInt(body.bulkCopyWindowMinutes ?? config.ai.bulkCopyWindowMinutes, 10, 1, 1440)
        };
        if (typeof body.llmApiKey === 'string' && body.llmApiKey && body.llmApiKey !== '********') {
          nextAi.llmApiKey = body.llmApiKey.slice(0, 4096);
        }
        config.ai = nextAi;
        setSetting(db, 'ai_config', nextAi);
        return sendJson(res, 200, { ok: true });
      }

      // ===== 5. Static Web Dashboard =====
      const cleanRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const fullPath = path.resolve(WEB_DIR, cleanRel);
      if (fullPath !== WEB_DIR && !fullPath.startsWith(WEB_DIR + path.sep)) {
        res.writeHead(403);
        return res.end('Forbidden');
      }

      if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
        const ext = path.extname(fullPath).toLowerCase();
        res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream', ...SECURITY_HEADERS });
        fs.createReadStream(fullPath).pipe(res);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    } catch (err) {
      if (err.statusCode && err.statusCode < 500) {
        console.warn(`[WARN] ${req.method} ${req.url}: ${err.message}`);
      } else {
        console.error('[ERROR] Request failed:', err);
      }
      if (res.headersSent) {
        // 响应头已发送，无法再改状态码，只能结束连接
        if (!res.writableEnded) res.end();
        return;
      }
      const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
      // Do not leak internal error details (paths, SQL messages) to clients
      sendJson(res, status, { error: status === 500 ? 'Internal Server Error' : (err.message || 'Bad Request') });
    }
  });

  return {
    server,
    db,
    config,
    close: () => {
      clearInterval(cleanupTimer);
      server.close();
      db.close();
    }
  };
}

// Run directly when invoked via `node server.mjs`
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const instance = createAuditServer();
  instance.server.on('error', err => {
    console.error(`[ERROR] Failed to start server: ${err.message}`);
    process.exit(1);
  });
  instance.server.listen(instance.config.port, instance.config.host, () => {
    const cfg = instance.config;
    console.log(`[INFO] Intranet Endpoint Audit Server listening on http://${cfg.host}:${cfg.port}`);
    // Never print credentials to the console/log.
    const warnings = [];
    if (cfg.adminPassword === DEFAULT_ADMIN_PASSWORD) {
      warnings.push('adminPassword 仍是默认值，请修改 server/server.config.json 中的 adminPassword');
    }
    if (cfg.agentToken === DEFAULT_AGENT_TOKEN) {
      warnings.push('agentToken 仍是默认值，任何知道默认值的人都可以伪造客户端上报，请修改并同步到 agent.config.json');
    }
    if (typeof cfg.adminPassword === 'string' && cfg.adminPassword.length < 8) {
      warnings.push('adminPassword 长度少于 8 位，建议使用更强的密码');
    }
    for (const w of warnings) console.warn(`[SECURITY WARNING] ${w}`);
  });

  const shutdown = signal => {
    console.log(`[INFO] Received ${signal}, shutting down...`);
    instance.server.close(() => {
      try { instance.db.close(); } catch {}
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}
