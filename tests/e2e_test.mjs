import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createAuditServer } from '../server/server.mjs';

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-e2e-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const configPath = path.join(tmpDir, 'server.config.json');

  fs.writeFileSync(configPath, JSON.stringify({
    port: 0,
    host: '127.0.0.1',
    agentToken: 'test-token-123',
    adminUsername: 'admin',
    adminPassword: 'TestPassword!1',
    ai: {
      mode: 'local',
      workHoursStart: 8,
      workHoursEnd: 20,
      bulkCopyThresholdCount: 5,
      bulkCopyWindowMinutes: 10
    }
  }));

  const instance = createAuditServer({ configPath, dbPath });
  await new Promise(resolve => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Test unauthorized ingest rejection
    const badRes = await fetch(`${baseUrl}/api/v1/ingest/heartbeat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Agent-Token': 'wrong' },
      body: JSON.stringify({ device_id: 'pc-01', hostname: 'FIN-PC-01' })
    });
    assert.equal(badRes.status, 401);

    // 2. Simulate 3 Windows clients sending heartbeats (plus scale check)
    for (let i = 1; i <= 3; i++) {
      const hb = await fetch(`${baseUrl}/api/v1/ingest/heartbeat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Agent-Token': 'test-token-123' },
        body: JSON.stringify({
          device_id: `win-pc-0${i}`,
          hostname: `CORP-WIN-0${i}`,
          username: `CORP\\user0${i}`,
          ip_address: `192.168.10.${100 + i}`,
          mac_address: `00112233440${i}`,
          os_version: 'Microsoft Windows NT 10.0.19045.0',
          agent_version: '1.0.0'
        })
      });
      assert.equal(hb.status, 200);
    }

    // 3. Simulate suspicious software + data migration chain on win-pc-01
    const now = Date.now();
    const t = offsetMs => new Date(now - offsetMs).toISOString();
    const events = [
      {
        event_id: 'ev-1',
        device_id: 'win-pc-01',
        hostname: 'CORP-WIN-01',
        username: 'CORP\\user01',
        event_type: 'process_start',
        category: 'software',
        event_time: t(600_000),
        target: 'WINWORD.EXE',
        action: 'start',
        details: { pid: 1001, executable_path: 'C:\\Program Files\\Microsoft Office\\WINWORD.EXE', command_line: 'WINWORD.EXE 2026财务预算.docx' }
      },
      {
        event_id: 'ev-2',
        device_id: 'win-pc-01',
        hostname: 'CORP-WIN-01',
        username: 'CORP\\user01',
        event_type: 'process_start',
        category: 'software',
        event_time: t(420_000),
        target: '7z.exe',
        action: 'start',
        details: { pid: 1002, executable_path: 'C:\\Program Files\\7-Zip\\7z.exe', command_line: '7z.exe a D:\\export.7z C:\\Users\\user01\\Documents\\*.xlsx' }
      },
      {
        event_id: 'ev-3',
        device_id: 'win-pc-01',
        hostname: 'CORP-WIN-01',
        username: 'CORP\\user01',
        event_type: 'usb_event',
        category: 'device',
        event_time: t(300_000),
        target: 'E:\\',
        action: 'inserted',
        details: { volume_label: 'MY_USB', total_size_mb: 32768 }
      },
      {
        event_id: 'ev-4',
        device_id: 'win-pc-01',
        hostname: 'CORP-WIN-01',
        username: 'CORP\\user01',
        event_type: 'file_transfer',
        category: 'data_migration',
        event_time: t(240_000),
        target: 'E:\\backup\\export.7z',
        action: 'created',
        details: { file_name: 'export.7z', extension: '.7z', file_size_bytes: 25 * 1024 * 1024, is_removable_media: true }
      },
      {
        event_id: 'ev-5',
        device_id: 'win-pc-01',
        hostname: 'CORP-WIN-01',
        username: 'CORP\\user01',
        event_type: 'net_transfer_spike',
        category: 'network',
        event_time: t(180_000),
        target: 'outbound_nic',
        action: 'upload_spike',
        details: { bytes_sent: 35 * 1024 * 1024, window_seconds: 10, upload_mbps: 28.0 }
      }
    ];

    const ingestRes = await fetch(`${baseUrl}/api/v1/ingest/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Agent-Token': 'test-token-123' },
      body: JSON.stringify({ device_id: 'win-pc-01', hostname: 'CORP-WIN-01', events })
    });
    assert.equal(ingestRes.status, 200);
    const ingestJson = await ingestRes.json();
    assert.equal(ingestJson.accepted, 5);
    assert.ok(ingestJson.alerts_triggered >= 4, 'Expected real-time alerts to trigger');

    // 4. Admin login & cookie extraction
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'TestPassword!1' })
    });
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('set-cookie');
    assert.ok(setCookie && setCookie.includes('audit_session='));
    const cookieHeader = setCookie.split(';')[0];

    // 5. Query overview, events & alerts
    const ovRes = await fetch(`${baseUrl}/api/v1/overview`, { headers: { Cookie: cookieHeader } });
    const ov = await ovRes.json();
    assert.equal(ov.metrics.total_devices, 3);
    assert.equal(ov.metrics.online_devices, 3);
    assert.equal(ov.metrics.software_24h, 2);
    assert.equal(ov.metrics.file_transfer_24h, 1);

    const swRes = await fetch(`${baseUrl}/api/v1/events?category=software&device_id=win-pc-01`, { headers: { Cookie: cookieHeader } });
    const sw = await swRes.json();
    assert.equal(sw.total, 2);

    const alertRes = await fetch(`${baseUrl}/api/v1/alerts?status=open`, { headers: { Cookie: cookieHeader } });
    const alerts = await alertRes.json();
    assert.ok(alerts.alerts.length >= 4);

    // 6. Trigger AI behavior analysis on win-pc-01
    const aiRes = await fetch(`${baseUrl}/api/v1/ai/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieHeader },
      body: JSON.stringify({ device_id: 'win-pc-01', hours: 24 })
    });
    assert.equal(aiRes.status, 200);
    const aiData = await aiRes.json();
    const report = aiData.report;
    assert.ok(report.risk_score >= 50, `Expected high risk score, got ${report.risk_score}`);
    assert.ok(report.findings.some(f => f.type === 'data_exfiltration_chain'), 'Expected exfiltration chain finding');
    assert.ok(report.summary.includes('CORP-WIN-01'));

    // 7. Re-ingest identical events — must NOT create duplicate alerts (dedup by event_id)
    const reIngestRes = await fetch(`${baseUrl}/api/v1/ingest/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Agent-Token': 'test-token-123' },
      body: JSON.stringify({ device_id: 'win-pc-01', hostname: 'CORP-WIN-01', events })
    });
    const reIngestJson = await reIngestRes.json();
    assert.equal(reIngestJson.accepted, 0, 'Duplicate event_ids must not be re-accepted');
    assert.equal(reIngestJson.alerts_triggered, 0, 'Duplicate events must not trigger new alerts');
    const alertAfterDup = await (await fetch(`${baseUrl}/api/v1/alerts?status=open`, { headers: { Cookie: cookieHeader } })).json();
    assert.equal(alertAfterDup.alerts.length, alerts.alerts.length, 'No new alerts after duplicate ingest');

    // 8. Tampered session cookie must return 401, not 500
    const tamperedRes = await fetch(`${baseUrl}/api/v1/overview`, {
      headers: { Cookie: 'audit_session=not-a-valid-token-short' }
    });
    assert.equal(tamperedRes.status, 401, 'Tampered session should be rejected with 401');

    // 9. exclude_category filter — data migration view should exclude software events
    const dmRes = await fetch(`${baseUrl}/api/v1/events?device_id=win-pc-01&hours=24&exclude_category=software&limit=50&offset=0`, { headers: { Cookie: cookieHeader } });
    const dm = await dmRes.json();
    const softwareLeaked = (dm.events || []).some(e => e.category === 'software');
    assert.equal(softwareLeaked, false, 'exclude_category=software must drop software events');
    assert.equal(dm.total, 3, 'Expected 3 non-software events for win-pc-01 (usb, file_transfer, net_spike)');

    // 10. Login rate-limit: 5 wrong passwords then lockout (429)
    for (let i = 0; i < 5; i++) {
      await fetch(`${baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'wrong-password' })
      });
    }
    const lockedRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'TestPassword!1' })
    });
    assert.equal(lockedRes.status, 429, 'After 5 failures, login should be rate-limited (429)');

    console.log('E2E TEST PASSED:');
    console.log(`- Devices registered: ${ov.metrics.total_devices}`);
    console.log(`- Alerts triggered: ${alerts.alerts.length}`);
    console.log(`- AI Risk Score for CORP-WIN-01: ${report.risk_score} (${report.risk_level})`);
    console.log(`- AI Findings: ${report.findings.map(f => f.title).join(', ')}`);
    console.log(`- Duplicate ingest rejected (accepted=0, alerts=0): PASSED`);
    console.log(`- Tampered session rejected (401): PASSED`);
    console.log(`- exclude_category filter (total=${dm.total}): PASSED`);
    console.log(`- Login rate-limit (429 after 5 fails): PASSED`);
  } finally {
    instance.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch(err => {
  console.error('E2E TEST FAILED:', err);
  process.exit(1);
});
