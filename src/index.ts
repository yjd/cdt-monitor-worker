/**
 * CDT-Monitor Worker 主入口
 * 路由对应原版 index.php 的 ?action=xxx 接口
 */
import { Store, fmtTime, type Prepared } from './store';
import { Monitor } from './monitor';
import { Notifier } from './notify';

interface Env {
  DB: any;
  ASSETS?: any;
  SESSION_SECRET?: string;
}

const COOKIE_NAME = 'cdt_admin';
const SESSION_TTL = 7 * 24 * 3600; // 7 天

function json(data: any, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function clientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || '0.0.0.0';
}

async function hmacSign(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

class Auth {
  constructor(private store: Store, private secret: string) {}

  async createSession(sessionVersion: string): Promise<string> {
    const payload = `${Date.now()}.${crypto.randomUUID()}.${sessionVersion}`;
    const sig = await hmacSign(this.secret, payload);
    return `${payload}.${sig}`;
  }

  async verify(token: string | null, expectedVersion: string): Promise<boolean> {
    if (!token) return false;
    const parts = token.split('.');
    if (parts.length !== 4) return false;
    const payload = `${parts[0]}.${parts[1]}.${parts[2]}`;
    const sig = await hmacSign(this.secret, payload);
    const a = Buffer.from(sig, 'hex');
    const b = Buffer.from(parts[3], 'hex');
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    if (diff !== 0) return false;
    if (parts[2] !== expectedVersion) return false;
    const ts = parseInt(parts[0], 10);
    return Date.now() - ts < SESSION_TTL * 1000;
  }

  sessionCookie(token: string, isSecure = true): string {
    return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax;${isSecure ? ' Secure;' : ''} Max-Age=${SESSION_TTL}`;
  }

  clearCookie(isSecure = true): string {
    return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax;${isSecure ? ' Secure;' : ''} Max-Age=0`;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const store = new Store(env.DB);
    // 首次运行自动建表（幂等，isolate 级缓存）
    await store.ensureSchema().catch(() => {});
    const monitor = new Monitor(store);
    const url = new URL(request.url);
    const action = url.searchParams.get('action') || '';

    // 静态资源（无 action 参数的请求全部尝试 assets，未命中再 fallback）
    if (!action) {
      const assetRes = await serveAsset(env, request);
      if (assetRes) return assetRes;
    }

    // 仅保留 ?action= 路由（兼容原版前端模板）
    try {
      // ---- 公开接口 ----
      if (action === 'check_init') {
        try {
          const settings = await store.getAllSettings();
          const initialized = store.isInitialized(settings);
          return json({ initialized });
        } catch (e: any) {
          return json({ error: '数据库连接失败: ' + (e?.message || e) + ' (请确认 D1 数据库已创建且 wrangler.toml 的 database_id 已正确填写)' }, 500);
        }
      }

      const isSecure = url.protocol === 'https:' || request.headers.get('X-Forwarded-Proto') === 'https';
      const [sessionSecret, sessionVersion] = await Promise.all([
        env.SESSION_SECRET ? Promise.resolve(env.SESSION_SECRET) : store.getOrCreateSessionSecret(),
        store.getSessionVersion(),
      ]);
      const auth = new Auth(store, sessionSecret);

      if (action === 'setup') {
        const settings = await store.getAllSettings();
        if (store.isInitialized(settings)) {
          return json({ success: false, message: 'System already initialized' }, 403);
        }
        const data: any = await request.json();
        try {
          await saveConfig(store, data);
          const token = await auth.createSession(sessionVersion);
          return json({ success: true }, 200, { 'Set-Cookie': auth.sessionCookie(token, isSecure) });
        } catch (e: any) {
          return json({ success: false, message: e?.message || 'Setup failed' });
        }
      }

      if (action === 'login') {
        const ip = clientIp(request);
        const [ipAttempts, globalAttempts] = await Promise.all([
          store.getRecentFailedAttempts(ip, 900),
          store.getRecentGlobalFailedAttempts(900),
        ]);
        if (ipAttempts >= 5) {
          await store.addLog('warning', `登录被锁定: IP ${ip} 尝试次数过多`);
          return json({ success: false, message: '错误次数过多，请 15 分钟后再试。' });
        }
        if (globalAttempts >= 20) {
          await store.addLog('warning', `登录触发全局锁定: IP ${ip}（15 分钟内全局失败 ${globalAttempts} 次）`);
          return json({ success: false, message: '系统错误尝试过多，已临时锁定，请 15 分钟后再试。' });
        }
        let body: any;
        try {
          body = await request.json();
        } catch {
          return json({ success: false, message: '请求格式错误' }, 400);
        }
        const password = body?.password;
        if (typeof password !== 'string' || !password) {
          return json({ success: false, message: '请输入密码' }, 400);
        }
        const settings = await store.getAllSettings();
        const adminPass = settings['admin_password'] || '';
        if (adminPass && password === adminPass) {
          await store.clearLoginAttempts(ip);
          await store.addLog('info', `管理员登录成功 [IP: ${ip}]`);
          const [token, status] = await Promise.all([
            auth.createSession(sessionVersion),
            monitor.getStatusForFrontend(true, { cacheOnly: true }),
          ]);
          return json({ success: true, status }, 200, { 'Set-Cookie': auth.sessionCookie(token, isSecure) });
        }
        await store.recordLoginAttempt(ip);
        await store.addLog('warning', `管理员登录失败 [IP: ${ip}]`);
        return json({ success: false, message: '密码错误' });
      }

      if (action === 'check_login') {
        const cookie = getCookie(request, COOKIE_NAME);
        return json({ logged_in: await auth.verify(cookie, sessionVersion) });
      }

      if (action === 'bootstrap') {
        try {
          const settings = await store.getAllSettings();
          const initialized = store.isInitialized(settings);
          if (!initialized) {
            return json({ initialized: false, logged_in: false });
          }
          const isAdmin = await auth.verify(getCookie(request, COOKIE_NAME), sessionVersion);
          const [status, config] = await Promise.all([
            monitor.getStatusForFrontend(isAdmin, { cacheOnly: true }),
            isAdmin ? getConfigForFrontend(store) : Promise.resolve(null),
          ]);
          return json({ initialized: true, logged_in: isAdmin, status, config });
        } catch (e: any) {
          return json(
            {
              error:
                '数据库连接失败: ' +
                (e?.message || e) +
                ' (请确认 D1 数据库已创建且 wrangler.toml 的 database_id 已正确填写)',
            },
            500,
          );
        }
      }

      if (action === 'get_status') {
        const isAdmin = await auth.verify(getCookie(request, COOKIE_NAME), sessionVersion);
        const cacheOnly = url.searchParams.get('cache_only') === '1';
        const logBackfill = url.searchParams.get('bg') === '1';
        return json(await monitor.getStatusForFrontend(isAdmin, { cacheOnly, logBackfill }));
      }

      // ---- 需鉴权接口 ----
      const cookie = getCookie(request, COOKIE_NAME);
      if (!(await auth.verify(cookie, sessionVersion))) {
        return json({ error: 'Unauthorized' }, 403);
      }

      switch (action) {
        case 'control_instance': {
          const { id, action: act } = (await request.json()) as any;
          if (!id || !act) return json({ success: false, message: '参数缺失' });
          const r = await monitor.controlInstance(id, act);
          return json(r);
        }
        case 'get_config': {
          return json(await getConfigForFrontend(store));
        }
        case 'save_config': {
          const data = await request.json();
          try {
            const { passwordChanged } = await saveConfig(store, data);
            if (passwordChanged) {
              const nextVersion = await store.bumpSessionVersion();
              const nextToken = await auth.createSession(nextVersion);
              return json({ success: true }, 200, { 'Set-Cookie': auth.sessionCookie(nextToken, isSecure) });
            }
            return json({ success: true });
          } catch (err: any) {
            const msg = String(err?.message || '');
            if (msg.startsWith('DUPLICATE_INSTANCE:')) {
              const dupId = msg.slice('DUPLICATE_INSTANCE:'.length);
              return json({ success: false, message: `保存失败：存在重复的实例 ID [${dupId}]` });
            }
            return json({ success: false, message: '保存失败' });
          }
        }
        case 'save_account': {
          const { id, account } = (await request.json()) as any;
          if (!account || !account.AccessKeyId || !account.regionId) {
            return json({ success: false, message: '请填写 AccessKey ID 和 Region ID' });
          }
          try {
            const targetInstanceId = String(account.instanceId || '').trim();
            const reqId = Number(id) || 0;
            if (targetInstanceId) {
              const existingAccounts = await store.getAccounts();
              const duplicated = existingAccounts.some(
                (row) => String(row.instance_id || '').trim() === targetInstanceId && row.id !== reqId,
              );
              if (duplicated) {
                return json({
                  success: false,
                  message: `保存失败：实例 ID [${targetInstanceId}] 已存在，请勿重复添加`,
                });
              }
            }
            const savedId = await store.saveSingleAccount(account, reqId || undefined);
            await store.addLog('info', `保存实例配置 [${account.AccessKeyId}]`);
            return json({ success: true, id: savedId });
          } catch {
            return json({ success: false, message: '保存实例失败' });
          }
        }
        case 'delete_account': {
          const { id } = (await request.json()) as any;
          const accountId = Number(id);
          if (!Number.isInteger(accountId) || accountId <= 0) {
            return json({ success: false, message: '无效的实例 ID' });
          }
          try {
            await store.deleteAccount(accountId);
            await store.addLog('info', `移除实例配置 [ID: ${accountId}]`);
            return json({ success: true });
          } catch {
            return json({ success: false, message: '移除实例失败' });
          }
        }
        case 'reorder_accounts': {
          const { ids } = (await request.json()) as any;
          if (!Array.isArray(ids) || !ids.length) {
            return json({ success: false, message: '参数缺失' });
          }
          const validIds = ids.map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0);
          if (!validIds.length) {
            return json({ success: false, message: '无效的账号 ID 列表' });
          }
          try {
            const stmts = [
              ...store.buildReorderAccountStmts(validIds),
              store.buildAddLogStmt('info', `调整账号卡片顺序（共 ${validIds.length} 个账号）`),
            ];
            await store.batch(stmts);
            return json({ success: true });
          } catch {
            return json({ success: false, message: '排序保存失败' });
          }
        }
        case 'send_test_email': {
          const { email } = (await request.json()) as any;
          const settings = await store.getAllSettings();
          const notifier = new Notifier(settings);
          const result = await notifier.sendTestEmail(email || '');
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'send_test_telegram': {
          const { telegram } = (await request.json()) as any;
          const settings = await store.getAllSettings();
          const notifier = new Notifier(settings);
          const result = await notifier.sendTestTelegram(telegram || {});
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'send_test_webhook': {
          const { webhook } = (await request.json()) as any;
          const settings = await store.getAllSettings();
          const notifier = new Notifier(settings);
          const result = await notifier.sendTestWebhook(webhook || {});
          return json({ success: result === true, message: result === true ? '' : result });
        }
        case 'refresh_account': {
          const { id } = (await request.json()) as any;
          const result = await monitor.refreshAccount(Number(id));
          if (result === false) return json({ success: false, message: 'Refresh failed' });
          if (typeof result === 'object') return json(result);
          return json({ success: true });
        }
        case 'get_logs': {
          const tab = url.searchParams.get('tab') || 'action';
          const types = tab === 'heartbeat' ? ['heartbeat'] : ['info', 'warning'];
          const logs = await store.getLogsByTypes(types, 20);
          return json({ data: logs });
        }
        case 'clear_logs': {
          const { tab } = (await request.json()) as any;
          const types = tab === 'heartbeat' ? ['heartbeat'] : ['info', 'warning', 'error'];
          await store.clearLogsByTypes(types);
          return json({ success: true });
        }
        case 'get_history': {
          const id = Number(url.searchParams.get('id') || 0);
          const data = await monitor.getAccountHistory(id);
          return json({ data });
        }
        case 'logout': {
          await store.bumpSessionVersion();
          return json({ success: true }, 200, { 'Set-Cookie': auth.clearCookie(isSecure) });
        }
        default:
          return json({ error: 'Not Found', message: `Unknown action: ${action}` }, 404);
      }
    } catch (e: any) {
      console.error('Unhandled worker error:', e);
      return json({ error: 'Internal Server Error' }, 500);
    }
  },

  /** 每分钟触发 — 对应原版 cron monitor.php */
  async scheduled(_event: any, env: Env, ctx: any): Promise<void> {
    ctx.waitUntil(runMonitor(env));
  },
};

async function runMonitor(env: Env): Promise<void> {
  const store = new Store(env.DB);
  await store.ensureSchema().catch(() => {});
  const monitor = new Monitor(store);
  try {
    const output = await monitor.monitor();
    console.log('[monitor]', output.replace(/\n/g, ' | ').slice(0, 2000));
  } catch (e: any) {
    console.error('[monitor] error:', e?.message || e);
    try {
      await store.addLog('error', `监控任务异常: ${e?.message || e}`);
    } catch {}
  }
}

function getCookie(request: Request, name: string): string | null {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

/** 读取静态资源（通过 assets 绑定）。成功返回 Response，未命中返回 null */
async function serveAsset(env: Env, request: Request): Promise<Response | null> {
  if (env.ASSETS) {
    const res = await env.ASSETS.fetch(request);
    if (res.ok) return res;
    if (res.status !== 404) {
      return res;
    }
  }
  return null;
}

async function getConfigForFrontend(store: Store): Promise<any> {
  const settings = await store.getAllSettings();
  const accounts = await store.getAccounts();

  const config: any = {
    admin_password: settings['admin_password'] || '',
    traffic_threshold: parseInt(settings['traffic_threshold'] || '95', 10) || 95,
    enable_schedule_email: settings['enable_schedule_email'] === '1',
    shutdown_mode: settings['shutdown_mode'] || 'KeepCharging',
    threshold_action: settings['threshold_action'] || 'stop_and_notify',
    keep_alive: settings['keep_alive'] === '1',
    api_interval: parseInt(settings['api_interval'] || '600', 10) || 600,
    enable_billing: settings['enable_billing'] === '1',
    Notification: {
      email_enabled: settings['notify_email_enabled'] === '1',
      email: settings['notify_email'] || '',
      host: settings['notify_host'] || '',
      port: parseInt(settings['notify_port'] || '465', 10),
      username: settings['notify_username'] || '',
      password: settings['notify_password'] || '',
      secure: settings['notify_secure'] || 'ssl',
      telegram: {
        enabled: settings['notify_tg_enabled'] === '1',
        token: settings['notify_tg_token'] || '',
        chat_id: settings['notify_tg_chat_id'] || '',
        interval: (() => {
          const v = parseInt(settings['notify_tg_interval'] ?? '60', 10);
          return Number.isFinite(v) && v >= 0 ? v : 60;
        })(),
        max_count: (() => {
          const v = parseInt(settings['notify_tg_max_count'] ?? '50', 10);
          return Number.isFinite(v) && v >= 0 ? v : 50;
        })(),
        proxy_type: settings['notify_tg_proxy_type'] || 'none',
        proxy_url: settings['notify_tg_proxy_url'] || '',
        proxy_ip: settings['notify_tg_proxy_ip'] || '',
        proxy_port: settings['notify_tg_proxy_port'] || '',
        proxy_user: settings['notify_tg_proxy_user'] || '',
        proxy_pass: settings['notify_tg_proxy_pass'] || '',
      },
      webhook: {
        enabled: settings['notify_wh_enabled'] === '1',
        url: settings['notify_wh_url'] || '',
        method: settings['notify_wh_method'] || 'GET',
        request_type: settings['notify_wh_request_type'] || 'JSON',
        headers: settings['notify_wh_headers'] || '',
        body: settings['notify_wh_body'] || '',
      },
    },
    Accounts: [],
  };

  for (const row of accounts) {
    config.Accounts.push({
      id: row.id,
      AccessKeyId: row.access_key_id,
      AccessKeySecret: row.access_key_secret,
      regionId: row.region_id,
      instanceId: row.instance_id,
      maxTraffic: row.max_traffic,
      schedule: {
        enabled: row.schedule_enabled == 1,
        startTime: row.start_time,
        stopTime: row.stop_time,
      },
      remark: row.remark || '',
      siteType: row.site_type || 'china',
    });
  }
  return config;
}

type SaveConfigScope = 'all' | 'global' | 'notification' | 'accounts';

async function saveConfig(store: Store, data: any): Promise<{ passwordChanged: boolean }> {
  const rawScope = String(data?.scope || 'all');
  const scope: SaveConfigScope =
    rawScope === 'global' || rawScope === 'notification' || rawScope === 'accounts' ? rawScope : 'all';
  const saveGlobal = scope === 'all' || scope === 'global';
  const saveNotification = scope === 'all' || scope === 'notification';
  const saveAccounts = scope === 'all' || scope === 'accounts';

  const N = data.Notification || {};
  const tg = N.telegram || {};
  const wh = N.webhook || {};
  const accounts = Array.isArray(data.Accounts) ? data.Accounts : [];

  if (saveAccounts) {
    const seenInstanceIds = new Set<string>();
    for (const acc of accounts) {
      const instId = String(acc?.instanceId || '').trim();
      if (!instId) continue;
      if (seenInstanceIds.has(instId)) {
        throw new Error(`DUPLICATE_INSTANCE:${instId}`);
      }
      seenInstanceIds.add(instId);
    }
  }

  const nextSettings: Record<string, string> = {};
  if (saveGlobal) {
    Object.assign(nextSettings, {
      admin_password: String(data.admin_password || ''),
      traffic_threshold: String(data.traffic_threshold ?? 95),
      enable_schedule_email: data.enable_schedule_email ? '1' : '0',
      shutdown_mode: String(data.shutdown_mode || 'KeepCharging'),
      threshold_action: String(data.threshold_action || 'stop_and_notify'),
      keep_alive: data.keep_alive ? '1' : '0',
      api_interval: String(data.api_interval ?? 600),
      enable_billing: data.enable_billing ? '1' : '0',
    });
  }

  if (saveNotification) {
    const tgIntervalRaw = Number(tg.interval);
    const tgInterval = Number.isFinite(tgIntervalRaw) && tgIntervalRaw >= 0 ? Math.floor(tgIntervalRaw) : 60;
    const tgMaxCountRaw = Number(tg.max_count);
    const tgMaxCount = Number.isFinite(tgMaxCountRaw) && tgMaxCountRaw >= 0 ? Math.floor(tgMaxCountRaw) : 50;

    Object.assign(nextSettings, {
      notify_email_enabled: N.email_enabled ? '1' : '0',
      notify_email: String(N.email || ''),
      notify_host: String(N.host || ''),
      notify_port: String(N.port ?? 465),
      notify_username: String(N.username || ''),
      notify_password: String(N.password || ''),
      notify_secure: String(N.secure || 'ssl'),

      notify_tg_enabled: tg.enabled ? '1' : '0',
      notify_tg_token: String(tg.token || ''),
      notify_tg_chat_id: String(tg.chat_id || ''),
      notify_tg_interval: String(tgInterval),
      notify_tg_max_count: String(tgMaxCount),
      notify_tg_proxy_type: String(tg.proxy_type || 'none'),
      notify_tg_proxy_url: String(tg.proxy_url || ''),
      notify_tg_proxy_ip: String(tg.proxy_ip || ''),
      notify_tg_proxy_port: String(tg.proxy_port || ''),
      notify_tg_proxy_user: String(tg.proxy_user || ''),
      notify_tg_proxy_pass: String(tg.proxy_pass || ''),

      notify_wh_enabled: wh.enabled ? '1' : '0',
      notify_wh_url: String(wh.url || ''),
      notify_wh_method: String(wh.method || 'GET'),
      notify_wh_request_type: String(wh.request_type || 'JSON'),
      notify_wh_headers: String(wh.headers || ''),
      notify_wh_body: String(wh.body || ''),
    });
  }

  // 并行读取现有配置与账号，仅写入变更的 settings 并合并为单次 D1 batch
  const [existingSettings, existingAccounts] = await Promise.all([
    saveGlobal || saveNotification ? store.getAllSettings() : Promise.resolve({} as Record<string, string>),
    saveAccounts ? store.getAccounts() : Promise.resolve([]),
  ]);

  const stmts: Prepared[] = [];
  let changedSettingsCount = 0;
  for (const [key, value] of Object.entries(nextSettings)) {
    if (existingSettings[key] !== value) {
      stmts.push(store.buildSaveSettingStmt(key, value));
      changedSettingsCount++;
    }
  }

  if (saveAccounts) {
    const accountStmts = store.buildSyncAccountStmts(existingAccounts, accounts);
    stmts.push(...accountStmts);
  }

  // 在动作日志中记录本次保存操作
  const logMsg =
    scope === 'global'
      ? `保存全局设置：更新 ${changedSettingsCount} 项`
      : scope === 'notification'
        ? `保存通知配置：更新 ${changedSettingsCount} 项`
        : scope === 'accounts'
          ? `保存实例配置：共 ${accounts.length} 个账号`
          : `保存所有配置：共 ${accounts.length} 个账号，更新 ${changedSettingsCount} 项系统设置`;
  stmts.push(store.buildAddLogStmt('info', logMsg));

  const passwordChanged =
    saveGlobal &&
    Boolean(existingSettings['admin_password']) &&
    existingSettings['admin_password'] !== nextSettings['admin_password'];

  await store.batch(stmts);
  return { passwordChanged };
}
