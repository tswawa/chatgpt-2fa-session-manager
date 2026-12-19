'use strict';

/**
 * 本地控制台（只监听 127.0.0.1:8787）。
 * 网页界面：http://127.0.0.1:8787
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');

const { runPhase1, runCodexLink, runCodexStandalone, captureWebSession, captureCodexOAuth, runCodexOAuthOnPage } = require('./lib/automation');
const totp = require('./lib/totp');
const store = require('./lib/store');
const sub2apiConv = require('./lib/sub2api');
const oauthLib = require('./lib/oauth');
const { parseAccountLines } = require('./lib/parse');
const { sleep } = require('./lib/util');

const PORT = Number(process.env.PORT || 8787);
const HOST = '127.0.0.1';
const PUBLIC = path.join(__dirname, 'public');

const STEP_NAMES = ['login', 'security', 'mfa', 'save', 'logoutother', 'codex'];

const S = {
  id: null,
  phase: 'idle', // idle | phase1 | ready | codex | done | error | cancelled | queue
  steps: Object.fromEntries(STEP_NAMES.map((k) => [k, 'pending'])),
  logs: [],
  email: '',
  newSecret: '',
  otpauth: '',
  codexCallback: '',
  error: '',
  browser: null,
  context: null,
  page: null,
  startedAt: 0,
  ctl: null,
  codexAccount: '',
  // 队列（持久化在 data/queue.json）：
  // { running, stopRequested, items:[{id,email,password,secret,status,step,error,newSecret,addedAt}] }
  queue: null,
  currentItem: null,
  codexBusy: false,
  sub2ExportBusy: false,
  phoneBusy: false,
  phoneEmail: '',
  phoneError: '',
  phoneDoneAt: 0,
  deadline: 0, // 单账号「待回传」倒计时截止时间（ms）
};

// 队列并发池：槽位上限来自设置 data/settings.json 的 queueSlots（默认 5）。
// 槽位状态：running（改2FA中）→ ready（待回传，倒计时保留浏览器）→ codex（正在回传）→ 关闭后抽新号。
// 倒计时结束（默认 30 分钟）→ 自动关闭该槽位浏览器并释放槽位。
const Q = { workers: [] };
// Windows 登录失败计数接近阈值时暂停抽号，等计数清零后自动继续
let guardPauseUntil = 0;
let guardPauseTimer = null;
function pauseQueueForWindowsGuard(waitMs) {
  guardPauseUntil = Date.now() + waitMs;
  if (guardPauseTimer) clearTimeout(guardPauseTimer);
  guardPauseTimer = setTimeout(() => {
    guardPauseTimer = null; guardPauseUntil = 0;
    const q = queueObj();
    if (q.running && !q.stopRequested) { pushLog('Windows 登录失败计数等待结束，队列继续抽取账号…'); fillQueueSlots(); }
  }, waitMs + 800);
  if (guardPauseTimer.unref) guardPauseTimer.unref();
}
function queueLimit() {
  return parseInt(store.loadSettings().queueSlots, 10) || 5;
}
function keepAliveMs() {
  return (parseInt(store.loadSettings().keepAliveMinutes, 10) || 30) * 60000;
}
function exportLimit() {
  return parseInt(store.loadSettings().exportSlots, 10) || 5;
}

// ---- 「待回传/待导出」保留倒计时：到点自动关闭浏览器并释放槽位 ----
function clearSingleDeadline() {
  if (S._deadlineTimer) { clearTimeout(S._deadlineTimer); S._deadlineTimer = null; }
  S.deadline = 0;
}
function armSingleDeadline() {
  clearSingleDeadline();
  S.deadline = Date.now() + keepAliveMs();
  S._deadlineTimer = setTimeout(async () => {
    if (S.phase !== 'ready') return;
    pushLog('保留倒计时结束：自动关闭浏览器（' + S.email + '；2FA 已改好，可稍后重新登录做回传/导出）');
    S.phase = 'expired';
    S.deadline = 0;
    await cleanupBrowser();
  }, keepAliveMs());
}
function armWorkerDeadline(w) {
  if (w._timer) clearTimeout(w._timer);
  if (!w.deadline) return;
  const wait = Math.max(0, w.deadline - Date.now());
  w._timer = setTimeout(async () => {
    if (!Q.workers.includes(w)) return;
    if (w.status === 'running' || w.status === 'codex') { w.deadline = Date.now() + 5000; armWorkerDeadline(w); return; }
    pushLog('[槽位' + w.slot + '] 保留倒计时结束：自动关闭浏览器并释放槽位（' + w.email + '）');
    if (w.item) {
      if (w.item.status !== 'failed') { w.item.status = 'expired'; w.item.step = 'expired'; }
      w.item.deadline = 0; w.item.slot = 0;
    }
    await closeQueueWorker(w);
    persistQueue();
    fillQueueSlots();
    maybeFinishQueue();
  }, wait);
}

// 内嵌浏览器画面：按槽位缓存截图（JPEG），同一时间只允许一张截图在跑。
const frameCache = new Map();

function queueObj() {
  if (!S.queue) {
    const q = store.loadQueue();
    q.items = (q.items || []).map((x) => {
      if (x.status === 'running') { x.status = 'pending'; x.step = ''; x.slot = 0; }
      else if (x.status === 'codex' || x.status === 'done') x.status = 'waiting';
      // 进程重启后，浏览器都没了：等待回传的槽位已不存在 → 标记为「已过期（未回传）」，可重新加入
      if (x.status === 'waiting' || x.status === 'exporting') { x.status = 'expired'; x.step = 'expired'; x.slot = 0; x.deadline = 0; }
      x.slot = 0; x.deadline = 0;
      return x;
    });
    q.running = false;
    q.stopRequested = false;
    S.queue = q;
  }
  return S.queue;
}

function persistQueue() {
  try { store.saveQueue({ items: S.queue.items }); } catch {}
}

function pushLog(msg) {
  const line = { t: new Date().toISOString(), msg: String(msg) };
  S.logs.push(line);
  if (S.logs.length > 600) S.logs.splice(0, S.logs.length - 600);
  console.log('[log]', line.msg);
}

function makeCtl() {
  return {
    attempts: new Map(),
    codeProvider: null,
    browser: null,
    log: (m) => pushLog(m),
    step: (name, v) => {
      if (S.steps[name] !== undefined) S.steps[name] = v;
      if (v === 'active' && S.currentItem) { S.currentItem.step = name; persistQueue(); }
      pushLog('STEP ' + name + ' -> ' + v);
    },
  };
}

function makeWorkerCtl(w) {
  return {
    attempts: new Map(),
    codeProvider: null,
    browser: null,
    log: (m) => pushLog('[槽位' + w.slot + '] ' + m),
    step: (name, v) => {
      if (v === 'active') { w.item.step = name; persistQueue(); }
      pushLog('[槽位' + w.slot + '] STEP ' + name + ' -> ' + v);
    },
  };
}

function freeWorkerSlot() {
  const lim = queueLimit();
  for (let i = 1; i <= lim; i++) if (!Q.workers.some((w) => w.slot === i)) return i;
  return 0;
}
function workerBySlot(slot) {
  return Q.workers.find((w) => w.slot === Number(slot)) || null;
}
function workerByEmail(email) {
  const key = String(email || '').toLowerCase();
  return Q.workers.find((w) => String(w.email || '').toLowerCase() === key) || null;
}

function queueSummary() {
  const q = queueObj();
  const items = q.items || [];
  const cnt = { pending: 0, running: 0, waiting: 0, codex: 0, consumed: 0, failed: 0, expired: 0, returned: 0 };
  for (const it of items) { if (cnt[it.status] !== undefined) cnt[it.status]++; else cnt.pending++; }
  return {
    running: !!q.running, stopRequested: !!q.stopRequested,
    limit: queueLimit(), active: Q.workers.length,
    guardPauseUntil: guardPauseUntil || 0,
    total: items.length,
    pending: cnt.pending, inProgress: cnt.running, waiting: cnt.waiting,
    codex: cnt.codex, consumed: cnt.consumed, failed: cnt.failed, expired: cnt.expired, returned: cnt.returned,
    workers: Q.workers.map((w) => ({ slot: w.slot, email: w.email, status: w.status, error: w.error || '', itemId: w.itemId,
      deadline: w.deadline || 0, remainingMs: w.deadline ? Math.max(0, w.deadline - Date.now()) : 0,
      url: (() => { try { const pg = w.page || (w.ctl && w.ctl.page); return pg ? pg.url() : ''; } catch { return ''; } })() })),
    items: items.map((it) => ({
      id: it.id, email: it.email, status: it.status, step: it.step || '', error: it.error || '',
      newSecret: it.newSecret || '', addedAt: it.addedAt || '', slot: it.slot || 0,
      deadline: it.deadline || 0, remainingMs: it.deadline ? Math.max(0, it.deadline - Date.now()) : 0,
      via: it.via || '',
    })),
  };
}

function snapshot() {
  const qs = store.quotaState();
  return {
    id: S.id, phase: S.phase, steps: S.steps, logs: S.logs.slice(-200),
    email: S.email, newSecret: S.newSecret, otpauth: S.otpauth,
    codexCallback: S.codexCallback, error: S.error, startedAt: S.startedAt,
    codexBusy: !!S.codexBusy,
    sub2ExportBusy: !!S.sub2ExportBusy,
    phoneVerify: { busy: !!S.phoneBusy, email: S.phoneEmail || '', error: S.phoneError || '', doneAt: S.phoneDoneAt || 0 },
    browserOpen: browserIsOpen(),
    url: (() => { try { return S.page ? S.page.url() : ''; } catch { return ''; } })(),
    queue: queueSummary(),
    codexAccount: S.codexAccount,
    deadline: S.deadline || 0,
    remainingMs: S.deadline ? Math.max(0, S.deadline - Date.now()) : 0,
    limits: limitsSnapshot(),
    export: exportSnapshot(),
    // 兼容旧字段（已不再作为门槛）：仅表示「已改 2FA / 曾经回传或导出」
    quota: {
      availableCount: qs.available.length,
      usedCount: qs.used.length,
      available: qs.available.map((a) => ({ email: a.email, twofaChangedAt: a.twofaChangedAt })),
      used: qs.used.map((a) => ({ email: a.email, quotaUsedAt: a.quotaUsedAt })),
    },
  };
}

function limitsSnapshot() {
  const st = store.loadSettings();
  return { queueSlots: st.queueSlots, exportSlots: st.exportSlots, keepAliveMinutes: st.keepAliveMinutes };
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { resolve({}); } });
  });
}

function serveStatic(res, file) {
  const full = path.join(PUBLIC, file);
  if (!full.startsWith(PUBLIC) || !fs.existsSync(full)) { res.writeHead(404); res.end('not found'); return; }
  const ext = path.extname(full).toLowerCase();
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
  res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
  fs.createReadStream(full).pipe(res);
}

async function cleanupBrowser() {
  try { if (S.browser) await S.browser.close(); } catch {}
  try { if (S.ctl && S.ctl.browser) await S.ctl.browser.close(); } catch {}
  S.browser = null; S.context = null; S.page = null; S.ctl = null;
  frameCache.clear();
}

function browserAlive(b) {
  try { return !!(b && typeof b.isConnected === 'function' ? b.isConnected() : b); } catch { return false; }
}

function browserIsOpen() {
  return browserAlive(S.browser) || browserAlive(S.ctl && S.ctl.browser) ||
    Q.workers.some((w) => browserAlive(w.browser) || browserAlive(w.ctl && w.ctl.browser));
}

/**
 * 出错时把报错里带的 browser/context/page 接回全局状态。
 * 探索阶段：流程没走到最后一步就失败时，浏览器保持打开，留给人工查看/接手。
 */
function retainBrowser(e) {
  const ctl = S.ctl || {};
  const b = (e && e.browser) || ctl.browser;
  if (browserAlive(b)) S.browser = b;
  const c = (e && e.context) || ctl.context;
  if (c) S.context = c;
  const p = (e && e.page) || ctl.page;
  if (p) S.page = p;
}

function retainWorkerBrowser(w, e) {
  const ctl = w.ctl || {};
  const b = (e && e.browser) || ctl.browser || w.browser;
  if (browserAlive(b)) w.browser = b;
  const c = (e && e.context) || ctl.context || w.context;
  if (c) w.context = c;
  const p = (e && e.page) || ctl.page || w.page;
  if (p) w.page = p;
}

/** 关闭并移除一个队列槽位；只动这个槽位自己的浏览器，不影响其他槽位。 */
async function closeQueueWorker(w) {
  if (w._timer) { clearTimeout(w._timer); w._timer = null; }
  try { if (w.browser) await w.browser.close(); } catch {}
  try { if (w.ctl && w.ctl.browser && w.ctl.browser !== w.browser) await w.ctl.browser.close(); } catch {}
  Q.workers = Q.workers.filter((x) => x !== w);
  frameCache.delete(String(w.slot));
  frameCache.delete(w.slot);
  if (w.item && w.item.slot === w.slot) { w.item.slot = 0; persistQueue(); }
}

async function resetAll() {
  clearSingleDeadline();
  for (const w of [...Q.workers]) await closeQueueWorker(w);
  await cleanupBrowser();
  S.id = null; S.phase = 'idle';
  for (const k of STEP_NAMES) S.steps[k] = 'pending';
  S.logs = []; S.email = ''; S.newSecret = ''; S.otpauth = ''; S.codexCallback = ''; S.error = ''; S.startedAt = 0;
  S.creds = null;
  S.currentItem = null;
  S.codexAccount = '';
}

function queueRunning() {
  return !!(S.queue && S.queue.running);
}

// ---------------- 长期设置：2FA 网站 ----------------

function settingsSnapshot() {
  return store.loadSettings();
}

async function handleSettingsSave(req, res) {
  const b = await readBody(req);
  const cur = store.saveSettings({
    twofaSiteUrl: b.twofaSiteUrl !== undefined ? String(b.twofaSiteUrl).trim() : undefined,
    siteEmail: b.siteEmail !== undefined ? String(b.siteEmail).trim() : undefined,
    sitePassword: b.sitePassword !== undefined ? String(b.sitePassword) : undefined,
    queueSlots: b.queueSlots !== undefined ? b.queueSlots : undefined,
    exportSlots: b.exportSlots !== undefined ? b.exportSlots : undefined,
    keepAliveMinutes: b.keepAliveMinutes !== undefined ? b.keepAliveMinutes : undefined,
  });
  json(res, 200, { ok: true, settings: cur });
}

// ---------------- 单账号 ----------------

async function handleStart(req, res) {
  const b = await readBody(req);
  const email = String(b.email || '').trim();
  const password = String(b.password || '');
  const oldSecret = String(b.oldSecret || '').trim();
  const st = store.loadSettings();
  const useSite = b.useTwofaSite !== undefined ? !!b.useTwofaSite : true;
  const twofaSiteUrl = String(b.twofaSiteUrl || '').trim() || (useSite ? st.twofaSiteUrl : '');
  const siteEmail = String(b.siteEmail || '').trim() || (useSite ? st.siteEmail : '');
  const sitePassword = String(b.sitePassword || '') || (useSite ? st.sitePassword : '');

  if (!email || !password) return json(res, 400, { error: '请填写账号（邮箱）和密码' });

  const oldSecretNorm = oldSecret ? totp.normalizeSecret(oldSecret) : '';
  if (!oldSecretNorm && !twofaSiteUrl) {
    return json(res, 400, { error: '请填写当前的 2FA 密钥，或填写 2FA 网站地址。' });
  }
  if (oldSecretNorm) {
    try { totp.generate(oldSecretNorm); } catch (e) { return json(res, 400, { error: '当前 2FA 密钥无效：' + e.message }); }
  }

  if (S.phase === 'phase1' || S.phase === 'codex') return json(res, 409, { error: '当前有任务在进行，请稍候或先取消。' });
  if (queueRunning()) return json(res, 409, { error: '队列正在执行，请等它结束或先停止。' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '正在导出 sub2api JSON，请稍候。' });
  if (Q.workers.length) return json(res, 409, { error: '队列还有 ' + Q.workers.length + ' 个活跃浏览器槽位（等待回传或出错保留）；请使用队列或先点「取消并关闭浏览器（手动）」。' });

  await resetAll();

  // 把「邮箱 + 密码 + 当前密钥」记进本地仓库
  try { store.addOrUpdate({ email, password, secret: oldSecretNorm || undefined }); } catch {}

  S.id = 't' + Date.now().toString(36);
  S.phase = 'phase1';
  S.email = email;
  S.newSecret = '';
  S.otpauth = '';
  S.startedAt = Date.now();
  S.logs = [];
  S.ctl = makeCtl();

  pushLog('开始：' + email + '（登录成功后通过 mfa/enroll 生成并激活新 TOTP；旧验证器会在新验证器激活后自动被替换）');

  S.creds = { email, password, secret: oldSecretNorm, twofaSiteUrl, siteEmail, sitePassword };

  (async () => {
    try {
      const r = await runPhase1(S.creds, S.ctl);
      S.browser = r.browser; S.context = r.context; S.page = r.page;
      S.newSecret = r.newSecret;
      S.otpauth = store.buildOtpauth(email, S.newSecret);
      S.phase = 'ready';
      armSingleDeadline();
      pushLog('第一阶段完成 ✅ 浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟倒计时（到点自动关闭）；可去 Codex 回传，或直接到 sub2api 导出。');
    } catch (e) {
      retainBrowser(e);
      S.error = e.message;
      S.phase = 'error';
      pushLog('出错：' + e.message);
      if (browserIsOpen()) {
        pushLog('浏览器保持打开（停在出错页面）—— 可手动查看/操作；确认结束后点「取消并关闭浏览器」。');
      }
    }
  })();

  json(res, 200, { ok: true, id: S.id });
}

// ---------------- 队列 ----------------

const QUEUE_ID = () => 'q' + Math.random().toString(36).slice(2, 10);

async function handleQueueAdd(req, res) {
  const b = await readBody(req);
  const text = String(b.text || '');
  const parsed = parseAccountLines(text);
  if (!parsed.items.length) {
    return json(res, 400, { error: '没有可解析的账号行。每行格式：邮箱----密码----2FA密钥（没密钥时可只写 邮箱----密码，用 2FA 网站取码）' });
  }

  const q = queueObj();
  // 已结束（回传/导出/失败/过期）的同名账号允许重新加入队列（取代旧记录），等待中/进行中的算重复
  const known = new Map();
  for (const x of q.items) known.set(String(x.email || '').toLowerCase(), x);
  let added = 0, dup = 0, replaced = 0;
  for (const it of parsed.items) {
    const key = it.email.toLowerCase();
    const prev = known.get(key);
    if (prev && !['consumed', 'failed', 'expired', 'returned'].includes(prev.status)) { dup++; continue; }
    if (prev) { q.items = q.items.filter((x) => x !== prev); replaced++; }
    q.items.push({
      id: QUEUE_ID(), email: it.email, password: it.password,
      secret: it.secret ? totp.normalizeSecret(it.secret) : '',
      status: 'pending', step: '', error: '', newSecret: '', addedAt: new Date().toISOString(), slot: 0,
    });
    known.set(key, q.items[q.items.length - 1]);
    added++;
  }
  persistQueue();
  pushLog('队列：新增 ' + added + ' 个账号' + (dup ? '（跳过重复 ' + dup + ' 个）' : '') + (replaced ? '（替换已结束记录 ' + replaced + ' 个）' : ''));
  json(res, 200, { ok: true, added, dup, total: q.items.length, errors: parsed.errors });
}

function startQueueWorker(item) {
  const slot = freeWorkerSlot();
  if (!slot) return false;
  const st = store.loadSettings();
  item.status = 'running'; item.step = 'login'; item.error = ''; item.newSecret = ''; item.slot = slot;
  persistQueue();

  const creds = {
    email: item.email, password: item.password, secret: item.secret || '',
    twofaSiteUrl: st.twofaSiteUrl, siteEmail: st.siteEmail, sitePassword: st.sitePassword,
  };
  const w = {
    slot, itemId: item.id, item, email: item.email, status: 'running', error: '',
    startedAt: Date.now(), updatedAt: Date.now(), creds,
    browser: null, context: null, page: null, ctl: null,
  };
  w.ctl = makeWorkerCtl(w);
  Q.workers.push(w);
  pushLog('[槽位' + slot + '] 抽取新账号开始：' + item.email + '（当前槽位 ' + Q.workers.length + '/' + queueLimit() + '）');

  (async () => {
    try {
      const r = await runPhase1(creds, w.ctl);
      w.browser = r.browser; w.context = r.context; w.page = r.page;
      w.updatedAt = Date.now(); w.status = 'ready'; w.error = '';
      w.deadline = Date.now() + keepAliveMs();
      armWorkerDeadline(w);
      item.status = 'waiting'; item.step = 'waiting'; item.newSecret = r.newSecret; item.slot = slot; item.error = '';
      item.deadline = w.deadline;
      persistQueue();
      pushLog('[槽位' + slot + '] ✅ ' + item.email + ' 已完成改 2FA；浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟，倒计时结束自动关闭');
    } catch (e) {
      if (e && e.winGuard) {
        // 不是账号的问题：Windows 失败计数偏高，Chrome 还没启动。把账号放回待执行，等计数消了自动重试。
        if (w._timer) { clearTimeout(w._timer); w._timer = null; }
        Q.workers = Q.workers.filter((x) => x !== w);
        frameCache.delete(String(slot));
        item.status = 'pending'; item.step = ''; item.error = ''; item.slot = 0; item.deadline = 0;
        persistQueue();
        pushLog('[槽位' + slot + '] ⏸ ' + item.email + ' 暂未启动：' + e.message + ' 已放回队列，约 ' +
          Math.round((e.waitMs || 600000) / 60000) + ' 分钟后自动继续。');
        pauseQueueForWindowsGuard(e.waitMs || 600000);
        return;
      }
      retainWorkerBrowser(w, e);
      w.status = 'error'; w.error = String((e && e.message) || e); w.updatedAt = Date.now();
      item.status = 'failed'; item.step = 'failed'; item.error = w.error; persistQueue();
      // 出错也保留浏览器一会儿方便手动接手，但要设倒计时：到点自动关闭并释放槽位（避免槽位被永久占住）
      w.deadline = Date.now() + keepAliveMs();
      armWorkerDeadline(w);
      pushLog('[槽位' + slot + '] ❌ ' + item.email + ' 失败：' + w.error + '（浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟供手动处理，到点自动关闭并释放槽位）');
    }
    fillQueueSlots();
    maybeFinishQueue();
  })();
  return true;
}

function fillQueueSlots() {
  const q = queueObj();
  if (!q.running) return;
  if (Date.now() < guardPauseUntil) return;
  if (!q.stopRequested) {
    const lim = queueLimit();
    let guard = 0;
    while (Q.workers.length < lim && guard++ < lim) {
      const it = q.items.find((x) => x.status === 'pending');
      if (!it) break;
      if (!startQueueWorker(it)) break;
    }
  }
  maybeFinishQueue();
}

function maybeFinishQueue() {
  const q = queueObj();
  if (!q.running) return;
  const pending = q.items.some((x) => x.status === 'pending');
  const anyRunning = Q.workers.some((w) => w.status === 'running');
  if (q.stopRequested && !anyRunning) {
    q.running = false; persistQueue();
    if (S.phase === 'queue') S.phase = 'idle';
    pushLog('队列已停止抽取新账号' + (Q.workers.length ? '；仍有 ' + Q.workers.length + ' 个槽位保留（倒计时结束自动关闭）' : ''));
    return;
  }
  if (!pending && Q.workers.length === 0) {
    q.running = false; q.stopRequested = false; persistQueue();
    if (S.phase === 'queue') S.phase = 'idle';
    pushLog('队列全部完成 ✅');
  }
}

async function handleQueueStart(req, res) {
  const q = queueObj();
  if (q.running) return json(res, 409, { error: '队列已经在执行。' });
  if (S.phase === 'phase1' || S.phase === 'codex') return json(res, 409, { error: '当前有单账号任务在进行。' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '正在导出 sub2api JSON，请稍候。' });
  const pending = q.items.filter((x) => x.status === 'pending');
  if (!pending.length) return json(res, 400, { error: '队列里没有待抽取的账号（已处理过的账号不会被重复抽取）。' });

  const st = store.loadSettings();
  const needSite = pending.filter((x) => !x.secret);
  if (needSite.length && !st.twofaSiteUrl) {
    return json(res, 400, { error: '有 ' + needSite.length + ' 个账号没填 2FA 密钥，且没有配置「2FA 网站」。请在「2FA 网站（长期保留）」里填地址。' });
  }

  await cleanupBrowser(); // 关闭单账号流程遗留的浏览器（不动队列槽位；额度仍在仓库里）
  S.phase = 'queue'; S.error = ''; S.codexAccount = ''; S.codexCallback = ''; S.startedAt = Date.now();
  for (const k of STEP_NAMES) S.steps[k] = 'pending';
  q.running = true; q.stopRequested = false; persistQueue();
  pushLog('队列开始执行：最多同时 ' + queueLimit() + ' 个槽位（设置里可改），待抽取 ' + pending.length + ' 个账号；每个账号改完 2FA 后浏览器保留 ' + store.loadSettings().keepAliveMinutes + ' 分钟倒计时，到点自动关闭并补位。');
  fillQueueSlots();
  json(res, 200, { ok: true, maxWorkers: queueLimit() });
}

async function handleQueueStop(req, res) {
  const q = queueObj();
  if (q.running) {
    q.stopRequested = true; persistQueue();
    pushLog('已请求停止队列：不再抽取新账号；已开始的会继续到“待回传/失败”。');
    maybeFinishQueue();
  }
  json(res, 200, { ok: true });
}

async function handleQueueClear(req, res) {
  const q = queueObj();
  if (q.running) return json(res, 409, { error: '队列正在执行，请先停止。' });
  if (Q.workers.length) return json(res, 409, { error: '还有活跃的浏览器槽位（' + Q.workers.length + ' 个），请先等回传消耗或点「取消并关闭浏览器」。' });
  const mode = String((await readBody(req)).mode || 'all');
  if (mode === 'done') q.items = q.items.filter((x) => !['consumed', 'failed', 'expired', 'returned'].includes(x.status));
  else q.items = [];
  persistQueue();
  json(res, 200, { ok: true, total: q.items.length });
}

async function handleQueueRemove(req, res) {
  const b = await readBody(req);
  const q = queueObj();
  const id = String(b.id || '');
  if (Q.workers.some((w) => w.itemId === id)) return json(res, 409, { error: '该账号正在浏览器槽位中，不能移除。' });
  const before = q.items.length;
  q.items = q.items.filter((x) => x.id !== id);
  persistQueue();
  json(res, 200, { ok: q.items.length !== before });
}

// ---------------- 账号仓库 ----------------

function vaultSnapshot() {
  return {
    accounts: store.list().map((a) => ({
      email: a.email, password: a.password || '', secret: a.secret || '',
      otpauth: a.otpauth || '', createdAt: a.createdAt || '', updatedAt: a.updatedAt || '',
      twofaChangedAt: a.twofaChangedAt || '', quotaUsedAt: a.quotaUsedAt || '',
      planType: a.planType || '', planExpiresAt: a.planExpiresAt || '', planUpdatedAt: a.planUpdatedAt || '',
      phoneVerifiedAt: a.phoneVerifiedAt || '',
      exportedAt: (store.exportInfo(a.email) || {}).exportedAt || '',
      exportedMode: (store.exportInfo(a.email) || {}).mode || '',
    })),
  };
}

/** 只把账号行存进仓库（不执行任何浏览器操作）。 */
async function handleVaultAdd(req, res) {
  const b = await readBody(req);
  const text = String(b.text || '');
  const parsed = parseAccountLines(text);
  if (!parsed.items.length) return json(res, 400, { error: '没有可解析的账号行（邮箱----密码----2FA密钥）' });
  let added = 0;
  for (const it of parsed.items) {
    try { store.addOrUpdate({ email: it.email, password: it.password, secret: totp.normalizeSecret(it.secret) }); added++; } catch {}
  }
  json(res, 200, { ok: true, added, errors: parsed.errors });
}

async function handleVaultDelete(req, res) {
  const b = await readBody(req);
  const email = String(b.email || '').trim();
  if (!email) return json(res, 400, { error: '缺少邮箱' });
  const ok = store.remove(email);
  json(res, 200, { ok });
}

/** 「接码链接」可以填多条：每行/空白分隔一个 URL。返回 null 表示有不合法的。 */
function parseSmsLinksInput(v) {
  const arr = Array.isArray(v) ? v : String(v || '').split(/\s+/);
  const out = [];
  for (const part of arr) {
    const t = String(part || '').trim();
    if (!t) continue;
    if (!/^https?:\/\//i.test(t)) return null;
    out.push(t);
  }
  return out;
}

/** 这次流程真的走过了手机验证（提交短信码后离开了验证码页）→ 记录 phoneVerifiedAt。 */
function markPhoneVerified(ctl, email) {
  if (!ctl || !ctl.phoneVerified) return;
  try { store.addOrUpdate({ email, phoneVerifiedAt: new Date().toISOString() }); } catch {}
}

async function handleCodex(req, res) {
  const b = await readBody(req);
  const link = String(b.link || '').trim();
  const wantEmail = String(b.email || '').trim().toLowerCase();
  const smsLinks = parseSmsLinksInput(b.smsLink);
  if (!smsLinks) return json(res, 400, { error: '接码链接应该以 https:// 开头（多个链接每行一个）。' });
  if (!link) return json(res, 400, { error: '请粘贴 Codex 登录链接。' });
  if (!/^https?:\/\//i.test(link)) return json(res, 400, { error: 'Codex 登录链接应该以 https:// 开头。' });
  if (S.codexBusy) return json(res, 409, { error: '正在处理上一个 Codex 链接，请稍候。' });

  // 选择账号：不再有「回传额度」门槛。优先：指定账号 → 单账号 ready → 等待回传的槽位 → 仓库里任意有密钥的账号
  let target = null;
  if (wantEmail) {
    const rec = store.find(wantEmail);
    if (!rec) return json(res, 409, { error: '账号仓库里没有 ' + wantEmail });
    target = { email: rec.email, record: rec };
  }
  if (!target && S.phase === 'ready' && S.creds) {
    const rec = store.find(S.creds.email);
    if (rec) target = { email: rec.email, record: rec };
  }
  if (!target) {
    const w = Q.workers.find((x) => x.status === 'ready' && x.page);
    if (w) { const rec = store.find(w.email); if (rec) target = { email: rec.email, record: rec }; }
  }
  if (!target) {
    const rec = store.list().find((a) => a.secret && a.password);
    if (rec) target = { email: rec.email, record: rec };
  }
  if (!target || !target.record.secret) return json(res, 409, { error: '没有可用于回传的账号（仓库里需要有密码和 2FA 密钥的账号）。' });

  const worker = workerByEmail(target.email);
  const useWorker = !!(worker && (worker.status === 'ready' || worker.status === 'exporting') && worker.page);
  const useSinglePage = !useWorker && !!(S.phase === 'ready' && S.page && S.creds &&
    String(S.creds.email).toLowerCase() === String(target.email).toLowerCase());
  const q = queueObj();

  S.codexBusy = true;
  if (S.phase !== 'queue') S.phase = 'codex';
  S.steps.codex = 'active';
  S.codexAccount = target.email;
  pushLog('收到 Codex 登录链接，用账号 ' + target.email + '（' +
    (useWorker ? '槽位' + worker.slot + ' 已登录的浏览器' : (useSinglePage ? '当前已登录的浏览器' : '新建无痕浏览器登录')) + '）…');

  (async () => {
    try {
      let cb;
      if (useWorker) {
        worker.status = 'codex'; worker.updatedAt = Date.now();
        if (worker.item) { worker.item.status = 'codex'; worker.item.step = 'codex'; persistQueue(); }
        const creds = { email: target.record.email, password: target.record.password, secret: target.record.secret, newSecret: target.record.secret, smsLinks };
        cb = await runCodexLink(worker.page, link, creds, worker.ctl);
      } else if (useSinglePage) {
        cb = await runCodexLink(S.page, link, Object.assign({}, S.creds, { smsLinks }), S.ctl);
      } else {
        const creds = { email: target.record.email, password: target.record.password, secret: target.record.secret, newSecret: target.record.secret, smsLinks };
        await cleanupBrowser();
        S.ctl = makeCtl();
        const r = await runCodexStandalone(link, creds, S.ctl);
        cb = r.callback;
        S.browser = r.browser; S.page = r.page;
      }
      S.codexCallback = cb;
      S.steps.codex = 'done';
      markPhoneVerified(useWorker ? worker.ctl : S.ctl, target.email);
      pushLog('已拿到 Codex 回调链接 ✅（' + target.email + '）');
      const qit = q.items.find((x) => String(x.email).toLowerCase() === String(target.email).toLowerCase());
      if (qit) { qit.status = 'returned'; qit.step = 'returned'; qit.error = ''; persistQueue(); }
      S.error = '';
      if (useWorker) {
        pushLog('槽位' + worker.slot + ' 回传完成 → 自动关闭该槽位浏览器并抽取下一个新账号补位。');
        await closeQueueWorker(worker);
        if (q.running) { S.phase = 'queue'; fillQueueSlots(); } else { S.phase = 'idle'; maybeFinishQueue(); }
      } else if (useSinglePage) {
        pushLog('回传完成，自动关闭浏览器。');
        await cleanupBrowser();
        clearSingleDeadline();
        S.phase = 'done';
      } else {
        pushLog('回传完成。');
        await cleanupBrowser();
        if (q.running) { S.phase = 'queue'; fillQueueSlots(); } else S.phase = 'done';
      }
    } catch (e) {
      if (useWorker) {
        retainWorkerBrowser(worker, e);
        worker.status = 'ready'; worker.error = e.message || String(e); worker.updatedAt = Date.now();
        if (worker.item) { worker.item.status = 'waiting'; worker.item.step = 'waiting'; worker.item.error = worker.error; }
        persistQueue();
        pushLog('槽位' + worker.slot + ' 的浏览器保持打开（可放大手动操作）；该账号仍为待回传。');
        if (S.phase !== 'queue') S.phase = 'error';
      } else {
        retainBrowser(e);
        if (S.phase !== 'queue') S.phase = 'error';
      }
      S.steps.codex = 'failed';
      S.error = e.message;
      pushLog('Codex 链接处理失败：' + e.message);
      if (browserIsOpen()) pushLog('浏览器保持打开（停在出错页面）—— 可手动查看/完成授权；确认结束后点「取消并关闭浏览器」。');
    } finally {
      S.codexBusy = false;
      maybeFinishQueue();
    }
  })();

  json(res, 200, { ok: true, account: target.email, slot: useWorker ? worker.slot : 0 });
}

async function handleDebug(req, res) {
  const pg = activePage();
  if (!pg) return json(res, 200, { ok: false, error: 'no page' });
  try {
    const info = await pg.evaluate(() => ({
      url: location.href,
      title: document.title,
      text: (document.body ? document.body.innerText : '').slice(0, 1500),
      inputs: [...document.querySelectorAll('input')].map((x) => ({ type: x.type, name: x.name, id: x.id, visible: !!x.offsetParent })),
      buttons: [...document.querySelectorAll('button, a[role="button"], a')].slice(0, 40).map((x) => (x.innerText || '').trim().slice(0, 40)).filter(Boolean),
      cookie: !!document.querySelector('#cookie-consent'),
    }));
    await pg.screenshot({ path: path.join(__dirname, 'data', 'debug.png') });
    json(res, 200, { ok: true, ...info, shot: 'data/debug.png' });
  } catch (e) {
    json(res, 200, { ok: false, error: e.message });
  }
}

// ---------------- 导出 sub2api 导入 JSON（批量并发池） ----------------

const SUB2_EVENT = { lines: [], subs: new Set() };
function sub2Event(msg, kind) {
  const line = { t: new Date().toISOString(), msg: String(msg), kind: kind || 'log' };
  SUB2_EVENT.lines.push(line);
  if (SUB2_EVENT.lines.length > 400) SUB2_EVENT.lines.splice(0, SUB2_EVENT.lines.length - 400);
  pushLog('[导出sub2api] ' + line.msg);
  for (const fn of SUB2_EVENT.subs) { try { fn(line); } catch {} }
}
function sub2OutDir() {
  const dir = path.join(store.DATA_DIR, 'exports');
  try { fs.mkdirSync(dir, { recursive: true }); } catch {}
  return dir;
}
function listSub2Exports() {
  try {
    const dir = sub2OutDir();
    return fs.readdirSync(dir).filter((f) => /^sub2api.*\.json$/i.test(f)).map((f) => {
      const full = path.join(dir, f);
      const st = fs.statSync(full);
      let accounts = 0, emails = [], mode = '';
      try {
        const j = JSON.parse(fs.readFileSync(full, 'utf8'));
        accounts = (j.accounts || []).length;
        emails = (j.accounts || []).map((x) => (x.credentials && x.credentials.email) || x.name || '').filter(Boolean);
        mode = j.accounts && j.accounts[0] && j.accounts[0].credentials && j.accounts[0].credentials.refresh_token ? 'oauth' : (j.accounts && j.accounts[0] && j.accounts[0].credentials && j.accounts[0].credentials.expires_at ? 'session' : '');
      } catch {}
      return { name: f, size: st.size, mtime: st.mtime.toISOString(), accounts, emails, mode };
    }).sort((a, b) => b.mtime.localeCompare(a.mtime));
  } catch { return []; }
}

// 导出任务状态（内存）
const EXPORT = {
  running: false, mode: 'oauth', total: 0, done: 0, succeeded: 0, failed: 0,
  startedAt: 0, finishedAt: 0, file: '', files: [], results: [], errors: [], active: 0,
  cancel: false,
};
function exportSnapshot() {
  return {
    running: !!EXPORT.running, mode: EXPORT.mode, total: EXPORT.total, done: EXPORT.done,
    succeeded: EXPORT.succeeded, failed: EXPORT.failed, startedAt: EXPORT.startedAt, finishedAt: EXPORT.finishedAt,
    file: EXPORT.file, files: EXPORT.files || [], active: EXPORT.active,
    results: EXPORT.results.slice(-200), errors: EXPORT.errors.slice(-80),
  };
}
function sub2Snapshot() {
  return { busy: !!S.sub2ExportBusy, lines: SUB2_EVENT.lines.slice(-300), files: listSub2Exports(), export: exportSnapshot() };
}

/** 日志订阅（长轮询） */
async function handleSub2Events(req, res, u) {
  const since = Number(u.query.since || 0);
  const waited = await new Promise((resolve) => {
    if (SUB2_EVENT.lines.length > since) return resolve(true);
    let done = false;
    const fn = () => { if (!done) { done = true; SUB2_EVENT.subs.delete(fn); resolve(true); } };
    SUB2_EVENT.subs.add(fn);
    setTimeout(() => { if (!done) { done = true; SUB2_EVENT.subs.delete(fn); resolve(false); } }, 15000);
  });
  json(res, 200, { waited, total: SUB2_EVENT.lines.length, lines: SUB2_EVENT.lines.slice(since), state: sub2Snapshot() });
}

async function handleSub2Status(req, res) { json(res, 200, sub2Snapshot()); }

async function handleSub2ClearFile(req, res, u) {
  const name = path.basename(String(u.query.file || ''));
  if (!/^sub2api.*\.json$/i.test(name)) return json(res, 400, { error: '文件名不合法' });
  const full = path.join(sub2OutDir(), name);
  try { if (fs.existsSync(full)) fs.unlinkSync(full); return json(res, 200, { ok: true }); }
  catch (e) { return json(res, 500, { error: String(e && e.message || e) }); }
}

/** 读取已生成的导出文件（给前端下载） */
async function handleSub2Download(req, res, u) {
  const name = path.basename(String(u.query.file || ''));
  if (!/^sub2api.*\.json$/i.test(name)) return json(res, 400, { error: '文件名不合法' });
  const full = path.join(sub2OutDir(), name);
  if (!fs.existsSync(full)) return json(res, 404, { error: '文件不存在' });
  const body = fs.readFileSync(full);
  res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': body.length, 'Cache-Control': 'no-store' });
  res.end(body);
}

/** 把多个账号打包成一个 sub2api 导入文件（也可一个账号单独成文件） */
function writeExportFile(accountsOut, mode, singleEmail) {
  const doc = sub2apiConv.buildSub2apiDocument(accountsOut);
  const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
  let name;
  if (singleEmail) {
    const slug = String(singleEmail).replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 48);
    name = 'sub2api-' + (mode === 'oauth' ? 'oauth-' : 'session-') + slug + '-' + stamp + '.json';
  } else {
    name = 'sub2api-import-' + (mode === 'oauth' ? 'oauth-' : 'session-') + stamp + '-' + accountsOut.length + 'acc.json';
  }
  const full = path.join(sub2OutDir(), name);
  fs.writeFileSync(full, JSON.stringify(doc, null, 2), 'utf8');
  return name;
}

/**
 * 导出 sub2api 导入 JSON（异步批量池）。
 * 输入：{ emails: [...], mode: 'oauth' | 'session' }
 *  - oauth  ：Codex OAuth 授权拿 access_token + refresh_token（sub2api 可自动续期保活）
 *  - session：ChatGPT Web session 的 accessToken（无 refresh_token）
 * 若该账号此刻正好在「待回传」的槽位（浏览器已登录），直接复用那个页面走授权，导出后关闭该槽位。
 */
async function handleSub2Export(req, res) {
  const b = await readBody(req);
  const emails = (Array.isArray(b.emails) ? b.emails : String(b.emails || '').split(/[\s,;]+/)).map((x) => String(x || '').trim()).filter(Boolean);
  if (!emails.length) return json(res, 400, { error: '请选择要导出的账号' });
  if (S.sub2ExportBusy) return json(res, 409, { error: '上一次导出还没结束，请稍候。' });
  if (S.phase === 'phase1' || S.phase === 'codex' || queueRunning()) return json(res, 409, { error: '有任务在运行，请等它结束再导出。' });

  const mode = String(b.mode || 'oauth') === 'session' ? 'session' : 'oauth';
  const split = String(b.split || 'one') === 'split';
  const smsLinks = parseSmsLinksInput(b.smsLink);
  if (!smsLinks) return json(res, 400, { error: '接码链接应该以 https:// 开头（多个链接每行一个）。' });
  S.sub2ExportBusy = true;
  SUB2_EVENT.lines = [];
  EXPORT.running = true; EXPORT.mode = mode; EXPORT.total = emails.length; EXPORT.done = 0; EXPORT.succeeded = 0;
  EXPORT.failed = 0; EXPORT.startedAt = Date.now(); EXPORT.finishedAt = 0; EXPORT.file = ''; EXPORT.files = []; EXPORT.results = []; EXPORT.errors = []; EXPORT.active = 0;
  EXPORT.cancel = false;
  sub2Event('开始导出：' + emails.length + ' 个账号；方式=' + (mode === 'oauth' ? 'Codex OAuth（带 refresh_token，可保活）' : 'Web session（无 refresh_token）') + '；并发上限 ' + exportLimit() + '；文件=' + (split ? '每账号单独一个' : '合并为一个'));
  runExportPool(emails, mode, split, smsLinks).catch((e) => { sub2Event('导出任务异常：' + (e && e.message || e)); EXPORT.running = false; S.sub2ExportBusy = false; });
  json(res, 200, { ok: true, started: true, total: emails.length, limit: exportLimit(), mode, split });
}

/** 独立「手机验证」：不贴 Codex 登录链接，自己走一遍 OAuth 授权触发 add-phone，接码通过就结束。 */
async function handlePhoneVerify(req, res) {
  const b = await readBody(req);
  const email = String(b.email || '').trim();
  if (!email) return json(res, 400, { error: '请先选择要验证的账号。' });
  const rec = store.find(email);
  if (!rec) return json(res, 409, { error: '账号仓库里没有 ' + email });
  if (!rec.password || !rec.secret) return json(res, 409, { error: '这个账号没有密码或 2FA 密钥，没法登录。' });
  const smsLinks = parseSmsLinksInput(b.smsLink);
  if (!smsLinks) return json(res, 400, { error: '接码链接应该以 https:// 开头（多个链接每行一个）。' });
  if (S.phoneBusy) return json(res, 409, { error: '正在做手机验证，请稍候。' });
  if (S.phase === 'phase1' || S.phase === 'codex' || queueRunning() || S.sub2ExportBusy || S.codexBusy) {
    return json(res, 409, { error: '有任务在运行，请等它结束再做手机验证。' });
  }

  S.phoneBusy = true; S.phoneEmail = rec.email; S.phoneError = ''; S.phoneDoneAt = 0;
  pushLog('开始手机验证：' + rec.email + (smsLinks.length ? '（已填 ' + smsLinks.length + ' 条接码链接）' : '（没填接码链接，遇到手机验证会报错）') + '…');
  (async () => {
    const ctl = {
      attempts: new Map(),
      codeProvider: { getCode: async () => await totp.freshCode(rec.secret) },
      log: (m) => pushLog('[手机验证] ' + m),
      step: () => {},
    };
    try {
      await captureCodexOAuth({ email: rec.email, password: rec.password, secret: rec.secret, smsLinks }, ctl, oauthLib);
      markPhoneVerified(ctl, rec.email);
      S.phoneDoneAt = Date.now();
      pushLog('✅ 手机验证完成：' + rec.email);
    } catch (e) {
      S.phoneError = String((e && e.message) || e).slice(0, 300);
      pushLog('[手机验证] ❌ ' + rec.email + '：' + S.phoneError.split('\n')[0]);
    } finally {
      S.phoneBusy = false;
    }
  })();
  json(res, 200, { ok: true, email: rec.email });
}

async function runExportPool(emails, mode, split, smsLinks) {
  const smsPool = { links: smsLinks || [], next: 0 };
  const limit = exportLimit();
  const nowSec = () => Math.floor(Date.now() / 1000);
  const queue = emails.slice();
  const accountsOut = [];
  const failedEmails = [];
  const successes = [];
  let running = 0;
  await new Promise((resolve) => {
    let finished = false;
    const maybeDone = () => {
      if (finished) return;
      if (running === 0 && (queue.length === 0 || EXPORT.cancel)) { finished = true; resolve(); }
    };
    const next = () => {
      if (finished) return;
      while (running < limit && queue.length && !EXPORT.cancel) {
        const email = queue.shift();
        running++; EXPORT.active = running;
        work(email).catch((e) => { try { recordFail(email, String(e && e.message || e)); } catch {} }).finally(() => { running--; EXPORT.active = running; next(); maybeDone(); });
      }
      maybeDone();
    };
    const recordFail = (email, msg) => {
      EXPORT.done++; EXPORT.failed++; failedEmails.push(email);
      EXPORT.results.push({ email, ok: false, error: String(msg).slice(0, 400) });
      sub2Event('✗ ' + email + '：' + String(msg).split('\n')[0].slice(0, 200));
    };
    const work = async (email) => {
      const rec = store.find(email);
      let target = email;
      if (!rec) {
        const hit = store.list().find((a) => String(a.email).toLowerCase() === email.toLowerCase());
        if (!hit) return recordFail(email, '账号仓库里没有这个账号（先保存账号）');
        target = hit.email;
      }
      const account = store.find(target);
      if (!account.password || !account.secret) return recordFail(target, '缺少密码或 2FA 密钥，无法登录');
      // 复用一个已登录的「待回传」槽位页面（最快，也省一次登录）
      const w = mode === 'oauth' ? workerByEmail(target) : null;
      if (w && w.status === 'ready' && w.page) {
        try {
          sub2Event('▶ ' + target + '：复用槽位' + w.slot + ' 已登录的浏览器做 Codex OAuth 授权…');
          w.status = 'exporting'; w.updatedAt = Date.now();
          const tk = (await runCodexOAuthOnPage(w.page, w.ctl, oauthLib, { email: target, smsLinks, smsPool })).tokens || {};
          const acc = sub2apiConv.buildSub2apiAccountFromOAuth(tk, { name: target, email: target });
          accountsOut.push(acc);
          const planInfo = sub2apiConv.planInfoFromTokens(tk);
          try { store.addOrUpdate({ email: target, password: account.password, planType: planInfo.planType, planExpiresAt: planInfo.planExpiresAt }); } catch {}
          const exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
          EXPORT.done++; EXPORT.succeeded++;
          EXPORT.results.push({ email: target, ok: true, mode: 'oauth', plan: (acc.credentials || {}).plan_type || '', expiresAt: exp ? new Date(exp * 1000).toISOString() : '', hasRefresh: !!acc.credentials.refresh_token, reusedSlot: w.slot });
          store.markExported(target, { mode: 'oauth' });
          markPhoneVerified(w.ctl, target);
          successes.push({ email: target, account: acc });
          sub2Event('✓ ' + target + '：OAuth 账号已生成（复用了槽位' + w.slot + '）');
          if (w.item) { w.item.status = 'consumed'; w.item.step = 'consumed'; w.item.error = ''; persistQueue(); }
          await closeQueueWorker(w);
          fillQueueSlots(); maybeFinishQueue();
          return;
        } catch (e) {
          // 复用失败则退回独立登录
          sub2Event('   复用槽位失败（' + String(e.message || e).split('\n')[0].slice(0, 120) + '），改为独立登录导出…');
          try { w.status = 'ready'; w.updatedAt = Date.now(); } catch {}
        }
      }
      let lastErr = '';
      for (let attempt = 1; attempt <= 2; attempt++) {
        const ctl = { attempts: new Map(), codeProvider: { getCode: async () => await totp.freshCode(account.secret) }, log: (m) => sub2Event('   ' + m), step: () => {} };
        try {
          let acc, planInfo, exp = 0;
          if (mode === 'oauth') {
            sub2Event('▶ ' + target + '：Codex OAuth 授权（第 ' + attempt + ' 次）…');
            const r = await captureCodexOAuth({ email: target, password: account.password, secret: account.secret, smsLinks, smsPool }, ctl, oauthLib);
            const tk = r.tokens || {};
            acc = sub2apiConv.buildSub2apiAccountFromOAuth(tk, { name: target, email: target });
            planInfo = sub2apiConv.planInfoFromTokens(tk);
            exp = Number((sub2apiConv.decodeJwtPayload(tk.access_token) || {}).exp || 0);
          } else {
            sub2Event('▶ ' + target + '：登录并读取 Web session（第 ' + attempt + ' 次）…');
            const r = await captureWebSession({ email: target, password: account.password, secret: account.secret }, ctl);
            const sess = r.session || {};
            acc = sub2apiConv.buildSub2apiAccount(sess, { name: target });
            planInfo = sub2apiConv.planInfoFromSession(sess);
            exp = Number((sub2apiConv.decodeJwtPayload(sess.accessToken) || {}).exp || 0);
            if (!exp || exp <= nowSec()) throw new Error('拿到的 accessToken 已过期或没有 exp');
          }
          accountsOut.push(acc);
          markPhoneVerified(ctl, target);
          try { store.addOrUpdate({ email: target, password: account.password, planType: planInfo.planType, planExpiresAt: planInfo.planExpiresAt }); } catch {}
          EXPORT.done++; EXPORT.succeeded++;
          EXPORT.results.push({ email: target, ok: true, mode, plan: (acc.credentials || {}).plan_type || '', expiresAt: exp ? new Date(exp * 1000).toISOString() : '', hasRefresh: !!acc.credentials.refresh_token });
          store.markExported(target, { mode });
          successes.push({ email: target, account: acc });
          sub2Event('✓ ' + target + '：账号已生成（计划 ' + (acc.credentials || {}).plan_type + '，refresh_token=' + (acc.credentials.refresh_token ? '有' : '无') + '）');
          lastErr = '';
          break;
        } catch (e) {
          lastErr = String(e && e.message || e);
          sub2Event('   第 ' + attempt + ' 次失败：' + lastErr.split('\n')[0].slice(0, 200));
          await sleep(800);
        }
      }
      if (lastErr) return recordFail(target, lastErr);
      sub2Event('进度：' + EXPORT.done + ' / ' + EXPORT.total + '（成功 ' + EXPORT.succeeded + '，失败 ' + EXPORT.failed + '）');
    };
    next();
  });

  let fileName = '';
  if (accountsOut.length) {
    if (split) {
      // 每个账号单独一个 JSON 文件
      const files = [];
      const used = new Set();
      for (const s of successes) {
        let name = writeExportFile([s.account], mode, s.email);
        let n = 1;
        while (used.has(name)) { n++; name = name.replace(/(\.json)$/, '-' + n + '$1'); }
        used.add(name); files.push(name);
      }
      EXPORT.files = files;
      fileName = files[0] || '';
      EXPORT.file = fileName;
      sub2Event('已生成 ' + files.length + ' 个文件（每个账号单独一个）：' + files.join(', '));
    } else {
      const single = emails.length === 1 ? accountsOut[0].credentials.email || emails[0] : '';
      fileName = writeExportFile(accountsOut, mode, single);
      EXPORT.files = [fileName];
      EXPORT.file = fileName;
      sub2Event('已生成文件：' + fileName + '（' + accountsOut.length + ' 个账号）');
    }
  } else {
    sub2Event('没有成功生成任何账号');
  }
  EXPORT.running = false; EXPORT.finishedAt = Date.now(); EXPORT.active = 0;
  S.sub2ExportBusy = false;
  sub2Event('导出结束：成功 ' + EXPORT.succeeded + '，失败 ' + EXPORT.failed);
}


// ---------------- 内嵌浏览器画面（截图 + 手动输入转发） ----------------

function activePage(slot) {
  const n = Number(slot);
  if (n > 0) {
    const w = workerBySlot(n);
    return w ? (w.page || (w.ctl && w.ctl.page) || null) : null;
  }
  if (S.page) return S.page;
  if (S.ctl && S.ctl.page) return S.ctl.page;
  const w = Q.workers.find((x) => x.page || (x.ctl && x.ctl.page));
  return w ? (w.page || (w.ctl && w.ctl.page)) : null;
}

async function captureBrowserFrame(slot) {
  const pg = activePage(slot);
  if (!pg) return null;
  const key = Number(slot) > 0 ? 'slot:' + Number(slot) : 'main';
  const ent = frameCache.get(key) || {};
  if (ent.buf && Date.now() - (ent.at || 0) < 450) return ent.buf;
  if (ent.promise) return await ent.promise;
  const promise = (async () => {
    try {
      const buf = await pg.screenshot({ type: 'jpeg', quality: 72, timeout: 8000 });
      frameCache.set(key, { buf, at: Date.now(), promise: null });
      return buf;
    } catch {
      return ent.buf || null;
    }
  })();
  frameCache.set(key, { buf: ent.buf || null, at: ent.at || 0, promise });
  try {
    return await promise;
  } finally {
    const cur = frameCache.get(key);
    if (cur && cur.promise === promise) cur.promise = null;
  }
}

async function handleBrowserFrame(req, res, u) {
  const buf = await captureBrowserFrame(u && u.query ? u.query.slot : '');
  if (!buf) { res.writeHead(204); res.end(); return; }
  res.writeHead(200, {
    'Content-Type': 'image/jpeg',
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
  });
  res.end(buf);
}

async function handleBrowserInput(req, res, kind) {
  const b = await readBody(req);
  const pg = activePage(b.slot);
  if (!pg) return json(res, 409, { error: '当前没有打开着的浏览器页面' });
  try {
    if (kind === 'click') {
      const x = Number(b.x), y = Number(b.y);
      if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0) return json(res, 400, { error: '点击坐标无效' });
      const clickCount = b.clickCount === 2 ? 2 : 1;
      await pg.mouse.click(x, y, { clickCount });
      return json(res, 200, { ok: true });
    }
    if (kind === 'wheel') {
      const x = Number(b.x), y = Number(b.y), deltaY = Number(b.deltaY);
      if (Number.isFinite(x) && Number.isFinite(y)) await pg.mouse.move(x, y);
      if (Number.isFinite(deltaY) && deltaY !== 0) await pg.mouse.wheel(0, deltaY);
      return json(res, 200, { ok: true });
    }
    if (kind === 'type') {
      const text = String(b.text || '');
      if (!text) return json(res, 400, { error: '没有要输入的文字' });
      await pg.keyboard.insertText(text);
      return json(res, 200, { ok: true });
    }
    if (kind === 'key') {
      const key = String(b.key || '');
      if (!key) return json(res, 400, { error: '缺少按键名' });
      await pg.keyboard.press(key);
      return json(res, 200, { ok: true });
    }
    return json(res, 400, { error: '未知操作' });
  } catch (e) {
    return json(res, 500, { error: String(e && e.message || e) });
  }
}

async function handleCancel(req, res) {
  const q = queueObj();
  const wasExporting = !!S.sub2ExportBusy;
  if (wasExporting) EXPORT.cancel = true;
  if (q.running) { q.stopRequested = true; q.running = false; persistQueue(); }
  for (const w of [...Q.workers]) {
    const it = w.item;
    if (it) {
      if (it.status === 'running') { it.status = 'pending'; it.step = ''; it.error = ''; }
      else if (it.status === 'waiting' || it.status === 'exporting' || it.status === 'codex') { it.status = 'expired'; it.step = 'expired'; it.error = ''; }
      it.slot = 0;
      it.deadline = 0;
    }
    await closeQueueWorker(w);
  }
  persistQueue();
  S.phase = 'cancelled';
  pushLog('已取消，正在关闭浏览器。' + (wasExporting ? '正在进行的 sub2api 导出会被中断（已导出的文件保留）。' : '已改好的 2FA 不受影响，可稍后在「sub2api 导出」重新登录导出。'));
  await cleanupBrowser();
  json(res, 200, { ok: true });
}

/** 内嵌浏览器工具栏：后退 / 前进 / 刷新（相当于正常浏览器窗口上的按钮）。 */
async function handleBrowserNav(req, res) {
  const b = await readBody(req);
  const pg = activePage(b.slot);
  if (!pg) return json(res, 409, { error: '当前没有打开着的浏览器页面' });
  const action = String(b.action || '');
  try {
    if (action === 'back') await pg.goBack({ waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
    else if (action === 'forward') await pg.goForward({ waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
    else if (action === 'reload') await pg.reload({ waitUntil: 'domcontentloaded', timeout: 20000 }).catch(() => {});
    else return json(res, 400, { error: '未知操作：' + action });
    return json(res, 200, { ok: true, url: (() => { try { return pg.url(); } catch { return ''; } })() });
  } catch (e) {
    return json(res, 500, { error: String(e && e.message || e) });
  }
}

async function handleReset(req, res) {
  if (queueRunning()) return json(res, 409, { error: '队列还在跑，请先点「停止队列」。' });
  await resetAll();
  json(res, 200, { ok: true });
}

const server = http.createServer(async (req, res) => {
  const u = url.parse(req.url, true);
  try {
    if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) return serveStatic(res, 'index.html');
    if (req.method === 'GET' && u.pathname.startsWith('/public/')) return serveStatic(res, u.pathname.slice('/public/'.length));
    if (req.method === 'GET' && u.pathname === '/api/state') return json(res, 200, snapshot());
    if (req.method === 'GET' && u.pathname === '/api/debug') return await handleDebug(req, res);
    if (req.method === 'GET' && u.pathname === '/api/browser/frame') return await handleBrowserFrame(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/browser/click') return await handleBrowserInput(req, res, 'click');
    if (req.method === 'POST' && u.pathname === '/api/browser/wheel') return await handleBrowserInput(req, res, 'wheel');
    if (req.method === 'POST' && u.pathname === '/api/browser/type') return await handleBrowserInput(req, res, 'type');
    if (req.method === 'POST' && u.pathname === '/api/browser/key') return await handleBrowserInput(req, res, 'key');
    if (req.method === 'POST' && u.pathname === '/api/browser/nav') return await handleBrowserNav(req, res);
    if (req.method === 'POST' && u.pathname === '/api/start') return await handleStart(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/add') return await handleQueueAdd(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/start') return await handleQueueStart(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/stop') return await handleQueueStop(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/clear') return await handleQueueClear(req, res);
    if (req.method === 'POST' && u.pathname === '/api/queue/remove') return await handleQueueRemove(req, res);
    if (req.method === 'POST' && u.pathname === '/api/codex') return await handleCodex(req, res);
    if (req.method === 'POST' && u.pathname === '/api/cancel') return await handleCancel(req, res);
    if (req.method === 'POST' && u.pathname === '/api/reset') return await handleReset(req, res);
    if (req.method === 'GET' && u.pathname === '/api/vault') return json(res, 200, vaultSnapshot());
    if (req.method === 'POST' && u.pathname === '/api/vault/add') return await handleVaultAdd(req, res);
    if (req.method === 'POST' && u.pathname === '/api/vault/delete') return await handleVaultDelete(req, res);
    if (req.method === 'POST' && u.pathname === '/api/sub2api/export') return await handleSub2Export(req, res);
    if (req.method === 'GET' && u.pathname === '/api/sub2api/status') return await handleSub2Status(req, res);
    if (req.method === 'GET' && u.pathname === '/api/sub2api/events') return await handleSub2Events(req, res, u);
    if (req.method === 'GET' && u.pathname === '/api/sub2api/download') return await handleSub2Download(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/sub2api/clear') return await handleSub2ClearFile(req, res, u);
    if (req.method === 'POST' && u.pathname === '/api/phone/verify') return await handlePhoneVerify(req, res);
    if (req.method === 'GET' && u.pathname === '/api/settings') return json(res, 200, settingsSnapshot());
    if (req.method === 'POST' && u.pathname === '/api/settings') return await handleSettingsSave(req, res);
    if (req.method === 'GET' && u.pathname === '/api/preview-totp') {
      try { return json(res, 200, { code: totp.generate(totp.normalizeSecret(String(u.query.secret || ''))), remaining: totp.remaining() }); }
      catch (e) { return json(res, 400, { error: e.message }); }
    }
    res.writeHead(404); res.end('not found');
  } catch (e) {
    console.error(e);
    try { json(res, 500, { error: e.message }); } catch {}
  }
});

server.listen(PORT, HOST, () => {
  const address = `http://${HOST}:${PORT}`;
  console.log(`ChatGPT 2FA 工具已启动： ${address}`);
  // 常驻守护：自动化 Chrome 窗口一出现就立刻藏掉（不进任务栏 / Alt-Tab）
  try {
    const b = require('./lib/browser');
    if (b && typeof b.startChromeWindowWatcher === 'function') b.startChromeWindowWatcher();
  } catch (e) { console.log('[warn] Chrome 窗口隐藏守护启动失败：' + (e && e.message)); }
  if (process.env.NOAUTO !== '1' && process.platform === 'win32') {
    try {
      require('child_process').spawn('cmd', ['/c', 'start', '', address], { detached: true, stdio: 'ignore' }).unref();
    } catch {}
  }
});
