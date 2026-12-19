'use strict';

/**
 * 本地账号仓库（data/accounts.json）
 * 存：邮箱、密码、当前 TOTP 密钥（Base32）、otpauth 链接、时间。
 * 只在 127.0.0.1 的本地界面里显示，不联网上传。
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const FILE = path.join(DATA_DIR, 'accounts.json');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');
const QUEUE_FILE = path.join(DATA_DIR, 'queue.json');
const PENDING_FILE = path.join(DATA_DIR, 'pending-enroll.json');

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function load() {
  try {
    if (!fs.existsSync(FILE)) return { version: 2, accounts: [] };
    const raw = fs.readFileSync(FILE, 'utf8');
    const data = JSON.parse(raw);
    if (!data || !Array.isArray(data.accounts)) return { version: 2, accounts: [] };
    return data;
  } catch {
    return { version: 2, accounts: [] };
  }
}

function save(data) {
  ensureDir();
  fs.writeFileSync(FILE, JSON.stringify(data, null, 2), 'utf8');
}

function find(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  return data.accounts.find((a) => String(a.email || '').toLowerCase() === key) || null;
}

function list() {
  const data = load();
  return data.accounts.slice().sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
}

/**
 * 新增或更新一条。
 * password / secret 传 undefined 表示「不知道，保留原值」；传 '' 才会清空。
 */
function addOrUpdate(account) {
  const data = load();
  const key = String(account.email || '').trim().toLowerCase();
  const existing = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  const now = new Date().toISOString();
  const record = existing
    ? existing
    : { email: account.email, password: '', secret: '', otpauth: '', createdAt: now, updatedAt: now };

  record.email = account.email;
  record.updatedAt = now;
  if (account.password !== undefined) record.password = String(account.password);
  if (account.secret !== undefined) {
    record.secret = account.secret;
    record.otpauth = account.otpauth || buildOtpauth(account.email, account.secret);
  }
  // 会员信息（导出 sub2api / 登录时顺带获取；不是必填）
  if (account.planType !== undefined) record.planType = String(account.planType || '');
  if (account.planExpiresAt !== undefined) record.planExpiresAt = String(account.planExpiresAt || '');
  if (account.planType !== undefined || account.planExpiresAt !== undefined) record.planUpdatedAt = now;
  if (account.phoneVerifiedAt !== undefined) record.phoneVerifiedAt = String(account.phoneVerifiedAt || '');
  if (!record.otpauth && record.secret) record.otpauth = buildOtpauth(record.email, record.secret);

  if (!existing) data.accounts.push(record);
  save(data);

  // 再存一份好读的文本备份，方便人工查看/导入
  try {
    const safe = String(account.email).replace(/[^a-zA-Z0-9@._-]/g, '_');
    fs.writeFileSync(
      path.join(DATA_DIR, `2fa-${safe}.txt`),
      [
        'ChatGPT 账号（本机保存）',
        '邮箱: ' + record.email,
        '密码: ' + (record.password || ''),
        '2FA 密钥: ' + (record.secret || ''),
        'otpauth: ' + (record.otpauth || ''),
        '保存时间: ' + record.updatedAt,
        '',
      ].join('\n'),
      'utf8'
    );
  } catch {}

  return record;
}

function remove(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const before = data.accounts.length;
  data.accounts = data.accounts.filter((a) => String(a.email || '').toLowerCase() !== key);
  if (data.accounts.length === before) return false;
  save(data);
  try {
    const safe = String(email).replace(/[^a-zA-Z0-9@._-]/g, '_');
    const f = path.join(DATA_DIR, `2fa-${safe}.txt`);
    if (fs.existsSync(f)) fs.unlinkSync(f);
  } catch {}
  return true;
}

function buildOtpauth(email, secret) {
  return (
    'otpauth://totp/' +
    encodeURIComponent('OpenAI:' + email) +
    '?secret=' + secret +
    '&issuer=OpenAI'
  );
}

// ---------------- 回传额度 ----------------
// 一个账号完成「改 2FA + 退出所有会话」= 1 个额度；每成功回传一次 Codex 授权链接，消耗 1 个。

function markTwofaChanged(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const rec = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  if (!rec) return false;
  rec.twofaChangedAt = new Date().toISOString();
  rec.quotaUsedAt = '';
  save(data);
  return true;
}

function markQuotaUsed(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const rec = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  if (!rec) return false;
  rec.quotaUsedAt = new Date().toISOString();
  save(data);
  return true;
}

function quotaState() {
  const accounts = load().accounts;
  const pick = (a) => ({
    email: a.email, password: a.password || '', secret: a.secret || '',
    twofaChangedAt: a.twofaChangedAt || '', quotaUsedAt: a.quotaUsedAt || '',
  });
  const ready = accounts.filter((a) => a.twofaChangedAt && !a.quotaUsedAt).map(pick)
    .sort((a, b) => String(a.twofaChangedAt).localeCompare(String(b.twofaChangedAt)));
  const used = accounts.filter((a) => a.quotaUsedAt).map(pick)
    .sort((a, b) => String(b.quotaUsedAt).localeCompare(String(a.quotaUsedAt)));
  return { available: ready, used };
}

// ---------------- 长期设置（2FA 网站默认值） ----------------

function loadSettings() {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
    const j = JSON.parse(raw) || {};
    return {
      twofaSiteUrl: String(j.twofaSiteUrl || ''),
      siteEmail: String(j.siteEmail || ''),
      sitePassword: String(j.sitePassword || ''),
      queueSlots: clampInt(j.queueSlots, 5, 1, 10),
      exportSlots: clampInt(j.exportSlots, 5, 1, 10),
      keepAliveMinutes: clampInt(j.keepAliveMinutes, 30, 1, 240),
    };
  } catch {
    return { twofaSiteUrl: '', siteEmail: '', sitePassword: '', queueSlots: 5, exportSlots: 5, keepAliveMinutes: 30 };
  }
}

function clampInt(v, dflt, min, max) {
  const n = parseInt(v, 10);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, n));
}

function saveSettings(s) {
  ensureDir();
  const cur = loadSettings();
  if (s.twofaSiteUrl !== undefined) cur.twofaSiteUrl = String(s.twofaSiteUrl || '');
  if (s.siteEmail !== undefined) cur.siteEmail = String(s.siteEmail || '');
  if (s.sitePassword !== undefined) cur.sitePassword = String(s.sitePassword || '');
  if (s.queueSlots !== undefined) cur.queueSlots = clampInt(s.queueSlots, 5, 1, 10);
  if (s.exportSlots !== undefined) cur.exportSlots = clampInt(s.exportSlots, 5, 1, 10);
  if (s.keepAliveMinutes !== undefined) cur.keepAliveMinutes = clampInt(s.keepAliveMinutes, 30, 1, 240);
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(cur, null, 2), 'utf8');
  return cur;
}

// ---------------- 队列（持久化） ----------------

function loadQueue() {
  try {
    const raw = fs.readFileSync(QUEUE_FILE, 'utf8');
    const j = JSON.parse(raw);
    if (j && Array.isArray(j.items)) return j;
  } catch {}
  return { items: [] };
}

function saveQueue(q) {
  ensureDir();
  fs.writeFileSync(QUEUE_FILE, JSON.stringify(q, null, 2), 'utf8');
}

// ---------------- 导出记录（data/exports.json）：每个账号 最近一次导出文件/时间/方式 ----------------

const EXPORTS_FILE = path.join(DATA_DIR, 'exports.json');

function loadExports() {
  try {
    const j = JSON.parse(fs.readFileSync(EXPORTS_FILE, 'utf8'));
    return (j && typeof j === 'object') ? j : {};
  } catch { return {}; }
}

function markExported(email, info) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return;
  const all = loadExports();
  all[key] = Object.assign({ email, exportedAt: new Date().toISOString() }, info || {});
  try { fs.writeFileSync(EXPORTS_FILE, JSON.stringify(all, null, 2), 'utf8'); } catch {}
}

function exportInfo(email) {
  return loadExports()[String(email || '').trim().toLowerCase()] || null;
}

/**
 * 新 TOTP 已经 mfa/enroll 拿到、但还没 activate 成功时，先把密钥落盘，
 * 防止中途出错丢了新密钥。激活并写入账号仓库后调用 clearPendingEnroll 删除。
 */
function savePendingEnroll(obj) {
  ensureDir();
  fs.writeFileSync(PENDING_FILE, JSON.stringify(obj, null, 2), 'utf8');
}

function loadPendingEnroll() {
  try {
    const raw = fs.readFileSync(PENDING_FILE, 'utf8');
    return JSON.parse(raw);
  } catch { return null; }
}

function clearPendingEnroll() {
  try { if (fs.existsSync(PENDING_FILE)) fs.unlinkSync(PENDING_FILE); } catch {}
}

module.exports = { load, save, find, list, addOrUpdate, remove, buildOtpauth, DATA_DIR,
  loadSettings, saveSettings, loadQueue, saveQueue,
  savePendingEnroll, loadPendingEnroll, clearPendingEnroll,
  loadExports, markExported, exportInfo,
  markTwofaChanged, markQuotaUsed, quotaState };
