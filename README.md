# ChatGPT 2FA Session Manager

Windows 本地工具。给一个 ChatGPT 账号的邮箱、密码和当前 2FA 密钥，程序用系统 Chrome 登录，换上一个新的 TOTP 验证器，再逐个退出其他会话。新密钥留在本机账号仓库里，之后可以继续做 Codex 回传，或者导出成 sub2api 的导入文件。

[![GitHub Stars](https://img.shields.io/github/stars/tswawa/chatgpt-2fa-session-manager?style=flat&logo=github)](https://github.com/tswawa/chatgpt-2fa-session-manager/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/tswawa/chatgpt-2fa-session-manager?style=flat&logo=github)](https://github.com/tswawa/chatgpt-2fa-session-manager/forks)
[![GitHub Issues](https://img.shields.io/github/issues/tswawa/chatgpt-2fa-session-manager?style=flat&logo=github)](https://github.com/tswawa/chatgpt-2fa-session-manager/issues)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6)](#运行要求)

[功能介绍](#功能介绍) · [运行要求](#运行要求) · [安装](#安装) · [使用](#使用) · [工作原理](#工作原理) · [数据目录](#数据目录) · [文件结构](#文件结构) · [问题反馈](#问题反馈)

![单账号改 2FA](docs/screenshots/overview.png)

<sub>截图里的账号、密钥和会员信息都是占位演示数据。</sub>

## 功能介绍

### 单账号改 2FA

填好邮箱、密码、当前 2FA 密钥（Base32 或 `otpauth://` 链接），点「开始修改 2FA」。程序打开系统 Chrome 的无痕上下文，用旧 TOTP 登录，然后生成并激活一个新的 TOTP 验证器，接着退出其他会话。

走完后页面会显示新的 2FA 密钥和 otpauth 链接，同时写进 `data/accounts.json` 和 `data/2fa-<邮箱>.txt`。浏览器会保留 30 分钟（可在设置里改），这期间可以接着做回传或导出。

也可以把 `邮箱----密码----密钥` 整行粘到「快捷粘贴」里自动填表；4 个以上连字符、Tab 或 `|` 都能分隔。

### 批量队列

每行一个账号，批量添加后点「开始执行」。默认同时处理 5 个账号（槽位 1–10 可改）：

| 选项 | 说明 |
| --- | --- |
| 批量队列并发槽位 | 同时改 2FA 的账号数，默认 5 |
| 浏览器保留倒计时 | 改完 2FA 后浏览器保留多久，默认 30 分钟 |
| 停止补位 | 不再抽新号，已经开始的继续做完 |
| 取消并关闭浏览器 | 关掉当前所有槽位的浏览器 |

每个账号改完后，浏览器保留并进入「待回传」状态。倒计时内可以直接在「Codex 回传」或「sub2api 导出」里复用这个已登录的浏览器；倒计时到点或者回传/导出完成后，浏览器关闭，槽位自动抽下一个账号。

改 2FA 失败时浏览器保留、槽位继续占用，可以手动接手，也可以点「取消并关闭浏览器」。队列存在 `data/queue.json`，刷新页面还在。

![批量队列](docs/screenshots/queue.png)

### 账号仓库

仓库里是改过 2FA 的账号：邮箱、会员等级与到期时间、密码、2FA 密钥、修改记录、导出状态。支持搜索、筛选、勾选批量导出或删除。

- 密码默认遮住，点「显示」查看，30 秒后自动隐藏
- 「填入表单」把这一行填回单账号页面
- 「导出」把账号带到 sub2api 导出页
- 会员信息在每次登录后自动更新（`/backend-api/subscriptions`），不一定要做导出
- 「手机」列：这个账号的手机验证通过后显示「已接码」，并记下通过时间（`phoneVerifiedAt`）

![账号仓库](docs/screenshots/vault.png)

### Codex 回传

在「Codex 回传」选好账号，粘贴 Codex 客户端给出的登录链接，程序会打开授权页、点授权，拿到 `http://localhost:1455/auth/callback?...` 回调地址显示在页面上。把它复制回 Codex 客户端就行。

如果账号正好在「待回传」的槽位里，直接用那个已登录的浏览器，做完后关闭槽位、补下一个号。

### 自动接码（遇到手机验证时）

Codex 回传或 Codex OAuth 导出时，如果 OpenAI 要求先绑定手机号，把从接码网站买到的接码链接粘贴到「接码链接（可选）」框里（Codex 回传页和 sub2api 导出页都有）。

程序会在同一个浏览器里打开链接，读出手机号，在 add-phone 页面选好国家/地区、填入号码并提交；接着选择「短信」方式，等接码页面出现验证码后自动填回、继续授权，不用手动操作。

接码页面显示号码已失效时，程序会自动点「获取号码」换一个号（消耗页面上的换号次数）。接码链接一般有时效和次数限制，过期了就重新买一条；一个链接对应一个手机号。

「接码链接」可以一次填多条，每行一个。程序按顺序用；一条读不到号、换号次数用完或等验证码超时，会自动换下一条链接继续。批量导出多个账号时共用同一组链接。

不想走 Codex 回传时，在「账号仓库」页面最下面的「手机验证（接码）」卡片里选好账号、填上接码链接，点「开始手机验证」。程序会登录这个账号并自己发起授权流程——遇到「添加手机号」就自动接码，验证通过后流程走完即结束，不保存导出文件，也不需要 Codex 登录链接。

### sub2api 导出

勾选仓库里的账号，选择导出方式和文件拆分，后台并发执行（上限默认 5，可改）：

- **Codex OAuth**：带 `refresh_token`，sub2api 可以自动续期
- **Web session**：只拿到 ChatGPT Web 的 accessToken，没有 refresh_token，大约 10 天后过期
- 文件可以「合并为一个 JSON」，也可以「每个账号单独一个 JSON」

导出文件在「本机导出文件」里，可以搜索、下载、删除，位置是 `data/exports/`。导出走的是 OAuth 授权，不改 2FA，也不退出会话。

![sub2api 导出](docs/screenshots/export.png)

### 内嵌浏览器画面

右侧的「浏览器画面」就是自动化 Chrome 正在显示的页面。Chrome 有头运行，但窗口移到屏幕外并从任务栏隐藏。

- 默认 100% 原始比例，容器可滚动；缩放可选 50%–150% 或「适合宽度」
- 顶栏带后退、前进、刷新和当前地址
- 点击画面就是把点击发给网页；放大后滚轮、文字和按键也会转发过去
- 想看到真实的 Chrome 窗口，启动前设置环境变量 `CHROME_SHOW_WINDOW=1`

设置页：

![设置](docs/screenshots/settings.png)

## 运行要求

Windows 10/11 · Node.js 18+ · 本机已安装 Google Chrome。网络需要能访问 `chatgpt.com` 和 `auth.openai.com`。

## 安装

> [!WARNING]
> **使用 v1.0.0 的用户请升级到 v1.0.1 或更新版本。** 旧版可能让其他软件在最小化时从任务栏消失，或在屏幕底部留下小色条。先关闭旧版服务，再更新项目文件。保留原来的 `data/` 目录。如果图标仍未恢复，请先保存工作，再注销并重新登录 Windows。

从 [Releases](https://github.com/tswawa/chatgpt-2fa-session-manager/releases/latest) 下载 zip 解压，或者直接 clone 本仓库，然后双击 `start.bat`。第一次运行会自动执行 `npm install`，接着打开 <http://127.0.0.1:8787>。

也可以手动运行：

```sh
npm install
node server.js
```

服务只监听 `127.0.0.1:8787`。`data/` 目录在第一次保存数据时自动创建。

## 使用

1. 在「单账号」填写一个账号，或者去「账号仓库」/「批量队列」添加更多账号
2. 点「开始修改 2FA」。右侧浏览器画面会显示登录、改 2FA、退出会话的过程
3. 完成后在仓库里能看到新密钥和会员信息；「Codex 回传」「sub2api 导出」用同一个仓库

几个限制：

- 登录遇到邮箱验证码页时无法自动完成（需要先在浏览器里登录过、账号已经设了密码）
- Codex 授权如果要求先绑定手机号（停在 `auth.openai.com/add-phone`），这个账号导不出来
- 退出其他会话是逐个点「退出登录」，当前会话保留；退出在其他设备上的生效时间由 OpenAI 决定，官方说法是最多 30 分钟

## 工作原理

- 改 2FA 用接口：登录成功后，同一页面里的 accessToken 依次调用 `mfa_info` → `mfa/enroll` → `mfa/user/activate_enrollment`。`mfa/enroll` 返回新密钥和 session_id，用新密钥生成验证码激活；新验证器生效后旧的自动被替换，所以不需要先移除旧验证器
- 退出会话走设置页的「活动会话」，逐个点击其他会话的「退出登录」并确认，不点「全部登出」
- 浏览器是 Playwright 驱动的系统 Chrome（`channel: 'chrome'`），每次用内存里的无痕 context，不写 cookie；启动参数去掉了 `--enable-automation`，并隐藏 `navigator.webdriver`
- Windows 会把普通最小化窗口移到屏幕外。自 v1.0.1 起，窗口守护不再根据屏幕坐标隐藏窗口，只允许处理当前服务直接启动且符合指定启动参数的 Chrome 进程。
- `lib/windows-guard.js`：Chrome 在全新 profile 上会拿空密码调用一次 `LogonUser`，Windows 会记一条失败登录，累计 10 次会锁账户。程序在 Playwright 建出临时 profile 后写入 `password_manager.os_password_blank=false`，让 Chrome 跳过这次探测；启动前后还会各读一次 `BadPasswordAttempts` 确认计数没涨
- 2FA 支持直接用密钥，也可以配置「2FA 网站」：程序会打开网站、填密钥，从页面读出 6 位码

## 数据目录

所有数据只在本机 `data/` 下：

```
data/
  accounts.json       账号：邮箱、密码、2FA 密钥、会员信息
  queue.json          批量队列
  settings.json       设置
  exports.json        导出记录
  exports/            sub2api 导出文件
  2fa-<邮箱>.txt       每个账号的 2FA 文本备份
  pending-enroll.json 激活前临时保存的新密钥，完成后删除
```

`data/` 已写进 `.gitignore`，不会被提交。

## 文件结构

```
start.bat                   一键启动（npm install + node server.js）
server.js                   本地 HTTP 服务和任务状态
public/index.html           界面（单页）
lib/automation.js           登录、改 2FA、退出会话、Codex 回传、OAuth 导出
lib/browser.js              无痕 Chrome 启动、窗口隐藏
lib/hide-chrome-window.ps1  隐藏自动化 Chrome 窗口的 PowerShell 守护
lib/windows-guard.js        Windows 登录失败计数防护
lib/totp.js                 TOTP 生成
lib/store.js                账号仓库、设置、队列
lib/parse.js                账号行解析
lib/sub2api.js              sub2api 导入 JSON 转换、会员信息提取
lib/oauth.js                Codex OAuth（PKCE）和 token 交换
docs/screenshots/           README 截图
```

## 问题反馈

有 bug 或者建议可以提 [GitHub Issues](https://github.com/tswawa/chatgpt-2fa-session-manager/issues)。

## License

MIT. Copyright © 2026 tswawa.
