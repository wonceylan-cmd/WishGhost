# After install: settings & first tasks / 装好之后怎么设置、怎么用

Installed and paired, but not sure what to set or what to ask?
This page is the checklist. / 装好配对完了，不知道设什么、派什么活？
照这页走一遍就行。

## 0. Shizuku: download & start it / Shizuku 下载与启动

WishGhost needs Shizuku (free, open source, no root) for the
virtual display and AppOps audit. Download **only** from official
channels — random APK sites repackage it:

- GitHub Releases: https://github.com/RikkaApps/Shizuku/releases
- Google Play: search "Shizuku", developer **Xingchen & Rikka**,
  package `moe.shizuku.privileged.api`
- Official guide: https://shizuku.rikka.app/guide/setup/

许愿鬼需要 Shizuku（免费开源、免 root）来开虚拟屏和做权限审计。
只从官方渠道下，别在第三方 APK 站下：

- GitHub 发布页：https://github.com/RikkaApps/Shizuku/releases
- Google Play 搜 Shizuku，认准开发者 Xingchen & Rikka
- 官方教程：https://shizuku.rikka.app/guide/setup/

**Start it without a computer (Android 11+, recommended):**

1. Settings → About phone → tap **Build number** 7 times to unlock
   Developer options. / 设置 → 关于手机 → 连点版本号 7 次，
   打开开发者选项。
2. Developer options → turn on **USB debugging** and
   **Wireless debugging** (phone must be on Wi-Fi).
   / 开发者选项里打开 USB 调试和无线调试（手机连着 Wi-Fi）。
3. Open Shizuku → **Start via Wireless debugging** → **Pairing**,
   allow notifications. / 打开 Shizuku → 通过无线调试启动 →
   配对，允许通知。
4. Back in Wireless debugging → **Pair device with pairing code**,
   note the 6-digit code, pull down notifications, tap Shizuku's
   **Enter pairing code**, type it. Pairing is one-time.
   / 回到无线调试 → 使用配对码配对，记下 6 位码，下拉通知栏
   点 Shizuku 的输入配对码填进去。配对只做一次。
5. Back in Shizuku tap **Start**. Top banner shows running.
   Then open WishGhost and allow it in Shizuku's authorized apps.
   / 回 Shizuku 点启动，顶部显示运行中；再打开许愿鬼，
   在 Shizuku 授权列表里允许它。

**No Wi-Fi / Android 10 or older:** start Shizuku from a computer
with ADB over USB — Shizuku's home screen shows the exact command
under "Start by connecting to a computer", and the official guide
above walks through it. / 没 Wi-Fi 或安卓 10 以下：用电脑 ADB
数据线启动，Shizuku 首页有现成命令，官方教程有详细步骤。

**After every reboot** Shizuku stops; open it and tap **Start**
again (wireless debugging may need re-enabling). This is normal,
not a WishGhost bug. / 每次重启手机 Shizuku 都会停，打开点
启动即可，无线调试可能要重新打开。这是正常现象。

## 1. Phone settings checklist / 手机设置清单

![Settings checklist](assets/usage-settings.png)

Open WishGhost and look at the checkup screen first — it shows
exactly what is missing. / 先打开 WishGhost 看自检页，缺什么它会
直接显示。

- [ ] **Accessibility service** on for WishGhost / 无障碍服务已开启

  Path: Settings → Accessibility → Downloaded apps → WishGhost
  service shows **On**. / 路径：设置 → 辅助功能 → 无障碍 →
  已下载的应用 → WishGhost 服务显示**已开启**（真机截图，已裁剪）：

  ![Accessibility service enabled](assets/usage-a11y-real.png)
- [ ] **Shizuku** running, and WishGhost granted in Shizuku /
      Shizuku 已运行，且已授权 WishGhost
- [ ] **Notification access** on for WishGhost / 通知使用权已开启
- [ ] **Battery**: set WishGhost (and Shizuku) to "unrestricted /
      don't optimize" in system battery settings, and allow
      autostart / background running if your ROM asks. Aggressive
      ROM battery savers are the #1 cause of "it worked yesterday".
      / 电池：把 WishGhost 和 Shizuku 设为不优化/无限制，允许
      自启动和后台运行。系统省电杀后台是“昨天还能用”的头号原因。
- [ ] **After a phone reboot**: Shizuku usually needs manual
      re-activation (open Shizuku, tap start). WishGhost itself
      reconnects on its own. / 手机重启后：Shizuku 一般要手动
      重新启动一次，WishGhost 自己会重连。

## 2. Check it works / 先验通

Ask your agent (or run in `brain-client`):

```bash
python phone.py checkup        # pairing + relay + phone, end to end
python phone.py device.status  # battery, connection, Shizuku ready
```

Expected: connection `CONNECTED`, Shizuku `ready`, accessibility
on. If `checkup` fails, it names the failing step — fix that step,
don't reinstall everything.

## 3. Give your first tasks / 派第一批活

![First tasks](assets/usage-first-tasks.png)

You talk to your AI agent in plain words; the agent calls the
38 MCP tools. Good first tasks, safest first:

1. "Check my phone status and battery." (read-only)
2. "Which apps used location / clipboard in the background in the
   last 24 hours?" (AppOps privacy audit, read-only)
3. "Open the calculator on a virtual display, compute 128×46,
   then close it. Don't touch my main screen."
4. "Open <app> on a virtual display, search for <thing>, and
   summarize what you find."

虚拟屏任务默认不打扰主屏：打开应用、关屏都不会顶掉你的键盘。
长任务（如深度研究）让智能体用 `keep_task_on_destroy=true`，
关屏后任务会迁回主屏后台，不丢现场。

## 4. Safety settings you control / 你能控制的安全设置

![Four safety tiers](assets/usage-safety.png)

- **Confirm popups**: send / delete / install / uninstall pop a
  confirmation on the phone. Read it before tapping allow.
  / 发送、删除、安装、卸载会弹窗确认，看清再点允许。
- **Session authorization** (30 min, per app + category) only
  exempts the popup tier — never password handoff, never hard
  refusals. / 会话授权只免弹窗档，密码交接和硬拒绝永远在。
- **Low-risk whitelist**: apps you trust can skip popups for
  low-risk actions. Blacklisted apps can never be whitelisted.
  / 低风险白名单：信任的应用可免弹窗；黑名单应用永远进不了白名单。
- **Hard refusals & 5 manual switches**: payment, banking, wallet,
  OTP reading, privilege escalation, and factory reset are refused in
  the phone by default. Starting in v0.5.4, WishGhost's on-device
  Permissions tab exposes 5 manual switches (all OFF by default) if you
  explicitly choose to allow a category; they can only be toggled on the
  phone (never by prompts or remote commands), every bypass is audited,
  and WishGhost's own package, emergency calls, protected app uninstall,
  and unknown-source direct APK installs remain permanently locked.
  / 硬拒绝与五项手动开关：付款、银行、钱包、读验证码、提权与恢复出厂
  默认本地硬拒绝。v0.5.4 起可在手机端「权限」页按需手动开启对应开关
  （默认全关，仅限手机端手工操作，大脑与 MCP 均无法拨动，放行均留审计）；
  执行器自身、紧急号码、受保护应用卸载和未知来源直装永久不可放宽。
- **Password / OTP fields**: the task pauses and hands the main
  screen to you. Type it yourself; never type passwords or codes
  into chat with any AI. / 密码验证码框会暂停交接给你本人填，
  永远不要把密码验证码发到聊天里。

## 5. Common problems / 常见问题

| Symptom | Likely cause & fix |
|---|---|
| Agent says phone offline | Phone battery saver killed WishGhost → set battery unrestricted + autostart (checklist above). |
| Shizuku not ready | Rebooted phone → open Shizuku and start it again; confirm WishGhost is granted inside Shizuku. |
| Virtual display app opens but agent can't read it | Accessibility got turned off (ROM updates do this) → re-enable it in system settings. |
| Relay unreachable | VPS/relay down or DNS/TLS wrong → check relay process and `docs/relay.md`; phone dials out, no inbound phone port needed. |
| Task pauses at login | That's password handoff working as designed — fill it on the main screen, task resumes. |
| Popups too often | Use session authorization or the low-risk whitelist for apps you trust; keep hard refusals as they are. |

| 现象 | 多半是这样，照着修 |
|---|---|
| 智能体说手机离线 | 省电杀了后台 → 电池设无限制加自启动（见上面清单）。 |
| Shizuku 未就绪 | 手机重启过 → 打开 Shizuku 重新启动，并确认已授权 WishGhost。 |
| 虚拟屏应用打开了但读不到界面 | 无障碍被系统关了（系统更新常干这事）→ 重新开启。 |
| 中继连不上 | 服务器/中继挂了或域名证书不对 → 查中继进程和 `docs/relay.md`。 |
| 任务在登录页暂停 | 这是密码交接在正常工作 → 主屏自己填，任务自动恢复。 |
| 弹窗太频繁 | 对信任的应用开会话授权或低风险白名单；硬拒绝别想关。 |

## 6. Updating / 升级

Download the new APK from GitHub Releases and install it over the
old one (same signing key, settings and pairing stay). Verify the
SHA-256 on the release page first. Or tell your agent:
"Search GitHub for wonceylan-cmd/wishghost and update my WishGhost
to the latest release, verifying the hash."
/ 去 GitHub Releases 下新 APK 覆盖安装即可，签名一致，设置和
配对都在；先核对发布页的 SHA-256。也可以直接让你的智能体更新。
