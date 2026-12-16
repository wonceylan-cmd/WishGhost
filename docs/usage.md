# After install: settings & first tasks / 装好之后怎么设置、怎么用

Installed and paired, but not sure what to set or what to ask?
This page is the checklist. / 装好配对完了，不知道设什么、派什么活？
照这页走一遍就行。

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
32 MCP tools. Good first tasks, safest first:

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
- **Hard refusals are not settings**: payment, banking, wallet,
  OTP reading, privilege escalation are refused in the phone.
  No prompt, setting, or agent can turn them off.
  / 硬拒绝不是开关：付款、银行、钱包、读验证码、提权，
  手机本地直接拒绝，谁都关不掉。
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
