# Muse 每日简报

计算机与互联网漏洞、数据泄露报告与 GitHub 每日热榜，每天北京时间 09:00 由 GitHub Actions 自动抓取并推送到本仓库。

- 🚨 **已被在野利用的漏洞**（CISA KEV）：附厂商修复期限，优先升级
- 🔐 **高危漏洞公告**（GitHub Advisory）：critical / high，附修复版本
- 💧 **数据泄露事件**（Have I Been Pwned）：新收录的泄露与影响范围
- 📰 **安全新闻头条**（BleepingComputer / The Hacker News）
- ⭐ **GitHub 每日热榜** Top 25

当天若有新增 KEV 或 critical 公告，会另开一个 Issue 做升级提醒。

## 最新简报

- 🚨 近 7 天 KEV 在野利用漏洞：**15** 个
- 🔐 近 48 小时 critical / high 公告：**15** 条
- 💧 近 30 天新收录泄露事件：**9** 起
- ⭐ GitHub 热榜第一：[NVIDIA/NOCA](https://github.com/NVIDIA/NOCA)（今日 +2,518）

完整版：[2026-12-23](reports/2026-12-23.md)

## 历史简报

- [2026-12-23](reports/2026-12-23.md)

## 说明

- 抓取脚本：`scripts/daily_digest.py`（仅 Python 标准库，来源全部免密钥）
- 工作流：`.github/workflows/daily-digest.yml`，每天 09:00（北京时间）定时，也可在 Actions 页面手动触发
- 单个来源抓取失败只会在简报里标注，不会让整份简报失败
