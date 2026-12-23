# Muse 每日简报

漏洞泄露简报与 GitHub 每日热榜分开两份，由 GitHub Actions 每天自动抓取并推送到本仓库。

## 🚨 漏洞与泄露简报

每天北京时间 09:00 更新：已被在野利用的漏洞（CISA KEV，附修复期限）、
高危漏洞公告（GitHub Advisory，附修复版本）、数据泄露事件
（Have I Been Pwned）与安全新闻头条。当天有新增在野利用漏洞或 Critical
公告时，会另开一个 Issue 做升级提醒。

<!-- SECURITY:START -->
最新一期：[2026-12-23](reports/security/2026-12-23.md)

- 🚨 近 7 天 KEV 在野利用漏洞：**15** 个
- 🔐 近 48 小时 critical / high 公告：**15** 条
- 💧 近 30 天新收录泄露事件：**9** 起

历史简报：

- [2026-12-23](reports/security/2026-12-23.md)
<!-- SECURITY:END -->

## ⭐ GitHub 每日热榜

每天北京时间 09:10 更新：GitHub Trending 每日热榜 Top 20。

<!-- TRENDING:START -->
最新一期：[2026-12-23](reports/trending/2026-12-23.md)

今日 Top 5：

1. [NVIDIA/NOCA](https://github.com/NVIDIA/NOCA)（Python，今日 +2,518）
2. [google/GNM](https://github.com/google/GNM)（Python，今日 +2,312）
3. [deepseek-ai/3FS](https://github.com/deepseek-ai/3FS)（C++，今日 +568）
4. [google/skills](https://github.com/google/skills)（Python，今日 +117）
5. [sickn33/agentic-awesome-skills](https://github.com/sickn33/agentic-awesome-skills)（Python，今日 +828）

历史热榜：

- [2026-12-23](reports/trending/2026-12-23.md)
<!-- TRENDING:END -->

## 说明

- 抓取脚本：`scripts/daily_digest.py security|trending`（仅 Python 标准库，来源全部免密钥）
- 工作流：`.github/workflows/daily-security.yml` 与 `.github/workflows/daily-trending.yml`，也可在 Actions 页面手动触发
- 单个来源抓取失败只会在简报里标注，不会让整份简报失败
