# Muse 每日简报

五份简报分开存放，由 GitHub Actions 每天北京时间 09:00 统一抓取更新并推送到本仓库。

## 🚨 漏洞与泄露简报

每天北京时间 09:00 更新：已被在野利用的漏洞（CISA KEV，附修复期限）、
高危漏洞公告（GitHub Advisory，附修复版本）、数据泄露事件
（Have I Been Pwned）与安全新闻头条。当天有新增在野利用漏洞或 Critical
公告时，会另开一个 Issue 做升级提醒。

<!-- SECURITY:START -->
最新一期：[2026-12-25](reports/security/2026-12-25.md)

- 🚨 近 7 天 KEV 在野利用漏洞：**15** 个
- 🔐 近 48 小时 critical / high 公告：**1** 条
- 💧 近 30 天新收录泄露事件：**10** 起

历史简报：

- [2026-12-25](reports/security/2026-12-25.md)
- [2026-12-24](reports/security/2026-12-24.md)
- [2026-12-23](reports/security/2026-12-23.md)
<!-- SECURITY:END -->

## ⭐ GitHub 每日热榜

GitHub Trending 每日热榜 Top 20。

<!-- TRENDING:START -->
最新一期：[2026-12-25](reports/trending/2026-12-25.md)

今日 Top 5：

1. [nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill)（Python，今日 +1,251）
2. [google-gemini/demolab](https://github.com/google-gemini/demolab)（JavaScript，今日 +560）
3. [google/skills](https://github.com/google/skills)（Python，今日 +267）
4. [NVIDIA/NOCA](https://github.com/NVIDIA/NOCA)（Python，今日 +1,669）
5. [earendil-works/pi](https://github.com/earendil-works/pi)（TypeScript，今日 +422）

历史热榜：

- [2026-12-25](reports/trending/2026-12-25.md)
- [2026-12-24](reports/trending/2026-12-24.md)
- [2026-12-23](reports/trending/2026-12-23.md)
<!-- TRENDING:END -->

## 🔥 全网热点雷达

微博 / 知乎 / B站 / 抖音 / 头条 / 百度 / 澎湃 / IT之家热榜聚合，关键词命中高亮。

<!-- RADAR:START -->
最新一期：[2026-12-25](reports/radar/2026-12-25.md)

- 🔥 聚合平台：**8** 个
- 🎯 关键词命中：**5** 条

历史雷达：

- [2026-12-25](reports/radar/2026-12-25.md)
- [2026-12-24](reports/radar/2026-12-24.md)
- [2026-12-23](reports/radar/2026-12-23.md)
<!-- RADAR:END -->

## 🤖 AI 生态日报

Hacker News 头版、HuggingFace 热门模型与每日论文、arXiv cs.AI、Product Hunt 新品。

<!-- AI:START -->
最新一期：[2026-12-25](reports/ai/2026-12-25.md)

- 🟠 Hacker News 头版：**15** 条
- 🤗 热门模型：**10** 个 · 每日论文：**10** 篇

历史日报：

- [2026-12-25](reports/ai/2026-12-25.md)
- [2026-12-24](reports/ai/2026-12-24.md)
- [2026-12-23](reports/ai/2026-12-23.md)
<!-- AI:END -->

## 📦 星标 Release 雷达

星标仓库近 7 天发布的新版本汇总。

<!-- RELEASES:START -->
最新一期：[2026-12-25](reports/releases/2026-12-25.md)

- 📦 近 7 天发新版：**58** 个（星标共 255 个）

- [rociiu/talorys](https://github.com/rociiu/talorys/releases/tag/create-talorys%400.6.0) create-talorys@0.6.0（2026-12-25）
- [yetone/magpie](https://github.com/yetone/magpie/releases/tag/v0.1.7587) v0.1.7587（2026-12-25）
- [pengchujin/aerial-tv](https://github.com/pengchujin/aerial-tv/releases/tag/v2.36) v2.36（2026-12-25）
- [robbietilton/Compositor](https://github.com/robbietilton/Compositor/releases/tag/v2.2.1) v2.2.1（2026-12-25）
- [kittors/CliRelay](https://github.com/kittors/CliRelay/releases/tag/v0.7.3) v0.7.3（2026-12-25）

历史雷达：

- [2026-12-25](reports/releases/2026-12-25.md)
- [2026-12-24](reports/releases/2026-12-24.md)
- [2026-12-23](reports/releases/2026-12-23.md)
<!-- RELEASES:END -->

## 说明

- 抓取脚本：`scripts/daily_digest.py all`（仅 Python 标准库，来源全部免密钥）
- 工作流：`.github/workflows/daily-digest.yml`，每天北京时间 09:00 统一更新五份简报，也可在 Actions 页面手动触发
- 📡 RSS 订阅：[全部简报](https://suzukirenz.github.io/muse/feed.xml) · [漏洞](https://suzukirenz.github.io/muse/feeds/security.xml) · [热榜](https://suzukirenz.github.io/muse/feeds/trending.xml) · [热点雷达](https://suzukirenz.github.io/muse/feeds/radar.xml) · [AI 日报](https://suzukirenz.github.io/muse/feeds/ai.xml) · [星标动态](https://suzukirenz.github.io/muse/feeds/releases.xml)
- 单个来源抓取失败只会在简报里标注，不会让整份简报失败
