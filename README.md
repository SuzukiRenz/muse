# Muse 每日简报

五份简报分开存放，由 GitHub Actions 每天北京时间 09:00 统一抓取更新并推送到本仓库。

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

GitHub Trending 每日热榜 Top 20。

<!-- TRENDING:START -->
最新一期：[2026-12-23](reports/trending/2026-12-23.md)

今日 Top 5：

1. [NVIDIA/NOCA](https://github.com/NVIDIA/NOCA)（Python，今日 +2,976）
2. [google/GNM](https://github.com/google/GNM)（Python，今日 +1,059）
3. [deepseek-ai/3FS](https://github.com/deepseek-ai/3FS)（C++，今日 +494）
4. [google/skills](https://github.com/google/skills)（Python，今日 +430）
5. [sickn33/agentic-awesome-skills](https://github.com/sickn33/agentic-awesome-skills)（Python，今日 +539）

历史热榜：

- [2026-12-23](reports/trending/2026-12-23.md)
<!-- TRENDING:END -->

## 🔥 全网热点雷达

微博 / 知乎 / B站 / 抖音 / 头条 / 百度 / 澎湃 / IT之家热榜聚合，关键词命中高亮。

<!-- RADAR:START -->
最新一期：[2026-12-23](reports/radar/2026-12-23.md)

- 🔥 聚合平台：**8** 个
- 🎯 关键词命中：**7** 条

历史雷达：

- [2026-12-23](reports/radar/2026-12-23.md)
<!-- RADAR:END -->

## 🤖 AI 生态日报

Hacker News 头版、HuggingFace 热门模型与每日论文、arXiv cs.AI、Product Hunt 新品。

<!-- AI:START -->
最新一期：[2026-12-23](reports/ai/2026-12-23.md)

- 🟠 Hacker News 头版：**15** 条
- 🤗 热门模型：**10** 个 · 每日论文：**10** 篇

历史日报：

- [2026-12-23](reports/ai/2026-12-23.md)
<!-- AI:END -->

## 📦 星标 Release 雷达

星标仓库近 7 天发布的新版本汇总。

<!-- RELEASES:START -->
最新一期：[2026-12-23](reports/releases/2026-12-23.md)

- 📦 近 7 天发新版：**55** 个（星标共 254 个）

- [Renly1994/xiaotang-daozai](https://github.com/Renly1994/xiaotang-daozai/releases/tag/v0.6.80) v0.6.80（2026-12-23）
- [yizhixiaoheigou/10RemoteHub](https://github.com/yizhixiaoheigou/10RemoteHub/releases/tag/v1.1.4) v1.1.4（2026-12-23）
- [Kianuni/Erosion-CN](https://github.com/Kianuni/Erosion-CN/releases/tag/v1.0.12) v1.0.12（2026-12-23）
- [yetone/magpie](https://github.com/yetone/magpie/releases/tag/v0.1.7214) v0.1.7214（2026-12-23）
- [czg86389-hub/muse2api](https://github.com/czg86389-hub/muse2api/releases/tag/v1.6.19) v1.6.19（2026-12-23）

历史雷达：

- [2026-12-23](reports/releases/2026-12-23.md)
<!-- RELEASES:END -->

## 说明

- 抓取脚本：`scripts/daily_digest.py all`（仅 Python 标准库，来源全部免密钥）
- 工作流：`.github/workflows/daily-digest.yml`，每天北京时间 09:00 统一更新五份简报，也可在 Actions 页面手动触发
- 📡 RSS 订阅：[全部简报](https://suzukirenz.github.io/muse/feed.xml) · [漏洞](https://suzukirenz.github.io/muse/feeds/security.xml) · [热榜](https://suzukirenz.github.io/muse/feeds/trending.xml) · [热点雷达](https://suzukirenz.github.io/muse/feeds/radar.xml) · [AI 日报](https://suzukirenz.github.io/muse/feeds/ai.xml) · [星标动态](https://suzukirenz.github.io/muse/feeds/releases.xml)
- 单个来源抓取失败只会在简报里标注，不会让整份简报失败
