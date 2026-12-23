#!/usr/bin/env python3
"""每日简报：漏洞泄露与 GitHub 热榜分开两份。

用法：python3 scripts/daily_digest.py security|trending

security（漏洞与泄露，全部免密钥、仅标准库）：
- CISA KEV：已被在野利用的漏洞，附厂商修复期限，最高优先级升级提醒
- GitHub Advisory Database：近 48 小时 critical / high 漏洞公告，附修复版本
- Have I Been Pwned：新收录的数据泄露事件
- BleepingComputer / The Hacker News RSS：安全新闻头条
输出 reports/security/YYYY-MM-DD.md；当天有新增 KEV 或 critical 公告时
另开一个 GitHub Issue 做升级提醒（需要 GITHUB_TOKEN 与 GITHUB_REPOSITORY，
Actions 里自动提供）。

trending（GitHub 每日热榜 Top 20）：
输出 reports/trending/YYYY-MM-DD.md。

两份简报各自更新 README 里自己的区块，互不覆盖。
单个来源抓取失败只会在简报里标注，不会让整份简报失败。
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECURITY_REPORTS = ROOT / "reports" / "security"
TRENDING_REPORTS = ROOT / "reports" / "trending"
DATA_DIR = ROOT / "docs" / "data"  # 静态页数据
STATE_FILE = ROOT / "data" / "state.json"
README = ROOT / "README.md"

CST = timezone(timedelta(hours=8))
NOW = datetime.now(CST)
TODAY = NOW.strftime("%Y-%m-%d")
UA = {"User-Agent": "Mozilla/5.0 (compatible; muse-daily-digest/1.0)"}
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_REPO = os.environ.get("GITHUB_REPOSITORY", "SuzukiRenz/muse")


def fetch(url, headers=None, timeout=25, retries=2):
    last = None
    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={**UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:  # 单个来源失败不拖垮整份简报
            last = exc
    raise last


def fetch_json(url, headers=None):
    return json.loads(fetch(url, headers).decode("utf-8", "replace"))


def gh_headers():
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


# ── 来源 1：CISA KEV 已被利用漏洞 ─────────────────────────────────────────────
def source_kev(state):
    data = fetch_json(
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json")
    vulns = data.get("vulnerabilities", [])
    vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    seen = set(state.get("kev", []))
    recent, new = [], []
    cutoff = (NOW - timedelta(days=7)).strftime("%Y-%m-%d")
    for v in vulns:
        if v.get("dateAdded", "") < cutoff:
            break
        item = {
            "cve": v.get("cveID", ""),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
            "added": v.get("dateAdded", ""),
            "due": v.get("dueDate", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", ""),
            "action": v.get("requiredAction", ""),
            "is_new": v.get("cveID") not in seen,
        }
        recent.append(item)
        if item["is_new"]:
            new.append(item)
    state["kev"] = [v.get("cveID") for v in vulns[:400]]
    return recent[:15], new


# ── 来源 2：GitHub 漏洞公告 ───────────────────────────────────────────────────
def source_advisories(state):
    items = fetch_json(
        "https://api.github.com/advisories?per_page=100"
        "&sort=published&direction=desc&type=reviewed",
        headers=gh_headers())
    seen = set(state.get("advisories", []))
    cutoff = NOW - timedelta(hours=48)
    picked, new_critical = [], []
    for a in items:
        severity = (a.get("severity") or "").lower()
        if severity not in ("critical", "high"):
            continue
        published = a.get("published_at") or ""
        try:
            when = datetime.fromisoformat(published.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when < cutoff:
            continue
        vulns = a.get("vulnerabilities") or []
        packages = []
        for v in vulns[:3]:
            pkg = v.get("package") or {}
            patched = v.get("first_patched_version") or ""
            label = f"{pkg.get('ecosystem', '')}/{pkg.get('name', '')}"
            if patched:
                label += f" → 升级到 {patched}"
            packages.append(label)
        item = {
            "ghsa": a.get("ghsa_id", ""),
            "cve": a.get("cve_id") or "",
            "severity": severity,
            "summary": (a.get("summary") or "").strip(),
            "url": a.get("html_url") or "",
            "packages": packages,
            "is_new": a.get("ghsa_id") not in seen,
        }
        picked.append(item)
        if item["is_new"] and severity == "critical":
            new_critical.append(item)
    picked.sort(key=lambda x: 0 if x["severity"] == "critical" else 1)
    state["advisories"] = [a.get("ghsa_id") for a in items[:200]]
    return picked[:15], new_critical


# ── 来源 3：数据泄露事件 ──────────────────────────────────────────────────────
def source_breaches(state):
    data = fetch_json("https://haveibeenpwned.com/api/v3/breaches")
    seen = set(state.get("breaches", []))
    data.sort(key=lambda b: b.get("AddedDate", ""), reverse=True)
    recent = []
    cutoff = (NOW - timedelta(days=30)).strftime("%Y-%m-%d")
    for b in data:
        if (b.get("AddedDate") or "")[:10] < cutoff:
            break
        recent.append({
            "name": b.get("Title") or b.get("Name", ""),
            "domain": b.get("Domain", ""),
            "date": b.get("BreachDate", ""),
            "added": (b.get("AddedDate") or "")[:10],
            "count": b.get("PwnCount", 0),
            "classes": ", ".join((b.get("DataClasses") or [])[:5]),
            "is_new": b.get("Name") not in seen,
        })
    state["breaches"] = [b.get("Name") for b in data[:300]]
    return recent[:10]


# ── 来源 4：安全新闻 RSS ──────────────────────────────────────────────────────
RSS_SOURCES = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
]
NEWS_KEYWORDS = re.compile(
    r"vulnerab|exploit|breach|leak|ransomware|malware|hack|zero.day|"
    r"patch|CVE-|security update|data (?:theft|stolen|exposed)", re.I)


def source_news():
    headlines = []
    errors = []
    for name, url in RSS_SOURCES:
        try:
            root = ET.fromstring(fetch(url))
        except Exception as exc:
            errors.append(f"{name}: {exc}")
            continue
        count = 0
        for item in root.iter("item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            if not title or not NEWS_KEYWORDS.search(title):
                continue
            headlines.append({"source": name, "title": unescape(title), "url": link})
            count += 1
            if count >= 8:
                break
    return headlines, errors


# ── 来源 5：GitHub 每日热榜 ───────────────────────────────────────────────────
def source_trending():
    html = fetch("https://github.com/trending?since=daily",
                 headers={"Accept": "text/html"}).decode("utf-8", "replace")
    rows = re.findall(r'<article class="Box-row">(.*?)</article>', html, re.S)
    trending = []
    for row in rows[:20]:
        m = re.search(r'(?s)<h2[^>]*>.*?<a [^>]*href="/([^"/]+/[^"/]+)"', row)
        if not m:
            continue
        full = m.group(1)
        desc = re.search(r'<p class="col-9[^"]*">(.*?)</p>', row, re.S)
        lang = re.search(r'itemprop="programmingLanguage">([^<]+)<', row)
        stars = re.search(r'href="/[^"]+/stargazers"[^>]*>\s*(?:<svg.*?</svg>)?\s*([\d,]+)', row, re.S)
        today = re.search(r'([\d,]+) stars today', row)
        trending.append({
            "full_name": full,
            "url": f"https://github.com/{full}",
            "description": unescape(re.sub(r"<[^>]+>", "", desc.group(1))).strip() if desc else "",
            "language": lang.group(1).strip() if lang else "",
            "stars": stars.group(1) if stars else "",
            "today": today.group(1) if today else "",
        })
    if not trending:
        raise RuntimeError("热榜页面解析为空，页面结构可能已变化")
    return trending


# ── 渲染简报 ──────────────────────────────────────────────────────────────────
def md_escape(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ").strip()


def render_security(kev, advisories, breaches, news, errors):
    lines = [f"# 漏洞与泄露简报 · {TODAY}", "",
             f"> 生成于 {NOW.strftime('%Y-%m-%d %H:%M')}（北京时间）· "
             "计算机与互联网漏洞、数据泄露情报", ""]

    lines += ["## 🚨 已被在野利用的漏洞（CISA KEV，优先升级）", ""]
    if kev:
        lines += ["| CVE | 厂商 / 产品 | 漏洞 | 加入日期 | 修复期限 | 勒索软件 |",
                  "|---|---|---|---|---|---|"]
        for v in kev:
            flag = "🆕 " if v["is_new"] else ""
            lines.append(
                f"| {flag}[{v['cve']}](https://nvd.nist.gov/vuln/detail/{v['cve']}) "
                f"| {md_escape(v['vendor'])} / {md_escape(v['product'])} "
                f"| {md_escape(v['name'])} | {v['added']} | **{v['due']}** "
                f"| {'⚠️ 已知' if v['ransomware'] == 'Known' else '—'} |")
        lines += ["", "> 上表为近 7 天新加入 KEV 的漏洞，说明已被攻击者实际利用。"
                      "用到相关产品的请按厂商指引在修复期限前升级。", ""]
    else:
        lines += ["近 7 天没有新加入 KEV 的漏洞。", ""]

    lines += ["## 🔐 高危漏洞公告（GitHub Advisory，近 48 小时）", ""]
    if advisories:
        for a in advisories:
            badge = "🔴 Critical" if a["severity"] == "critical" else "🟠 High"
            flag = "🆕 " if a["is_new"] else ""
            pkgs = "；".join(a["packages"])
            lines.append(f"- {flag}{badge} [{a['cve'] or a['ghsa']}]({a['url']}) "
                         f"{md_escape(a['summary'])}"
                         + (f"（{md_escape(pkgs)}）" if pkgs else ""))
        lines.append("")
    else:
        lines += ["近 48 小时没有新的 critical / high 公告。", ""]

    lines += ["## 💧 数据泄露事件（Have I Been Pwned，近 30 天收录）", ""]
    if breaches:
        lines += ["| 事件 | 域名 | 泄露日期 | 影响账号 | 泄露数据类型 |",
                  "|---|---|---|---|---|"]
        for b in breaches:
            flag = "🆕 " if b["is_new"] else ""
            lines.append(f"| {flag}{md_escape(b['name'])} | {md_escape(b['domain'])} "
                         f"| {b['date']} | {b['count']:,} | {md_escape(b['classes'])} |")
        lines += ["", "> 用过相关服务的建议改密码并开启两步验证。", ""]
    else:
        lines += ["近 30 天没有新收录的泄露事件。", ""]

    lines += ["## 📰 安全新闻头条", ""]
    if news:
        for n in news:
            lines.append(f"- [{md_escape(n['title'])}]({n['url']}) · {n['source']}")
        lines.append("")
    else:
        lines += ["今天没有抓到相关头条。", ""]

    if errors:
        lines += ["## ⚠️ 本次抓取失败的来源", ""]
        lines += [f"- {e}" for e in errors]
        lines.append("")

    lines += ["---", "",
              "来源：CISA KEV · GitHub Advisory Database · Have I Been Pwned · "
              "BleepingComputer · The Hacker News", ""]
    return "\n".join(lines)


def render_trending(trending, errors):
    lines = [f"# GitHub 每日热榜 · {TODAY}", "",
             f"> 生成于 {NOW.strftime('%Y-%m-%d %H:%M')}（北京时间）· "
             "GitHub Trending 每日热榜 Top 20", ""]
    if trending:
        lines += ["| # | 仓库 | 语言 | 总 Star | 今日新增 | 简介 |",
                  "|---|---|---|---|---|---|"]
        for i, r in enumerate(trending, 1):
            lines.append(f"| {i} | [{r['full_name']}]({r['url']}) "
                         f"| {md_escape(r['language'])} | {r['stars']} "
                         f"| {('+' + r['today']) if r['today'] else ''} "
                         f"| {md_escape(r['description'])[:90]} |")
        lines.append("")
    else:
        lines += ["今天热榜抓取失败，见下方说明。", ""]
    if errors:
        lines += ["## ⚠️ 本次抓取失败的来源", ""]
        lines += [f"- {e}" for e in errors]
        lines.append("")
    lines += ["---", "", "来源：GitHub Trending（since=daily）", ""]
    return "\n".join(lines)


README_SKELETON = """# Muse 每日简报

五份简报分开存放，由 GitHub Actions 每天北京时间 09:00 统一抓取更新并推送到本仓库。\n\n📱 静态页面：https://suzukirenz.github.io/muse/

## 🚨 漏洞与泄露简报

每天 09:00 统一更新：已被在野利用的漏洞（CISA KEV，附修复期限）、
高危漏洞公告（GitHub Advisory，附修复版本）、数据泄露事件
（Have I Been Pwned）与安全新闻头条。当天有新增在野利用漏洞或 Critical
公告时，会另开一个 Issue 做升级提醒。

<!-- SECURITY:START -->
（等待首次生成）
<!-- SECURITY:END -->

## ⭐ GitHub 每日热榜

GitHub Trending 每日热榜 Top 20。

<!-- TRENDING:START -->
（等待首次生成）
<!-- TRENDING:END -->

## 🔥 全网热点雷达

微博 / 知乎 / B站 / 抖音 / 头条 / 百度 / 澎湃 / IT之家热榜聚合，关键词命中高亮。

<!-- RADAR:START -->
（等待首次生成）
<!-- RADAR:END -->

## 🤖 AI 生态日报

Hacker News 头版、HuggingFace 热门模型与每日论文、arXiv cs.AI、Product Hunt 新品。

<!-- AI:START -->
（等待首次生成）
<!-- AI:END -->

## 📦 星标 Release 雷达

星标仓库近 7 天发布的新版本汇总。

<!-- RELEASES:START -->
（等待首次生成）
<!-- RELEASES:END -->

## 说明

- 抓取脚本：`scripts/daily_digest.py all`（仅 Python 标准库，来源全部免密钥）
- 工作流：`.github/workflows/daily-digest.yml`，每天北京时间 09:00 统一更新五份简报，也可在 Actions 页面手动触发
- 单个来源抓取失败只会在简报里标注，不会让整份简报失败
"""


def update_readme(section, body):
    """只替换 README 里自己那一节的标记区块，另一节原样保留。"""
    start, end = f"<!-- {section}:START -->", f"<!-- {section}:END -->"
    content = README.read_text(encoding="utf-8") if README.exists() else ""
    if start not in content or end not in content:
        if "## 说明" in content:
            headings = {
                "RADAR": "## 🔥 全网热点雷达\n\n微博 / 知乎 / B站 / 抖音 / "
                         "头条 / 百度 / 澎湃 / IT之家热榜聚合，关键词命中高亮。\n",
                "AI": "## 🤖 AI 生态日报\n\nHacker News 头版、HuggingFace "
                      "热门模型与每日论文、arXiv cs.AI、Product Hunt 新品。\n",
                "RELEASES": "## 📦 星标 Release 雷达\n\n星标仓库近 7 天"
                            "发布的新版本汇总。\n"}
            heading = headings.get(section, "")
            content = content.replace(
                "## 说明",
                f"{heading}\n{start}\n（等待首次生成）\n{end}\n\n## 说明", 1)
        else:
            content = README_SKELETON
    before, rest = content.split(start, 1)
    _, after = rest.split(end, 1)
    README.write_text(f"{before}{start}\n{body}\n{end}{after}", encoding="utf-8")


def write_page_data(section, payload):
    """写静态页用的结构化数据：按日期存档 + 更新日期索引。"""
    folder = DATA_DIR / section
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{TODAY}.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    index_file = DATA_DIR / "index.json"
    index = {"security": [], "trending": [], "radar": [], "ai": [],
             "releases": []}
    if index_file.exists():
        try:
            index.update(json.loads(index_file.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            pass
    dates = sorted({p.stem for p in folder.glob("*.json")}, reverse=True)
    index[section] = dates
    index_file.write_text(json.dumps(index, ensure_ascii=False, indent=2),
                          encoding="utf-8")
    print(f"[页面数据] docs/data/{section}/{TODAY}.json，索引 {len(dates)} 期")


def history_index(reports_dir, rel_prefix):
    reports = sorted(reports_dir.glob("*.md"), reverse=True)
    return "\n".join(f"- [{p.stem}]({rel_prefix}/{p.name})" for p in reports[:30])


def maybe_open_issue(new_kev, new_critical):
    """有新增高危项时开 Issue 提醒升级；没有就不打扰。"""
    if not (new_kev or new_critical):
        print("[提醒] 今天没有新增 KEV / critical，不开 Issue")
        return
    if not GITHUB_TOKEN:
        print("[提醒] 无 GITHUB_TOKEN，跳过 Issue（本地试跑）")
        return
    title = f"🚨 {TODAY} 安全升级提醒：{len(new_kev)} 个在野利用漏洞"
    if new_critical:
        title += f" + {len(new_critical)} 个 Critical 公告"
    body = [f"## {TODAY} 需要优先处理的升级", ""]
    if new_kev:
        body += ["### 已被在野利用（CISA KEV）", ""]
        for v in new_kev:
            body.append(f"- [ ] **{v['cve']}** {v['vendor']} / {v['product']}："
                        f"{v['name']}（修复期限 {v['due']}）")
        body.append("")
    if new_critical:
        body += ["### Critical 漏洞公告", ""]
        for a in new_critical:
            pkgs = "；".join(a["packages"])
            body.append(f"- [ ] **{a['cve'] or a['ghsa']}** {a['summary']}"
                        + (f"（{pkgs}）" if pkgs else "") + f" {a['url']}")
        body.append("")
    body += [f"完整简报：[reports/security/{TODAY}.md](../blob/main/reports/security/{TODAY}.md)",
             "", "处理完可直接关闭本 Issue。"]
    payload = json.dumps({"title": title, "body": "\n".join(body)}).encode()
    req = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}/issues",
        data=payload, method="POST",
        headers={**gh_headers(), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            issue = json.loads(resp.read())
            print(f"[提醒] 已开 Issue #{issue.get('number')} {issue.get('html_url')}")
    except Exception as exc:
        print(f"[提醒] 开 Issue 失败：{exc}")


def main_security():
    state = {}
    if STATE_FILE.exists():
        try:
            state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            state = {}
    first_run = not state
    errors = []
    kev, new_kev, advisories, new_critical, breaches, news = [], [], [], [], [], []
    for name, fn in [("CISA KEV", lambda: source_kev(state)),
                     ("GitHub Advisory", lambda: source_advisories(state)),
                     ("Have I Been Pwned", lambda: source_breaches(state))]:
        try:
            result = fn()
            if name == "CISA KEV":
                kev, new_kev = result
            elif name == "GitHub Advisory":
                advisories, new_critical = result
            else:
                breaches = result
            print(f"[{name}] OK")
        except Exception as exc:
            errors.append(f"{name}：{exc}")
            print(f"[{name}] 失败：{exc}")
    try:
        news, news_errors = source_news()
        errors += news_errors
        print(f"[安全新闻] OK，{len(news)} 条")
    except Exception as exc:
        errors.append(f"安全新闻：{exc}")
    if first_run:
        new_kev, new_critical = [], []
        print("[基线] 首次运行，不开提醒 Issue")

    SECURITY_REPORTS.mkdir(parents=True, exist_ok=True)
    report_path = SECURITY_REPORTS / f"{TODAY}.md"
    report_path.write_text(
        render_security(kev, advisories, breaches, news, errors), encoding="utf-8")
    print(f"[漏洞简报] 已写入 {report_path}")

    write_page_data("security", {
        "date": TODAY, "generated_at": NOW.strftime("%Y-%m-%d %H:%M"),
        "kev": kev, "advisories": advisories, "breaches": breaches,
        "news": news, "errors": errors})
    summary = (f"最新一期：[{TODAY}](reports/security/{TODAY}.md)\n\n"
               f"- 🚨 近 7 天 KEV 在野利用漏洞：**{len(kev)}** 个\n"
               f"- 🔐 近 48 小时 critical / high 公告：**{len(advisories)}** 条\n"
               f"- 💧 近 30 天新收录泄露事件：**{len(breaches)}** 起\n\n"
               f"历史简报：\n\n{history_index(SECURITY_REPORTS, 'reports/security')}")
    update_readme("SECURITY", summary)

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2),
                          encoding="utf-8")
    maybe_open_issue(new_kev, new_critical)
    return 0


def main_trending():
    errors, trending = [], []
    try:
        trending = source_trending()
        print(f"[GitHub 热榜] OK，{len(trending)} 个")
    except Exception as exc:
        errors.append(f"GitHub 热榜：{exc}")
        print(f"[GitHub 热榜] 失败：{exc}")

    TRENDING_REPORTS.mkdir(parents=True, exist_ok=True)
    report_path = TRENDING_REPORTS / f"{TODAY}.md"
    report_path.write_text(render_trending(trending, errors), encoding="utf-8")
    print(f"[热榜] 已写入 {report_path}")

    write_page_data("trending", {
        "date": TODAY, "generated_at": NOW.strftime("%Y-%m-%d %H:%M"),
        "trending": trending, "errors": errors})
    top = "\n".join(
        f"{i}. [{r['full_name']}]({r['url']})"
        + (f"（{r['language']}，今日 +{r['today']}）" if r["today"] else "")
        for i, r in enumerate(trending[:5], 1)) or "抓取失败"
    summary = (f"最新一期：[{TODAY}](reports/trending/{TODAY}.md)\n\n"
               f"今日 Top 5：\n\n{top}\n\n"
               f"历史热榜：\n\n{history_index(TRENDING_REPORTS, 'reports/trending')}")
    update_readme("TRENDING", summary)
    return 0


# ── 热点雷达 ──────────────────────────────────────────────────────────────────
RADAR_PLATFORMS = [
    ("weibo", "微博热搜", "🔴"), ("zhihu", "知乎热榜", "🔵"),
    ("bilibili-hot-search", "B站热搜", "🩷"), ("douyin", "抖音热点", "⚫"),
    ("toutiao", "今日头条", "📰"), ("baidu", "百度热搜", "🔍"),
    ("thepaper", "澎湃新闻", "🌊"), ("ithome", "IT之家", "💻"),
]
RADAR_KEYWORDS = ["绝区零", "原神", "米哈游", "崩坏", "GitHub", "漏洞", "Epic",
                  "英伟达", "NVIDIA", "苹果", "iPhone", "AI", "人工智能",
                  "大模型", "OpenAI", "ChatGPT", "Claude", "Gemini",
                  "DeepSeek", "芯片", "黑客", "泄露", "Steam", "游戏"]


def keyword_hits(title):
    hits = []
    for k in RADAR_KEYWORDS:
        if k.isascii():
            if re.search(rf"(?<![A-Za-z]){re.escape(k)}(?![A-Za-z])",
                         title, re.I):
                hits.append(k)
        elif k in title:
            hits.append(k)
    return hits


def source_radar():
    platforms, errors = [], []
    for pid, name, icon in RADAR_PLATFORMS:
        try:
            data = fetch_json(f"https://newsnow.busiyi.world/api/s?id={pid}")
            items = []
            for it in (data.get("items") or [])[:10]:
                title = (it.get("title") or "").strip()
                if not title:
                    continue
                hits = keyword_hits(title)
                items.append({"title": title, "url": it.get("url") or "",
                              "keywords": hits})
            platforms.append({"id": pid, "name": name, "icon": icon,
                              "items": items})
            print(f"[热点雷达:{name}] OK，{len(items)} 条")
        except Exception as exc:
            errors.append(f"{name}：{exc}")
            print(f"[热点雷达:{name}] 失败：{exc}")
    return platforms, errors


def render_radar(platforms, errors):
    hits = [(p["name"], it) for p in platforms for it in p["items"]
            if it["keywords"]]
    lines = [f"# 全网热点雷达 · {TODAY}", "",
             f"> 生成于 {NOW.strftime('%Y-%m-%d %H:%M')}（北京时间）· "
             "多平台热榜聚合", ""]
    if hits:
        lines += ["## 🎯 关键词命中", ""]
        for pname, it in hits:
            lines.append(f"- [{md_escape(it['title'])}]({it['url']}) · {pname}"
                         f"（{'、'.join(it['keywords'])}）")
        lines.append("")
    for p in platforms:
        lines += [f"## {p['icon']} {p['name']}", ""]
        for i, it in enumerate(p["items"], 1):
            mark = " 🎯" if it["keywords"] else ""
            lines.append(f"{i}. [{md_escape(it['title'])}]({it['url']}){mark}")
        lines.append("")
    if errors:
        lines += ["## ⚠️ 本次抓取失败的平台", ""]
        lines += [f"- {e}" for e in errors]
        lines.append("")
    lines += ["---", "", "来源：newsnow 热榜聚合（微博/知乎/B站/抖音/头条/"
              "百度/澎湃/IT之家）", ""]
    return "\n".join(lines)


def main_radar():
    platforms, errors = source_radar()
    report_dir = ROOT / "reports" / "radar"
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{TODAY}.md").write_text(
        render_radar(platforms, errors), encoding="utf-8")
    hits = sum(1 for p in platforms for it in p["items"] if it["keywords"])
    write_page_data("radar", {
        "date": TODAY, "generated_at": NOW.strftime("%Y-%m-%d %H:%M"),
        "platforms": platforms, "keywords": RADAR_KEYWORDS, "errors": errors})
    summary = (f"最新一期：[{TODAY}](reports/radar/{TODAY}.md)\n\n"
               f"- 🔥 聚合平台：**{len(platforms)}** 个\n"
               f"- 🎯 关键词命中：**{hits}** 条\n\n"
               f"历史雷达：\n\n{history_index(report_dir, 'reports/radar')}")
    update_readme("RADAR", summary)
    return 0


# ── AI 生态日报 ───────────────────────────────────────────────────────────────
def source_hn():
    data = fetch_json("https://hn.algolia.com/api/v1/search?tags=front_page"
                      "&hitsPerPage=15")
    items = []
    for h in data.get("hits", []):
        items.append({
            "title": h.get("title") or "",
            "url": h.get("url") or
                   f"https://news.ycombinator.com/item?id={h.get('objectID')}",
            "points": h.get("points") or 0,
            "comments": h.get("num_comments") or 0})
    return items


def source_hf_models():
    data = fetch_json("https://huggingface.co/api/models"
                      "?sort=trendingScore&direction=-1&limit=10")
    return [{"name": m.get("id", ""),
             "url": f"https://huggingface.co/{m.get('id', '')}",
             "downloads": m.get("downloads") or 0,
             "likes": m.get("likes") or 0,
             "pipeline": m.get("pipeline_tag") or ""} for m in data]


def source_hf_papers():
    data = fetch_json("https://huggingface.co/api/daily_papers")
    items = []
    for entry in data[:10]:
        paper = entry.get("paper") or {}
        items.append({
            "title": paper.get("title") or entry.get("title") or "",
            "url": f"https://huggingface.co/papers/{paper.get('id', '')}",
            "upvotes": paper.get("upvotes") or 0})
    return items


def source_arxiv():
    raw = fetch("https://export.arxiv.org/api/query?search_query=cat:cs.AI"
                "&start=0&max_results=10&sortBy=submittedDate"
                "&sortOrder=descending").decode("utf-8", "replace")
    ns = {"a": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(raw)
    items = []
    for entry in root.findall("a:entry", ns):
        title = " ".join((entry.findtext("a:title", "", ns) or "").split())
        items.append({"title": title,
                      "url": entry.findtext("a:id", "", ns) or ""})
    return items


def source_producthunt():
    root = ET.fromstring(fetch("https://www.producthunt.com/feed"))
    ns = {"a": "http://www.w3.org/2005/Atom"}
    items = []
    for entry in root.findall("a:entry", ns)[:10]:
        link = entry.find("a:link", ns)
        items.append({
            "title": (entry.findtext("a:title", "", ns) or "").strip(),
            "url": link.get("href") if link is not None else ""})
    if not items:  # 兜底 RSS 结构
        for item in root.iter("item"):
            items.append({"title": (item.findtext("title") or "").strip(),
                          "url": (item.findtext("link") or "").strip()})
            if len(items) >= 10:
                break
    return items


def render_ai(hn, models, papers, arxiv, ph, errors):
    lines = [f"# AI 生态日报 · {TODAY}", "",
             f"> 生成于 {NOW.strftime('%Y-%m-%d %H:%M')}（北京时间）", ""]
    if hn:
        lines += ["## 🟠 Hacker News 头版", ""]
        for it in hn:
            lines.append(f"- [{md_escape(it['title'])}]({it['url']})"
                         f"（{it['points']} 分 · {it['comments']} 评论）")
        lines.append("")
    if models:
        lines += ["## 🤗 HuggingFace 热门模型", ""]
        for m in models:
            lines.append(f"- [{m['name']}]({m['url']})"
                         + (f" · {m['pipeline']}" if m["pipeline"] else "")
                         + f"（下载 {m['downloads']:,} · ❤️ {m['likes']:,}）")
        lines.append("")
    if papers:
        lines += ["## 📄 HuggingFace 每日论文", ""]
        for p in papers:
            lines.append(f"- [{md_escape(p['title'])}]({p['url']})"
                         f"（👍 {p['upvotes']}）")
        lines.append("")
    if arxiv:
        lines += ["## 🎓 arXiv cs.AI 最新论文", ""]
        for p in arxiv:
            lines.append(f"- [{md_escape(p['title'])}]({p['url']})")
        lines.append("")
    if ph:
        lines += ["## 🚀 Product Hunt 每日新品", ""]
        for p in ph:
            lines.append(f"- [{md_escape(p['title'])}]({p['url']})")
        lines.append("")
    if errors:
        lines += ["## ⚠️ 本次抓取失败的来源", ""]
        lines += [f"- {e}" for e in errors]
        lines.append("")
    lines += ["---", "", "来源：Hacker News · HuggingFace · arXiv · "
              "Product Hunt", ""]
    return "\n".join(lines)


def main_ai():
    errors = []
    hn, models, papers, arxiv, ph = [], [], [], [], []
    for name, fn in [("Hacker News", source_hn),
                     ("HuggingFace 模型", source_hf_models),
                     ("HuggingFace 论文", source_hf_papers),
                     ("arXiv", source_arxiv),
                     ("Product Hunt", source_producthunt)]:
        try:
            result = fn()
            print(f"[AI 日报:{name}] OK，{len(result)} 条")
            if name == "Hacker News":
                hn = result
            elif name == "HuggingFace 模型":
                models = result
            elif name == "HuggingFace 论文":
                papers = result
            elif name == "arXiv":
                arxiv = result
            else:
                ph = result
        except Exception as exc:
            errors.append(f"{name}：{exc}")
            print(f"[AI 日报:{name}] 失败：{exc}")
    report_dir = ROOT / "reports" / "ai"
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{TODAY}.md").write_text(
        render_ai(hn, models, papers, arxiv, ph, errors), encoding="utf-8")
    write_page_data("ai", {
        "date": TODAY, "generated_at": NOW.strftime("%Y-%m-%d %H:%M"),
        "hn": hn, "models": models, "papers": papers, "arxiv": arxiv,
        "producthunt": ph, "errors": errors})
    summary = (f"最新一期：[{TODAY}](reports/ai/{TODAY}.md)\n\n"
               f"- 🟠 Hacker News 头版：**{len(hn)}** 条\n"
               f"- 🤗 热门模型：**{len(models)}** 个 · 每日论文："
               f"**{len(papers)}** 篇\n\n"
               f"历史日报：\n\n{history_index(report_dir, 'reports/ai')}")
    update_readme("AI", summary)
    return 0


# ── 星标 Release 雷达 ─────────────────────────────────────────────────────────
STAR_USER = os.environ.get("STAR_USER", "SuzukiRenz")


def source_releases():
    starred, page = [], 1
    while page <= 5:
        batch = fetch_json(
            f"https://api.github.com/users/{STAR_USER}/starred"
            f"?per_page=100&page={page}", headers=gh_headers())
        if not batch:
            break
        starred += batch
        if len(batch) < 100:
            break
        page += 1
    cutoff = NOW - timedelta(days=8)
    candidates = []
    for repo in starred:
        pushed = repo.get("pushed_at") or ""
        try:
            when = datetime.fromisoformat(pushed.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when >= cutoff and not repo.get("archived"):
            candidates.append(repo)
    print(f"[Release 雷达] 星标 {len(starred)} 个，近 8 天有推送的 "
          f"{len(candidates)} 个，逐个查最新 Release")
    releases, errors = [], []
    week_ago = NOW - timedelta(days=7)
    for repo in candidates:
        full = repo["full_name"]
        try:
            rel = fetch_json(
                f"https://api.github.com/repos/{full}/releases/latest",
                headers=gh_headers())
        except Exception:
            continue  # 没有 Release 或查不到，跳过
        published = rel.get("published_at") or ""
        try:
            when = datetime.fromisoformat(published.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when < week_ago:
            continue
        body = re.sub(r"\s+", " ", rel.get("body") or "").strip()
        releases.append({
            "repo": full,
            "repo_url": repo.get("html_url") or f"https://github.com/{full}",
            "description": repo.get("description") or "",
            "language": repo.get("language") or "",
            "stars": repo.get("stargazers_count") or 0,
            "tag": rel.get("tag_name") or "",
            "name": rel.get("name") or "",
            "url": rel.get("html_url") or "",
            "published": published[:10],
            "prerelease": bool(rel.get("prerelease")),
            "notes": body[:220]})
    releases.sort(key=lambda r: r["published"], reverse=True)
    return starred, releases, errors


def render_releases(starred_count, releases, errors):
    lines = [f"# 星标 Release 雷达 · {TODAY}", "",
             f"> 生成于 {NOW.strftime('%Y-%m-%d %H:%M')}（北京时间）· "
             f"{STAR_USER} 的 {starred_count} 个星标中，近 7 天发新版的仓库",
             ""]
    if releases:
        lines += ["| 仓库 | 版本 | 发布日期 | 说明 |", "|---|---|---|---|"]
        for r in releases:
            pre = "（预发布）" if r["prerelease"] else ""
            lines.append(f"| [{r['repo']}]({r['repo_url']}) "
                         f"| [{r['tag']}]({r['url']}){pre} "
                         f"| {r['published']} "
                         f"| {md_escape(r['name'] or r['description'])[:70]} |")
        lines.append("")
    else:
        lines += ["近 7 天没有星标仓库发新版。", ""]
    if errors:
        lines += ["## ⚠️ 说明", ""] + [f"- {e}" for e in errors] + [""]
    lines += ["---", "", "来源：GitHub API（星标列表 + 最新 Release）", ""]
    return "\n".join(lines)


def main_releases():
    starred, releases, errors = source_releases()
    print(f"[Release 雷达] 近 7 天新版 {len(releases)} 个")
    report_dir = ROOT / "reports" / "releases"
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{TODAY}.md").write_text(
        render_releases(len(starred), releases, errors), encoding="utf-8")
    write_page_data("releases", {
        "date": TODAY, "generated_at": NOW.strftime("%Y-%m-%d %H:%M"),
        "starred_count": len(starred), "releases": releases,
        "errors": errors})
    top = "\n".join(f"- [{r['repo']}]({r['url']}) {r['tag']}"
                    f"（{r['published']}）" for r in releases[:5]) or "- 暂无"
    summary = (f"最新一期：[{TODAY}](reports/releases/{TODAY}.md)\n\n"
               f"- 📦 近 7 天发新版：**{len(releases)}** 个"
               f"（星标共 {len(starred)} 个）\n\n{top}\n\n"
               f"历史雷达：\n\n{history_index(report_dir, 'reports/releases')}")
    update_readme("RELEASES", summary)
    return 0


# ── RSS 订阅 ──────────────────────────────────────────────────────────────────
SITE = "https://suzukirenz.github.io/muse/"
FEED_SECTIONS = {
    "security": ("🚨 漏洞与泄露简报", "已被在野利用的漏洞、高危漏洞公告、"
                 "数据泄露事件与安全新闻"),
    "trending": ("⭐ GitHub 每日热榜", "GitHub Trending 每日热榜 Top 20"),
    "radar": ("🔥 全网热点雷达", "微博/知乎/B站/抖音/头条/百度/澎湃/IT之家"
              "热榜聚合，关键词命中高亮"),
    "ai": ("🤖 AI 生态日报", "Hacker News、HuggingFace、arXiv、Product Hunt"),
    "releases": ("📦 星标 Release 雷达", "星标仓库近 7 天发布的新版本汇总"),
}


def xml_escape(text):
    return (str(text or "").replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def feed_item_summary(section, d):
    if section == "security":
        parts = [f"在野利用漏洞 {len(d.get('kev', []))} 个",
                 f"高危公告 {len(d.get('advisories', []))} 条",
                 f"泄露事件 {len(d.get('breaches', []))} 起"]
        top = [f"{v['vendor']} / {v['product']}（{v['cve']}，修复期限 "
               f"{v['due']}）" for v in d.get("kev", [])[:3]]
        return "；".join(parts) + ("。重点：" + "；".join(top) if top else "")
    if section == "trending":
        top = [f"{r['full_name']}（今日 +{r['today']}）"
               for r in d.get("trending", [])[:5]]
        return "今日 Top 5：" + "、".join(top)
    if section == "radar":
        hits = [it["title"] for p in d.get("platforms", [])
                for it in p["items"] if it.get("keywords")]
        return (f"{len(d.get('platforms', []))} 个平台热榜，关键词命中 "
                f"{len(hits)} 条" + ("：" + "；".join(hits[:5]) if hits else ""))
    if section == "ai":
        hn = d.get("hn", [])
        return (f"HN 头版 {len(hn)} 条、热门模型 {len(d.get('models', []))} 个、"
                f"论文 {len(d.get('papers', [])) + len(d.get('arxiv', []))} 篇"
                + (f"。HN 第一：{hn[0]['title']}" if hn else ""))
    if section == "releases":
        top = [f"{r['repo']} {r['tag']}" for r in d.get("releases", [])[:5]]
        return (f"近 7 天 {len(d.get('releases', []))} 个星标仓库发新版"
                + ("：" + "、".join(top) if top else ""))
    return ""


def rss_xml(title, description, self_url, items):
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
             "<channel>",
             f"<title>{xml_escape(title)}</title>",
             f"<link>{SITE}</link>",
             f"<description>{xml_escape(description)}</description>",
             "<language>zh-CN</language>",
             f'<atom:link href="{xml_escape(self_url)}" rel="self" '
             'type="application/rss+xml"/>']
    for it in items:
        lines += ["<item>",
                  f"<title>{xml_escape(it['title'])}</title>",
                  f"<link>{xml_escape(it['link'])}</link>",
                  f'<guid isPermaLink="false">{xml_escape(it["guid"])}</guid>',
                  f"<pubDate>{it['pub_date']}</pubDate>",
                  f"<description>{xml_escape(it['description'])}"
                  "</description>",
                  "</item>"]
    lines += ["</channel>", "</rss>", ""]
    return "\n".join(lines)


def write_feeds():
    """生成 RSS：docs/feed.xml 全合订 + docs/feeds/<栏目>.xml 分栏目。"""
    from email.utils import format_datetime
    index_file = DATA_DIR / "index.json"
    if not index_file.exists():
        return
    try:
        index = json.loads(index_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return
    all_items = []
    feeds_dir = ROOT / "docs" / "feeds"
    feeds_dir.mkdir(parents=True, exist_ok=True)
    for section, (name, desc) in FEED_SECTIONS.items():
        items = []
        for date in (index.get(section) or [])[:14]:
            path = DATA_DIR / section / f"{date}.json"
            if not path.exists():
                continue
            try:
                d = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            when = datetime.strptime(date, "%Y-%m-%d").replace(
                hour=9, tzinfo=CST)
            items.append({
                "title": f"{name} · {date}",
                "link": f"{SITE}#{section}",
                "guid": f"muse-{section}-{date}",
                "pub_date": format_datetime(when),
                "description": feed_item_summary(section, d),
                "date": date})
        (feeds_dir / f"{section}.xml").write_text(
            rss_xml(f"Muse 每日简报 · {name}", desc,
                    f"{SITE}feeds/{section}.xml", items), encoding="utf-8")
        all_items += items
    all_items.sort(key=lambda x: x["date"], reverse=True)
    (ROOT / "docs" / "feed.xml").write_text(
        rss_xml("Muse 每日简报",
                "漏洞简报、GitHub 热榜、热点雷达、AI 日报、星标动态，"
                "每天北京时间 09:00 统一更新",
                f"{SITE}feed.xml", all_items[:50]), encoding="utf-8")
    print(f"[RSS] feed.xml（{min(len(all_items), 50)} 条）+ "
          f"{len(FEED_SECTIONS)} 个分栏目 feed 已生成")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    modes = {"security": main_security, "trending": main_trending,
             "radar": main_radar, "ai": main_ai, "releases": main_releases}
    if mode in modes:
        rc = modes[mode]()
        write_feeds()
        return rc
    if mode == "all":
        rc = 0
        for fn in modes.values():
            try:
                rc = fn() or rc
            except Exception as exc:
                print(f"[统一更新] {fn.__name__} 失败：{exc}")
                rc = 1
        write_feeds()
        return rc
    print("用法：python3 scripts/daily_digest.py "
          "security|trending|radar|ai|releases|all", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
