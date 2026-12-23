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

漏洞泄露简报与 GitHub 每日热榜分开两份，由 GitHub Actions 每天自动抓取并推送到本仓库。\n\n📱 静态页面：https://suzukirenz.github.io/muse/

## 🚨 漏洞与泄露简报

每天北京时间 09:00 更新：已被在野利用的漏洞（CISA KEV，附修复期限）、
高危漏洞公告（GitHub Advisory，附修复版本）、数据泄露事件
（Have I Been Pwned）与安全新闻头条。当天有新增在野利用漏洞或 Critical
公告时，会另开一个 Issue 做升级提醒。

<!-- SECURITY:START -->
（等待首次生成）
<!-- SECURITY:END -->

## ⭐ GitHub 每日热榜

每天北京时间 09:10 更新：GitHub Trending 每日热榜 Top 20。

<!-- TRENDING:START -->
（等待首次生成）
<!-- TRENDING:END -->

## 说明

- 抓取脚本：`scripts/daily_digest.py security|trending`（仅 Python 标准库，来源全部免密钥）
- 工作流：`.github/workflows/daily-security.yml` 与 `.github/workflows/daily-trending.yml`，也可在 Actions 页面手动触发
- 单个来源抓取失败只会在简报里标注，不会让整份简报失败
"""


def update_readme(section, body):
    """只替换 README 里自己那一节的标记区块，另一节原样保留。"""
    start, end = f"<!-- {section}:START -->", f"<!-- {section}:END -->"
    content = README.read_text(encoding="utf-8") if README.exists() else ""
    if start not in content or end not in content:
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
    index = {"security": [], "trending": []}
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


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "security":
        return main_security()
    if mode == "trending":
        return main_trending()
    print("用法：python3 scripts/daily_digest.py security|trending", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
