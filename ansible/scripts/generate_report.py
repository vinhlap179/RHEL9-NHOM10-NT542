#!/usr/bin/env python3
"""
Tong hop ket qua tu verify_cis.sh, Ansible PLAY RECAP (Idempotency),
Functional Test va OpenSCAP thanh bao cao JSON, Markdown va HTML offline.
Chi su dung thu vien chuan Python 3 (khong phu thuoc goi ngoai).
"""

import argparse
import datetime
import glob
import html
import json
import os
import re
import shutil
import sys
from pathlib import Path

CONTROLS_META = [
    {"id": "1.2.1.2", "phase": 1, "phase_name": "Initial Setup", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 142, "title": "Ensure gpgcheck is configured"},
    {"id": "1.3.1.5", "phase": 1, "phase_name": "Initial Setup", "level": "L2", "level_note": "L2 Server / L2 Workstation", "pdf_page": 168, "title": "Ensure the SELinux mode is enforcing"},
    {"id": "1.5.6", "phase": 1, "phase_name": "Initial Setup", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 213, "title": "Ensure kernel.randomize_va_space is configured"},
    {"id": "1.6.1", "phase": 1, "phase_name": "Initial Setup", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 233, "title": "Ensure system wide crypto policy is not legacy"},
    {"id": "2.1.15", "phase": 2, "phase_name": "Services", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 338, "title": "Ensure telnet server services are not in use"},
    {"id": "2.2.3", "phase": 2, "phase_name": "Services", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 370, "title": "Ensure telnet client is not installed"},
    {"id": "2.3.1", "phase": 2, "phase_name": "Services", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 375, "title": "Ensure time synchronization is in use"},
    {"id": "2.3.2", "phase": 2, "phase_name": "Services", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 377, "title": "Ensure chrony is configured"},
    {"id": "2.4.1.1", "phase": 2, "phase_name": "Services", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 383, "title": "Ensure cron daemon is enabled and active"},
    {"id": "3.1.3", "phase": 3, "phase_name": "Network", "level": "L1", "level_note": "L1 Server / L2 Workstation", "pdf_page": 416, "title": "Ensure bluetooth services are not in use"},
    {"id": "3.3.1.1", "phase": 3, "phase_name": "Network", "level": "L2", "level_note": "L1 Workstation / L2 Server", "pdf_page": 444, "title": "Ensure net.ipv4.ip_forward is configured"},
    {"id": "3.3.1.12", "phase": 3, "phase_name": "Network", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 488, "title": "Ensure net.ipv4.conf.all.rp_filter is configured"},
    {"id": "3.3.1.18", "phase": 3, "phase_name": "Network", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 512, "title": "Ensure net.ipv4.tcp_syncookies is configured"},
    {"id": "4.1.1", "phase": 4, "phase_name": "Host Based Firewall", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 559, "title": "Ensure firewalld is installed"},
    {"id": "4.1.3", "phase": 4, "phase_name": "Host Based Firewall", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 563, "title": "Ensure firewalld.service is configured"},
    {"id": "4.1.9", "phase": 4, "phase_name": "Host Based Firewall", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 577, "title": "Ensure conflicting firewall utilities are not in use with firewalld"},
    {"id": "4.1.10", "phase": 4, "phase_name": "Host Based Firewall", "level": "L2", "level_note": "L2 Server / L2 Workstation", "pdf_page": 579, "title": "Ensure firewalld logs denied packets"},
    {"id": "5.1.20", "phase": 5, "phase_name": "Access Control", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 633, "title": "Ensure sshd PermitEmptyPasswords is disabled"},
    {"id": "5.1.21", "phase": 5, "phase_name": "Access Control", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 635, "title": "Ensure sshd PermitRootLogin is disabled"},
    {"id": "5.2.4", "phase": 5, "phase_name": "Access Control", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 648, "title": "Ensure sudo commands use pty"},
    {"id": "5.3.3.1.1", "phase": 5, "phase_name": "Access Control", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 696, "title": "Ensure password failed attempts lockout is configured"},
    {"id": "5.3.3.2.2", "phase": 5, "phase_name": "Access Control", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 709, "title": "Ensure password length is configured"},
    {"id": "6.1.2.2", "phase": 6, "phase_name": "Logging and Auditing", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 808, "title": "Ensure rsyslog service is enabled and active"},
    {"id": "6.2.1.4", "phase": 6, "phase_name": "Logging and Auditing", "level": "L2", "level_note": "L2 Server / L2 Workstation", "pdf_page": 862, "title": "Ensure auditd service is enabled and active"},
    {"id": "6.2.2.2", "phase": 6, "phase_name": "Logging and Auditing", "level": "L2", "level_note": "L2 Server / L2 Workstation", "pdf_page": 867, "title": "Ensure audit logs are not automatically deleted"},
    {"id": "6.2.3.2", "phase": 6, "phase_name": "Logging and Auditing", "level": "L2", "level_note": "L2 Server / L2 Workstation", "pdf_page": 882, "title": "Ensure actions as another user are always logged"},
    {"id": "6.3.2", "phase": 6, "phase_name": "Logging and Auditing", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 1021, "title": "Ensure filesystem integrity is regularly checked"},
    {"id": "7.1.1", "phase": 7, "phase_name": "System Maintenance", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 1034, "title": "Ensure access to /etc/passwd is configured"},
    {"id": "7.1.5", "phase": 7, "phase_name": "System Maintenance", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 1042, "title": "Ensure access to /etc/shadow is configured"},
    {"id": "7.1.11", "phase": 7, "phase_name": "System Maintenance", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 1054, "title": "Ensure world writable files and directories are secured"},
    {"id": "7.2.8", "phase": 7, "phase_name": "System Maintenance", "level": "L1", "level_note": "L1 Server / L1 Workstation", "pdf_page": 1077, "title": "Ensure local interactive user home directories are configured"},
]

META_BY_ID = {c["id"]: c for c in CONTROLS_META}


def parse_play_recap(log_path: Path, out_path: Path, label: str = "ansible"):
    """Parse Ansible PLAY RECAP tu log file thanh JSON chuan."""
    text = log_path.read_text(encoding="utf-8", errors="replace")
    ansi_re = re.compile(r"\x1b\[[0-9;]*m")
    clean = ansi_re.sub("", text)

    recap_idx = clean.rfind("PLAY RECAP")
    hosts = {}
    if recap_idx != -1:
        section = clean[recap_idx:]
        line_re = re.compile(
            r"^\s*([A-Za-z0-9._-]+)\s*:\s*"
            r"ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)"
            r"(?:\s+skipped=(\d+))?(?:\s+rescued=(\d+))?(?:\s+ignored=(\d+))?"
        )
        for line in section.splitlines()[1:]:
            m = line_re.match(line)
            if m:
                hosts[m.group(1)] = {
                    "ok": int(m.group(2)),
                    "changed": int(m.group(3)),
                    "unreachable": int(m.group(4)),
                    "failed": int(m.group(5)),
                    "skipped": int(m.group(6) or 0),
                    "rescued": int(m.group(7) or 0),
                    "ignored": int(m.group(8) or 0),
                }

    total_changed = sum(h["changed"] for h in hosts.values())
    total_failed = sum(h["failed"] for h in hosts.values())
    total_unreachable = sum(h["unreachable"] for h in hosts.values())
    payload = {
        "label": label,
        "hosts": hosts,
        "total_changed": total_changed,
        "total_failed": total_failed,
        "total_unreachable": total_unreachable,
        "idempotent_pass": bool(hosts) and total_changed == 0 and total_failed == 0 and total_unreachable == 0,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def collect_run_data(run_dir: Path):
    raw_dir = run_dir / "raw"
    verify_data = {}       # host -> stage -> parsed_json
    functional_data = {}   # host -> parsed_json
    openscap_data = {}     # host -> stage -> parsed_json
    recap_data = {}        # label -> parsed_json

    if raw_dir.is_dir():
        for p in sorted(raw_dir.glob("*_verify_*.json")):
            name = p.name[:-5]  # strip .json
            host, stage = name.rsplit("_verify_", 1)
            verify_data.setdefault(host, {})[stage] = load_json(p)

        for p in sorted(raw_dir.glob("*_functional.json")):
            host = p.name[: -len("_functional.json")]
            functional_data[host] = load_json(p)

        for p in sorted(raw_dir.glob("*_openscap_*.json")):
            name = p.name[:-5]
            host, stage = name.rsplit("_openscap_", 1)
            openscap_data.setdefault(host, {})[stage] = load_json(p)

        for key, fname in (("harden_run1", "harden_run1_recap.json"), ("idempotency", "idempotency_recap.json")):
            rp = raw_dir / fname
            if rp.is_file():
                recap_data[key] = load_json(rp)

    hosts = sorted(set(verify_data.keys()) | set(functional_data.keys()) | set(openscap_data.keys()))
    stages_present = []
    for st in ("before", "after", "standalone"):
        if any(st in verify_data.get(h, {}) for h in hosts):
            stages_present.append(st)

    # Index verify results per host/stage/id
    indexed = {}
    for h in hosts:
        indexed[h] = {}
        for st, payload in verify_data.get(h, {}).items():
            indexed[h][st] = {r["id"]: r for r in payload.get("results", [])}

    # Determine primary stage for final compliance KPI
    final_stage = "after" if "after" in stages_present else ("standalone" if "standalone" in stages_present else ("before" if "before" in stages_present else None))

    final_summary = {"hosts": {}, "all_pass": True, "total_checks": 0, "total_pass": 0, "total_fail": 0}
    if final_stage:
        for h in hosts:
            s = verify_data.get(h, {}).get(final_stage, {}).get("summary")
            if s:
                final_summary["hosts"][h] = s
                final_summary["total_checks"] += s.get("total", 0)
                final_summary["total_pass"] += s.get("pass", 0)
                final_summary["total_fail"] += s.get("fail", 0)
                if s.get("fail", 0) > 0:
                    final_summary["all_pass"] = False
    if not final_summary["hosts"]:
        final_summary["all_pass"] = False

    before_summary = {"hosts": {}, "total_checks": 0, "total_pass": 0, "total_fail": 0}
    if "before" in stages_present:
        for h in hosts:
            s = verify_data.get(h, {}).get("before", {}).get("summary")
            if s:
                before_summary["hosts"][h] = s
                before_summary["total_checks"] += s.get("total", 0)
                before_summary["total_pass"] += s.get("pass", 0)
                before_summary["total_fail"] += s.get("fail", 0)

    # Build unified 31-row matrix
    matrix = []
    for meta in CONTROLS_META:
        cid = meta["id"]
        row = dict(meta)
        row["hosts"] = {}
        row["changed_to_pass"] = False
        row["has_fail_final"] = False
        row["expected"] = ""
        for h in hosts:
            h_stages = {}
            for st in stages_present:
                rec = indexed.get(h, {}).get(st, {}).get(cid)
                if rec:
                    h_stages[st] = rec
                    if not row["expected"] and rec.get("expected"):
                        row["expected"] = rec["expected"]
            row["hosts"][h] = h_stages
            b_st = h_stages.get("before", {}).get("status")
            a_st = h_stages.get("after", {}).get("status")
            f_st = h_stages.get(final_stage, {}).get("status") if final_stage else None
            if b_st == "FAIL" and a_st == "PASS":
                row["changed_to_pass"] = True
            if f_st == "FAIL":
                row["has_fail_final"] = True
        matrix.append(row)

    return {
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "run_dir": str(run_dir),
        "run_id": run_dir.name,
        "hosts": hosts,
        "stages_present": stages_present,
        "final_stage": final_stage,
        "before_summary": before_summary,
        "final_summary": final_summary,
        "verify_raw": verify_data,
        "matrix": matrix,
        "recaps": recap_data,
        "functional": functional_data,
        "openscap": openscap_data,
    }


def generate_markdown(report: dict) -> str:
    hosts = report["hosts"]
    stages = report["stages_present"]
    lines = [
        f"# Báo cáo Tự động hóa CIS RHEL 9 Benchmark v3.0.0 (`{report['run_id']}`)",
        "",
        f"- **Thời điểm tạo:** `{report['generated_at']}`",
        f"- **Phạm vi:** 31 mục Automated (25 Level 1 Server + 6 Level 2 Server)",
        f"- **Danh sách node:** {', '.join(f'`{h}`' for h in hosts) if hosts else 'Chưa có dữ liệu'}",
        "",
        "## 1. Tổng hợp kết quả theo Node",
        "",
    ]

    if "before" in stages and "after" in stages:
        lines.append("| Node | OS | Before (PASS) | After (PASS) | Level 1 (After) | Level 2 (After) | FAIL còn lại |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
        for h in hosts:
            vb = report["verify_raw"].get(h, {}).get("before", {})
            va = report["verify_raw"].get(h, {}).get("after", {})
            sb, sa = vb.get("summary", {}), va.get("summary", {})
            os_name = va.get("os") or vb.get("os") or "RHEL 9"
            lines.append(
                f"| `{h}` | {os_name} | {sb.get('pass', 0)}/{sb.get('total', 0)} | "
                f"**{sa.get('pass', 0)}/{sa.get('total', 0)}** | "
                f"{sa.get('l1_pass', 0)}/{sa.get('l1_total', 0)} | "
                f"{sa.get('l2_pass', 0)}/{sa.get('l2_total', 0)} | {sa.get('fail', 0)} |"
            )
    elif report["final_stage"]:
        st = report["final_stage"]
        lines.append(f"| Node | OS | Stage (`{st}`) | Level 1 | Level 2 | FAIL |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
        for h in hosts:
            v = report["verify_raw"].get(h, {}).get(st, {})
            s = v.get("summary", {})
            lines.append(
                f"| `{h}` | {v.get('os', 'RHEL 9')} | **{s.get('pass', 0)}/{s.get('total', 0)}** | "
                f"{s.get('l1_pass', 0)}/{s.get('l1_total', 0)} | {s.get('l2_pass', 0)}/{s.get('l2_total', 0)} | {s.get('fail', 0)} |"
            )

    if report["recaps"]:
        lines.extend(["", "## 2. Kiểm chứng Idempotency (Ansible PLAY RECAP)", ""])
        lines.append("| Lần chạy | Node | ok | changed | failed | unreachable | Kết luận |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
        for key, label in (("harden_run1", "Lần 1 (Hardening)"), ("idempotency", "Lần 2 (Idempotency)")):
            rec = report["recaps"].get(key)
            if not rec:
                continue
            for h, st in rec.get("hosts", {}).items():
                verdict = "PASS (`changed=0`)" if (key == "idempotency" and st["changed"] == 0 and st["failed"] == 0) else ("OK" if st["failed"] == 0 else "FAIL")
                if key == "idempotency" and st["changed"] > 0:
                    verdict = f"FAIL (`changed={st['changed']}`)"
                lines.append(f"| {label} | `{h}` | {st['ok']} | {st['changed']} | {st['failed']} | {st['unreachable']} | {verdict} |")

    lines.extend(["", "## 3. Ma trận kiểm thử 31 mục CIS (v3.0.0)", ""])
    has_ba = ("before" in stages and "after" in stages)
    if has_ba:
        hdr = "| CIS ID | Phase | Level | Tên khuyến nghị | " + " | ".join(f"{h} (Before -> After)" for h in hosts) + " | Ghi chú |"
        sep = "| :--- | :---: | :---: | :--- | " + " | ".join(":---:" for _ in hosts) + " | :--- |"
    else:
        hdr = "| CIS ID | Phase | Level | Tên khuyến nghị | " + " | ".join(hosts) + " | Ghi chú |"
        sep = "| :--- | :---: | :---: | :--- | " + " | ".join(":---:" for _ in hosts) + " | :--- |"
    lines.extend([hdr, sep])

    for row in report["matrix"]:
        host_cols = []
        notes = []
        for h in hosts:
            hd = row["hosts"].get(h, {})
            if has_ba:
                b = hd.get("before", {}).get("status", "N/A")
                a = hd.get("after", {}).get("status", "N/A")
                host_cols.append(f"{b} -> **{a}**")
                n = hd.get("after", {}).get("note") or ""
            else:
                st = report["final_stage"]
                rec = hd.get(st, {}) if st else {}
                host_cols.append(f"**{rec.get('status', 'N/A')}**")
                n = rec.get("note") or ""
            if n:
                notes.append(f"{h}: {n}")
        lvl_str = f"`{row['level']}`"
        lines.append(
            f"| `{row['id']}` | P{row['phase']} | {lvl_str} | {row['title']} | "
            + " | ".join(host_cols)
            + f" | {'; '.join(notes) if notes else '-'} |"
        )

    if report["functional"]:
        lines.extend(["", "## 4. Kiểm thử hành vi thực tế (Functional Tests)", ""])
        lines.append("| Test ID | CIS | Mô tả | " + " | ".join(hosts) + " |")
        lines.append("| :--- | :--- | :--- | " + " | ".join(":---:" for _ in hosts) + " |")
        first_host = next(iter(report["functional"].values()))
        for idx, t in enumerate(first_host.get("tests", [])):
            cols = []
            for h in hosts:
                ht = report["functional"].get(h, {}).get("tests", [])
                rec = ht[idx] if idx < len(ht) else {}
                cols.append(f"**{rec.get('status', 'N/A')}** ({rec.get('detail', '')})")
            lines.append(f"| `{t['id']}` | `{t['cis_ref']}` | {t['name']} | " + " | ".join(cols) + " |")

    if report["openscap"]:
        lines.extend(["", "## 5. Đối chiếu OpenSCAP (`oscap`)", ""])
        lines.append("| Node | Stage | Trạng thái | Profile | Score | Pass / Fail / N/A | File báo cáo |")
        lines.append("| :--- | :--- | :---: | :--- | :---: | :---: | :--- |")
        for h in hosts:
            for st in ("before", "after", "standalone"):
                od = report["openscap"].get(h, {}).get(st)
                if not od:
                    continue
                cnt = od.get("counts", {})
                score = f"{od['score']}%" if od.get("score") is not None else "N/A"
                pfn = f"{cnt.get('pass', 0)} / {cnt.get('fail', 0)} / {cnt.get('notapplicable', 0)}"
                link = f"[HTML](openscap/{h}_openscap_{st}.html)" if od.get("status") == "COMPLETED" else od.get("reason", "-")
                lines.append(f"| `{h}` | `{st}` | {od.get('status')} | `{od.get('profile', '-')}` | {score} | {pfn} | {link} |")

    lines.append("")
    return "\n".join(lines)


def badge(status: str) -> str:
    s = (status or "N/A").upper()
    cls = {
        "PASS": "b-pass",
        "COMPLETED": "b-pass",
        "FAIL": "b-fail",
        "WARN": "b-warn",
        "SKIPPED": "b-warn",
        "L1": "b-l1",
        "L2": "b-l2",
    }.get(s, "b-na")
    return f'<span class="badge {cls}">{html.escape(s)}</span>'


def generate_html(report: dict) -> str:
    hosts = report["hosts"]
    stages = report["stages_present"]
    has_ba = "before" in stages and "after" in stages
    final_stage = report["final_stage"]

    # KPI computations
    fs = report["final_summary"]
    bs = report["before_summary"]
    final_rate = round((fs["total_pass"] / fs["total_checks"] * 100), 1) if fs["total_checks"] else 0.0
    before_rate = round((bs["total_pass"] / bs["total_checks"] * 100), 1) if bs["total_checks"] else None

    idem = report["recaps"].get("idempotency")
    if idem:
        idem_text = "PASS (changed=0)" if idem["idempotent_pass"] else f"FAIL (changed={idem['total_changed']}, failed={idem['total_failed']})"
        idem_cls = "kpi-ok" if idem["idempotent_pass"] else "kpi-bad"
    else:
        idem_text = "Chưa chạy"
        idem_cls = "kpi-muted"

    ft_pass = sum(f.get("summary", {}).get("pass", 0) for f in report["functional"].values())
    ft_total = sum(f.get("summary", {}).get("total", 0) for f in report["functional"].values())
    ft_fail = sum(f.get("summary", {}).get("fail", 0) for f in report["functional"].values())
    ft_text = f"{ft_pass}/{ft_total} PASS" if ft_total else "Chưa chạy"
    ft_cls = ("kpi-ok" if ft_fail == 0 else "kpi-bad") if ft_total else "kpi-muted"

    oscap_scores = []
    for h in hosts:
        sb = report["openscap"].get(h, {}).get("before", {}).get("score")
        sa = report["openscap"].get(h, {}).get("after", {}).get("score")
        ss = report["openscap"].get(h, {}).get("standalone", {}).get("score")
        if sb is not None and sa is not None:
            oscap_scores.append(f"{h}: {sb}% → {sa}%")
        elif ss is not None:
            oscap_scores.append(f"{h}: {ss}%")
        elif sa is not None:
            oscap_scores.append(f"{h}: {sa}%")
    oscap_kpi = "<br>".join(html.escape(x) for x in oscap_scores) if oscap_scores else "Chưa chạy / Bỏ qua"

    # Matrix rows
    table_rows_html = []
    for row in report["matrix"]:
        cid = row["id"]
        phase = row["phase"]
        level = row["level"]
        row_state = "fail" if row["has_fail_final"] else ("changed" if row["changed_to_pass"] else "pass")

        cells = []
        detail_blocks = []
        for h in hosts:
            hd = row["hosts"].get(h, {})
            if has_ba:
                b_rec = hd.get("before", {})
                a_rec = hd.get("after", {})
                b_st = b_rec.get("status", "N/A")
                a_st = a_rec.get("status", "N/A")
                cells.append(f'<td class="center">{badge(b_st)} <span class="arrow">→</span> {badge(a_st)}</td>')
            else:
                rec = hd.get(final_stage, {}) if final_stage else {}
                cells.append(f'<td class="center">{badge(rec.get("status", "N/A"))}</td>')

            stage_cards = []
            for st in stages:
                rec = hd.get(st)
                if not rec:
                    continue
                ev = html.escape(rec.get("evidence") or "")
                note_html = f'<div class="note"><b>Ghi chú:</b> {html.escape(rec["note"])}</div>' if rec.get("note") else ""
                stage_cards.append(
                    f'<div class="ev-card">'
                    f'<div class="ev-head"><span><b>{html.escape(h)}</b> [{html.escape(st.upper())}]</span> {badge(rec.get("status", "N/A"))}</div>'
                    f'<div class="kv"><b>Thực tế:</b> <code>{html.escape(rec.get("actual", ""))}</code></div>'
                    f'{note_html}'
                    f'<pre>{ev}</pre>'
                    f'</div>'
                )
            if stage_cards:
                detail_blocks.append("".join(stage_cards))

        expected_str = row.get("expected") or "-"
        table_rows_html.append(
            f'<tr class="ctrl-row" data-phase="{phase}" data-level="{level}" data-state="{row_state}" data-search="{html.escape((cid + " " + row["title"]).lower())}">'
            f'<td class="mono">{html.escape(cid)}</td>'
            f'<td class="center">P{phase}</td>'
            f'<td class="center">{badge(level)}<div class="sub">{html.escape(row["level_note"])}</div></td>'
            f'<td><div class="title">{html.escape(row["title"])}</div><div class="sub">CIS PDF v3.0.0 tr.{row["pdf_page"]}</div></td>'
            + "".join(cells)
            + f'<td><details><summary>Xem bằng chứng</summary><div class="details-body">'
              f'<div class="exp"><b>Kỳ vọng (CIS):</b> {html.escape(expected_str)}</div>'
              f'<div class="ev-grid">{"".join(detail_blocks)}</div>'
              f'</div></details></td>'
            f'</tr>'
        )

    host_headers = "".join(
        f'<th>{html.escape(h)}<div class="sub">{"Before → After" if has_ba else (final_stage or "Status")}</div></th>'
        for h in hosts
    )

    # Idempotency section
    recap_section = ""
    if report["recaps"]:
        r_rows = []
        for key, lbl in (("harden_run1", "Lần 1 — Hardening"), ("idempotency", "Lần 2 — Kiểm chứng Idempotency")):
            rec = report["recaps"].get(key)
            if not rec:
                continue
            for h, st in rec.get("hosts", {}).items():
                if key == "idempotency":
                    st_badge = badge("PASS" if (st["changed"] == 0 and st["failed"] == 0 and st["unreachable"] == 0) else "FAIL")
                else:
                    st_badge = badge("PASS" if (st["failed"] == 0 and st["unreachable"] == 0) else "FAIL")
                r_rows.append(
                    f'<tr><td>{lbl}</td><td class="mono">{html.escape(h)}</td>'
                    f'<td class="center">{st["ok"]}</td><td class="center"><b>{st["changed"]}</b></td>'
                    f'<td class="center">{st["failed"]}</td><td class="center">{st["unreachable"]}</td>'
                    f'<td class="center">{st["skipped"]}</td><td class="center">{st_badge}</td></tr>'
                )
        recap_section = (
            '<section class="card"><h2>2. Kiểm chứng Idempotency (Ansible PLAY RECAP)</h2>'
            '<div class="table-wrap"><table><thead><tr><th>Phiên chạy</th><th>Node</th><th>ok</th><th>changed</th><th>failed</th><th>unreachable</th><th>skipped</th><th>Đánh giá</th></tr></thead>'
            f'<tbody>{"".join(r_rows)}</tbody></table></div></section>'
        )

    # Functional section
    func_section = ""
    if report["functional"]:
        f_rows = []
        first_ft = next(iter(report["functional"].values())).get("tests", [])
        for idx, t in enumerate(first_ft):
            h_cells = []
            for h in hosts:
                ht = report["functional"].get(h, {}).get("tests", [])
                rec = ht[idx] if idx < len(ht) else {}
                h_cells.append(f'<td>{badge(rec.get("status", "N/A"))} <span class="sub">{html.escape(rec.get("detail", ""))}</span></td>')
            f_rows.append(
                f'<tr><td class="mono">{html.escape(t["id"])}</td><td class="mono">{html.escape(t["cis_ref"])}</td>'
                f'<td>{html.escape(t["name"])}</td>{"".join(h_cells)}</tr>'
            )
        f_hdr = "".join(f'<th>{html.escape(h)}</th>' for h in hosts)
        func_section = (
            '<section class="card"><h2>3. Kiểm thử hành vi thực tế (Functional Tests)</h2>'
            f'<div class="table-wrap"><table><thead><tr><th>Test ID</th><th>Mục CIS</th><th>Nội dung kiểm thử</th>{f_hdr}</tr></thead>'
            f'<tbody>{"".join(f_rows)}</tbody></table></div></section>'
        )

    # OpenSCAP section
    oscap_section = ""
    if report["openscap"]:
        o_rows = []
        for h in hosts:
            for st in ("before", "after", "standalone"):
                od = report["openscap"].get(h, {}).get(st)
                if not od:
                    continue
                cnt = od.get("counts", {})
                score = f"<b>{od['score']}%</b>" if od.get("score") is not None else "N/A"
                if od.get("status") == "COMPLETED":
                    links = (
                        f'<a href="openscap/{html.escape(h)}_openscap_{html.escape(st)}.html" target="_blank">Mở HTML Report</a> · '
                        f'<a href="openscap/{html.escape(h)}_openscap_{html.escape(st)}.xml" target="_blank">XML</a>'
                    )
                else:
                    links = html.escape(od.get("reason", "Skipped"))
                o_rows.append(
                    f'<tr><td class="mono">{html.escape(h)}</td><td class="center">{html.escape(st.upper())}</td>'
                    f'<td class="center">{badge(od.get("status", "N/A"))}</td><td class="mono small">{html.escape(od.get("profile", "-"))}</td>'
                    f'<td class="center">{score}</td>'
                    f'<td class="center">{cnt.get("pass", 0)} / {cnt.get("fail", 0)} / {cnt.get("notapplicable", 0)}</td>'
                    f'<td>{links}</td></tr>'
                )
        oscap_section = (
            '<section class="card"><h2>4. Đối chiếu chuẩn OpenSCAP (<code>oscap</code>)</h2>'
            '<div class="table-wrap"><table><thead><tr><th>Node</th><th>Stage</th><th>Trạng thái</th><th>Profile</th><th>Score</th><th>Pass / Fail / N/A</th><th>Báo cáo chi tiết</th></tr></thead>'
            f'<tbody>{"".join(o_rows)}</tbody></table></div></section>'
        )

    before_kpi = f"{bs['total_pass']}/{bs['total_checks']} ({before_rate}%)" if bs["total_checks"] else "Chưa chạy"
    after_kpi = f"{fs['total_pass']}/{fs['total_checks']} ({final_rate}%)" if fs["total_checks"] else "0/0"
    after_cls = "kpi-ok" if fs["all_pass"] and fs["total_checks"] > 0 else "kpi-bad"

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CIS RHEL 9 v3.0.0 Automation Report - {html.escape(report['run_id'])}</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --card2: #162032; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
    --pass: #22c55e; --fail: #ef4444; --warn: #f59e0b; --l1: #3b82f6; --l2: #a855f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
  .wrap {{ max-width: 1400px; margin: 0 auto; padding: 24px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 16px; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.5rem; color: #f8fafc; }}
  h2 {{ margin: 0 0 14px; font-size: 1.15rem; color: #f8fafc; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi-lbl {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); margin-bottom: 6px; }}
  .kpi-val {{ font-size: 1.25rem; font-weight: 700; }}
  .kpi-ok .kpi-val {{ color: var(--pass); }}
  .kpi-bad .kpi-val {{ color: var(--fail); }}
  .kpi-muted .kpi-val {{ color: var(--muted); font-size: 1rem; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 20px; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; }}
  select, input[type="text"] {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 0.9rem; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 10px 10px; text-align: left; vertical-align: top; }}
  th {{ background: var(--card2); color: #cbd5e1; font-weight: 600; position: sticky; top: 0; }}
  .center {{ text-align: center; white-space: nowrap; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; white-space: nowrap; }}
  .small {{ font-size: 0.78rem; }}
  .sub {{ font-size: 0.75rem; color: var(--muted); margin-top: 2px; font-weight: 400; }}
  .title {{ font-weight: 600; color: #f1f5f9; }}
  .arrow {{ color: var(--muted); margin: 0 4px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; letter-spacing: .02em; }}
  .b-pass {{ background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.35); }}
  .b-fail {{ background: rgba(239,68,68,.16); color: #f87171; border: 1px solid rgba(239,68,68,.35); }}
  .b-warn {{ background: rgba(245,158,11,.16); color: #fbbf24; border: 1px solid rgba(245,158,11,.35); }}
  .b-na {{ background: rgba(148,163,184,.16); color: #cbd5e1; border: 1px solid rgba(148,163,184,.3); }}
  .b-l1 {{ background: rgba(59,130,246,.16); color: #60a5fa; border: 1px solid rgba(59,130,246,.35); }}
  .b-l2 {{ background: rgba(168,85,247,.16); color: #c084fc; border: 1px solid rgba(168,85,247,.35); }}
  details summary {{ cursor: pointer; color: var(--accent); font-size: 0.85rem; user-select: none; }}
  .details-body {{ margin-top: 8px; padding: 10px; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; min-width: 340px; }}
  .exp {{ font-size: 0.82rem; margin-bottom: 8px; color: #cbd5e1; }}
  .ev-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 10px; }}
  .ev-card {{ background: var(--card2); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; }}
  .ev-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; font-size: 0.82rem; }}
  .kv, .note {{ font-size: 0.78rem; margin-bottom: 4px; color: #cbd5e1; }}
  pre {{ margin: 6px 0 0; padding: 8px; background: #090d16; border-radius: 4px; font-size: 0.75rem; overflow-x: auto; white-space: pre-wrap; word-break: break-word; color: #94a3b8; }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0</h1>
      <div class="meta">Phiên chạy: <b>{html.escape(report['run_id'])}</b> · Tạo lúc: {html.escape(report['generated_at'])} · Nodes: {html.escape(', '.join(hosts) if hosts else 'N/A')}</div>
    </div>
    <div class="meta">Phạm vi: <b>31 Automated Controls</b> (25 L1 + 6 L2 Server)</div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="kpi-lbl">Phạm vi kiểm tra</div><div class="kpi-val">31 mục</div><div class="sub">25 Level 1 + 6 Level 2 Server</div></div>
    <div class="kpi"><div class="kpi-lbl">Trước Hardening (Before)</div><div class="kpi-val">{html.escape(before_kpi)}</div><div class="sub">Tổng lượt đạt trên {len(hosts)} node</div></div>
    <div class="kpi {after_cls}"><div class="kpi-lbl">Sau Hardening ({html.escape(final_stage or 'N/A')})</div><div class="kpi-val">{html.escape(after_kpi)}</div><div class="sub">FAIL còn lại: {fs['total_fail']}</div></div>
    <div class="kpi {idem_cls}"><div class="kpi-lbl">Idempotency (Lần chạy 2)</div><div class="kpi-val">{html.escape(idem_text)}</div><div class="sub">Mục tiêu: changed=0, failed=0</div></div>
    <div class="kpi {ft_cls}"><div class="kpi-lbl">Functional Behavior Tests</div><div class="kpi-val">{html.escape(ft_text)}</div><div class="sub">Kiểm thử hành vi thực tế</div></div>
    <div class="kpi"><div class="kpi-lbl">OpenSCAP Score</div><div class="kpi-val" style="font-size:1rem;">{oscap_kpi}</div><div class="sub">Đối chiếu ssg-rhel9-ds.xml</div></div>
  </section>

  <section class="card">
    <h2>1. Kết quả chi tiết 31 Test Cases CIS</h2>
    <div class="filters">
      <select id="fPhase">
        <option value="all">Tất cả Phase (1–7)</option>
        <option value="1">Phase 1 - Initial Setup</option>
        <option value="2">Phase 2 - Services</option>
        <option value="3">Phase 3 - Network</option>
        <option value="4">Phase 4 - Firewall</option>
        <option value="5">Phase 5 - Access Control</option>
        <option value="6">Phase 6 - Logging & Auditing</option>
        <option value="7">Phase 7 - System Maintenance</option>
      </select>
      <select id="fLevel">
        <option value="all">Tất cả Level (L1 + L2)</option>
        <option value="L1">Chỉ Level 1 (25 mục)</option>
        <option value="L2">Chỉ Level 2 (6 mục)</option>
      </select>
      <select id="fState">
        <option value="all">Tất cả trạng thái</option>
        <option value="changed">Đã sửa (FAIL → PASS)</option>
        <option value="fail">Còn FAIL</option>
        <option value="pass">Đạt (PASS)</option>
      </select>
      <input type="text" id="fSearch" placeholder="Tìm theo mã CIS hoặc tên...">
      <span id="fCount" class="meta"></span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>CIS ID</th>
            <th class="center">Phase</th>
            <th class="center">Level</th>
            <th>Tên khuyến nghị</th>
            {host_headers}
            <th>Chi tiết &amp; Bằng chứng</th>
          </tr>
        </thead>
        <tbody>
          {"".join(table_rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  {recap_section}
  {func_section}
  {oscap_section}
</div>

<script>
(function() {{
  const fPhase = document.getElementById('fPhase');
  const fLevel = document.getElementById('fLevel');
  const fState = document.getElementById('fState');
  const fSearch = document.getElementById('fSearch');
  const fCount = document.getElementById('fCount');
  const rows = Array.from(document.querySelectorAll('.ctrl-row'));

  function applyFilter() {{
    const p = fPhase.value, l = fLevel.value, s = fState.value, q = fSearch.value.trim().toLowerCase();
    let shown = 0;
    rows.forEach(r => {{
      const okP = (p === 'all' || r.dataset.phase === p);
      const okL = (l === 'all' || r.dataset.level === l);
      const okS = (s === 'all' || (s === 'pass' ? r.dataset.state !== 'fail' : r.dataset.state === s));
      const okQ = (!q || r.dataset.search.includes(q));
      const vis = okP && okL && okS && okQ;
      r.classList.toggle('hidden', !vis);
      if (vis) shown++;
    }});
    fCount.textContent = `Hiển thị ${{shown}} / ${{rows.length}} mục`;
  }}

  [fPhase, fLevel, fState].forEach(el => el.addEventListener('change', applyFilter));
  fSearch.addEventListener('input', applyFilter);
  applyFilter();
}})();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description="CIS RHEL 9 Report Generator")
    parser.add_argument("--run-dir", help="Thu muc phien chay chua raw/")
    parser.add_argument("--parse-recap", help="Duong dan file log Ansible de parse PLAY RECAP")
    parser.add_argument("--out", help="Duong dan file JSON dau ra cho --parse-recap")
    parser.add_argument("--label", default="ansible", help="Nhan cho --parse-recap")
    args = parser.parse_args()

    if args.parse_recap:
        if not args.out:
            parser.error("--parse-recap yeu cau --out")
        res = parse_play_recap(Path(args.parse_recap), Path(args.out), args.label)
        print(f"Parsed PLAY RECAP ({args.label}): hosts={len(res['hosts'])}, changed={res['total_changed']}, failed={res['total_failed']}")
        return 0

    if not args.run_dir:
        parser.error("Can truyen --run-dir hoac --parse-recap")

    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    report = collect_run_data(run_dir)

    json_path = run_dir / "report.json"
    md_path = run_dir / "report.md"
    html_path = run_dir / "report.html"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(generate_markdown(report), encoding="utf-8")
    html_path.write_text(generate_html(report), encoding="utf-8")

    # Copy sang latest_report.* trong thu muc results/ neu phu hop (tranh symlink tren NTFS)
    if run_dir.parent.name == "results":
        shutil.copy2(html_path, run_dir.parent / "latest_report.html")
        shutil.copy2(md_path, run_dir.parent / "latest_report.md")

    fs = report["final_summary"]
    print("============================================================")
    print(f"Bao cao da sinh tai: {run_dir}")
    print(f"  - HTML : {html_path}")
    print(f"  - MD   : {md_path}")
    print(f"  - JSON : {json_path}")
    for h in report["hosts"]:
        bs = report["before_summary"]["hosts"].get(h)
        as_ = fs["hosts"].get(h, {})
        b_txt = f"{bs['pass']}/{bs['total']} -> " if bs else ""
        print(f"  * {h}: {b_txt}{as_.get('pass', 0)}/{as_.get('total', 0)} PASS (L1: {as_.get('l1_pass', 0)}/{as_.get('l1_total', 0)}, L2: {as_.get('l2_pass', 0)}/{as_.get('l2_total', 0)}, FAIL: {as_.get('fail', 0)})")
    if "idempotency" in report["recaps"]:
        id_r = report["recaps"]["idempotency"]
        print(f"  * Idempotency: {'PASS' if id_r['idempotent_pass'] else 'FAIL'} (changed={id_r['total_changed']}, failed={id_r['total_failed']})")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
