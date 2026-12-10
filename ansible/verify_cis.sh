#!/usr/bin/env bash
# ==============================================================================
# CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0 - Automated Audit Script
# Pham vi: 31 muc Automated (25 Level 1 Server + 6 Level 2 Server)
# Chay doc lap tren node RHEL 9 hoac duoc goi tu Ansible role cis_verify.
#
# Cach dung:
#   sudo bash verify_cis.sh                     # In bang PASS/FAIL ra terminal
#   sudo bash verify_cis.sh --json              # Xuat JSON chuan ra stdout
#   sudo bash verify_cis.sh --only 1.2.1.2,5.2.4
#   sudo bash verify_cis.sh --phase 5 --level L1
# ==============================================================================

set -uo pipefail

# --- Tham so cau hinh mac dinh (co the ghi de qua bien moi truong) ---
CIS_APPROVED_NTP="${CIS_APPROVED_NTP:-2.rhel.pool.ntp.org}"
CIS_FAILLOCK_DENY_MAX="${CIS_FAILLOCK_DENY_MAX:-5}"
CIS_PWQUALITY_MINLEN="${CIS_PWQUALITY_MINLEN:-14}"
CIS_LOG_DENIED_VALUES="${CIS_LOG_DENIED_VALUES:-all,unicast,broadcast,multicast}"
CIS_CRYPTO_DISALLOWED="${CIS_CRYPTO_DISALLOWED:-LEGACY}"

# --- Tham so CLI ---
OUTPUT_JSON=0
NO_FAIL=0
FILTER_ONLY=""
FILTER_PHASES=""
FILTER_LEVEL=""

usage() {
  cat <<'EOF'
Su dung: verify_cis.sh [tuy chon]
  --json                 Xuat ket qua dinh dang JSON ra stdout
  --only <id1,id2,...>   Chi chay cac muc CIS chi dinh (vd: 1.2.1.2,5.2.4)
  --phase <1-7>          Chi chay cac muc thuoc phase (co the cach bang dau phay)
  --level <L1|L2>        Chi chay cac muc Level 1 (L1) hoac Level 2 (L2)
  --no-fail              Luon tra ve exit code 0 ke ca khi co muc FAIL
  -h, --help             Hien thi huong dan nay
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --json) OUTPUT_JSON=1; shift ;;
    --no-fail) NO_FAIL=1; shift ;;
    --only) FILTER_ONLY="${2:-}"; shift 2 ;;
    --phase) FILTER_PHASES="${2:-}"; shift 2 ;;
    --level) FILTER_LEVEL="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Tham so khong hop le: $1" >&2; usage >&2; exit 2 ;;
  esac
done

PY_BIN="$(command -v python3 || command -v /usr/libexec/platform-python || true)"
RESULTS_FILE="$(mktemp /tmp/cis_verify_results.XXXXXX)"
trap 'rm -f "$RESULTS_FILE"' EXIT

b64_encode() {
  printf '%s' "$1" | base64 | tr -d '\n'
}

should_run() {
  local cid="$1" phase="$2" level="$3"
  if [ -n "$FILTER_ONLY" ]; then
    case ",$FILTER_ONLY," in
      *,"$cid",*) ;;
      *) return 1 ;;
    esac
  fi
  if [ -n "$FILTER_PHASES" ]; then
    case ",$FILTER_PHASES," in
      *,"$phase",*) ;;
      *) return 1 ;;
    esac
  fi
  if [ -n "$FILTER_LEVEL" ] && [ "${FILTER_LEVEL^^}" != "${level^^}" ]; then
    return 1
  fi
  return 0
}

PASS_CNT=0
FAIL_CNT=0
WARN_CNT=0
L1_PASS=0
L1_TOTAL=0
L2_PASS=0
L2_TOTAL=0

record_result() {
  local cid="$1" phase="$2" level="$3" title="$4" status="$5" expected="$6" actual="$7" note="$8" evidence="$9"
  case "$status" in
    PASS) PASS_CNT=$((PASS_CNT + 1)) ;;
    FAIL) FAIL_CNT=$((FAIL_CNT + 1)) ;;
    WARN) WARN_CNT=$((WARN_CNT + 1)) ;;
  esac
  if [ "$level" = "L1" ]; then
    L1_TOTAL=$((L1_TOTAL + 1))
    [ "$status" = "PASS" ] && L1_PASS=$((L1_PASS + 1))
  else
    L2_TOTAL=$((L2_TOTAL + 1))
    [ "$status" = "PASS" ] && L2_PASS=$((L2_PASS + 1))
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$cid" "$phase" "$level" \
    "$(b64_encode "$title")" \
    "$status" \
    "$(b64_encode "$expected")" \
    "$(b64_encode "$actual")" \
    "$(b64_encode "$note")" \
    "$(printf '%b' "$evidence" | base64 | tr -d '\n')" >> "$RESULTS_FILE"
}

csv_contains() {
  local csv="$1" needle="$2"
  local item
  IFS=',' read -r -a _arr <<< "$csv"
  for item in "${_arr[@]}"; do
    item="$(echo "$item" | xargs)"
    if [ "${item,,}" = "${needle,,}" ]; then
      return 0
    fi
  done
  return 1
}

# ==============================================================================
# Helper kiem tra tham so sysctl (PDF v3.0.0: runtime + systemd-sysctl --cat-config)
# ==============================================================================
check_sysctl_param() {
  local cid="$1" phase="$2" level="$3" title="$4" param="$5" expected_val="$6"
  local expected="runtime=${expected_val} va cau hinh sysctl hieu luc=${expected_val}"
  local runtime="" status="PASS" note="" ev=""
  runtime="$(sysctl -n "$param" 2>/dev/null | xargs || true)"
  ev="\$ sysctl -n ${param}\n${runtime:-<khong co>}\n"

  local sysctl_bin=""
  sysctl_bin="$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null || readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)"

  local l_grep="${param//./(\\.|\\/)}"
  local -a files=("/etc/sysctl.conf")
  if [ -n "$sysctl_bin" ]; then
    while IFS= read -r fname; do
      local fpath=""
      fpath="$(readlink -e "${fname//# /}" 2>/dev/null || true)"
      if [ -n "$fpath" ] && ! grep -Psiq -- "(^|\s)${fpath}\b" <<< "${files[*]}"; then
        files+=("$fpath")
      fi
    done < <("$sysctl_bin" --cat-config 2>/dev/null | tac | grep -Psio '^\h*#\h*/[^#\n\r\h]+\.conf\b' || true)
  fi

  local file_matches="" found_expected=0 bad_etc=""
  local lf=""
  for lf in "${files[@]}"; do
    [ -f "$lf" ] || continue
    local opt val
    opt="$(grep -Psio "^\h*${l_grep}\h*=\h*\H+\b" "$lf" 2>/dev/null | tail -n1 || true)"
    if [ -n "$opt" ]; then
      val="$(cut -d= -f2- <<< "$opt" | xargs)"
      file_matches="${file_matches} - ${param} = ${val} (${lf})\n"
      [ "$val" = "$expected_val" ] && found_expected=1
      case "$lf" in
        /etc/sysctl.conf|/etc/sysctl.d/*)
          if [ "$val" != "$expected_val" ]; then
            bad_etc="${bad_etc}${lf}(${val}) "
          fi
          ;;
      esac
    fi
  done

  # Kiem tra gia tri hieu luc cuoi cung tu systemd-sysctl --cat-config
  local eff_val=""
  if [ -n "$sysctl_bin" ]; then
    eff_val="$("$sysctl_bin" --cat-config 2>/dev/null | grep -Psio "^\h*${l_grep}\h*=\h*\H+\b" | tail -n1 | cut -d= -f2- | xargs || true)"
  fi
  if [ -z "$eff_val" ] && [ -f /etc/sysctl.conf ]; then
    eff_val="$(grep -Psio "^\h*${l_grep}\h*=\h*\H+\b" /etc/sysctl.conf 2>/dev/null | tail -n1 | cut -d= -f2- | xargs || true)"
  fi

  ev="${ev}\nCac tep sysctl khai bao:\n${file_matches:- <khong tim thay>\n}Hieu luc persistent: ${eff_val:-<khong co>}"

  if [ "$runtime" != "$expected_val" ]; then
    status="FAIL"
    note="Gia tri runtime la '${runtime:-rong}', can '${expected_val}'"
  elif [ "$eff_val" != "$expected_val" ] && [ "$found_expected" -eq 0 -o -n "$eff_val" ]; then
    status="FAIL"
    note="Gia tri persistent hieu luc la '${eff_val:-khong co}', can '${expected_val}'"
  elif [ -n "$bad_etc" ]; then
    status="FAIL"
    note="Ton tai tep cau hinh khac gia tri chuan: ${bad_etc}"
  fi

  local actual="runtime=${runtime:-N/A}, persistent=${eff_val:-N/A}"
  record_result "$cid" "$phase" "$level" "$title" "$status" "$expected" "$actual" "$note" "$ev"
}

# ==============================================================================
# PHASE 1: INITIAL SETUP
# ==============================================================================
check_1_2_1_2() {
  local expected="gpgcheck=1 (hoac true/yes) toan cuc va khong co repo dat 0/false/no"
  local global_line="" global_val="" repo_bad="" status="PASS" note="" ev=""
  global_line="$(dnf config-manager --dump 2>/dev/null | grep -Pi '^\h*gpgcheck\h*=' | tail -n1 || true)"
  if [ -z "$global_line" ] && [ -f /etc/dnf/dnf.conf ]; then
    global_line="$(grep -Pi '^\h*gpgcheck\h*=' /etc/dnf/dnf.conf 2>/dev/null | tail -n1 || true)"
  fi
  global_val="$(cut -d= -f2- <<< "$global_line" | xargs | tr '[:upper:]' '[:lower:]')"

  local -a rdirs=()
  local d
  for d in /etc/yum.repos.d /etc/yum/repos.d /etc/distro.repos.d; do
    [ -d "$d" ] && rdirs+=("$d")
  done
  if [ "${#rdirs[@]}" -gt 0 ]; then
    repo_bad="$(grep -Pris '^\h*gpgcheck\h*=\h*(0|false|no)\b' "${rdirs[@]}" 2>/dev/null || true)"
  fi

  ev="Global: ${global_line:-<khong co>}\nRepo vi pham:\n${repo_bad:-<khong co>}"
  if [[ ! "$global_val" =~ ^(1|true|yes)$ ]]; then
    status="FAIL"
    note="Cau hinh gpgcheck toan cuc khong bat (${global_val:-khong co})"
  elif [ -n "$repo_bad" ]; then
    status="FAIL"
    note="Co repository dat gpgcheck=0/false/no"
  fi
  local actual="global=${global_val:-N/A}, bad_repos=$(printf '%s' "$repo_bad" | grep -c . || true)"
  record_result "1.2.1.2" 1 "L1" "Ensure gpgcheck is configured" "$status" "$expected" "$actual" "$note" "$ev"
}

check_1_3_1_5() {
  local expected="SELINUX=enforcing va getenforce=Enforcing"
  local cfg_val="" run_val="" status="PASS" note="" ev=""
  cfg_val="$(grep -Phi '^\h*SELINUX\h*=' /etc/selinux/config 2>/dev/null | tail -n1 | cut -d= -f2- | xargs || true)"
  run_val="$(getenforce 2>/dev/null | xargs || true)"
  ev="\$ grep -Pi '^\h*SELINUX=' /etc/selinux/config\nSELINUX=${cfg_val:-<khong co>}\n\$ getenforce\n${run_val:-<khong co>}"

  if [ "${cfg_val,,}" != "enforcing" ] || [ "${run_val,,}" != "enforcing" ]; then
    status="FAIL"
    note="Can config=enforcing va runtime=Enforcing"
  fi
  record_result "1.3.1.5" 1 "L2" "Ensure the SELinux mode is enforcing" "$status" "$expected" "config=${cfg_val:-N/A}, runtime=${run_val:-N/A}" "$note" "$ev"
}

check_1_5_6() {
  check_sysctl_param "1.5.6" 1 "L1" "Ensure kernel.randomize_va_space is configured" "kernel.randomize_va_space" "2"
}

check_1_6_1() {
  local expected="Chinh sach ma hoa toan he thong khong phai ${CIS_CRYPTO_DISALLOWED}"
  local run_val="" cfg_val="" status="PASS" note="" ev=""
  run_val="$(update-crypto-policies --show 2>/dev/null | xargs || true)"
  cfg_val="$(grep -Pv '^\h*(#|$)' /etc/crypto-policies/config 2>/dev/null | xargs || true)"
  ev="\$ update-crypto-policies --show\n${run_val:-<N/A>}\n\$ cat /etc/crypto-policies/config\n${cfg_val:-<N/A>}"

  if csv_contains "$CIS_CRYPTO_DISALLOWED" "$run_val" || csv_contains "$CIS_CRYPTO_DISALLOWED" "$cfg_val"; then
    status="FAIL"
    note="He thong dang dung chinh sach khong an toan (${run_val:-$cfg_val})"
  fi
  record_result "1.6.1" 1 "L1" "Ensure system wide crypto policy is not legacy" "$status" "$expected" "active=${run_val:-N/A}, config=${cfg_val:-N/A}" "$note" "$ev"
}

# ==============================================================================
# PHASE 2: SERVICES
# ==============================================================================
check_2_1_15() {
  local expected="telnet-server chua cai (hoac telnet.socket khong enabled/active)"
  local pkg_out="" pkg_rc=0 en="" ac="" status="PASS" note="" ev=""
  pkg_out="$(rpm -q telnet-server 2>&1)" || pkg_rc=$?
  en="$(systemctl is-enabled telnet.socket 2>/dev/null || echo 'not-found')"
  ac="$(systemctl is-active telnet.socket 2>/dev/null || echo 'inactive')"
  ev="\$ rpm -q telnet-server\n${pkg_out}\n\$ systemctl is-enabled/is-active telnet.socket\nenabled=${en}, active=${ac}"

  local actual="not-installed"
  if [ "$pkg_rc" -eq 0 ]; then
    actual="installed (enabled=${en}, active=${ac})"
    if [ "$en" = "enabled" ] || [ "$ac" = "active" ]; then
      status="FAIL"
      note="telnet-server dang cai va telnet.socket dang bat/chay"
    else
      note="Goi telnet-server van cai (dependency) nhung telnet.socket da tat"
    fi
  fi
  record_result "2.1.15" 2 "L1" "Ensure telnet server services are not in use" "$status" "$expected" "$actual" "$note" "$ev"
}

check_2_2_3() {
  local expected="package telnet is not installed"
  local pkg_out="" pkg_rc=0 status="PASS" note=""
  pkg_out="$(rpm -q telnet 2>&1)" || pkg_rc=$?
  local actual="not-installed"
  if [ "$pkg_rc" -eq 0 ]; then
    status="FAIL"
    actual="installed (${pkg_out})"
    note="Goi telnet client van dang duoc cai dat"
  fi
  record_result "2.2.3" 2 "L1" "Ensure telnet client is not installed" "$status" "$expected" "$actual" "$note" "\$ rpm -q telnet\n${pkg_out}"
}

check_2_3_1() {
  local expected="Goi chrony da duoc cai dat"
  local pkg_out="" pkg_rc=0 status="PASS" note=""
  pkg_out="$(rpm -q chrony 2>&1)" || pkg_rc=$?
  local actual="${pkg_out}"
  if [ "$pkg_rc" -ne 0 ]; then
    status="FAIL"
    note="Chua cai dat goi chrony"
  fi
  record_result "2.3.1" 2 "L1" "Ensure time synchronization is in use" "$status" "$expected" "$actual" "$note" "\$ rpm -q chrony\n${pkg_out}"
}

check_2_3_2() {
  local expected="Co it nhat 1 server/pool thuoc [${CIS_APPROVED_NTP}] va khong co nguon la"
  local -a cfg_files=()
  [ -f /etc/chrony.conf ] && cfg_files+=("/etc/chrony.conf")
  if [ -f /etc/chrony.conf ]; then
    local incdir
    while IFS= read -r incdir; do
      [ -d "$incdir" ] || continue
      while IFS= read -r -d '' cf; do
        cfg_files+=("$cf")
      done < <(find "$incdir" -maxdepth 1 -type f \( -name '*.conf' -o -name '*.sources' \) -print0 2>/dev/null)
    done < <(grep -Pho '^\h*(?:confdir|sourcedir)\h+\K\S+' /etc/chrony.conf 2>/dev/null || true)
  fi

  local sources_found="" approved_hits="" unapproved_hits=""
  local f host line
  for f in "${cfg_files[@]}"; do
    while IFS= read -r line; do
      host="$(awk '{print $2}' <<< "$line")"
      sources_found="${sources_found}${f}: ${line}\n"
      if csv_contains "$CIS_APPROVED_NTP" "$host"; then
        approved_hits="${approved_hits}${host} "
      else
        unapproved_hits="${unapproved_hits}${host}(${f}) "
      fi
    done < <(grep -Ph '^\h*(server|pool)\h+\H+' "$f" 2>/dev/null || true)
  done

  local chronyd_en chronyd_ac tracking
  chronyd_en="$(systemctl is-enabled chronyd 2>/dev/null || echo 'unknown')"
  chronyd_ac="$(systemctl is-active chronyd 2>/dev/null || echo 'unknown')"
  tracking="$(chronyc tracking 2>/dev/null | grep -E 'Reference ID|Stratum|Leap status' || echo '<chronyc khong dong bo hoac offline>')"

  local status="PASS" note=""
  if [ -z "$approved_hits" ]; then
    status="FAIL"
    note="Khong tim thay nguon thoi gian duoc phe duyet (${CIS_APPROVED_NTP})"
  elif [ -n "$unapproved_hits" ]; then
    status="FAIL"
    note="Co nguon thoi gian ngoai danh sach phe duyet: ${unapproved_hits}"
  elif [ "$chronyd_en" != "enabled" ] || [ "$chronyd_ac" != "active" ]; then
    status="FAIL"
    note="chronyd khong o trang thai enabled/active (${chronyd_en}/${chronyd_ac})"
  fi

  local ev="Cac dong server/pool:\n${sources_found:-<khong co>\n}chronyd: enabled=${chronyd_en}, active=${chronyd_ac}\nchronyc tracking:\n${tracking}"
  local actual="approved=[${approved_hits:-none}], unapproved=[${unapproved_hits:-none}], chronyd=${chronyd_en}/${chronyd_ac}"
  record_result "2.3.2" 2 "L1" "Ensure chrony is configured" "$status" "$expected" "$actual" "$note" "$ev"
}

check_2_4_1_1() {
  local expected="crond.service o trang thai enabled va active"
  local en ac status="PASS" note=""
  en="$(systemctl list-unit-files 2>/dev/null | awk '$1~/^crond?\.service/{print $2}' | head -n1)"
  ac="$(systemctl list-units 2>/dev/null | awk '$1~/^crond?\.service/{print $3}' | head -n1)"
  [ -z "$en" ] && en="$(systemctl is-enabled crond 2>/dev/null || echo 'not-found')"
  [ -z "$ac" ] && ac="$(systemctl is-active crond 2>/dev/null || echo 'inactive')"
  if [ "$en" != "enabled" ] || [ "$ac" != "active" ]; then
    status="FAIL"
    note="crond can enabled va active"
  fi
  record_result "2.4.1.1" 2 "L1" "Ensure cron daemon is enabled and active" "$status" "$expected" "enabled=${en}, active=${ac}" "$note" "crond: enabled=${en}, active=${ac}"
}

# ==============================================================================
# PHASE 3: NETWORK
# ==============================================================================
check_3_1_3() {
  local expected="bluez chua cai (hoac bluetooth.service khong enabled/active)"
  local pkg_out="" pkg_rc=0 en="" ac="" status="PASS" note="" ev=""
  pkg_out="$(rpm -q bluez 2>&1)" || pkg_rc=$?
  en="$(systemctl is-enabled bluetooth.service 2>/dev/null || echo 'not-found')"
  ac="$(systemctl is-active bluetooth.service 2>/dev/null || echo 'inactive')"
  ev="\$ rpm -q bluez\n${pkg_out}\n\$ bluetooth.service: enabled=${en}, active=${ac}"

  local actual="not-installed"
  if [ "$pkg_rc" -eq 0 ]; then
    actual="installed (enabled=${en}, active=${ac})"
    if [ "$en" = "enabled" ] || [ "$ac" = "active" ]; then
      status="FAIL"
      note="bluez dang cai va bluetooth.service dang bat/chay"
    else
      note="Goi bluez van cai (dependency) nhung bluetooth.service da tat"
    fi
  fi
  record_result "3.1.3" 3 "L1" "Ensure bluetooth services are not in use" "$status" "$expected" "$actual" "$note" "$ev"
}

check_3_3_1_1() {
  check_sysctl_param "3.3.1.1" 3 "L2" "Ensure net.ipv4.ip_forward is configured" "net.ipv4.ip_forward" "0"
}

check_3_3_1_12() {
  check_sysctl_param "3.3.1.12" 3 "L1" "Ensure net.ipv4.conf.all.rp_filter is configured" "net.ipv4.conf.all.rp_filter" "1"
}

check_3_3_1_18() {
  check_sysctl_param "3.3.1.18" 3 "L1" "Ensure net.ipv4.tcp_syncookies is configured" "net.ipv4.tcp_syncookies" "1"
}

# ==============================================================================
# PHASE 4: HOST BASED FIREWALL
# ==============================================================================
check_4_1_1() {
  local expected="Goi firewalld da duoc cai dat"
  local pkg_out="" pkg_rc=0 status="PASS" note=""
  pkg_out="$(rpm -q firewalld 2>&1)" || pkg_rc=$?
  if [ "$pkg_rc" -ne 0 ]; then
    status="FAIL"
    note="Chua cai dat goi firewalld"
  fi
  record_result "4.1.1" 4 "L1" "Ensure firewalld is installed" "$status" "$expected" "$pkg_out" "$note" "\$ rpm -q firewalld\n${pkg_out}"
}

check_4_1_3() {
  local expected="firewalld.service o trang thai enabled va active"
  local en ac status="PASS" note=""
  en="$(systemctl is-enabled firewalld.service 2>/dev/null || echo 'not-found')"
  ac="$(systemctl is-active firewalld.service 2>/dev/null || echo 'inactive')"
  if [ "$en" != "enabled" ] || [ "$ac" != "active" ]; then
    status="FAIL"
    note="firewalld can enabled va active"
  fi
  record_result "4.1.3" 4 "L1" "Ensure firewalld.service is configured" "$status" "$expected" "enabled=${en}, active=${ac}" "$note" "firewalld: enabled=${en}, active=${ac}"
}

check_4_1_9() {
  local expected="nftables.service khong enabled/active; iptables-services va ufw chua cai"
  local nft_en nft_ac ipt_out ipt_rc=0 ufw_out ufw_rc=0 status="PASS" note=""
  nft_en="$(systemctl is-enabled nftables.service 2>/dev/null || echo 'not-found')"
  nft_ac="$(systemctl is-active nftables.service 2>/dev/null || echo 'inactive')"
  ipt_out="$(rpm -q iptables-services 2>&1)" || ipt_rc=$?
  ufw_out="$(rpm -q ufw 2>&1)" || ufw_rc=$?

  if [ "$nft_en" = "enabled" ] || [ "$nft_ac" = "active" ]; then
    status="FAIL"
    note="nftables.service van dang enabled/active (${nft_en}/${nft_ac})"
  elif [ "$ipt_rc" -eq 0 ] || [ "$ufw_rc" -eq 0 ]; then
    status="FAIL"
    note="Van con goi tuong lua xung dot (iptables-services hoac ufw)"
  fi
  local ev="nftables: enabled=${nft_en}, active=${nft_ac}\n${ipt_out}\n${ufw_out}"
  local actual="nftables=${nft_en}/${nft_ac}, ipt_rc=${ipt_rc}, ufw_rc=${ufw_rc}"
  record_result "4.1.9" 4 "L1" "Ensure conflicting firewall utilities are not in use with firewalld" "$status" "$expected" "$actual" "$note" "$ev"
}

check_4_1_10() {
  local expected="firewall-cmd --get-log-denied thuoc [${CIS_LOG_DENIED_VALUES}] (khac off)"
  local val="" rc=0 status="PASS" note=""
  val="$(firewall-cmd --get-log-denied 2>&1)" || rc=$?
  val="$(echo "$val" | xargs)"
  if [ "$rc" -ne 0 ]; then
    status="FAIL"
    note="Khong truy van duoc firewall-cmd --get-log-denied (firewalld co the dang tat)"
  elif ! csv_contains "$CIS_LOG_DENIED_VALUES" "$val"; then
    status="FAIL"
    note="LogDenied hien la '${val}', can mot trong [${CIS_LOG_DENIED_VALUES}]"
  fi
  record_result "4.1.10" 4 "L2" "Ensure firewalld logs denied packets" "$status" "$expected" "${val:-error}" "$note" "\$ firewall-cmd --get-log-denied (rc=${rc})\n${val}"
}

# ==============================================================================
# PHASE 5: ACCESS CONTROL
# ==============================================================================
check_sshd_param() {
  local cid="$1" title="$2" directive="$3" expected_val="$4"
  local expected="${directive} ${expected_val} (bao gom ngu canh Match neu co)"
  local eff_global eff_root eff_user match_blocks status="PASS" note="" ev=""
  eff_global="$(sshd -T 2>/dev/null | grep -i "^${directive} " | awk '{print $2}' | xargs || true)"
  eff_root="$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | grep -i "^${directive} " | awk '{print $2}' | xargs || true)"
  eff_user="$(sshd -T -C user=nobody,host=localhost,addr=127.0.0.1 2>/dev/null | grep -i "^${directive} " | awk '{print $2}' | xargs || true)"
  match_blocks="$(grep -RniE '^\s*Match\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null || true)"

  ev="sshd -T: ${directive}=${eff_global:-N/A}\nsshd -T (user=root): ${directive}=${eff_root:-N/A}\nsshd -T (user=nobody): ${directive}=${eff_user:-N/A}\nMatch blocks:\n${match_blocks:-<khong co>}"

  if [ "${eff_global,,}" != "${expected_val,,}" ] || [ "${eff_root,,}" != "${expected_val,,}" ] || [ "${eff_user,,}" != "${expected_val,,}" ]; then
    status="FAIL"
    note="Gia tri hieu luc khong phai '${expected_val}' (global=${eff_global}, root=${eff_root})"
  elif [ -n "$match_blocks" ]; then
    note="He thong co khoi Match trong sshd_config; gia tri mau deu dat '${expected_val}'"
  fi

  record_result "$cid" 5 "L1" "$title" "$status" "$expected" "global=${eff_global:-N/A}, root=${eff_root:-N/A}" "$note" "$ev"
}

check_5_1_20() {
  check_sshd_param "5.1.20" "Ensure sshd PermitEmptyPasswords is disabled" "permitemptypasswords" "no"
}

check_5_1_21() {
  check_sshd_param "5.1.21" "Ensure sshd PermitRootLogin is disabled" "permitrootlogin" "no"
}

check_5_2_4() {
  local expected="Co Defaults use_pty va khong co Defaults !use_pty"
  local has_pty no_pty status="PASS" note=""
  has_pty="$(grep -rPi '^\h*Defaults\h+([^#\n\r]+,\h*)?use_pty\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)"
  no_pty="$(grep -rPi '^\h*Defaults\h+([^#\n\r]+,\h*)?!use_pty\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)"

  if [ -z "$has_pty" ]; then
    status="FAIL"
    note="Chua cau hinh Defaults use_pty"
  elif [ -n "$no_pty" ]; then
    status="FAIL"
    note="Ton tai cau hinh xung dot !use_pty"
  fi
  local ev="use_pty:\n${has_pty:-<khong co>}\n!use_pty:\n${no_pty:-<khong co>}"
  local actual="use_pty=$([ -n "$has_pty" ] && echo yes || echo no), !use_pty=$([ -n "$no_pty" ] && echo found || echo none)"
  record_result "5.2.4" 5 "L1" "Ensure sudo commands use pty" "$status" "$expected" "$actual" "$note" "$ev"
}

check_5_3_3_1_1() {
  local expected="deny = 1..${CIS_FAILLOCK_DENY_MAX} trong faillock.conf va PAM khong ghi de"
  local deny_line deny_val pam_bad authsel status="PASS" note=""
  deny_line="$(grep -Pi '^\h*deny\h*=' /etc/security/faillock.conf 2>/dev/null | tail -n1 || true)"
  deny_val="$(sed -E 's/^[^=]*=\s*([0-9]+).*/\1/' <<< "$deny_line")"
  pam_bad="$(grep -Pn '^\h*auth\h+(requisite|required|sufficient)\h+pam_faillock\.so\h+([^#\n\r]+\h+)?deny\h*=\h*(0|[6-9]|[1-9][0-9]+)\b' /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || true)"
  authsel="$(authselect current 2>/dev/null || echo '<N/A>')"

  if [[ ! "$deny_val" =~ ^[0-9]+$ ]] || [ "$deny_val" -lt 1 ] || [ "$deny_val" -gt "$CIS_FAILLOCK_DENY_MAX" ]; then
    status="FAIL"
    note="deny trong faillock.conf la '${deny_val:-khong co}', can trong khoang 1..${CIS_FAILLOCK_DENY_MAX}"
  elif [ -n "$pam_bad" ]; then
    status="FAIL"
    note="PAM ghi de gia tri deny khong hop le"
  fi

  if ! grep -q 'with-faillock' <<< "$authsel"; then
    note="${note:+${note}; }Luu y: authselect chua bat with-faillock (muc 5.3.2.2 ngoai pham vi 31 muc)"
  fi
  local ev="faillock.conf: ${deny_line:-<khong co>}\nPAM overrides:\n${pam_bad:-<khong co>}\nauthselect current:\n${authsel}"
  record_result "5.3.3.1.1" 5 "L1" "Ensure password failed attempts lockout is configured" "$status" "$expected" "deny=${deny_val:-N/A}" "$note" "$ev"
}

check_5_3_3_2_2() {
  local expected="minlen >= ${CIS_PWQUALITY_MINLEN} trong pwquality.conf(.d) va PAM khong ghi de < ${CIS_PWQUALITY_MINLEN}"
  local -a pw_files=("/etc/security/pwquality.conf")
  if [ -d /etc/security/pwquality.conf.d ]; then
    while IFS= read -r -d '' f; do
      pw_files+=("$f")
    done < <(find /etc/security/pwquality.conf.d -maxdepth 1 -type f -name '*.conf' -print0 2>/dev/null | sort -z)
  fi

  local found_lines="" bad_vals="" good_found=0 eff_minlen=""
  local pf line val
  for pf in "${pw_files[@]}"; do
    [ -f "$pf" ] || continue
    while IFS= read -r line; do
      val="$(sed -E 's/^[^=]*=\s*([0-9]+).*/\1/' <<< "$line")"
      found_lines="${found_lines}${pf}: ${line}\n"
      if [[ "$val" =~ ^[0-9]+$ ]]; then
        eff_minlen="$val"
        if [ "$val" -lt "$CIS_PWQUALITY_MINLEN" ]; then
          bad_vals="${bad_vals}${pf}(${val}) "
        else
          good_found=1
        fi
      fi
    done < <(grep -Ph '^\h*minlen\h*=\h*[0-9]+\b' "$pf" 2>/dev/null || true)
  done

  local pam_bad="" pfile pline pval
  for pfile in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
    [ -f "$pfile" ] || continue
    while IFS= read -r pline; do
      pval="$(grep -Po 'minlen\h*=\h*\K[0-9]+' <<< "$pline" | tail -n1 || true)"
      if [[ "$pval" =~ ^[0-9]+$ ]] && [ "$pval" -lt "$CIS_PWQUALITY_MINLEN" ]; then
        pam_bad="${pam_bad}${pfile}: ${pline}\n"
      fi
    done < <(grep -Ph '^\h*password\h+(requisite|required|sufficient)\h+pam_pwquality\.so\b.*minlen\h*=' "$pfile" 2>/dev/null || true)
  done

  local status="PASS" note=""
  if [ "$good_found" -eq 0 ]; then
    status="FAIL"
    note="Chua dat minlen >= ${CIS_PWQUALITY_MINLEN}"
  elif [ -n "$bad_vals" ]; then
    status="FAIL"
    note="Ton tai file pwquality dat minlen < ${CIS_PWQUALITY_MINLEN}: ${bad_vals}"
  elif [ -n "$pam_bad" ]; then
    status="FAIL"
    note="PAM ghi de minlen < ${CIS_PWQUALITY_MINLEN}"
  fi
  local ev="pwquality:\n${found_lines:-<khong co>\n}PAM overrides:\n${pam_bad:-<khong co>}"
  record_result "5.3.3.2.2" 5 "L1" "Ensure password length is configured" "$status" "$expected" "minlen=${eff_minlen:-N/A}" "$note" "$ev"
}

# ==============================================================================
# PHASE 6: LOGGING AND AUDITING
# ==============================================================================
check_6_1_2_2() {
  local expected="rsyslog.service o trang thai enabled va active"
  local en ac status="PASS" note=""
  en="$(systemctl is-enabled rsyslog.service 2>/dev/null || echo 'not-found')"
  ac="$(systemctl is-active rsyslog.service 2>/dev/null || echo 'inactive')"
  if [ "$en" != "enabled" ] || [ "$ac" != "active" ]; then
    status="FAIL"
    note="rsyslog can enabled va active"
  fi
  record_result "6.1.2.2" 6 "L1" "Ensure rsyslog service is enabled and active" "$status" "$expected" "enabled=${en}, active=${ac}" "$note" "rsyslog: enabled=${en}, active=${ac}"
}

check_6_2_1_4() {
  local expected="auditd.service o trang thai enabled va active"
  local en ac status="PASS" note=""
  en="$(systemctl is-enabled auditd 2>/dev/null || echo 'not-found')"
  ac="$(systemctl is-active auditd 2>/dev/null || echo 'inactive')"
  if [ "$en" != "enabled" ] || [ "$ac" != "active" ]; then
    status="FAIL"
    note="auditd can enabled va active"
  fi
  record_result "6.2.1.4" 6 "L2" "Ensure auditd service is enabled and active" "$status" "$expected" "enabled=${en}, active=${ac}" "$note" "auditd: enabled=${en}, active=${ac}"
}

check_6_2_2_2() {
  local expected="max_log_file_action = keep_logs trong /etc/audit/auditd.conf"
  local line val status="PASS" note=""
  line="$(grep -Pi '^\h*max_log_file_action\h*=' /etc/audit/auditd.conf 2>/dev/null | tail -n1 || true)"
  val="$(cut -d= -f2- <<< "$line" | xargs)"
  if [ "${val,,}" != "keep_logs" ]; then
    status="FAIL"
    note="max_log_file_action hien la '${val:-khong co}', can 'keep_logs'"
  fi
  record_result "6.2.2.2" 6 "L2" "Ensure audit logs are not automatically deleted" "$status" "$expected" "${val:-N/A}" "$note" "${line:-<khong co>}"
}

check_6_2_3_2() {
  local expected="Rule user_emulation (execve/execveat) co trong rules.d va auditctl -l"
  local -a req_arches=()
  local arch
  if command -v ausyscall >/dev/null 2>&1; then
    for arch in b64 b32; do
      if ausyscall "$arch" execve >/dev/null 2>&1; then
        req_arches+=("$arch")
      fi
    done
  fi
  [ "${#req_arches[@]}" -eq 0 ] && req_arches=("b64")

  local rules_dump runtime_dump missing_disk="" missing_rt=""
  rules_dump="$(grep -Phs 'execve' /etc/audit/rules.d/*.rules 2>/dev/null || true)"
  runtime_dump="$(auditctl -l 2>/dev/null | grep -P 'execve' || true)"

  for arch in "${req_arches[@]}"; do
    if ! awk -v a="arch=${arch}" 'index($0,a) && ($0 ~ /euid!=uid/ || $0 ~ /uid!=euid/) && ($0 ~ /auid!=unset/ || $0 ~ /auid!=-1/ || $0 ~ /auid!=4294967295/) && $0 ~ /user_emulation/' <<< "$rules_dump" | grep -q .; then
      missing_disk="${missing_disk}${arch} "
    fi
    if ! awk -v a="arch=${arch}" 'index($0,a) && ($0 ~ /euid!=uid/ || $0 ~ /uid!=euid/) && ($0 ~ /auid!=unset/ || $0 ~ /auid!=-1/ || $0 ~ /auid!=4294967295/) && $0 ~ /user_emulation/' <<< "$runtime_dump" | grep -q .; then
      missing_rt="${missing_rt}${arch} "
    fi
  done

  local status="PASS" note=""
  if [ -n "$missing_disk" ] || [ -n "$missing_rt" ]; then
    status="FAIL"
    [ -n "$missing_disk" ] && note="Thieu rule trong rules.d (${missing_disk})"
    [ -n "$missing_rt" ] && note="${note:+${note}; }Chua nap rule trong auditctl -l (${missing_rt})"
  fi
  local ev="Supported arches: ${req_arches[*]}\nrules.d:\n${rules_dump:-<khong co>}\nauditctl -l:\n${runtime_dump:-<khong co>}"
  local actual="disk_ok=$([ -z "$missing_disk" ] && echo yes || echo no), runtime_ok=$([ -z "$missing_rt" ] && echo yes || echo no)"
  record_result "6.2.3.2" 6 "L2" "Ensure actions as another user are always logged" "$status" "$expected" "$actual" "$note" "$ev"
}

check_6_3_2() {
  local expected="Co lich AIDE (--check/--update) qua cron hoac systemd timer dang hoat dong"
  local pkg_out pkg_rc=0 cron_hits="" timer_hits=""
  pkg_out="$(rpm -q aide 2>&1)" || pkg_rc=$?

  local -a cron_paths=()
  local cp
  for cp in /var/spool/cron /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -e "$cp" ] && cron_paths+=("$cp")
  done
  if [ "${#cron_paths[@]}" -gt 0 ]; then
    cron_hits="$(grep -rEi 'aide[[:space:]]+(--check|--update)' "${cron_paths[@]}" 2>/dev/null || true)"
  fi

  local t en ac s
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    en="$(systemctl is-enabled "$t" 2>/dev/null || true)"
    ac="$(systemctl is-active "$t" 2>/dev/null || true)"
    [ "$en" = "enabled" ] || [ "$ac" = "active" ] || continue
    s="$(systemctl show -p Unit --value "$t" 2>/dev/null || true)"
    [ -z "$s" ] && s="${t%.timer}.service"
    if systemctl cat "$s" 2>/dev/null | grep -Eq 'ExecStart=.*aide[[:space:]]+(--check|--update)'; then
      timer_hits="${timer_hits}${t} -> ${s}\n"
    fi
  done < <(systemctl list-unit-files --type=timer --no-legend 2>/dev/null | awk '{print $1}' || true)

  local db_note="DB=/var/lib/aide/aide.db.gz(missing)"
  [ -f /var/lib/aide/aide.db.gz ] && db_note="DB=/var/lib/aide/aide.db.gz(present)"

  local status="PASS" note=""
  if [ "$pkg_rc" -ne 0 ]; then
    status="FAIL"
    note="Chua cai dat goi aide"
  elif [ -z "$cron_hits" ] && [ -z "$timer_hits" ]; then
    status="FAIL"
    note="Khong co lich cron hoac systemd timer cho AIDE"
  elif [ ! -f /var/lib/aide/aide.db.gz ]; then
    note="Da co lich AIDE; luu y DB /var/lib/aide/aide.db.gz chua khoi tao (co the do --quick)"
  fi

  local ev="Package: ${pkg_out}\n${db_note}\nCron:\n${cron_hits:-<khong co>}\nTimers:\n${timer_hits:-<khong co>}"
  local actual="aide_pkg=$([ "$pkg_rc" -eq 0 ] && echo installed || echo missing), cron=$([ -n "$cron_hits" ] && echo yes || echo no), timer=$([ -n "$timer_hits" ] && echo yes || echo no)"
  record_result "6.3.2" 6 "L1" "Ensure filesystem integrity is regularly checked" "$status" "$expected" "$actual" "$note" "$ev"
}

# ==============================================================================
# PHASE 7: SYSTEM MAINTENANCE
# ==============================================================================
check_7_1_1() {
  local expected="mode <= 0644, owner root:root tren /etc/passwd"
  local info mode owner grp status="PASS" note=""
  info="$(stat -Lc '%a:%U:%G' /etc/passwd 2>/dev/null || echo 'missing')"
  IFS=':' read -r mode owner grp <<< "$info"
  if [ "$info" = "missing" ] || [ "$owner" != "root" ] || [ "$grp" != "root" ] || [ $(( 8#$mode & 8#133 )) -ne 0 ]; then
    status="FAIL"
    note="Quyen hoac chu so huu /etc/passwd khong dat (${info})"
  fi
  record_result "7.1.1" 7 "L1" "Ensure access to /etc/passwd is configured" "$status" "$expected" "$info" "$note" "$(stat -Lc 'Access: (%#a/%A) Uid: (%u/%U) Gid: (%g/%G) %n' /etc/passwd 2>&1)"
}

check_7_1_5() {
  local expected="mode 0000, owner root:root tren /etc/shadow"
  local info mode owner grp status="PASS" note=""
  info="$(stat -Lc '%a:%U:%G' /etc/shadow 2>/dev/null || echo 'missing')"
  IFS=':' read -r mode owner grp <<< "$info"
  if [ "$info" = "missing" ] || [ "$owner" != "root" ] || [ "$grp" != "root" ] || [ $(( 8#$mode )) -ne 0 ]; then
    status="FAIL"
    note="Quyen hoac chu so huu /etc/shadow khong dat (${info})"
  fi
  record_result "7.1.5" 7 "L1" "Ensure access to /etc/shadow is configured" "$status" "$expected" "$info" "$note" "$(stat -Lc 'Access: (%#a/%A) Uid: (%u/%U) Gid: (%g/%G) %n' /etc/shadow 2>&1)"
}

check_7_1_11() {
  local expected="Khong co tep world-writable hay thu muc world-writable thieu sticky bit"
  local -a a_path=(-path "*/containers/storage/*" -o -path "*/containerd/*" -o -path "*/kubelet/*" -o -path "*/docker/*" -o -path "/sys/*" -o -path "/snap/*" -o -path "/boot/efi/*")
  local findings="" l_mount=""
  while IFS= read -r l_mount; do
    [ -n "$l_mount" ] || continue
    local out
    out="$(find "$l_mount" -mount -xdev \( "${a_path[@]}" \) -prune -o \( \( -type f -perm -0002 \) -o \( -type d -perm -0002 ! -perm -1000 \) \) -printf '%y %p\n' 2>/dev/null || true)"
    [ -n "$out" ] && findings="${findings}${out}\n"
  done < <(findmnt -Dkerno fstype,target | awk '($1 !~ /^[[:space:]]*(nfs|proc|cifs|smb|vfat|iso9660|efivarfs|selinuxfs|ncpfs)/ && $2 !~ /^(\/run|\/tmp|\/var\/tmp)(\/|$)/){print $2}')

  findings="$(printf '%b' "$findings" | sed '/^$/d')"
  local cnt=0 status="PASS" note=""
  if [ -n "$findings" ]; then
    cnt="$(printf '%s\n' "$findings" | wc -l | xargs)"
    status="FAIL"
    note="Phat hien ${cnt} tep/thu muc world-writable chua bao ve"
  fi
  local ev_out="<khong phat hien vi pham>"
  [ -n "$findings" ] && ev_out="$(printf '%s\n' "$findings" | head -n 30)"
  record_result "7.1.11" 7 "L1" "Ensure world writable files and directories are secured" "$status" "$expected" "violations=${cnt}" "$note" "$ev_out"
}

check_7_2_8() {
  local expected="Moi user tuong tac co thu muc home ton tai, dung owner va quyen <= 0750"
  local valid_shells issues="" checked_info=""
  valid_shells="^($(awk -F/ '$NF != "nologin" && $NF != "false" {print}' /etc/shells 2>/dev/null | sed -rn '/^\//{s,/,\\/,g;p}' | paste -s -d'|' -))$"
  local l_mask=$((8#0027))

  if [ "$valid_shells" != "^()$" ]; then
    local l_user l_home l_own l_mode
    while IFS=' ' read -r l_user l_home; do
      [ -n "$l_user" ] || continue
      if [ ! -d "$l_home" ]; then
        issues="${issues} - User '${l_user}' home '${l_home}' does not exist\n"
      else
        read -r l_own l_mode <<< "$(stat -Lc '%U %a' "$l_home" 2>/dev/null || echo 'unknown 777')"
        checked_info="${checked_info}${l_user}:${l_home}(${l_own},0${l_mode}) "
        if [ "$l_user" != "$l_own" ]; then
          issues="${issues} - User '${l_user}' home '${l_home}' owned by '${l_own}'\n"
        fi
        if [ $(( 8#$l_mode & l_mask )) -gt 0 ]; then
          issues="${issues} - User '${l_user}' home '${l_home}' mode 0${l_mode} > 0750\n"
        fi
      fi
    done < <(awk -v pat="$valid_shells" -F: '$NF ~ pat {print $1, $(NF-1)}' /etc/passwd)
  fi

  issues="$(printf '%b' "$issues" | sed '/^$/d')"
  local status="PASS" note=""
  if [ -n "$issues" ]; then
    status="FAIL"
    note="Co thu muc home nguoi dung tuong tac chua dat chuan"
  fi
  local ev="Checked: ${checked_info:-<none>}\nIssues:\n${issues:-<none>}"
  record_result "7.2.8" 7 "L1" "Ensure local interactive user home directories are configured" "$status" "$expected" "$([ -z "$issues" ] && echo "all_ok" || echo "violations_found")" "$note" "$ev"
}

# ==============================================================================
# Chay tat ca 31 checks theo bo loc
# ==============================================================================
ALL_CHECKS=(
  "1.2.1.2:1:L1:check_1_2_1_2"
  "1.3.1.5:1:L2:check_1_3_1_5"
  "1.5.6:1:L1:check_1_5_6"
  "1.6.1:1:L1:check_1_6_1"
  "2.1.15:2:L1:check_2_1_15"
  "2.2.3:2:L1:check_2_2_3"
  "2.3.1:2:L1:check_2_3_1"
  "2.3.2:2:L1:check_2_3_2"
  "2.4.1.1:2:L1:check_2_4_1_1"
  "3.1.3:3:L1:check_3_1_3"
  "3.3.1.1:3:L2:check_3_3_1_1"
  "3.3.1.12:3:L1:check_3_3_1_12"
  "3.3.1.18:3:L1:check_3_3_1_18"
  "4.1.1:4:L1:check_4_1_1"
  "4.1.3:4:L1:check_4_1_3"
  "4.1.9:4:L1:check_4_1_9"
  "4.1.10:4:L2:check_4_1_10"
  "5.1.20:5:L1:check_5_1_20"
  "5.1.21:5:L1:check_5_1_21"
  "5.2.4:5:L1:check_5_2_4"
  "5.3.3.1.1:5:L1:check_5_3_3_1_1"
  "5.3.3.2.2:5:L1:check_5_3_3_2_2"
  "6.1.2.2:6:L1:check_6_1_2_2"
  "6.2.1.4:6:L2:check_6_2_1_4"
  "6.2.2.2:6:L2:check_6_2_2_2"
  "6.2.3.2:6:L2:check_6_2_3_2"
  "6.3.2:6:L1:check_6_3_2"
  "7.1.1:7:L1:check_7_1_1"
  "7.1.5:7:L1:check_7_1_5"
  "7.1.11:7:L1:check_7_1_11"
  "7.2.8:7:L1:check_7_2_8"
)

for entry in "${ALL_CHECKS[@]}"; do
  IFS=':' read -r cid phase level fn <<< "$entry"
  if should_run "$cid" "$phase" "$level"; then
    "$fn"
  fi
done

HOST_NAME="$(hostname -f 2>/dev/null || hostname)"
OS_NAME="$(grep -Po '^PRETTY_NAME="\K[^"]+' /etc/os-release 2>/dev/null || uname -s)"
KERNEL_VER="$(uname -r)"
TS_ISO="$(date -Iseconds)"
TOTAL_CNT=$((PASS_CNT + FAIL_CNT + WARN_CNT))

if [ "$OUTPUT_JSON" -eq 1 ]; then
  if [ -n "$PY_BIN" ]; then
    RESULTS_FILE="$RESULTS_FILE" \
    HOST_NAME="$HOST_NAME" \
    OS_NAME="$OS_NAME" \
    KERNEL_VER="$KERNEL_VER" \
    TS_ISO="$TS_ISO" \
    PASS_CNT="$PASS_CNT" \
    FAIL_CNT="$FAIL_CNT" \
    WARN_CNT="$WARN_CNT" \
    TOTAL_CNT="$TOTAL_CNT" \
    L1_PASS="$L1_PASS" \
    L1_TOTAL="$L1_TOTAL" \
    L2_PASS="$L2_PASS" \
    L2_TOTAL="$L2_TOTAL" \
    "$PY_BIN" - <<'PY'
import base64, json, os

def dec(s):
    return base64.b64decode(s).decode("utf-8", errors="replace")

results = []
with open(os.environ["RESULTS_FILE"], encoding="utf-8") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        cid, phase, level, title_b, status, exp_b, act_b, note_b, ev_b = line.split("\t")
        results.append({
            "id": cid,
            "phase": int(phase),
            "level": level,
            "title": dec(title_b),
            "status": status,
            "expected": dec(exp_b),
            "actual": dec(act_b),
            "note": dec(note_b),
            "evidence": dec(ev_b),
        })

payload = {
    "host": os.environ["HOST_NAME"],
    "os": os.environ["OS_NAME"],
    "kernel": os.environ["KERNEL_VER"],
    "timestamp": os.environ["TS_ISO"],
    "summary": {
        "total": int(os.environ["TOTAL_CNT"]),
        "pass": int(os.environ["PASS_CNT"]),
        "fail": int(os.environ["FAIL_CNT"]),
        "warn": int(os.environ["WARN_CNT"]),
        "l1_pass": int(os.environ["L1_PASS"]),
        "l1_total": int(os.environ["L1_TOTAL"]),
        "l2_pass": int(os.environ["L2_PASS"]),
        "l2_total": int(os.environ["L2_TOTAL"]),
    },
    "results": results,
}
print(json.dumps(payload, ensure_ascii=False, indent=2))
PY
  else
    echo '{"error":"python3 is required for --json output"}' >&2
    exit 3
  fi
else
  if [ -t 1 ]; then
    C_GREEN='\033[0;32m'; C_RED='\033[0;31m'; C_YELLOW='\033[0;33m'; C_CYAN='\033[0;36m'; C_RESET='\033[0m'
  else
    C_GREEN=''; C_RED=''; C_YELLOW=''; C_CYAN=''; C_RESET=''
  fi
  printf "${C_CYAN}=== CIS RHEL 9 v3.0.0 Audit (%s | %s) ===${C_RESET}\n" "$HOST_NAME" "$OS_NAME"
  printf '%-10s %-3s %-6s %-48s %s\n' "CIS ID" "LVL" "STATUS" "TITLE" "ACTUAL / NOTE"
  printf '%s\n' "------------------------------------------------------------------------------------------------------------"
  while IFS=$'\t' read -r cid phase level title_b status exp_b act_b note_b ev_b; do
    [ -n "$cid" ] || continue
    title="$(printf '%s' "$title_b" | base64 -d)"
    actual="$(printf '%s' "$act_b" | base64 -d)"
    note="$(printf '%s' "$note_b" | base64 -d)"
    col="$C_GREEN"
    [ "$status" = "FAIL" ] && col="$C_RED"
    [ "$status" = "WARN" ] && col="$C_YELLOW"
    msg="$actual"
    [ -n "$note" ] && msg="${actual} | ${note}"
    printf "%-10s %-3s ${col}%-6s${C_RESET} %-48.48s %s\n" "$cid" "$level" "$status" "$title" "$msg"
  done < "$RESULTS_FILE"
  printf '%s\n' "------------------------------------------------------------------------------------------------------------"
  printf "Tong ket: %d/%d PASS (L1: %d/%d, L2: %d/%d) | FAIL: %d | WARN: %d\n" \
    "$PASS_CNT" "$TOTAL_CNT" "$L1_PASS" "$L1_TOTAL" "$L2_PASS" "$L2_TOTAL" "$FAIL_CNT" "$WARN_CNT"
fi

if [ "$NO_FAIL" -eq 0 ] && [ "$FAIL_CNT" -gt 0 ]; then
  exit 1
fi
exit 0
