#!/usr/bin/env bash
# ==============================================================================
# Wrapper dieu phoi tu dong hoa hoan toan CIS RHEL 9 Benchmark v3.0.0
# Thuc thi tren Controller (WSL2 / Linux), thu thap log + JSON + OpenSCAP -> HTML/MD
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Bat buoc export ANSIBLE_CONFIG vi tren /mnt/d/ (WSL2 777), Ansible tu bo qua ./ansible.cfg
export ANSIBLE_CONFIG="$SCRIPT_DIR/ansible.cfg"

INVENTORY="inventory.ini"
LIMIT_HOSTS=""
TAGS_ARG=""
ASK_BECOME=0
MODE="standard"       # standard | full | demo | verify-only | harden-only | cleanup-drift
DO_DRIFT=0
DRIFT_PACKAGES=0
DO_OPENSCAP=0
DO_FUNCTIONAL=0
DO_IDEMPOTENCY=1
SKIP_AIDE=0
STRICT_MODE=0

usage() {
  cat <<'EOF'
Su dung: ./run_demo.sh [che do & tuy chon]

Che do chinh:
  (mac dinh)        Verify Before -> Harden #1 -> Harden #2 (Idempotency) -> Verify After -> Report
  --demo            Drift -> Verify Before -> Harden #1 -> Harden #2 -> Verify After -> Functional -> Report
  --full            Verify Before -> OpenSCAP Before -> Harden #1 -> Harden #2 -> Verify After -> Functional -> OpenSCAP After -> Report
  --verify-only     Chi kiem tra 31 muc CIS va sinh bao cao
  --harden-only     Chi chay playbook.yml (ap dung cau hinh)
  --cleanup-drift   Chi don cac tep tao gia cua simulate_drift.yml

Tuy chon ghep them:
  --drift           Chay simulate_drift.yml truoc khi Verify Before
  --drift-packages  Cho phep simulate_drift.yml cai goi telnet/bluez (khi dung voi --drift)
  --openscap        Bat quet OpenSCAP truoc va sau Hardening
  --functional      Bat 7 bai kiem thu hanh vi thuc te sau Hardening
  --quick           Bo qua buoc khoi tao DB AIDE (/usr/sbin/aide --init) de demo nhanh
  --no-idempotency  Khong chay Harden lan 2
  --strict          Tra ve exit code 1 neu con bat ky muc FAIL hoac Idempotency changed > 0
  -i <file>         Chi dinh file inventory (mac dinh: inventory.ini)
  --limit <hosts>   Gioi han node chay (vd: rhel-node1)
  --tags <tags>     Loc tag Ansible (vd: phase5 hoac cis_5_2_4)
  -K                Hoi mat khau sudo khi ket noi node
  -h, --help        Hien thi huong dan nay
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full) MODE="full"; DO_OPENSCAP=1; DO_FUNCTIONAL=1; shift ;;
    --demo) MODE="demo"; DO_DRIFT=1; DO_FUNCTIONAL=1; shift ;;
    --verify-only) MODE="verify-only"; shift ;;
    --harden-only) MODE="harden-only"; shift ;;
    --cleanup-drift) MODE="cleanup-drift"; shift ;;
    --drift) DO_DRIFT=1; shift ;;
    --drift-packages) DRIFT_PACKAGES=1; shift ;;
    --openscap) DO_OPENSCAP=1; shift ;;
    --functional) DO_FUNCTIONAL=1; shift ;;
    --quick) SKIP_AIDE=1; shift ;;
    --no-idempotency) DO_IDEMPOTENCY=0; shift ;;
    --strict) STRICT_MODE=1; shift ;;
    -i) INVENTORY="${2:-}"; shift 2 ;;
    --limit) LIMIT_HOSTS="${2:-}"; shift 2 ;;
    --tags) TAGS_ARG="${2:-}"; shift 2 ;;
    -K|--ask-become-pass) ASK_BECOME=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Tham so khong hop le: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# --- Kiem tra moi truong Controller ---
for cmd in ansible-playbook ansible-galaxy python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[LOI] Khong tim thay '$cmd' tren may Controller." >&2
    exit 1
  fi
done

if [ ! -f "$INVENTORY" ]; then
  echo "[LOI] Khong tim thay file inventory '$INVENTORY'." >&2
  echo "      Hay tao tu mau: cp inventory.ini.example inventory.ini && nano inventory.ini" >&2
  exit 1
fi

if ! ansible-galaxy collection list 2>/dev/null | grep -q 'ansible\.posix'; then
  echo "[LOI] Thieu Ansible collection 'ansible.posix'." >&2
  echo "      Hay cai dat: ansible-galaxy collection install -r requirements.yml" >&2
  exit 1
fi

COMMON_ARGS=(-i "$INVENTORY")
[ -n "$LIMIT_HOSTS" ] && COMMON_ARGS+=(--limit "$LIMIT_HOSTS")
[ "$ASK_BECOME" -eq 1 ] && COMMON_ARGS+=(-K)

TAG_ARGS=()
[ -n "$TAGS_ARG" ] && TAG_ARGS=(--tags "$TAGS_ARG")

if [ "$MODE" = "cleanup-drift" ]; then
  echo "[INFO] Dang don cac tep tao gia cua simulate_drift..."
  ansible-playbook "${COMMON_ARGS[@]}" simulate_drift.yml --tags cleanup
  exit $?
fi

RUN_TS="$(date +%Y%m%d_%H%M%S)"
RUN_DIR="$SCRIPT_DIR/results/$RUN_TS"
LOG_DIR="$RUN_DIR/logs"
mkdir -p "$RUN_DIR/raw" "$RUN_DIR/openscap" "$LOG_DIR"

echo "=================================================================="
echo " CIS RHEL 9 v3.0.0 - Automation Pipeline ($MODE)"
echo " Inventory : $INVENTORY"
echo " Run Dir   : $RUN_DIR"
echo "=================================================================="

run_step() {
  local name="$1" log_file="$2"
  shift 2
  echo
  echo ">>> [$(date +%H:%M:%S)] $name"
  "$@" 2>&1 | tee "$log_file"
  local rc=${PIPESTATUS[0]}
  if [ "$rc" -ne 0 ]; then
    echo "[CANH BAO] Buoc '$name' ket thuc voi ma loi $rc (xem $log_file)" >&2
  fi
  return "$rc"
}

OVERALL_RC=0

if [ "$MODE" = "verify-only" ]; then
  run_step "Verify CIS (31 test cases)" "$LOG_DIR/01_verify.log" \
    ansible-playbook "${COMMON_ARGS[@]}" "${TAG_ARGS[@]}" verify.yml \
    -e "cis_run_dir=$RUN_DIR" -e "verify_stage=standalone" -e "cis_generate_report=true" || OVERALL_RC=1
  exit "$OVERALL_RC"
fi

if [ "$MODE" = "harden-only" ]; then
  EXTRA_AIDE=()
  [ "$SKIP_AIDE" -eq 1 ] && EXTRA_AIDE=(-e "cis_skip_aide_init=true")
  run_step "Hardening CIS (playbook.yml)" "$LOG_DIR/01_harden.log" \
    ansible-playbook "${COMMON_ARGS[@]}" "${TAG_ARGS[@]}" "${EXTRA_AIDE[@]}" playbook.yml || exit $?
  exit 0
fi

# --- Luong day du / demo ---
if [ "$DO_DRIFT" -eq 1 ]; then
  DRIFT_EXTRA=(-e "cis_drift_install_packages=$([ "$DRIFT_PACKAGES" -eq 1 ] && echo true || echo false)")
  run_step "Mo phong lech cau hinh an toan (simulate_drift)" "$LOG_DIR/00_drift.log" \
    ansible-playbook "${COMMON_ARGS[@]}" "${DRIFT_EXTRA[@]}" simulate_drift.yml --tags drift || exit $?
fi

run_step "Verify Before (truoc Hardening)" "$LOG_DIR/01_verify_before.log" \
  ansible-playbook "${COMMON_ARGS[@]}" "${TAG_ARGS[@]}" verify.yml \
  -e "cis_run_dir=$RUN_DIR" -e "verify_stage=before" -e "cis_generate_report=false" || OVERALL_RC=1

if [ "$DO_OPENSCAP" -eq 1 ]; then
  run_step "OpenSCAP Scan Before" "$LOG_DIR/02_openscap_before.log" \
    ansible-playbook "${COMMON_ARGS[@]}" openscap_scan.yml \
    -e "cis_run_dir=$RUN_DIR" -e "scan_stage=before" -e "cis_generate_report=false" || OVERALL_RC=1
fi

HARDEN_ARGS=("${COMMON_ARGS[@]}" "${TAG_ARGS[@]}")
[ "$SKIP_AIDE" -eq 1 ] && HARDEN_ARGS+=(-e "cis_skip_aide_init=true")

run_step "Hardening Lan 1 (Ap dung cau hinh CIS)" "$LOG_DIR/03_harden_run1.log" \
  ansible-playbook "${HARDEN_ARGS[@]}" playbook.yml || OVERALL_RC=1

python3 "$SCRIPT_DIR/scripts/generate_report.py" \
  --parse-recap "$LOG_DIR/03_harden_run1.log" \
  --out "$RUN_DIR/raw/harden_run1_recap.json" \
  --label "harden_run1"

IDEM_OK=1
if [ "$DO_IDEMPOTENCY" -eq 1 ]; then
  run_step "Hardening Lan 2 (Kiem chung Idempotency)" "$LOG_DIR/04_harden_run2_idempotency.log" \
    ansible-playbook "${HARDEN_ARGS[@]}" playbook.yml || OVERALL_RC=1

  python3 "$SCRIPT_DIR/scripts/generate_report.py" \
    --parse-recap "$LOG_DIR/04_harden_run2_idempotency.log" \
    --out "$RUN_DIR/raw/idempotency_recap.json" \
    --label "idempotency"

  IDEM_OK="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(1 if d.get("idempotent_pass") else 0)' "$RUN_DIR/raw/idempotency_recap.json")"
fi

run_step "Verify After (sau Hardening)" "$LOG_DIR/05_verify_after.log" \
  ansible-playbook "${COMMON_ARGS[@]}" "${TAG_ARGS[@]}" verify.yml \
  -e "cis_run_dir=$RUN_DIR" -e "verify_stage=after" -e "cis_generate_report=false" || OVERALL_RC=1

if [ "$DO_FUNCTIONAL" -eq 1 ]; then
  run_step "Functional Behavior Tests" "$LOG_DIR/06_functional_test.log" \
    ansible-playbook "${COMMON_ARGS[@]}" functional_test.yml \
    -e "cis_run_dir=$RUN_DIR" -e "cis_generate_report=false" || OVERALL_RC=1
fi

if [ "$DO_OPENSCAP" -eq 1 ]; then
  run_step "OpenSCAP Scan After" "$LOG_DIR/07_openscap_after.log" \
    ansible-playbook "${COMMON_ARGS[@]}" openscap_scan.yml \
    -e "cis_run_dir=$RUN_DIR" -e "scan_stage=after" -e "cis_generate_report=false" || OVERALL_RC=1
fi

echo
echo ">>> [$(date +%H:%M:%S)] Sinh bao cao tong hop HTML / Markdown / JSON..."
python3 "$SCRIPT_DIR/scripts/generate_report.py" --run-dir "$RUN_DIR"

FINAL_FAILS="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["final_summary"]["total_fail"])' "$RUN_DIR/report.json")"

if [ "$FINAL_FAILS" -gt 0 ]; then
  echo "[KET QUA] Con $FINAL_FAILS muc FAIL sau khi Hardening!" >&2
  OVERALL_RC=1
fi

if [ "$DO_IDEMPOTENCY" -eq 1 ] && [ "$IDEM_OK" -ne 1 ]; then
  echo "[KET QUA] Kiem chung Idempotency KHONG DAT (changed > 0 hoac failed > 0)." >&2
  [ "$STRICT_MODE" -eq 1 ] && OVERALL_RC=1
fi

if [ "$STRICT_MODE" -eq 1 ] && [ "$OVERALL_RC" -ne 0 ]; then
  exit 1
fi
exit "$OVERALL_RC"
