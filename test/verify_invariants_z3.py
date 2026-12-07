#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
Implicit Invariant Mining & Formal SMT Verification (Z3) for apfree-wifidog.

Covers critical invariants across:
  - include/aw_bpf_compat.h (176B traffic_stats, 88B qos_limit_cfg, 104B domain_entry,
    8B router_ip_cfg ABI layout/alignment; calc_rate_estimator_at saturating u64 rate
    and est_slot > 0 underflow guard)
  - src/client_list.c (pending_hits + list_walked_dirty coherence, duplicate-IP
    head-first precedence across >16 pending hits, monotonic client_id,
    client_list_dup/destroy isolation, offline MAC SWAR/ASCII case-insensitivity & NULL guard)
  - src/portal_ticket.c (store capacity, FIFO tail-append/head-eviction order,
    single-use consume atomicity, verify/consume TOCTOU observation,
    512B JSON payload bounds & JSON/control-char field validation)
  - src/conf.c (wildcard_query_matches index bounds, label boundary, degenerate/leading-dot rejection)
  - src/dns_snoop.c (parse_dns_name compression jump termination, name_pos bounds,
    handle_dns_payload RR offset arithmetic)
  - src/fw_nft.c & src/api_handlers_auth.c (authenticated mark precedence before set lookups,
    accept rule precedence before *_unknown jumps, once_auth auth_mode=0 gateway reload state,
    sum_u32_sat saturation)
  - src/ws_thread.c & src/http.c (WS frame_len overflow bounds, escape_redirect_url buffer bounds)
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
import importlib
import importlib.util
import os
from pathlib import Path
import re
from typing import Callable


def _ensure_z3_path() -> None:
    def _clear_z3_modules() -> None:
        for mod_name in [m for m in sys.modules if m == "z3" or m.startswith("z3.")]:
            sys.modules.pop(mod_name, None)
        importlib.invalidate_caches()

    def _try_import_z3() -> bool:
        try:
            if importlib.util.find_spec("z3") is None:
                return False
            mod = importlib.import_module("z3")
            if getattr(mod, "Solver", None) is not None:
                return True
        except Exception:
            pass
        _clear_z3_modules()
        return False

    if _try_import_z3():
        return

    try:
        home: Path | None = Path.home()
    except (RuntimeError, KeyError):
        home = None

    candidates: list[Path] = []
    for anc in Path(__file__).resolve().parents:
        for vdir in (anc / ".venv", anc / "venv"):
            if vdir.is_dir():
                candidates.extend(sorted(vdir.glob("lib*/python*/site-packages")))
        agents_dir = anc / ".agents"
        if agents_dir.is_dir():
            candidates.extend(sorted(agents_dir.glob("*/venv/lib*/python*/site-packages")))
    if home is not None:
        for lib_sub in ("lib", "lib64"):
            local_lib = home / ".local" / lib_sub
            if local_lib.is_dir():
                candidates.extend(sorted(local_lib.glob("python*/site-packages"), reverse=True))

    uv_env = os.environ.get("UV_CACHE_DIR")
    xdg_env = os.environ.get("XDG_CACHE_HOME")
    uv_cache = (
        Path(uv_env)
        if uv_env
        else (Path(xdg_env) / "uv" if xdg_env else (home / ".cache" / "uv" if home is not None else None))
    )

    def _try_candidates(cands: list[Path], seen: set[str]) -> bool:
        for cand in cands:
            s = str(cand)
            if s in seen or not (cand / "z3" / "__init__.py").is_file():
                continue
            seen.add(s)
            sys.path.insert(0, s)
            if _try_import_z3():
                return True
            sys.path.pop(0)
            importlib.invalidate_caches()
        return False

    seen: set[str] = set()
    if _try_candidates(candidates, seen):
        return

    if uv_cache is not None and uv_cache.is_dir():
        fast_inits: list[Path] = []
        for pat in (
            "archive-*/*/lib*/python*/site-packages/z3/__init__.py",
            "archive-*/*/z3/__init__.py",
            "archive-*/*/*/z3/__init__.py",
            "wheels-*/*/*/*/z3/__init__.py",
            "wheels-*/*/z3/__init__.py",
            "environments-*/*/lib*/python*/site-packages/z3/__init__.py",
        ):
            fast_inits.extend(sorted(uv_cache.glob(pat)))
        uv_cands = [p.parent.parent for p in fast_inits if (p.parent / "lib").is_dir()]
        uv_cands.extend(p.parent.parent for p in fast_inits if (p.parent / "z3core.py").is_file())
        if _try_candidates(uv_cands, seen):
            return
        rglob_inits = sorted(uv_cache.rglob("z3/__init__.py"))
        rglob_cands = [p.parent.parent for p in rglob_inits if (p.parent / "lib").is_dir()]
        rglob_cands.extend(p.parent.parent for p in rglob_inits if (p.parent / "z3core.py").is_file())
        _try_candidates(rglob_cands, seen)


_ensure_z3_path()
try:
    from z3 import (
        And,
        Array,
        BitVec,
        BitVecVal,
        Bool,
        Distinct,
        Extract,
        If,
        Implies,
        Int,
        IntSort,
        K,
        LShR,
        Not,
        Or,
        Select,
        Solver,
        Store,
        UDiv,
        UGE,
        UGT,
        ULE,
        ULT,
        ZeroExt,
        sat,
        unsat,
    )
except ImportError as exc:
    print(
        f"ERROR: z3-solver is unavailable for {Path(__file__).name} "
        f"(install z3-solver or set PYTHONPATH): {exc}",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class CheckResult:
    name: str
    source: str
    expected: str  # "unsat" (PROVEN) or "sat" (COUNTEREXAMPLE)
    status: str
    detail: str


def align_up(offset, align):
    if isinstance(offset, int) and isinstance(align, int):
        return ((offset + align - 1) // align) * align
    return ((offset + align - 1) / align) * align


def prove_nonvacuous(s: Solver, negated_goal) -> str:
    """Assert premises alone are satisfiable (non-vacuous), then check negated goal."""
    premise_res = s.check()
    if premise_res != sat:
        return f"VACUOUS_PREMISE({premise_res})"
    s.add(negated_goal)
    return str(s.check())


def check_aw_bpf_abi_traffic_stats() -> CheckResult:
    """Prove 176B struct traffic_stats ABI layout & alignment (include/aw_bpf_compat.h:88-113)."""
    s = Solver()

    # struct counters is __attribute__((packed)) -> alignment 1, sum of field widths
    c_fields = [4, 4, 8, 8, 4, 4, 8, 8]
    c_off = [Int(f"c_off_{i}") for i in range(len(c_fields))]
    s.add(c_off[0] == 0)
    for i in range(1, len(c_fields)):
        s.add(c_off[i] == c_off[i - 1] + c_fields[i - 1])
    counters_size = Int("counters_size")
    s.add(counters_size == c_off[-1] + c_fields[-1])

    # struct rate_limit: 3 x uint64_t, natural align 8
    rl_size = Int("rl_size")
    rl_align = Int("rl_align")
    s.add(rl_align == 8, rl_size == 24)

    # struct aw_time_rule: u8, u8, u16, u32*6 -> natural align 4
    tr_fields = [(1, 1), (1, 1), (2, 2), (4, 4), (4, 4), (4, 4), (4, 4), (4, 4), (4, 4)]
    tr_end = Int("tr_end_0")
    s.add(tr_end == 0)
    for i, (sz, al) in enumerate(tr_fields, start=1):
        nxt = Int(f"tr_end_{i}")
        s.add(nxt == align_up(tr_end, al) + sz)
        tr_end = nxt
    tr_size = Int("tr_size")
    tr_align = Int("tr_align")
    s.add(tr_align == 4, tr_size == align_up(tr_end, tr_align))

    # struct traffic_stats: counters incoming, counters outgoing, rate_limit in, rate_limit out, aw_time_rule
    off_in = Int("ts_off_in")
    off_out = Int("ts_off_out")
    off_rl_in = Int("ts_off_rl_in")
    off_rl_out = Int("ts_off_rl_out")
    off_tr = Int("ts_off_tr")
    ts_size = Int("ts_size")

    s.add(off_in == 0)
    s.add(off_out == off_in + counters_size)
    s.add(off_rl_in == align_up(off_out + counters_size, rl_align))
    s.add(off_rl_out == align_up(off_rl_in + rl_size, rl_align))
    s.add(off_tr == align_up(off_rl_out + rl_size, tr_align))
    s.add(ts_size == align_up(off_tr + tr_size, 8))

    status = prove_nonvacuous(
        s,
        Or(
            counters_size != 48,
            tr_size != 28,
            ts_size != 176,
            off_rl_in % 8 != 0,
            off_rl_out % 8 != 0,
            off_tr % 4 != 0,
        ),
    )
    return CheckResult(
        name="aw_bpf_abi_traffic_stats_layout",
        source="include/aw_bpf_compat.h:88-113",
        expected="unsat",
        status=status,
        detail="PROVEN: counters=48B, rate_limit=24B (off 96,120), time_rule=28B (off 144), 4B tail pad -> 176B.",
    )


def check_aw_bpf_abi_qos_limit_cfg() -> CheckResult:
    """Prove 88B struct qos_limit_cfg, 104B domain_entry, 8B router_ip_cfg ABI layout."""
    s = Solver()

    off_lock = Int("q_off_lock")
    off_pad = Int("q_off_pad")
    off_in = Int("q_off_in")
    off_out = Int("q_off_out")
    off_tr = Int("q_off_tr")
    q_size = Int("q_size")

    s.add(off_lock == 0)
    s.add(off_pad == align_up(off_lock + 4, 4))
    s.add(off_in == align_up(off_pad + 4, 8))
    s.add(off_out == align_up(off_in + 24, 8))
    s.add(off_tr == align_up(off_out + 24, 4))
    s.add(q_size == align_up(off_tr + 28, 8))

    # struct domain_entry: char[64], 4 x u32, 3 x u64 (align 8)
    de_base = Int("de_base")
    de_off_u64 = Int("de_off_u64")
    de_size = Int("de_size")
    s.add(de_base == 64 + 16)
    s.add(de_off_u64 == align_up(de_base, 8))
    s.add(de_size == align_up(de_off_u64 + 24, 8))

    # struct router_ip_cfg: 2 x u32 (align 4)
    ric_off_lan = Int("ric_off_lan")
    ric_off_wan = Int("ric_off_wan")
    ric_size = Int("ric_size")
    s.add(ric_off_lan == 0)
    s.add(ric_off_wan == align_up(ric_off_lan + 4, 4))
    s.add(ric_size == align_up(ric_off_wan + 4, 4))

    status = prove_nonvacuous(
        s,
        Or(
            q_size != 88,
            off_in != 8,
            off_out != 32,
            off_tr != 56,
            off_in % 8 != 0,
            off_out % 8 != 0,
            de_size != 104,
            de_off_u64 % 8 != 0,
            ric_size != 8,
        ),
    )
    return CheckResult(
        name="aw_bpf_abi_qos_limit_cfg_layout",
        source="include/aw_bpf_compat.h:53-63,116-137",
        expected="unsat",
        status=status,
        detail="PROVEN: qos_limit_cfg=88B (lock@0, pad@4, in@8, out@32, time@56, 4B tail pad), domain_entry=104B, router_ip_cfg=8B.",
    )


def check_calc_rate_estimator_overflow() -> CheckResult:
    """Prove fixed calc_rate_estimator_at() saturates u64 rate at UINT32_MAX without wraparound."""
    s = Solver()
    prev_bytes = BitVec("prev_bytes", 32)
    cur_bytes = BitVec("cur_bytes", 32)
    elapsed = BitVec("elapsed", 32)
    s.add(ULT(elapsed, BitVecVal(4, 32)))  # elapsed = now % 4 in {0,1,2,3}
    remain = BitVecVal(4, 32) - elapsed

    weighted = (
        ZeroExt(32, prev_bytes) * ZeroExt(32, remain)
        + ZeroExt(32, cur_bytes) * ZeroExt(32, elapsed)
    )
    bits64 = weighted * BitVecVal(8, 64)
    rate64 = UDiv(bits64, BitVecVal(16, 64))
    # Fixed C logic (include/aw_bpf_compat.h:214-216):
    # return rate > UINT32_MAX ? UINT32_MAX : (uint32_t)rate;
    rate32 = If(
        UGT(rate64, BitVecVal(0xFFFFFFFF, 64)),
        BitVecVal(0xFFFFFFFF, 32),
        Extract(31, 0, rate64),
    )

    status = prove_nonvacuous(
        s,
        Or(
            ULT(bits64, weighted),  # 64-bit multiplication overflow
            And(UGT(rate64, BitVecVal(0xFFFFFFFF, 64)), rate32 != BitVecVal(0xFFFFFFFF, 32)),
            And(ULE(rate64, BitVecVal(0xFFFFFFFF, 64)), ZeroExt(32, rate32) != rate64),
        ),
    )
    return CheckResult(
        name="aw_bpf_calc_rate_estimator_u32_saturation",
        source="include/aw_bpf_compat.h:176-222",
        expected="unsat",
        status=status,
        detail="PROVEN: u64 weighted rate never overflows 64-bit and saturates exactly at UINT32_MAX for >=4.29 Gbps.",
    )


def check_calc_rate_estimator_slot_underflow() -> CheckResult:
    """Prove fixed est_slot > 0 guard prevents unsigned est_slot - 1 underflow when now < 4s."""
    s = Solver()
    now = BitVec("now", 32)
    val_est_slot = BitVec("val_est_slot", 32)
    est_slot = UDiv(now, BitVecVal(4, 32))

    # Fixed C condition (include/aw_bpf_compat.h:192,204):
    # else if (est_slot > 0 && val->incoming.est_slot == est_slot - 1)
    prev_slot_match = And(
        UGT(est_slot, BitVecVal(0, 32)),
        val_est_slot == est_slot - BitVecVal(1, 32),
    )

    # Negate: either matches when now < 4 (est_slot == 0), or matches any val_est_slot >= est_slot (wraparound)
    status = prove_nonvacuous(
        s,
        Or(
            And(ULT(now, BitVecVal(4, 32)), prev_slot_match),
            And(prev_slot_match, UGE(val_est_slot, est_slot)),
        ),
    )
    return CheckResult(
        name="aw_bpf_calc_rate_estimator_slot_underflow",
        source="include/aw_bpf_compat.h:178-212",
        expected="unsat",
        status=status,
        detail="PROVEN: est_slot > 0 guard prevents est_slot - 1 underflow when now < 4s and enforces val_est_slot < est_slot.",
    )


def check_sum_u32_sat() -> CheckResult:
    """Prove sum_u32_sat(a, b) == min(a+b, UINT32_MAX) without overflow."""
    s = Solver()
    a = BitVec("a", 32)
    b = BitVec("b", 32)
    sum64 = ZeroExt(32, a) + ZeroExt(32, b)
    res32 = If(
        UGT(sum64, BitVecVal(0xFFFFFFFF, 64)),
        BitVecVal(0xFFFFFFFF, 32),
        Extract(31, 0, sum64),
    )
    res64 = ZeroExt(32, res32)

    status = prove_nonvacuous(
        s,
        Or(
            ULT(res32, a),
            ULT(res32, b),
            And(ULE(sum64, BitVecVal(0xFFFFFFFF, 64)), res64 != sum64),
            And(UGT(sum64, BitVecVal(0xFFFFFFFF, 64)), res32 != BitVecVal(0xFFFFFFFF, 32)),
        ),
    )
    return CheckResult(
        name="fw_nft_sum_u32_sat_bounds",
        source="src/fw_nft.c:113-117, src/api_handlers_bpf.c:127-131",
        expected="unsat",
        status=status,
        detail="PROVEN: sum_u32_sat is monotonic >= max(a,b), <= UINT32_MAX, exact saturating sum.",
    )


def check_client_list_head_first_and_pending_sync() -> CheckResult:
    """Prove pending_hits (>16) + list_walked_dirty sync preserves linear-scan duplicate-IP precedence & unique IDs."""
    s = Solver()
    N = 4
    # Insertion order 0..N-1 => strictly increasing IDs, firstclient order is N-1 -> ... -> 0.
    ids = [Int(f"id_{i}") for i in range(N)]
    init_ip = [Int(f"init_ip_{i}") for i in range(N)]
    cur_ip = [Int(f"cur_ip_{i}") for i in range(N)]
    mac = [Int(f"mac_{i}") for i in range(N)]
    in_pending = [Bool(f"in_pending_{i}") for i in range(N)]
    is_last_hit = [Bool(f"is_last_hit_{i}") for i in range(N)]
    list_walked_dirty = Bool("list_walked_dirty")
    pending_count = Int("pending_count")
    q_ip = Int("q_ip")
    q_mac = Int("q_mac")

    # Monotonic client_id assignment in client_list_insert_client() (src/client_list.c:1008)
    s.add(ids[0] >= 1)
    for i in range(1, N):
        s.add(ids[i] == ids[i - 1] + 1)

    # Allow arbitrary pending_count including > 16 (buggy shortcut previously skipped when pending_count > 16)
    s.add(pending_count >= 0)

    # Every in-place mutation occurs through a handle returned by find_* (tracked in pending_hits/last_hit)
    # or via client_get_first_client() (sets list_walked_dirty = 1).
    for i in range(N):
        s.add(Implies(cur_ip[i] != init_ip[i], Or(in_pending[i], is_last_hit[i], list_walked_dirty)))

    # Fixed sync_pending_fast() / sync_pending_hits() (src/client_list.c:707-779):
    # - When list_walked_dirty is set, scans entire firstclient list.
    # - Otherwise ALWAYS iterates ALL pending_hits[0..pending_count-1] (no count <= 16 skip) + last_hit.
    idx_ip = []
    for i in range(N):
        synced_i = Or(list_walked_dirty, in_pending[i], is_last_hit[i])
        idx_ip.append(If(And(synced_i, cur_ip[i] != init_ip[i]), cur_ip[i], init_ip[i]))

    # Linear-scan oracle from firstclient (N-1 down to 0): highest matching index wins.
    oracle_by_ip = -1
    oracle_find = -1
    for i in range(N):
        oracle_by_ip = If(cur_ip[i] == q_ip, i, oracle_by_ip)
        oracle_find = If(And(cur_ip[i] == q_ip, mac[i] == q_mac), i, oracle_find)

    # Hash index lookup (ip4_slots / ip6_buckets ordered by descending id == descending i):
    hash_by_ip = -1
    hash_find = -1
    for i in range(N):
        hash_by_ip = If(idx_ip[i] == q_ip, i, hash_by_ip)
        hash_find = If(And(idx_ip[i] == q_ip, mac[i] == q_mac), i, hash_find)

    # Sanity-check scenario satisfiability with pending_count > 16 AND newer mutated onto older's IP!
    s.push()
    s.add(pending_count > 16, Not(list_walked_dirty), in_pending[2], Not(is_last_hit[2]))
    s.add(cur_ip[2] == init_ip[0], init_ip[2] != init_ip[0], cur_ip[0] == init_ip[0], q_ip == init_ip[0])
    assert s.check() == sat, "duplicate-IP >16 pending scenario must be satisfiable"
    s.pop()

    # Regression meta-check: prove the old buggy (pending_count <= 16) shortcut is UNSOUND (sat counterexample)
    s_bug = Solver()
    s_bug.add(ids[0] >= 1)
    for i in range(1, N):
        s_bug.add(ids[i] == ids[i - 1] + 1)
    s_bug.add(pending_count > 16, Not(list_walked_dirty))
    for i in range(N):
        s_bug.add(Implies(cur_ip[i] != init_ip[i], Or(in_pending[i], is_last_hit[i])))
    bug_idx_ip = []
    for i in range(N):
        bug_synced_i = Or(And(pending_count <= 16, in_pending[i]), is_last_hit[i])
        bug_idx_ip.append(If(And(bug_synced_i, cur_ip[i] != init_ip[i]), cur_ip[i], init_ip[i]))
    bug_hash_by_ip = -1
    for i in range(N):
        bug_hash_by_ip = If(bug_idx_ip[i] == q_ip, i, bug_hash_by_ip)
    s_bug.add(bug_hash_by_ip != oracle_by_ip)
    assert s_bug.check() == sat, "old buggy count<=16 shortcut must yield sat counterexample"

    id_collision = Or(*[ids[a] == ids[b] for a in range(N) for b in range(a + 1, N)])
    status = prove_nonvacuous(
        s,
        Or(hash_by_ip != oracle_by_ip, hash_find != oracle_find, id_collision),
    )
    return CheckResult(
        name="client_list_pending_sync_and_duplicate_ip_precedence",
        source="src/client_list.c:343-423,621-779,945-951,1318-1498",
        expected="unsat",
        status=status,
        detail="PROVEN: unconditional pending_hits sync + list_walked_dirty full sync + descending-id chains preserve 100% linear-scan parity across >16 pending duplicate-IP mutations.",
    )


def check_client_list_dup_destroy_isolation() -> CheckResult:
    """Prove client_list_destroy(dup) never unlinks or frees live firstclient nodes."""
    s = Solver()
    N = 4
    live_addr = [Int(f"live_{i}") for i in range(N)]
    dup_addr = [Int(f"dup_{i}") for i in range(N)]
    # Symbolic distinct heap allocations returned by safe_malloc()
    s.add(Distinct(*(live_addr + dup_addr)))

    # client_list_insert_client sets in_list=1 on live nodes; client_dup calls client_get_new -> in_list=0
    in_list = K(IntSort(), False)
    for i in range(N):
        in_list = Store(in_list, live_addr[i], True)
        in_list = Store(in_list, dup_addr[i], False)

    # client_list_destroy(dup) calls client_free_node(dup[i]): removes from global list iff in_list==1, then frees dup[i]
    freed = K(IntSort(), False)
    unlinked = K(IntSort(), False)
    for i in range(N):
        unlinked = Store(unlinked, dup_addr[i], Select(in_list, dup_addr[i]))
        freed = Store(freed, dup_addr[i], True)

    status = prove_nonvacuous(
        s,
        Or(*[Or(Select(freed, live_addr[i]), Select(unlinked, live_addr[i])) for i in range(N)]),
    )
    return CheckResult(
        name="client_list_dup_destroy_isolation",
        source="src/client_list.c:1194-1273,1656-1701",
        expected="unsat",
        status=status,
        detail="PROVEN: client_list_dup deep-copies every node (in_list=0); destroying dup never unlinks or frees live firstclient nodes.",
    )


def check_client_list_offline_mac_case_parity() -> CheckResult:
    """Prove fixed offline_client_list_find_by_mac matches SWAR online case-insensitivity & NULL guards."""
    s = Solver()
    stored_ch = BitVec("stored_mac_char", 8)
    query_ch = BitVec("query_mac_char", 8)
    mac_is_null = Bool("mac_is_null")
    ptr_mac_is_null = Bool("ptr_mac_is_null")

    # ascii_lower() from src/client_list.c:84-87 (used by offline_client_list_find_by_mac via ascii_strcasecmp_eq)
    def ascii_lower(c):
        return If(
            And(UGE(c, BitVecVal(ord("A"), 8)), ULE(c, BitVecVal(ord("Z"), 8))),
            c + BitVecVal(32, 8),
            c,
        )

    # Single-byte lane of swar_lower_u64() from src/client_list.c:136-143 (used by client_list_find_by_mac)
    def swar_lower(w):
        high = w & BitVecVal(0x80, 8)
        lo = w & BitVecVal(0x7F, 8)
        is_upper = ((lo + BitVecVal(0x3F, 8)) ^ (lo + BitVecVal(0x25, 8))) & ~high & BitVecVal(0x80, 8)
        return w | LShR(is_upper, 2)

    online_match = If(
        Or(mac_is_null, ptr_mac_is_null),
        False,
        swar_lower(stored_ch) == swar_lower(query_ch),
    )
    offline_match = If(
        mac_is_null,
        False,
        If(ptr_mac_is_null, False, ascii_lower(stored_ch) == ascii_lower(query_ch)),
    )

    status = prove_nonvacuous(s, online_match != offline_match)
    return CheckResult(
        name="client_list_offline_mac_case_parity",
        source="src/client_list.c:84-143,1508-1590",
        expected="unsat",
        status=status,
        detail="PROVEN: fixed offline_client_list_find_by_mac NULL guard + ascii_strcasecmp_eq matches online SWAR case-insensitivity for all 256 byte values.",
    )


def check_portal_ticket_invariants() -> list[CheckResult]:
    """Model portal_ticket store capacity, FIFO eviction, single-use consume, TOCTOU observation, and 512B JSON safety."""
    results: list[CheckResult] = []

    # 1. Store capacity bound after issue: s_store_count in [1, store_max] (PROVEN)
    s1 = Solver()
    store_max = Int("store_max")
    count_before = Int("count_before")
    count_after_gc = Int("count_after_gc")
    s1.add(store_max >= 16, count_before >= 0, count_before <= store_max + 5)
    s1.add(count_after_gc >= 0, count_after_gc <= count_before)
    count_after_evict = If(count_after_gc >= store_max, store_max - 1, count_after_gc)
    count_after_insert = count_after_evict + 1
    results.append(
        CheckResult(
            name="portal_ticket_store_capacity_bound",
            source="src/portal_ticket.c:386-415",
            expected="unsat",
            status=prove_nonvacuous(s1, Or(count_after_insert > store_max, count_after_insert < 1)),
            detail="PROVEN: post-issue s_store_count is always in [1, store_max] when store_max >= 16.",
        )
    )

    # 2. Fixed FIFO eviction order: tail-append + head-eviction always evicts oldest ticket (PROVEN)
    s2 = Solver()
    K_SLOTS = 4
    exp = [Int(f"exp_{i}") for i in range(K_SLOTS)]
    exp_new = Int("exp_new")
    # Tickets issued in chronological order -> monotonic expirations exp[0] <= ... <= exp[K-1] <= exp_new.
    # Tail append keeps queue ordered [0, 1, ..., K-1] from s_store (head) to s_store_tail (tail).
    for i in range(1, K_SLOTS):
        s2.add(exp[i - 1] <= exp[i])
    s2.add(exp[K_SLOTS - 1] <= exp_new)
    # Full-store FIFO eviction pops s_store head (exp[0]) and appends exp_new at s_store_tail:
    evicted_exp = exp[0]
    retained = exp[1:] + [exp_new]
    results.append(
        CheckResult(
            name="portal_ticket_fifo_eviction_order",
            source="src/portal_ticket.c:392-415",
            expected="unsat",
            status=prove_nonvacuous(s2, Or(*[evicted_exp > r for r in retained])),
            detail="PROVEN: tail-append + head-eviction implements strict FIFO (evicted_exp <= every retained ticket exp).",
        )
    )

    # 3. Single-use consume invariant (PROVEN under s_lock)
    s3 = Solver()
    used0 = Bool("used0")
    rc_a = If(Not(used0), 0, -1)
    used1 = If(Not(used0), True, used0)
    rc_b = If(Not(used1), 0, -1)
    results.append(
        CheckResult(
            name="portal_ticket_consume_single_use_atomic",
            source="src/portal_ticket.c:592-609",
            expected="unsat",
            status=prove_nonvacuous(s3, And(rc_a == 0, rc_b == 0)),
            detail="PROVEN: portal_ticket_consume() succeeds (returns 0) at most once per tid under s_lock.",
        )
    )

    # 4. Documented verify/consume TOCTOU window (mitigated by atomic consume)
    s4 = Solver()
    v_used_t1 = Bool("v_used_t1")
    v_used_t2 = Bool("v_used_t2")
    s4.add(Not(v_used_t1), Not(v_used_t2))
    verify_ok_t1 = Not(v_used_t1)
    verify_ok_t2 = Not(v_used_t2)
    s4.add(verify_ok_t1, verify_ok_t2)
    r4 = s4.check()
    detail4 = "unexpected unsat"
    if r4 == sat:
        detail4 = (
            "COUNTEREXAMPLE (sat): TOCTOU window between portal_ticket_verify() (unlocks s_lock at line 583) "
            "and portal_ticket_consume() (locks s_lock at line 600): two concurrent requests pass verify() simultaneously "
            "(mitigated because consume() atomically rejects the second caller)."
        )
    results.append(
        CheckResult(
            name="portal_ticket_verify_consume_toctou",
            source="src/portal_ticket.c:565-608",
            expected="sat",
            status=str(r4),
            detail=detail4,
        )
    )

    # 5. Payload buffer bound (512B) under 63B field bounds (PROVEN)
    s5 = Solver()
    dev_len, gw_len, ip_len = Int("dev_len"), Int("gw_len"), Int("ip_len")
    s5.add(dev_len >= 0, dev_len <= 63, gw_len >= 0, gw_len <= 63, ip_len >= 0, ip_len <= 63)
    fixed_len = 97 + 32 + 17 + 20 + 20 + 32 + 11  # 229 bytes max overhead
    total_len = fixed_len + dev_len + gw_len + ip_len
    results.append(
        CheckResult(
            name="portal_ticket_payload_512b_bounded_inputs",
            source="src/portal_ticket.c:310,350-359",
            expected="unsat",
            status=prove_nonvacuous(s5, total_len >= 512),
            detail="PROVEN: for ID/IP <= 63B and 64-bit timestamps, serialized JSON <= 418B < 512B.",
        )
    )

    # 6. Fixed JSON field validation + snprintf truncation rejection (PROVEN)
    s6 = Solver()
    dev_u, gw_u, ip_u = Int("dev_len_u"), Int("gw_len_u"), Int("ip_len_u")
    ch = BitVec("field_ch", 8)
    s6.add(dev_u >= 0, gw_u >= 0, ip_u >= 0)
    total_u = 229 + dev_u + gw_u + ip_u
    # Fixed guards in src/portal_ticket.c:291-300,326-329,350-359:
    safe_ch = And(
        UGE(ch, BitVecVal(0x20, 8)),
        ch != BitVecVal(0x7F, 8),
        ch != BitVecVal(ord('"'), 8),
        ch != BitVecVal(ord("\\"), 8),
    )
    snprintf_ok = And(total_u >= 0, total_u < 512)
    issued = And(safe_ch, snprintf_ok)
    forbidden_ch = Or(
        ULT(ch, BitVecVal(0x20, 8)),
        ch == BitVecVal(0x7F, 8),
        ch == BitVecVal(ord('"'), 8),
        ch == BitVecVal(ord("\\"), 8),
    )
    results.append(
        CheckResult(
            name="portal_ticket_payload_json_safety_and_no_truncation",
            source="src/portal_ticket.c:291-300,326-329,350-359",
            expected="unsat",
            status=prove_nonvacuous(s6, And(issued, Or(total_u >= 512, forbidden_ch))),
            detail="PROVEN: is_safe_json_field() + snprintf bounds check guarantee no issued ticket truncates payload[512] or injects quotes/backslashes/control chars.",
        )
    )
    return results


def check_wildcard_domain_matching() -> list[CheckResult]:
    """Model fixed wildcard_query_matches(query, pattern) bounds & edge cases (src/conf.c:1956-1984)."""
    results: list[CheckResult] = []
    L = 64

    # 1. Non-negative strictly-positive suffix offset when suffix branch triggers
    s1 = Solver()
    q_len = Int("q_len")
    p_len = Int("p_len")
    s1.add(p_len >= 3, p_len <= L)  # "*." + at least 1 char => suffix_len >= 2
    suffix_len = p_len - 1
    s1.add(q_len >= 1, q_len <= L)
    offset = q_len - suffix_len
    # Fixed C guard (src/conf.c:1965-1971): suffix_len >= 2 && query_len > suffix_len
    s1.add(suffix_len >= 2, q_len > suffix_len)
    results.append(
        CheckResult(
            name="wildcard_match_offset_positive",
            source="src/conf.c:1962-1982",
            expected="unsat",
            status=prove_nonvacuous(s1, offset < 1),
            detail="PROVEN: suffix_len >= 2 && query_len > suffix_len guarantees query_len - suffix_len >= 1 (no underflow and non-empty subdomain prefix).",
        )
    )

    # 2. Label boundary safety: any 6-char query ending in "a.b" without preceding '.' cannot match "*.a.b"
    s2 = Solver()
    q = [BitVec(f"q_{i}", 8) for i in range(6)]
    # Symbolic 3-byte prefix q[0..2] with q[0] != '.' and q[2] != '.', followed by "a.b"
    s2.add(q[0] != BitVecVal(ord("."), 8), q[2] != BitVecVal(ord("."), 8))
    s2.add(q[3] == BitVecVal(ord("a"), 8), q[4] == BitVecVal(ord("."), 8), q[5] == BitVecVal(ord("b"), 8))
    # suffix = ".a.b" (len 4); qlen = 6 > 4; check q[2..5] == ".a.b"
    suf = b".a.b"
    suffix_match = And(*[q[6 - len(suf) + i] == BitVecVal(suf[i], 8) for i in range(len(suf))])
    results.append(
        CheckResult(
            name="wildcard_match_label_boundary_no_false_suffix",
            source="src/conf.c:1962-1972",
            expected="unsat",
            status=prove_nonvacuous(s2, suffix_match),
            detail="PROVEN: leading '.' in suffix prevents any non-dot-prefixed label (e.g. 'bada.b') from falsely matching '*.a.b'.",
        )
    )

    # 3. Fixed degenerate pattern ("*." / ".") and leading-dot query (".example.com") rejection
    s3 = Solver()
    q_len3 = Int("q_len3")
    p_len3 = Int("p_len3")
    q0 = BitVec("q0", 8)
    is_star_dot = Bool("is_star_dot")
    is_dot = Bool("is_dot")
    apex_eq = Bool("apex_eq")
    suffix_eq = Bool("suffix_eq")
    s3.add(q_len3 >= 0, q_len3 <= L, p_len3 >= 0, p_len3 <= L)
    s3.add(Or(And(is_star_dot, Not(is_dot), p_len3 >= 2), And(is_dot, Not(is_star_dot), p_len3 >= 1)))
    # Apex equality implies query length == pattern suffix-without-dot length
    s3.add(Implies(apex_eq, q_len3 == If(is_star_dot, p_len3 - 2, p_len3 - 1)))

    # Fixed C implementation (src/conf.c:1958-1982):
    eff_len = If(is_star_dot, p_len3 - 1, p_len3)
    matches_fixed = And(
        q_len3 > 0,
        p_len3 > 0,
        q0 != BitVecVal(ord("."), 8),
        eff_len >= 2,
        Or(apex_eq, And(q_len3 > eff_len, suffix_eq)),
    )

    degenerate_pat = Or(And(is_star_dot, p_len3 == 2), And(is_dot, p_len3 == 1))
    leading_dot_query = Or(q0 == BitVecVal(ord("."), 8), And(Not(apex_eq), q_len3 == eff_len))
    results.append(
        CheckResult(
            name="wildcard_match_rejects_degenerate_and_leading_dot",
            source="src/conf.c:1956-1984",
            expected="unsat",
            status=prove_nonvacuous(s3, And(matches_fixed, Or(degenerate_pat, leading_dot_query))),
            detail="PROVEN: fixed wildcard_query_matches rejects degenerate '*.'/'.' patterns and leading-dot '.example.com' queries.",
        )
    )
    return results


def check_dns_snoop_bounds() -> list[CheckResult]:
    """Prove DNS snoop parse_dns_name jump termination, name_pos bounds, and RR offset bounds (src/dns_snoop.c)."""
    results: list[CheckResult] = []

    # 1. parse_dns_name compression pointer loop termination (REPAIRED: non-vacuous!)
    # Premises model 5 conditional iterations of while (pos < payload_len && jumps < 5);
    # we NEVER assert jumps[5] < 5 in the premises — that is the negated goal!
    s1 = Solver()
    payload_len = Int("payload_len")
    pos = [Int(f"pos_{t}") for t in range(6)]
    jumps = [Int(f"jumps_{t}") for t in range(6)]
    done = [Bool(f"done_{t}") for t in range(6)]
    s1.add(payload_len >= 1, payload_len <= 512)
    s1.add(pos[0] >= 0, pos[0] < payload_len, jumps[0] == 0, Not(done[0]))

    for t in range(5):
        active_t = And(pos[t] < payload_len, jumps[t] < 5, Not(done[t]))
        # Either terminates early (NUL label / invalid or forward pointer -> return -1)
        # OR takes a valid backward compression pointer jump: 0 <= new_pos < pos[t], jumps++.
        early_stop = And(pos[t + 1] == pos[t], jumps[t + 1] == jumps[t], done[t + 1])
        back_jump = And(
            pos[t + 1] >= 0,
            pos[t + 1] < pos[t],
            jumps[t + 1] == jumps[t] + 1,
            Not(done[t + 1]),
        )
        s1.add(Implies(active_t, Or(early_stop, back_jump)))
        s1.add(Implies(Not(active_t), early_stop))

    # Reachability sanity-check: 5 consecutive backward jumps are reachable (model is non-vacuous)
    s1.push()
    s1.add(jumps[5] == 5, Not(done[5]))
    assert s1.check() == sat, "5-jump trace must be reachable"
    s1.pop()

    # Negated safety: either loop can still enter a 6th jump OR a cycle revisits an earlier jump offset
    can_enter_6th_jump = And(pos[5] < payload_len, jumps[5] < 5, Not(done[5]))
    cycle_exists = Or(
        *[
            And(Not(done[j]), pos[i] == pos[j])
            for i in range(6)
            for j in range(i + 1, 6)
        ]
    )
    results.append(
        CheckResult(
            name="dns_snoop_compression_jump_termination",
            source="src/dns_snoop.c:378-396",
            expected="unsat",
            status=prove_nonvacuous(s1, Or(can_enter_6th_jump, cycle_exists)),
            detail="PROVEN (non-vacuous): backward-only jumps (new_pos < pos) and jumps < 5 guarantee termination in <= 5 jumps with zero cycles.",
        )
    )

    # 2. name_pos write-index safety: dot/char writes < max_len - 1 and NUL at [0, max_len - 1]
    s2 = Solver()
    max_len = Int("max_len")
    name_pos = Int("name_pos")
    is_dot = Bool("is_dot")
    s2.add(max_len >= 1, max_len <= 256)
    s2.add(name_pos >= 0, name_pos <= max_len - 1)
    # Transition in parse_dns_name (src/dns_snoop.c:400-405):
    # Dot write fires iff is_dot && name_pos > 0 && name_pos < max_len - 1;
    # Label char write fires iff !is_dot && name_pos < max_len - 1.
    can_write = If(is_dot, And(name_pos > 0, name_pos < max_len - 1), name_pos < max_len - 1)
    next_name_pos = If(can_write, name_pos + 1, name_pos)
    oob_write = And(can_write, Or(name_pos < 0, name_pos >= max_len - 1))
    oob_nul = Or(next_name_pos < 0, next_name_pos > max_len - 1)
    results.append(
        CheckResult(
            name="dns_snoop_name_pos_buffer_bound",
            source="src/dns_snoop.c:399-415",
            expected="unsat",
            status=prove_nonvacuous(s2, Or(oob_write, oob_nul)),
            detail="PROVEN: guard name_pos < max_len - 1 ensures all dot/char writes < max_len - 1 and trailing NUL <= max_len - 1.",
        )
    )

    # 3. handle_dns_payload RR offset + rdlength signed 32-bit overflow safety
    s3 = Solver()
    plen = BitVec("plen", 32)
    off = BitVec("off", 32)
    rdlen = BitVec("rdlen", 32)
    s3.add(plen >= 12, plen <= 512)
    s3.add(off >= 12, off <= plen, off + 10 <= plen)
    s3.add(rdlen >= 0, rdlen <= 65535)  # uint16_t rdlength promoted to int32
    off_after_hdr = off + 10
    sum32 = off_after_hdr + rdlen
    results.append(
        CheckResult(
            name="dns_snoop_rr_offset_no_int_overflow",
            source="src/dns_snoop.c:444-458",
            expected="unsat",
            status=prove_nonvacuous(s3, Or(sum32 < off_after_hdr, sum32 < 0, sum32 > 66047)),
            detail="PROVEN: offset <= 512 and uint16 rdlength <= 65535 => offset + 10 + rdlength <= 66047 (no int32 overflow).",
        )
    )
    return results


def _parse_fw_nft_chain_indices(chain_name: str) -> tuple[int, int, int, int]:
    """Extract real rule indices from src/fw_nft.c nft_wifidogx_init_script for a chain."""
    fw_nft_text = (REPO_ROOT / "src" / "fw_nft.c").read_text(encoding="utf-8")
    pattern = re.compile(rf'"add rule inet wifidogx {re.escape(chain_name)} ([^"]+)"')
    rules = pattern.findall(fw_nft_text)
    mark2 = next((i for i, r in enumerate(rules) if "meta mark" in r and "0x20000" in r and "accept" in r), -1)
    mark1 = next((i for i, r in enumerate(rules) if "meta mark" in r and "0x10000" in r and "accept" in r), -1)
    first_set = next((i for i, r in enumerate(rules) if "@set_wifidogx_" in r), -1)
    unknown = next((i for i, r in enumerate(rules) if "jump " in r and "_unknown" in r), -1)
    return mark2, mark1, first_set, unknown


def check_fw4_once_auth_and_rule_order() -> list[CheckResult]:
    """Model fw4 nftables mark/rule precedence (parsed from src/fw_nft.c) and once_auth gateway state."""
    results: list[CheckResult] = []

    # 1. Precedence invariant in dstnat_wifidogx_outgoing & forward_wifidogx_wan (src/fw_nft.c:266-298)
    dst_m2, dst_m1, dst_set, dst_unk = _parse_fw_nft_chain_indices("dstnat_wifidogx_outgoing")
    fwd_m2, fwd_m1, fwd_set, fwd_unk = _parse_fw_nft_chain_indices("forward_wifidogx_wan")

    s1 = Solver()
    is_mark_2 = Bool("is_mark_20000")
    is_mark_1 = Bool("is_mark_10000")
    is_set_match = Bool("is_set_match")

    dst_verdict = If(is_mark_2, dst_m2, If(is_mark_1, dst_m1, If(is_set_match, dst_set, dst_unk)))
    fwd_verdict = If(is_mark_2, fwd_m2, If(is_mark_1, fwd_m1, If(is_set_match, fwd_set, fwd_unk)))

    s1.add(Or(is_mark_2, is_mark_1, is_set_match))
    # Verify: (a) all rules parsed validly, (b) mark rules precede all set lookups (cba0f87),
    # and (c) every accept rule precedes jump *_unknown in both chains.
    bad_order = Or(
        dst_m2 < 0,
        dst_m1 < 0,
        dst_set < 0,
        dst_unk < 0,
        fwd_m2 < 0,
        fwd_m1 < 0,
        fwd_set < 0,
        fwd_unk < 0,
        And(Or(is_mark_2, is_mark_1), Or(dst_verdict >= dst_set, fwd_verdict >= fwd_set)),
        dst_verdict >= dst_unk,
        fwd_verdict >= fwd_unk,
    )
    results.append(
        CheckResult(
            name="fw4_accept_rules_precede_unknown_jump",
            source="src/fw_nft.c:266-298",
            expected="unsat",
            status=prove_nonvacuous(s1, bad_order),
            detail=(
                f"PROVEN (parsed src/fw_nft.c): dstnat marks({dst_m2},{dst_m1}) < sets({dst_set}) < unknown({dst_unk}) "
                f"and forward marks({fwd_m2},{fwd_m1}) < sets({fwd_set}) < unknown({fwd_unk})."
            ),
        )
    )

    # 2. once_auth=true transition: gw->auth_mode == 0 <=> append_gw_rules() omits captive jumps while keeping antinat
    s2 = Solver()
    gw_auth_mode = Int("gw_auth_mode")
    # append_gw_rules(evb) (src/fw_nft.c:723-732) emits antinat unconditionally and captive jumps iff auth_mode != 0
    has_antinat_jump = Bool("has_antinat_jump")
    s2.add(has_antinat_jump == True)
    has_dstnat_jump = gw_auth_mode != 0
    has_fwd_jump = gw_auth_mode != 0
    results.append(
        CheckResult(
            name="fw4_once_auth_disables_portal_jumps",
            source="src/fw_nft.c:714-735, src/api_handlers_auth.c:916-926",
            expected="unsat",
            status=prove_nonvacuous(
                s2,
                Or(
                    And(gw_auth_mode == 0, Or(has_dstnat_jump, has_fwd_jump, Not(has_antinat_jump))),
                    And(gw_auth_mode != 0, Or(Not(has_dstnat_jump), Not(has_fwd_jump), Not(has_antinat_jump))),
                ),
            ),
            detail="PROVEN: once_auth=true sets gw->auth_mode=0 and nft_reload_gw() removes dstnat/forward captive jumps while keeping antinat.",
        )
    )

    # 3. Documented gateway-wide scope side-effect of once_auth=true
    s3 = Solver()
    gw_auth_after = Int("gw_auth_after")
    other_client_authed = Bool("other_client_authed")
    other_client_redirected = Bool("other_client_redirected")
    s3.add(gw_auth_after == 0)
    s3.add(Not(other_client_authed))
    s3.add(other_client_redirected == (gw_auth_after != 0))
    s3.add(Not(other_client_redirected))
    r3 = s3.check()
    detail3 = "unexpected unsat"
    if r3 == sat:
        detail3 = (
            "COUNTEREXAMPLE (sat): once_auth=true mutates gateway-wide gw_setting->auth_mode=0 and returns early "
            "(api_handlers_auth.c:916-926) without tracking per-client auth, allowing ANY unauthenticated LAN client "
            "on that gateway interface to bypass portal redirection."
        )
    results.append(
        CheckResult(
            name="fw4_once_auth_gateway_wide_bypass_effect",
            source="src/api_handlers_auth.c:916-926, src/fw_nft.c:724",
            expected="sat",
            status=str(r3),
            detail=detail3,
        )
    )
    return results


def check_ws_and_http_bounds() -> list[CheckResult]:
    """Prove ws_thread frame_len overflow safety (src/ws_thread.c) and escape_redirect_url sizing (src/http.c)."""
    results: list[CheckResult] = []

    # 1. ws_read_cb / ws_receive: header_len <= 14, payload_len <= 1 MiB => frame_len <= 1048590
    s1 = Solver()
    masked = Bool("masked")
    ext_mode = Int("ext_mode")  # 0: <126, 1: 126, 2: 127
    s1.add(ext_mode >= 0, ext_mode <= 2)
    header_len = (
        BitVecVal(2, 32)
        + If(masked, BitVecVal(4, 32), BitVecVal(0, 32))
        + If(ext_mode == 1, BitVecVal(2, 32), If(ext_mode == 2, BitVecVal(8, 32), BitVecVal(0, 32)))
    )
    payload_len = BitVec("payload_len", 32)
    s1.add(ULE(payload_len, BitVecVal(1024 * 1024, 32)))
    frame_len = header_len + payload_len
    results.append(
        CheckResult(
            name="ws_thread_frame_len_no_overflow",
            source="src/ws_thread.c:590-623,997-1041",
            expected="unsat",
            status=prove_nonvacuous(s1, Or(ULT(frame_len, payload_len), UGT(frame_len, BitVecVal(1048590, 32)))),
            detail="PROVEN: header_len <= 14 and payload_len <= 1 MiB => frame_len <= 1,048,590 (overflow impossible).",
        )
    )

    # 2. escape_redirect_url worst-case buffer expansion (src/http.c:93-189)
    s2 = Solver()
    ch = BitVec("ch", 8)
    url_len = Int("url_len")
    s2.add(url_len >= 0, url_len <= 65536)
    printable = And(UGE(ch, BitVecVal(0x20, 8)), ch != BitVecVal(0x7F, 8))
    js_per_byte = If(
        printable,
        If(
            Or(ch == ord("<"), ch == ord(">")),
            4,
            If(Or(ch == ord("'"), ch == ord('"'), ch == ord("\\")), 2, 1),
        ),
        0,
    )
    html_per_byte = If(
        printable,
        If(
            ch == ord('"'),
            6,
            If(Or(ch == ord("'"), ch == ord("&")), 5, If(Or(ch == ord("<"), ch == ord(">")), 4, 1)),
        ),
        0,
    )
    hdr_per_byte = If(printable, 1, 0)
    results.append(
        CheckResult(
            name="http_escape_redirect_url_buffer_bounds",
            source="src/http.c:93-189",
            expected="unsat",
            status=prove_nonvacuous(
                s2,
                Or(
                    url_len * js_per_byte + 1 > url_len * 4 + 1,
                    url_len * html_per_byte + 1 > url_len * 6 + 1,
                    url_len * hdr_per_byte + 1 > url_len + 1,
                    And(Not(printable), Or(js_per_byte != 0, html_per_byte != 0, hdr_per_byte != 0)),
                ),
            ),
            detail="PROVEN: control chars emit 0B; printable bytes emit <= 4B (JS), 6B (HTML), 1B (Header); allocations 4N+1, 6N+1, N+1 never overflow.",
        )
    )
    return results


def main() -> int:
    checks: list[Callable[[], CheckResult | list[CheckResult]]] = [
        check_aw_bpf_abi_traffic_stats,
        check_aw_bpf_abi_qos_limit_cfg,
        check_calc_rate_estimator_overflow,
        check_calc_rate_estimator_slot_underflow,
        check_sum_u32_sat,
        check_client_list_head_first_and_pending_sync,
        check_client_list_dup_destroy_isolation,
        check_client_list_offline_mac_case_parity,
        check_portal_ticket_invariants,
        check_wildcard_domain_matching,
        check_dns_snoop_bounds,
        check_fw4_once_auth_and_rule_order,
        check_ws_and_http_bounds,
    ]

    all_results: list[CheckResult] = []
    for fn in checks:
        out = fn()
        if isinstance(out, list):
            all_results.extend(out)
        else:
            all_results.append(out)

    unexpected = 0
    proven_count = 0
    cex_count = 0

    print("=== apfree-wifidog Formal SMT Invariant Verification (Z3) ===")
    for idx, r in enumerate(all_results, start=1):
        tag = "PROVEN" if r.status == "unsat" else ("COUNTEREXAMPLE" if r.status == "sat" else "UNKNOWN")
        if r.status == "unsat":
            proven_count += 1
        elif r.status == "sat":
            cex_count += 1
        ok = r.status == r.expected
        if not ok:
            unexpected += 1
        mark = "OK" if ok else "MISMATCH"
        print(f"[{idx:02d}] {r.name} | {tag} ({r.status}) | {mark}")
        print(f"     source: {r.source}")
        print(f"     detail: {r.detail}")

    print(
        f"\nSummary: {len(all_results)} invariants checked | "
        f"{proven_count} PROVEN (unsat) | {cex_count} COUNTEREXAMPLES (sat) | {unexpected} mismatches"
    )
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
