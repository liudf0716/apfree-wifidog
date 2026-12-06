#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
Mechanical config, nftables, captive-seed-domain, and source-hygiene linter
for apfree-wifidog.

Note: Deliberately checks ONLY C/CMake/config/test artifacts (never .md prose),
and treats doc/wifidogx.conf as optional if present on disk.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys


BLOCK_KEYWORDS = {
    "gatewaysetting",
    "authserver",
    "mqtt",
    "websocket",
    "deviceinfo",
}

REQUIRED_NFT_SETS = {
    "set_wifidogx_antinat_local_macs",
    "set_wifidogx_auth_servers",
    "set_wifidogx_auth_servers_v6",
    "set_wifidogx_gateway",
    "set_wifidogx_gateway_v6",
    "set_wifidogx_trust_domains",
    "set_wifidogx_trust_domains_v6",
    "set_wifidogx_wildcard_trust_domains",
    "set_wifidogx_wildcard_trust_domains_v6",
    "set_wifidogx_inner_trust_domains",
    "set_wifidogx_inner_trust_domains_v6",
    "set_wifidogx_bypass_clients",
    "set_wifidogx_bypass_clients_v6",
    "set_wifidogx_trust_clients_out",
    "set_wifidogx_tmp_trust_clients",
    "set_wifidogx_untrust_macs",
    "set_wifidogx_auth_clients_v4",
    "set_wifidogx_auth_clients_v6",
    "set_wifidogx_auth_in_v4",
    "set_wifidogx_auth_in_v6",
}


def extract_conf_keywords(conf_c: pathlib.Path) -> set[str]:
    text = conf_c.read_text(encoding="utf-8")
    m = re.search(r"keywords\[\]\s*=\s*\{(.*?)\};", text, re.S)
    if not m:
        raise RuntimeError(f"Failed to locate keywords[] in {conf_c}")
    names = {s.lower() for s in re.findall(r'"([A-Za-z0-9_]+)"\s*,\s*o[A-Za-z0-9_]+', m.group(1))}
    if len(names) < 50:
        raise RuntimeError(f"Unexpectedly few keywords extracted ({len(names)}) from {conf_c}")
    return names


def lint_conf_file(path: pathlib.Path, valid_keywords: set[str], errors: list[str]) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    depth = 0
    for lineno, raw in enumerate(lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line == "}":
            depth -= 1
            if depth < 0:
                errors.append(f"{path}:{lineno}: unmatched closing '}}'")
                depth = 0
            continue
        if line == "{":
            depth += 1
            continue

        tokens = line.split()
        kw = tokens[0].lower()
        if kw not in valid_keywords:
            errors.append(f"{path}:{lineno}: unknown config keyword '{tokens[0]}'")
            continue

        if line.endswith("{"):
            if kw not in BLOCK_KEYWORDS:
                errors.append(f"{path}:{lineno}: non-block keyword '{tokens[0]}' opened with '{{'")
            depth += 1
        elif kw == "privilegedopssecret" and len(tokens) >= 2 and tokens[1]:
            errors.append(f"{path}:{lineno}: PrivilegedOpsSecret must not ship hardcoded in sample config")

    if depth != 0:
        errors.append(f"{path}: unbalanced '{{' blocks (final depth={depth})")


def check_no_hardcoded_privileged_secret(repo: pathlib.Path, errors: list[str]) -> None:
    conf_c = (repo / "src" / "conf.c").read_text(encoding="utf-8")
    m = re.search(r"void\s+config_init\s*\(\s*void\s*\)\s*\{(.*?)\n\}", conf_c, re.S)
    if not m:
        errors.append("src/conf.c: failed to locate config_init()")
        return
    body = m.group(1)
    for m_sec in re.finditer(r"privileged_ops_secret\s*=\s*([^;]+);", body):
        rhs = m_sec.group(1).strip()
        if rhs != "NULL":
            errors.append(f"src/conf.c: config_init() sets non-NULL privileged_ops_secret ({rhs})")


def extract_c_string_array(text: str, array_name: str) -> list[str]:
    pattern = rf"{re.escape(array_name)}\s*\[\]\s*=\s*\{{(.*?)\}};"
    m = re.search(pattern, text, re.S)
    if not m:
        raise RuntimeError(f"Failed to locate {array_name}[]")
    return re.findall(r'"([^"]*)"', m.group(1))


def lint_nft_rules(repo: pathlib.Path, errors: list[str]) -> None:
    fw_nft_path = repo / "src" / "fw_nft.c"
    text = fw_nft_path.read_text(encoding="utf-8")

    # Ensure apfree-wifidog never injects into OpenWrt's inet fw4 table
    for m in re.finditer(r'"[^"]*\binet\s+fw4\b[^"]*"', text):
        errors.append(f"src/fw_nft.c: forbidden 'inet fw4' rule literal: {m.group(0)}")

    init_rules = extract_c_string_array(text, "nft_wifidogx_init_script")
    antinat_rules = extract_c_string_array(text, "nft_wifidogx_anti_nat_script")

    if not init_rules or init_rules[0] != "add table inet wifidogx":
        errors.append("src/fw_nft.c: nft_wifidogx_init_script[0] must be 'add table inet wifidogx'")

    declared_sets: set[str] = set()
    declared_chains: set[str] = set()
    chain_rules: dict[str, list[str]] = {}

    for rule in init_rules + antinat_rules:
        m_set = re.match(r"^add\s+set\s+inet\s+wifidogx\s+([A-Za-z0-9_]+)\b", rule)
        if m_set:
            set_name = m_set.group(1)
            declared_sets.add(set_name)
            if re.search(r"\bflags\s+[^\n;]*\binterval\b", rule) and not re.search(
                r"\bauto-merge\s*;", rule
            ):
                errors.append(
                    f"src/fw_nft.c: interval set '{set_name}' must declare 'auto-merge;': {rule}"
                )
            continue
        m_chain = re.match(r"^add\s+chain\s+inet\s+wifidogx\s+([A-Za-z0-9_]+)\b", rule)
        if m_chain:
            declared_chains.add(m_chain.group(1))
            continue
        m_rule = re.match(r"^add\s+rule\s+inet\s+wifidogx\s+([A-Za-z0-9_]+)\s+(.*)$", rule)
        if m_rule:
            chain_name, expr = m_rule.groups()
            if chain_name not in declared_chains:
                errors.append(f"src/fw_nft.c: rule added to undeclared chain '{chain_name}': {rule}")
            chain_rules.setdefault(chain_name, []).append(expr)

            for set_ref in re.findall(r"@([A-Za-z0-9_]+)", expr):
                if set_ref not in declared_sets:
                    errors.append(f"src/fw_nft.c: rule references undeclared set '@{set_ref}': {rule}")

            for jump_target in re.findall(r"\bjump\s+([A-Za-z0-9_]+)", expr):
                if jump_target not in declared_chains:
                    errors.append(f"src/fw_nft.c: rule jumps to undeclared chain '{jump_target}': {rule}")

    missing_sets = sorted(REQUIRED_NFT_SETS - declared_sets)
    if missing_sets:
        errors.append(f"src/fw_nft.c: missing required nft sets: {', '.join(missing_sets)}")

    # Also catch any raw 'add set ... flags interval' literal anywhere in src/fw_nft.c missing auto-merge
    for m_any_set in re.finditer(r'"(add\s+set\s+[^"]+)"', text):
        lit = m_any_set.group(1)
        if re.search(r"\bflags\s+[^\n;]*\binterval\b", lit) and not re.search(
            r"\bauto-merge\s*;", lit
        ):
            errors.append(f"src/fw_nft.c: interval set literal missing 'auto-merge;': {lit}")

    # Enforce atomic single-batch evbuffer updates for bypass interval sets and refresh helpers
    for m_do in re.finditer(r"nftables_do_command\s*\(([^;]+)\);", text, re.S):
        if "set_wifidogx_bypass_clients" in m_do.group(1):
            errors.append(
                "src/fw_nft.c: set_wifidogx_bypass_clients must be updated via atomic nftables_exec_evbuffer batch, not nftables_do_command"
            )

    for m_ref in re.finditer(
        r"void\s+(nft_fw_refresh_[A-Za-z0-9_]+)\s*\([^)]*\)\s*\{(.*?)\n\}", text, re.S
    ):
        fn_name, fn_body = m_ref.groups()
        if "nftables_do_command(" in fn_body:
            errors.append(
                f"src/fw_nft.c: {fn_name}() must not call non-batched nftables_do_command()"
            )
        exec_calls = len(re.findall(r"\bnftables_exec_evbuffer\s*\(", fn_body))
        if exec_calls != 1:
            errors.append(
                f"src/fw_nft.c: {fn_name}() must execute exactly 1 atomic nftables_exec_evbuffer() batch (found {exec_calls})"
            )

    # Verify bypass/mark/trust accept rules precede jump to *_unknown in dstnat & forward chains
    for chain_name, unknown_jump in (
        ("dstnat_wifidogx_outgoing", "jump dstnat_wifidogx_unknown"),
        ("forward_wifidogx_wan", "jump forward_wifidogx_unknown"),
    ):
        rules = chain_rules.get(chain_name, [])
        jump_indices = [i for i, r in enumerate(rules) if unknown_jump in r]
        if len(jump_indices) != 1:
            errors.append(f"src/fw_nft.c: chain '{chain_name}' must contain '{unknown_jump}' once")
            continue
        jump_idx = jump_indices[0]
        for token in (
            "0x20000",
            "@set_wifidogx_trust_clients_out",
            "@set_wifidogx_bypass_clients",
            "@set_wifidogx_auth_servers",
            "@set_wifidogx_trust_domains",
        ):
            tok_indices = [i for i, r in enumerate(rules) if token in r]
            if not tok_indices:
                errors.append(f"src/fw_nft.c: chain '{chain_name}' missing accept rule for '{token}'")
            elif any(i >= jump_idx for i in tok_indices):
                errors.append(
                    f"src/fw_nft.c: chain '{chain_name}' places '{token}' after '{unknown_jump}'"
                )


def lint_captive_seed_domains(
    repo: pathlib.Path, xdns_domains_path: pathlib.Path | None, errors: list[str]
) -> None:
    dns_snoop = (repo / "src" / "dns_snoop.c").read_text(encoding="utf-8")
    domains = extract_c_string_array(dns_snoop, "captive_seed_domains")
    if not domains:
        errors.append("src/dns_snoop.c: captive_seed_domains[] is empty")
        return

    seen: set[str] = set()
    for d in domains:
        if d in seen:
            errors.append(f"src/dns_snoop.c: duplicate captive seed domain '{d}'")
        seen.add(d)

        if d != d.lower() or not d.isascii():
            errors.append(f"src/dns_snoop.c: captive seed domain '{d}' must be lowercase ASCII")
            continue

        labels = d.split(".")
        if any(len(lbl) == 0 or len(lbl) > 63 for lbl in labels):
            errors.append(f"src/dns_snoop.c: invalid DNS label length in '{d}'")
            continue

        wire_len = sum(1 + len(lbl) for lbl in labels) + 1  # trailing NUL byte
        if wire_len > 64:
            errors.append(
                f"src/dns_snoop.c: captive seed domain '{d}' wire key {wire_len}B exceeds CAPTIVE_DOMAIN_KEY_LEN (64)"
            )

    if xdns_domains_path is not None:
        raw_xdns = [
            ln.split("#", 1)[0].strip().lower().lstrip(".")
            for ln in xdns_domains_path.read_text(encoding="utf-8").splitlines()
        ]
        xdns_suffixes = [x for x in raw_xdns if x]
        for d in domains:
            for sfx in xdns_suffixes:
                if d == sfx or d.endswith("." + sfx):
                    errors.append(
                        f"captive_seed_domains '{d}' overlaps xdns proxy suffix '{sfx}' in {xdns_domains_path}"
                    )


def lint_source_hygiene(repo: pathlib.Path, errors: list[str]) -> None:
    targets: list[pathlib.Path] = [
        repo / "CMakeLists.txt",
        repo / "src" / "CMakeLists.txt",
        repo / "wifidogx.conf",
    ]
    targets.extend(sorted((repo / "include").glob("*.h")))
    targets.extend(sorted((repo / "src").glob("*.c")))
    targets.extend(sorted((repo / "src").glob("*.h")))
    if (repo / "src" / "client_library").is_dir():
        targets.extend(sorted((repo / "src" / "client_library").glob("*.c")))
        targets.extend(sorted((repo / "src" / "client_library").glob("*.h")))
    if (repo / "test").is_dir():
        for ext in ("*.c", "*.h", "*.py", "*.sh"):
            targets.extend(sorted((repo / "test").glob(ext)))

    for p in targets:
        if not p.is_file():
            errors.append(f"missing expected source/build file: {p}")
            continue
        raw = p.read_bytes()
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{p}: invalid UTF-8 ({exc})")
        if b"\r\n" in raw:
            errors.append(f"{p}: CRLF line endings detected (LF required)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate apfree-wifidog configs, nft rules, and source hygiene.")
    parser.add_argument("repo_root", nargs="?", default=".", help="Path to apfree-wifidog repository root")
    parser.add_argument(
        "--xdns-domains",
        type=pathlib.Path,
        default=None,
        help="Optional xdns-bpf proxy_domains.txt file to check for captive-portal domain overlap",
    )
    args = parser.parse_args()

    repo = pathlib.Path(args.repo_root).resolve()
    errors: list[str] = []

    valid_keywords = extract_conf_keywords(repo / "src" / "conf.c")
    conf_files = [repo / "wifidogx.conf"]
    if (repo / "test").is_dir():
        conf_files.extend(sorted((repo / "test").glob("*.conf")))
    opt_doc_conf = repo / "doc" / "wifidogx.conf"
    if opt_doc_conf.is_file():
        conf_files.append(opt_doc_conf)

    for cf in conf_files:
        lint_conf_file(cf, valid_keywords, errors)

    check_no_hardcoded_privileged_secret(repo, errors)
    lint_nft_rules(repo, errors)
    lint_captive_seed_domains(repo, args.xdns_domains, errors)
    lint_source_hygiene(repo, errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"check_configs_and_nft FAILED ({len(errors)} error(s))", file=sys.stderr)
        return 1

    print("check_configs_and_nft passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
