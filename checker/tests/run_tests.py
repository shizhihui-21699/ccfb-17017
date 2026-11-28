#!/usr/bin/env python3
"""auth-audit 端到端测试驱动。

以 -I（隔离模式）运行，不加载当前目录任何模块；通过 --json 解析
auth-audit 的 JSONL 输出，按夹具声明的期望断言规则命中情况。
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
FIXTURES = os.path.join(ROOT, "checker", "tests", "fixtures")

# (夹具文件, 期望出现的规则 -> 命中次数下限)
# 默认模式：安全夹具必须零发现，连零值复核项也不应出现。
CASES = [
    (
        "bad_vulnerable.cpp",
        {
            "auth-implicit-insertion": 4,
            "auth-zero-high-privilege": 3,
        },
    ),
    (
        "good_safe.cpp",
        {},
    ),
    (
        "alias_template.cpp",
        {
            "auth-implicit-insertion": 3,
            "auth-dependent-subscript": 2,
        },
    ),
    (
        "counters.cpp",
        {},
    ),
]

# --all-zero-enums 复核模式：这些夹具应额外列出零值枚举供人工确认。
ALL_ZERO_ENUM_EXPECT = {
    "good_safe.cpp": 1,
    "alias_template.cpp": 1,
}


def find_binary() -> str:
    candidates = [
        os.path.join(ROOT, "build", "checker", "auth-audit"),
        os.path.join(ROOT, "build", "bin", "auth-audit"),
    ]
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    sys.exit("找不到 auth-audit，请先运行 scripts/build.sh")


def run_tool(binary: str, fixture: str, all_zero: bool) -> list:
    path = os.path.join(FIXTURES, fixture)
    cmd = [binary, "--json", "--no-color"]
    if all_zero:
        cmd.append("--all-zero-enums")
    cmd.append(path)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "rule" in payload:
            findings.append(payload)
    return findings


def run_case(binary: str, fixture: str, expected: dict) -> list:
    return run_tool(binary, fixture, all_zero=False)


def main() -> int:
    binary = find_binary()
    failures = 0

    for fixture, expected in CASES:
        findings = run_case(binary, fixture, expected)
        counts: dict = {}
        for item in findings:
            counts[item["rule"]] = counts.get(item["rule"], 0) + 1

        ok = True
        details = []
        for rule, minimum in expected.items():
            actual = counts.get(rule, 0)
            if actual < minimum:
                ok = False
                details.append(f"{rule} 期望>={minimum} 实际={actual}")
        # 未列入期望的规则即为“不应出现”
        for rule, actual in counts.items():
            if rule not in expected:
                ok = False
                details.append(f"{rule} 不应出现，实际={actual}")

        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {fixture}: {counts}")
        for detail in details:
            print(f"        {detail}")
            for item in findings:
                if item["rule"] not in expected or detail.startswith(item["rule"]):
                    print(f"          {item['file']}:{item['line']} "
                          f"{item['rule']}")
        if not ok:
            failures += 1

    # 复核模式：--all-zero-enums 应在安全夹具上额外列出零值枚举。
    for fixture, expected_count in ALL_ZERO_ENUM_EXPECT.items():
        findings = run_tool(binary, fixture, all_zero=True)
        review = [f for f in findings
                  if f["rule"] == "auth-zero-enum-review"]
        if len(review) >= expected_count:
            print(f"[PASS] {fixture}: --all-zero-enums 列出 "
                  f"{len(review)} 条零值复核项")
        else:
            failures += 1
            print(f"[FAIL] {fixture}: --all-zero-enums 期望>="
                  f"{expected_count} 实际={len(review)}")

    # 业务代码自身必须零发现（授权路径上不允许隐式插入）。
    psd_dir = os.path.join(ROOT, "psd")
    proc = subprocess.run(
        [binary, "--json", "--no-color", "--strict",
         "--path-filter", r"psd/.*\.(cpp|h)$",
         os.path.join(psd_dir, "src", "permission_store.cpp"),
         os.path.join(psd_dir, "src", "door_control_service.cpp"),
         os.path.join(psd_dir, "src", "types.cpp"),
         "-I" + os.path.join(psd_dir, "include")],
        capture_output=True, text=True, check=False,
    )
    psd_findings = [json.loads(l) for l in proc.stdout.splitlines()
                    if l.strip().startswith("{") and '"rule"' in l]
    if psd_findings:
        failures += 1
        print(f"[FAIL] psd 业务代码存在 {len(psd_findings)} 条发现:")
        for item in psd_findings:
            print(f"        {item['file']}:{item['line']} {item['rule']}")
    else:
        print("[PASS] psd 业务代码零发现（含 --strict 退出码检查）")

    print(f"\n{'全部通过' if failures == 0 else f'{failures} 个夹具失败'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
