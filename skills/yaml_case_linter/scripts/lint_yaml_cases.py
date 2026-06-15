#!/usr/bin/env python3
"""Lint YAML API test case files for structure, safety, variables, and assertions."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import yaml


ISSUE_FIELDS = ["issueId", "severity", "caseId", "caseName", "issueType", "issueDesc", "suggestion", "file"]
REQUIRED_CASE_FIELDS = ["id", "name", "module", "priority", "enabled", "type", "request", "asserts"]
REQUIRED_REQUEST_FIELDS = ["method", "path"]
VAR_PATTERN = re.compile(r"\$\{([^}]+)}")


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_rules(path: Path) -> dict[str, Any]:
    data = load_yaml(path) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain an object")
    return data


def collect_case_files(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    if input_path.is_dir():
        return sorted([p for p in input_path.rglob("*") if p.suffix.lower() in {".yaml", ".yml"}])
    raise FileNotFoundError(input_path)


def normalize_cases(doc: Any) -> tuple[list[Any], str | None]:
    if isinstance(doc, list):
        return doc, None
    if isinstance(doc, dict) and isinstance(doc.get("cases"), list):
        return doc["cases"], None
    return [], "YAML 根节点必须是用例列表，或包含 cases 列表的对象"


def text_blob(*values: Any) -> str:
    return " ".join(str(value or "") for value in values).lower()


def add_issue(
    issues: list[dict[str, Any]],
    severity: str,
    case_id: str,
    case_name: str,
    issue_type: str,
    issue_desc: str,
    suggestion: str,
    file_path: Path,
) -> None:
    issues.append(
        {
            "issueId": f"YAML-LINT-{len(issues) + 1:03d}",
            "severity": severity,
            "caseId": case_id or "UNKNOWN",
            "caseName": case_name or "UNKNOWN",
            "issueType": issue_type,
            "issueDesc": issue_desc,
            "suggestion": suggestion,
            "file": str(file_path),
        }
    )


def case_identity(case: Any) -> tuple[str, str]:
    if not isinstance(case, dict):
        return "UNKNOWN", "UNKNOWN"
    return str(case.get("id") or "UNKNOWN"), str(case.get("name") or "UNKNOWN")


def request_of(case: dict[str, Any]) -> dict[str, Any]:
    req = case.get("request")
    return req if isinstance(req, dict) else {}


def headers_of(request: dict[str, Any]) -> dict[str, Any]:
    headers = request.get("headers")
    return headers if isinstance(headers, dict) else {}


def asserts_of(case_or_step: dict[str, Any]) -> list[Any]:
    asserts = case_or_step.get("asserts")
    return asserts if isinstance(asserts, list) else []


def extract_of(case_or_step: dict[str, Any]) -> dict[str, Any]:
    extract = case_or_step.get("extract")
    return extract if isinstance(extract, dict) else {}


def find_variables(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, str):
        found.update(VAR_PATTERN.findall(value))
    elif isinstance(value, dict):
        for item in value.values():
            found.update(find_variables(item))
    elif isinstance(value, list):
        for item in value:
            found.update(find_variables(item))
    return found


def variable_is_known(variable: str, available: set[str], rules: dict[str, Any]) -> bool:
    if variable in available:
        return True
    root = variable.split(".", 1)[0]
    if root in set(rules.get("known_variable_roots") or []):
        return True
    if variable in set(rules.get("known_variables") or []):
        return True
    return False


def status_assert_exists(asserts: list[Any]) -> bool:
    for item in asserts:
        if isinstance(item, dict) and item.get("type") == "status_code":
            return True
    return False


def has_assert_path(asserts: list[Any], expected_path: str) -> bool:
    for item in asserts:
        if isinstance(item, dict) and item.get("path") == expected_path:
            return True
    return False


def needs_auth(case: dict[str, Any], rules: dict[str, Any]) -> bool:
    req = request_of(case)
    text = text_blob(case.get("id"), case.get("name"), req.get("method"), req.get("path"))
    if any(keyword.lower() in text for keyword in rules.get("public_keywords") or []):
        return False
    return any(keyword.lower() in text for keyword in rules.get("auth_keywords") or [])


def is_high_risk(case: dict[str, Any], rules: dict[str, Any]) -> bool:
    req = request_of(case)
    text = text_blob(case.get("id"), case.get("name"), req.get("method"), req.get("path"))
    return req.get("method") == "DELETE" or any(keyword.lower() in text for keyword in rules.get("risk_keywords") or [])


def is_login_case(case: dict[str, Any], rules: dict[str, Any]) -> bool:
    req = request_of(case)
    text = text_blob(case.get("id"), case.get("name"), req.get("path"))
    return any(keyword.lower() in text for keyword in rules.get("login_keywords") or [])


def is_refresh_case(case_or_step: dict[str, Any], rules: dict[str, Any]) -> bool:
    req = request_of(case_or_step)
    text = text_blob(case_or_step.get("id"), case_or_step.get("name"), req.get("path"), req.get("json"))
    return any(keyword.lower() in text for keyword in rules.get("refresh_keywords") or [])


def lint_request_shape(
    issues: list[dict[str, Any]],
    case: dict[str, Any],
    file_path: Path,
    rules: dict[str, Any],
    prefix: str = "",
) -> None:
    case_id, case_name = case_identity(case)
    req = request_of(case)
    if not isinstance(case.get("request"), dict):
        add_issue(issues, "High", case_id, case_name, "请求结构缺失", f"{prefix}request 必须是对象", "补充 request.method、request.path、headers/body", file_path)
        return
    for field in REQUIRED_REQUEST_FIELDS:
        if not req.get(field):
            add_issue(issues, "High", case_id, case_name, "请求字段缺失", f"{prefix}request.{field} 缺失", f"补充 request.{field}", file_path)
    method = str(req.get("method") or "").upper()
    allowed_methods = set(rules.get("allowed_methods") or [])
    if method and method not in allowed_methods:
        add_issue(issues, "High", case_id, case_name, "method 不合法", f"{prefix}request.method={method} 不在允许范围", f"method 只能使用 {', '.join(sorted(allowed_methods))}", file_path)
    path = str(req.get("path") or "")
    prefix_rule = str(rules.get("path_prefix") or "")
    if path and prefix_rule and not path.startswith(prefix_rule):
        add_issue(issues, "Medium", case_id, case_name, "path 前缀不规范", f"{prefix}request.path={path} 未以 {prefix_rule} 开头", f"确认服务路由前缀，建议改为 {prefix_rule} 开头", file_path)


def lint_asserts(
    issues: list[dict[str, Any]],
    case: dict[str, Any],
    file_path: Path,
    prefix: str = "",
) -> None:
    case_id, case_name = case_identity(case)
    asserts = asserts_of(case)
    if not isinstance(case.get("asserts"), list) or not asserts:
        add_issue(issues, "High", case_id, case_name, "断言缺失", f"{prefix}asserts 缺失或为空", "至少补充 status_code 断言", file_path)
        return
    if not status_assert_exists(asserts):
        add_issue(issues, "High", case_id, case_name, "状态码断言缺失", f"{prefix}缺少 status_code 断言", "增加 - type: status_code, expected: 200", file_path)


def lint_case_common(
    issues: list[dict[str, Any]],
    case: Any,
    file_path: Path,
    rules: dict[str, Any],
) -> None:
    case_id, case_name = case_identity(case)
    if not isinstance(case, dict):
        add_issue(issues, "High", case_id, case_name, "用例结构错误", "用例必须是 YAML 对象", "将用例改为包含 id/name/request/asserts 的对象", file_path)
        return
    for field in REQUIRED_CASE_FIELDS:
        if field not in case or case.get(field) in (None, ""):
            add_issue(issues, "High", case_id, case_name, "必填字段缺失", f"{field} 缺失", f"补充 {field}", file_path)
    if "enabled" in case and not isinstance(case.get("enabled"), bool):
        add_issue(issues, "High", case_id, case_name, "enabled 类型错误", "enabled 必须是 true/false", "将 enabled 改为布尔值", file_path)
    if "needs_contract" in case and not isinstance(case.get("needs_contract"), bool):
        add_issue(issues, "Medium", case_id, case_name, "needs_contract 类型错误", "needs_contract 必须是 true/false", "将 needs_contract 改为布尔值", file_path)
    priority = str(case.get("priority") or "")
    if priority and priority not in set(rules.get("allowed_priorities") or []):
        add_issue(issues, "Medium", case_id, case_name, "priority 不合法", f"priority={priority} 不在允许范围", "使用 P0/P1/P2/P3", file_path)
    case_type = str(case.get("type") or "")
    if case_type and case_type not in set(rules.get("allowed_types") or []):
        add_issue(issues, "Medium", case_id, case_name, "type 不合法", f"type={case_type} 不在允许范围", "使用 single 或 flow", file_path)


def lint_single_case(
    issues: list[dict[str, Any]],
    case: dict[str, Any],
    file_path: Path,
    rules: dict[str, Any],
    available_vars: set[str],
) -> set[str]:
    case_id, case_name = case_identity(case)
    lint_request_shape(issues, case, file_path, rules)
    lint_asserts(issues, case, file_path)
    req = request_of(case)
    headers = headers_of(req)
    if needs_auth(case, rules) and "Authorization" not in headers:
        add_issue(issues, "High", case_id, case_name, "鉴权 Header 缺失", "疑似需要登录态的接口缺少 Authorization", "补充 request.headers.Authorization: Bearer ${accessToken}", file_path)
    if is_high_risk(case, rules) and case.get("enabled") is True:
        add_issue(issues, "High", case_id, case_name, "高风险接口误启用", "删除/注销/deactivate 类接口默认不能 enabled=true", "改为 enabled: false，并确认测试环境和恢复策略", file_path)
    if is_login_case(case, rules):
        extract = extract_of(case)
        for name in ("accessToken", "refreshToken", "sessionId"):
            if name not in extract:
                add_issue(issues, "High", case_id, case_name, "登录提取缺失", f"登录接口未 extract {name}", f"增加 extract.{name}", file_path)
        for path in ("$.data.accessToken", "$.data.refreshToken"):
            if not has_assert_path(asserts_of(case), path):
                add_issue(issues, "Medium", case_id, case_name, "登录关键断言缺失", f"登录接口缺少 {path} 断言", f"增加 json_exists 断言：{path}", file_path)
    if is_refresh_case(case, rules):
        refs = find_variables(req)
        if "refreshToken" not in refs:
            add_issue(issues, "High", case_id, case_name, "refreshToken 引用缺失", "刷新 Token 接口未使用 ${refreshToken}", "在请求 body 或 header 中引用 ${refreshToken}", file_path)
    refs = find_variables(case)
    own_extracts = set(extract_of(case).keys())
    for variable in sorted(refs):
        if not variable_is_known(variable, available_vars | own_extracts, rules):
            add_issue(issues, "High", case_id, case_name, "变量来源缺失", f"${{{variable}}} 未找到来源", "确认变量来自 accounts/global/env、前置 extract，或补充变量定义", file_path)
    return own_extracts


def lint_flow_case(
    issues: list[dict[str, Any]],
    case: dict[str, Any],
    file_path: Path,
    rules: dict[str, Any],
    available_vars: set[str],
) -> set[str]:
    case_id, case_name = case_identity(case)
    steps = case.get("steps")
    produced = set()
    if not isinstance(steps, list) or not steps:
        add_issue(issues, "High", case_id, case_name, "flow steps 缺失", "flow 用例必须包含非空 steps", "补充 steps 列表", file_path)
        return produced
    scoped_vars = set(available_vars)
    for index, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            add_issue(issues, "High", case_id, case_name, "flow step 结构错误", f"第 {index} 个 step 不是对象", "将 step 改为包含 name/request/asserts 的对象", file_path)
            continue
        step_case = {
            "id": case_id,
            "name": f"{case_name} / step {index}: {step.get('name', '')}",
            "request": step.get("request"),
            "asserts": step.get("asserts"),
        }
        lint_request_shape(issues, step_case, file_path, rules, prefix=f"step {index} ")
        lint_asserts(issues, step_case, file_path, prefix=f"step {index} ")
        if needs_auth(step_case, rules) and "Authorization" not in headers_of(request_of(step_case)):
            add_issue(issues, "High", case_id, case_name, "flow 鉴权 Header 缺失", f"step {index} 疑似需要登录态但缺少 Authorization", "在该 step 的 request.headers 中补充 Authorization", file_path)
        refs = find_variables(step)
        for variable in sorted(refs):
            if not variable_is_known(variable, scoped_vars, rules):
                add_issue(issues, "High", case_id, case_name, "flow 变量来源缺失", f"step {index} 引用 ${{{variable}}} 时前序步骤未提取", "调整 step 顺序或在前序 step 增加 extract", file_path)
        step_extracts = set(extract_of(step).keys())
        scoped_vars.update(step_extracts)
        produced.update(step_extracts)
        if is_refresh_case(step_case, rules) and "refreshToken" not in refs:
            add_issue(issues, "High", case_id, case_name, "refreshToken 引用缺失", f"step {index} 刷新 Token 未使用 ${{refreshToken}}", "在刷新 Token step 中引用 ${refreshToken}", file_path)
    return produced


def lint_documents(files: list[Path], rules: dict[str, Any]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    seen_ids: dict[str, list[Path]] = defaultdict(list)
    parsed_cases: list[tuple[Path, list[Any]]] = []
    for file_path in files:
        try:
            doc = load_yaml(file_path)
        except yaml.YAMLError as exc:
            add_issue(issues, "High", "FILE", file_path.name, "YAML 解析失败", str(exc), "修复 YAML 语法后重试", file_path)
            continue
        cases, root_error = normalize_cases(doc)
        if root_error:
            add_issue(issues, "High", "FILE", file_path.name, "YAML 根结构错误", root_error, "使用用例列表，或对象 {cases: [...]}", file_path)
            continue
        parsed_cases.append((file_path, cases))
        for case in cases:
            case_id, _ = case_identity(case)
            if case_id != "UNKNOWN":
                seen_ids[case_id].append(file_path)

    duplicate_ids = {case_id for case_id, paths in seen_ids.items() if len(paths) > 1}
    global_available = set(rules.get("known_variables") or [])
    for file_path, cases in parsed_cases:
        file_available = set(global_available)
        for case in cases:
            case_id, case_name = case_identity(case)
            lint_case_common(issues, case, file_path, rules)
            if case_id in duplicate_ids:
                add_issue(issues, "High", case_id, case_name, "用例 ID 重复", f"id={case_id} 在多个用例中重复", "确保所有 YAML 用例 id 全局唯一", file_path)
            if not isinstance(case, dict):
                continue
            if case.get("type") == "flow":
                produced = lint_flow_case(issues, case, file_path, rules, file_available)
            else:
                produced = lint_single_case(issues, case, file_path, rules, file_available)
            file_available.update(produced)
    return renumber_issues(issues)


def renumber_issues(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for index, issue in enumerate(issues, start=1):
        issue["issueId"] = f"YAML-LINT-{index:03d}"
    return issues


def write_json(issues: list[dict[str, Any]], path: Path) -> None:
    path.write_text(json.dumps(issues, ensure_ascii=False, indent=2), encoding="utf-8")


def write_summary(issues: list[dict[str, Any]], path: Path, files: list[Path]) -> None:
    summary = {
        "files": len(files),
        "total": len(issues),
        "bySeverity": dict(Counter(issue["severity"] for issue in issues)),
        "byIssueType": dict(Counter(issue["issueType"] for issue in issues)),
    }
    path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def md_escape(value: Any) -> str:
    return re.sub(r"\s*\n\s*", "<br>", str(value or "").replace("|", "\\|"))


def write_markdown(issues: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write("# YAML Lint Report\n\n")
        f.write(f"Total issues: {len(issues)}\n\n")
        if not issues:
            f.write("No YAML lint issues detected.\n")
            return
        for issue in issues:
            f.write(f"## {issue['issueId']} {issue['severity']} - {issue['issueType']}\n\n")
            f.write(f"- 用例：{issue['caseId']} / {issue['caseName']}\n")
            f.write(f"- 文件：{issue['file']}\n")
            f.write(f"- 问题：{issue['issueDesc']}\n")
            f.write(f"- 建议：{issue['suggestion']}\n\n")
        f.write("\n## Table\n\n")
        f.write("| " + " | ".join(ISSUE_FIELDS) + " |\n")
        f.write("| " + " | ".join(["---"] * len(ISSUE_FIELDS)) + " |\n")
        for issue in issues:
            f.write("| " + " | ".join(md_escape(issue.get(field, "")) for field in ISSUE_FIELDS) + " |\n")


def parse_args() -> argparse.Namespace:
    default_rules = Path(__file__).resolve().parents[1] / "rules" / "yaml_lint_rules.yaml"
    parser = argparse.ArgumentParser(description="Lint YAML API test cases.")
    parser.add_argument("--input", required=True, type=Path, help="YAML case file or cases directory")
    parser.add_argument("--output-dir", required=True, type=Path, help="Output directory")
    parser.add_argument("--rules", default=default_rules, type=Path, help="YAML lint rules")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    rules = load_rules(args.rules)
    files = collect_case_files(args.input)
    issues = lint_documents(files, rules)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_markdown(issues, args.output_dir / "yaml_lint_report.md")
    write_json(issues, args.output_dir / "yaml_lint_report.json")
    write_summary(issues, args.output_dir / "yaml_lint_summary.json", files)
    print(json.dumps({"files": len(files), "issues": len(issues), "output_dir": str(args.output_dir.resolve())}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
