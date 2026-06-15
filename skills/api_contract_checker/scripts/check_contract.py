#!/usr/bin/env python3
"""Check OpenAPI contracts or analyzer CSV/XLSX outputs for automation blockers."""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
SUCCESS_CODES = {"200", "201", "202", "204", "default"}
ISSUE_FIELDS = [
    "issueId",
    "severity",
    "module",
    "method",
    "path",
    "summary",
    "issueType",
    "issueDesc",
    "impact",
    "questionToDev",
    "suggestion",
    "status",
]
CHANGE_FIELDS = ["changeType", "method", "path", "summary", "operationId", "module"]


def load_yaml_or_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a valid object")
    return data


def load_rules(path: Path) -> dict[str, Any]:
    data = load_yaml_or_json(path)
    rules = data.get("rules")
    if not isinstance(rules, dict):
        raise ValueError(f"{path} must contain a top-level rules object")
    return rules


def ref_name(ref: str) -> str:
    return ref.rstrip("/").split("/")[-1] if ref else ""


def resolve_ref(spec: dict[str, Any], value: Any, seen: set[str] | None = None) -> Any:
    if seen is None:
        seen = set()
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    ref = value["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
        return value
    seen.add(ref)
    current: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            return value
        current = current[part]
    return resolve_ref(spec, current, seen)


def normalize_for_diff(spec: dict[str, Any], value: Any, seen: set[str] | None = None) -> Any:
    if seen is None:
        seen = set()
    if isinstance(value, dict):
        if "$ref" in value:
            ref = value.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/") and ref not in seen:
                return normalize_for_diff(spec, resolve_ref(spec, value, seen.copy()), seen | {ref})
        return {key: normalize_for_diff(spec, value[key], seen) for key in sorted(value.keys())}
    if isinstance(value, list):
        return [normalize_for_diff(spec, item, seen) for item in value]
    return value


def stable_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def generated_operation_id(method: str, path: str) -> str:
    parts = [part for part in path.strip("/").split("/") if part and part.lower() != "api"]
    words = []
    for part in parts:
        cleaned = part.strip("{}")
        words.extend(piece for piece in re.split(r"[^a-zA-Z0-9]+", cleaned) if piece)
    words.append(method.lower())
    if not words:
        return method.lower()
    first, rest = words[0].lower(), words[1:]
    return first + "".join(word[:1].upper() + word[1:] for word in rest)


def pick_schema_from_content(content: Any) -> Any:
    if not isinstance(content, dict):
        return None
    for media_type, media_obj in content.items():
        if "json" in str(media_type).lower() and isinstance(media_obj, dict):
            return media_obj.get("schema")
    for media_obj in content.values():
        if isinstance(media_obj, dict) and media_obj.get("schema"):
            return media_obj.get("schema")
    return None


def schema_label(spec: dict[str, Any], schema: Any) -> str:
    if not schema:
        return ""
    if isinstance(schema, dict) and "$ref" in schema:
        return ref_name(str(schema["$ref"]))
    schema = resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return str(schema)
    if schema.get("title"):
        return str(schema["title"])
    if schema.get("type") == "array":
        return f"array[{schema_label(spec, schema.get('items')) or 'object'}]"
    props = schema.get("properties")
    if isinstance(props, dict) and props:
        return "object{" + ", ".join(list(props.keys())[:8]) + ("..." if len(props) > 8 else "") + "}"
    return str(schema.get("type") or "object")


def is_empty_schema(spec: dict[str, Any], schema: Any) -> bool:
    if not schema:
        return True
    if isinstance(schema, dict) and "$ref" in schema:
        schema = resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return False
    for union_key in ("allOf", "oneOf", "anyOf"):
        if isinstance(schema.get(union_key), list) and schema[union_key]:
            return all(is_empty_schema(spec, item) for item in schema[union_key])
    if schema.get("type") == "array":
        return is_empty_schema(spec, schema.get("items"))
    props = schema.get("properties")
    if isinstance(props, dict):
        return len(props) == 0
    return schema.get("type") in (None, "object")


def request_schema(spec: dict[str, Any], operation: dict[str, Any]) -> Any:
    body = operation.get("requestBody")
    if isinstance(body, dict):
        body = resolve_ref(spec, body)
        return pick_schema_from_content(body.get("content"))
    for param in operation.get("parameters") or []:
        if isinstance(param, dict) and param.get("in") == "body":
            return param.get("schema")
    return None


def response_schemas(spec: dict[str, Any], operation: dict[str, Any]) -> tuple[list[str], list[Any]]:
    responses = operation.get("responses") or {}
    if not isinstance(responses, dict):
        return [], []
    status_codes = []
    schemas = []
    for status, response in responses.items():
        status_codes.append(str(status))
        if isinstance(response, dict):
            response = resolve_ref(spec, response)
            schema = pick_schema_from_content(response.get("content")) or response.get("schema")
            if schema is not None:
                schemas.append(schema)
    return status_codes, schemas


def collect_parameters(path_item: dict[str, Any], operation: dict[str, Any]) -> list[dict[str, Any]]:
    params = []
    if isinstance(path_item.get("parameters"), list):
        params.extend(path_item["parameters"])
    if isinstance(operation.get("parameters"), list):
        params.extend(operation["parameters"])
    return [param for param in params if isinstance(param, dict)]


def incomplete_schema_fields(spec: dict[str, Any], schema: Any, prefix: str = "") -> list[str]:
    if not schema:
        return []
    if isinstance(schema, dict) and "$ref" in schema:
        schema = resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return []
    if schema.get("type") == "array":
        return incomplete_schema_fields(spec, schema.get("items"), prefix)
    issues = []
    required = set(schema.get("required") or [])
    props = schema.get("properties")
    if not isinstance(props, dict):
        return issues
    for name, prop in props.items():
        if not isinstance(prop, dict):
            continue
        resolved = resolve_ref(spec, prop)
        field_name = f"{prefix}.{name}" if prefix else name
        missing = []
        if not (resolved.get("type") or resolved.get("$ref") or resolved.get("allOf") or resolved.get("oneOf") or resolved.get("anyOf")):
            missing.append("type")
        if not resolved.get("description"):
            missing.append("description")
        if name not in required:
            missing.append("required")
        if missing:
            issues.append(f"{field_name} 缺少 {', '.join(missing)}")
    return issues


def incomplete_parameters(params: list[dict[str, Any]]) -> list[str]:
    issues = []
    for param in params:
        name = param.get("name")
        if not name:
            continue
        missing = []
        schema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
        if not (schema.get("type") or param.get("type")):
            missing.append("type")
        if not param.get("description"):
            missing.append("description")
        if "required" not in param:
            missing.append("required")
        if missing:
            issues.append(f"{name} 缺少 {', '.join(missing)}")
    return issues


def security_scheme_names(spec: dict[str, Any]) -> set[str]:
    schemes = {}
    if isinstance(spec.get("components"), dict):
        schemes.update(spec["components"].get("securitySchemes") or {})
    schemes.update(spec.get("securityDefinitions") or {})
    names = set()
    for name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            continue
        scheme_type = str(scheme.get("type", "")).lower()
        scheme_name = str(scheme.get("scheme", "")).lower()
        bearer_format = str(scheme.get("bearerFormat", "")).lower()
        header_name = str(scheme.get("name", "")).lower()
        in_value = str(scheme.get("in", "")).lower()
        if scheme_type == "http" and scheme_name == "bearer":
            names.add(str(name))
        elif "bearer" in bearer_format:
            names.add(str(name))
        elif scheme_type == "oauth2":
            names.add(str(name))
        elif scheme_type == "apikey" and in_value == "header" and header_name == "authorization":
            names.add(str(name))
    return names


def has_bearer_auth(spec: dict[str, Any], operation: dict[str, Any], params: list[dict[str, Any]]) -> bool:
    for param in params:
        if str(param.get("in", "")).lower() == "header" and str(param.get("name", "")).lower() == "authorization":
            return True
    security = operation.get("security", spec.get("security"))
    if security == []:
        return False
    if not isinstance(security, list):
        return False
    names = security_scheme_names(spec)
    for requirement in security:
        if not isinstance(requirement, dict):
            continue
        if not names:
            return True
        if any(name in names for name in requirement.keys()):
            return True
    return False


def text_blob(*values: Any) -> str:
    return " ".join(str(value or "") for value in values).lower()


def matches_keywords(text: str, keywords: list[str] | None) -> bool:
    return any(str(keyword).lower() in text for keyword in (keywords or []))


def add_issue(
    issues: list[dict[str, Any]],
    rule: dict[str, Any],
    module: str,
    method: str,
    path: str,
    summary: str,
    desc_detail: str = "",
) -> None:
    issue_index = len(issues) + 1
    issue_desc = str(rule.get("description", ""))
    if desc_detail:
        issue_desc = f"{issue_desc}：{desc_detail}"
    issues.append(
        {
            "issueId": f"CONTRACT-{issue_index:04d}",
            "severity": rule.get("severity", "Medium"),
            "module": module or "未分组",
            "method": method.upper(),
            "path": path,
            "summary": summary or "未提供",
            "issueType": rule.get("issue_type", "契约问题"),
            "issueDesc": issue_desc,
            "impact": rule.get("impact", ""),
            "questionToDev": rule.get("question", ""),
            "suggestion": rule.get("suggestion", ""),
            "status": "待确认",
        }
    )


def has_only_success_response(status_codes: list[str]) -> bool:
    if not status_codes:
        return True
    normalized = {str(code).split()[0] for code in status_codes}
    return normalized.issubset(SUCCESS_CODES)


def is_sensitive_without_auth(text: str) -> bool:
    public_keywords = ["login", "captcha", "register", "sendcode", "verifycode", "验证码", "登录", "注册"]
    sensitive_keywords = [
        "me",
        "profile",
        "bind",
        "unbind",
        "session",
        "token",
        "password",
        "deactivate",
        "delete",
        "account",
        "user",
        "role",
        "permission",
        "order",
        "payment",
        "密码",
        "注销",
        "账号",
        "用户",
        "权限",
    ]
    if any(keyword in text for keyword in public_keywords):
        return False
    return any(keyword in text for keyword in sensitive_keywords)


def operation_meta(path: str, method: str, path_item: dict[str, Any], operation: dict[str, Any]) -> dict[str, str]:
    tags = operation.get("tags") or path_item.get("tags") or ["未分组"]
    return {
        "method": method.upper(),
        "path": path,
        "summary": str(operation.get("summary") or ""),
        "operationId": str(operation.get("operationId") or generated_operation_id(method, path)),
        "module": str(tags[0]) if tags else "未分组",
    }


def iter_openapi_operations(spec: dict[str, Any]) -> list[tuple[tuple[str, str], dict[str, str], dict[str, Any]]]:
    result = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return result
    for path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            key = (method.upper(), path)
            meta = operation_meta(path, method, path_item, operation)
            context = {
                "pathParameters": path_item.get("parameters") or [],
                "operation": operation,
                "effectiveSecurity": operation.get("security", spec.get("security")),
                "securitySchemes": (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {},
            }
            result.append((key, meta, context))
    return result


def diff_openapi(base_spec: dict[str, Any], current_spec: dict[str, Any]) -> tuple[set[tuple[str, str]], list[dict[str, str]]]:
    base_index = {
        key: (meta, stable_json(normalize_for_diff(base_spec, context)))
        for key, meta, context in iter_openapi_operations(base_spec)
    }
    current_index = {
        key: (meta, stable_json(normalize_for_diff(current_spec, context)))
        for key, meta, context in iter_openapi_operations(current_spec)
    }
    changed_keys: set[tuple[str, str]] = set()
    changes: list[dict[str, str]] = []
    for key in sorted(current_index.keys()):
        meta, signature = current_index[key]
        if key not in base_index:
            changed_keys.add(key)
            changes.append({"changeType": "added", **meta})
        elif base_index[key][1] != signature:
            changed_keys.add(key)
            changes.append({"changeType": "changed", **meta})
    for key in sorted(set(base_index) - set(current_index)):
        meta, _ = base_index[key]
        changes.append({"changeType": "removed", **meta})
    return changed_keys, changes


def check_openapi(
    spec: dict[str, Any],
    rules: dict[str, Any],
    include_keys: set[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return issues

    for path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        path_tags = path_item.get("tags") or []
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            if include_keys is not None and (method.upper(), path) not in include_keys:
                continue
            tags = operation.get("tags") or path_tags or ["未分组"]
            module = str(tags[0]) if tags else "未分组"
            summary = operation.get("summary") or ""
            operation_id = operation.get("operationId") or generated_operation_id(method, path)
            blob = text_blob(path, summary, operation_id, operation.get("description"), " ".join(tags))
            params = collect_parameters(path_item, operation)
            req_schema = request_schema(spec, operation)
            status_codes, resp_schemas = response_schemas(spec, operation)

            if not summary:
                add_issue(issues, rules["missing_summary"], module, method, path, summary)
            if req_schema is not None and is_empty_schema(spec, req_schema):
                add_issue(issues, rules["empty_request_dto"], module, method, path, summary, schema_label(spec, req_schema))
            if not status_codes or not resp_schemas:
                add_issue(issues, rules["empty_response_dto"], module, method, path, summary)
            elif any(is_empty_schema(spec, schema) for schema in resp_schemas):
                labels = ", ".join(schema_label(spec, schema) for schema in resp_schemas if is_empty_schema(spec, schema))
                add_issue(issues, rules["empty_response_dto"], module, method, path, summary, labels)
            if has_only_success_response(status_codes):
                add_issue(issues, rules["missing_error_response"], module, method, path, summary)
            if is_sensitive_without_auth(blob) and not has_bearer_auth(spec, operation, params):
                add_issue(issues, rules["missing_bearer_auth"], module, method, path, summary)

            field_gaps = incomplete_parameters(params) + incomplete_schema_fields(spec, req_schema)
            if field_gaps:
                add_issue(issues, rules["incomplete_field_contract"], module, method, path, summary, "; ".join(field_gaps[:6]))

            matched_deactivate = matches_keywords(blob, rules["deactivate_risk"].get("keywords"))
            for key in ("password_contract", "code_contract", "third_party_login", "token_session_contract", "deactivate_risk", "delete_risk"):
                if key == "delete_risk" and matched_deactivate:
                    continue
                rule = rules[key]
                if matches_keywords(blob, rule.get("keywords")):
                    add_issue(issues, rule, module, method, path, summary)

    return issues


def load_csv_rows(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_xlsx_rows(path: Path) -> list[dict[str, str]]:
    try:
        from openpyxl import load_workbook
    except ImportError as exc:
        raise RuntimeError("Reading .xlsx input requires openpyxl: python3 -m pip install openpyxl") from exc
    wb = load_workbook(path, read_only=True, data_only=True)
    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    if not rows:
        return []
    headers = [str(value or "") for value in rows[0]]
    result = []
    for values in rows[1:]:
        result.append({headers[index]: str(value or "") for index, value in enumerate(values)})
    return result


def row_key(row: dict[str, str]) -> tuple[str, str]:
    method = row.get("method") or row.get("请求方法") or ""
    path = row.get("path") or row.get("接口路径") or ""
    return method.upper(), path


def row_meta(row: dict[str, str]) -> dict[str, str]:
    return {
        "method": row_key(row)[0],
        "path": row_key(row)[1],
        "summary": row.get("summary") or row.get("接口说明") or "",
        "operationId": row.get("operationId") or generated_operation_id(row_key(row)[0], row_key(row)[1]),
        "module": row.get("模块 tag") or row.get("module") or "未分组",
    }


def normalize_row_for_diff(row: dict[str, str]) -> dict[str, str]:
    ignored = {"issueId", "status"}
    return {key: str(value or "") for key, value in sorted(row.items()) if key not in ignored}


def diff_interface_rows(
    base_rows: list[dict[str, str]],
    current_rows: list[dict[str, str]],
) -> tuple[set[tuple[str, str]], list[dict[str, str]]]:
    base_index = {row_key(row): (row_meta(row), stable_json(normalize_row_for_diff(row))) for row in base_rows if all(row_key(row))}
    current_index = {row_key(row): (row_meta(row), stable_json(normalize_row_for_diff(row))) for row in current_rows if all(row_key(row))}
    changed_keys: set[tuple[str, str]] = set()
    changes: list[dict[str, str]] = []
    for key in sorted(current_index.keys()):
        meta, signature = current_index[key]
        if key not in base_index:
            changed_keys.add(key)
            changes.append({"changeType": "added", **meta})
        elif base_index[key][1] != signature:
            changed_keys.add(key)
            changes.append({"changeType": "changed", **meta})
    for key in sorted(set(base_index) - set(current_index)):
        meta, _ = base_index[key]
        changes.append({"changeType": "removed", **meta})
    return changed_keys, changes


def classify_existing_issue(text: str, rules: dict[str, Any]) -> dict[str, Any]:
    lowered = text.lower()
    mapping = [
        ("requestbody", "empty_request_dto"),
        ("请求", "empty_request_dto"),
        ("response", "empty_response_dto"),
        ("响应", "empty_response_dto"),
        ("验证码", "code_contract"),
        ("captcha", "code_contract"),
        ("密码", "password_contract"),
        ("password", "password_contract"),
        ("三方", "third_party_login"),
        ("第三方", "third_party_login"),
        ("wechat", "third_party_login"),
        ("google", "third_party_login"),
        ("注销", "deactivate_risk"),
        ("delete", "delete_risk"),
        ("删除", "delete_risk"),
        ("operationid", "missing_operation_id"),
        ("summary", "missing_summary"),
    ]
    for marker, key in mapping:
        if marker in lowered:
            return rules[key]
    return {
        "severity": "Medium",
        "issue_type": "契约问题",
        "description": "接口清单中存在契约待确认项",
        "impact": "可能影响接口自动化用例生成和断言稳定性",
        "question": "请确认该契约问题的最终规则并同步更新 OpenAPI 文档",
        "suggestion": "将确认结果回填到接口文档或用例库",
    }


def check_interface_rows(
    rows: list[dict[str, str]],
    rules: dict[str, Any],
    include_keys: set[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for row in rows:
        module = row.get("模块 tag") or row.get("module") or "未分组"
        method = row.get("method") or row.get("请求方法") or ""
        path = row.get("path") or row.get("接口路径") or ""
        if include_keys is not None and (method.upper(), path) not in include_keys:
            continue
        summary = row.get("summary") or row.get("接口说明") or ""
        auth = row.get("是否需要 bearer 鉴权", "")
        contract_text = row.get("契约问题") or row.get("contractIssues") or ""
        operation_id = row.get("operationId") or generated_operation_id(method, path)
        blob = text_blob(module, method, path, summary, operation_id, row.get("requestBody DTO"), row.get("response DTO"))
        row_issue_types = set()

        if not summary:
            add_issue(issues, rules["missing_summary"], module, method, path, summary)
            row_issue_types.add(rules["missing_summary"]["issue_type"])
        if auth == "否" and is_sensitive_without_auth(blob):
            add_issue(issues, rules["missing_bearer_auth"], module, method, path, summary)
            row_issue_types.add(rules["missing_bearer_auth"]["issue_type"])

        status_text = row.get("响应状态码") or ""
        status_codes = [item.strip() for item in status_text.split(",") if item.strip()]
        if has_only_success_response(status_codes):
            add_issue(issues, rules["missing_error_response"], module, method, path, summary)
            row_issue_types.add(rules["missing_error_response"]["issue_type"])

        for line in str(contract_text).splitlines():
            if not line.strip():
                continue
            rule = classify_existing_issue(line, rules)
            add_issue(issues, rule, module, method, path, summary, line.strip())
            row_issue_types.add(rule["issue_type"])

        matched_deactivate = matches_keywords(blob, rules["deactivate_risk"].get("keywords"))
        for key in ("password_contract", "code_contract", "third_party_login", "token_session_contract", "deactivate_risk", "delete_risk"):
            if key == "delete_risk" and matched_deactivate:
                continue
            rule = rules[key]
            if rule["issue_type"] in row_issue_types:
                continue
            if matches_keywords(blob, rule.get("keywords")):
                add_issue(issues, rule, module, method, path, summary)
                row_issue_types.add(rule["issue_type"])

    return dedupe_issues(issues)


def dedupe_issues(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    result = []
    for issue in issues:
        key = (issue["method"], issue["path"], issue["issueType"], issue["issueDesc"])
        if key in seen:
            continue
        seen.add(key)
        issue["issueId"] = f"CONTRACT-{len(result) + 1:04d}"
        result.append(issue)
    return result


def md_escape(value: Any) -> str:
    return re.sub(r"\s*\n\s*", "<br>", str(value or "").replace("|", "\\|"))


def write_dev_questions(issues: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write("# 接口契约待确认项\n\n")
        if not issues:
            f.write("暂无契约问题。\n")
            return
        for issue in issues:
            f.write(f"## {issue['issueId']} {issue['severity']} - {issue['issueType']}\n\n")
            f.write(f"- 模块：{issue['module']}\n")
            f.write(f"- 接口：{issue['method']} {issue['path']}\n")
            f.write(f"- 名称：{issue['summary']}\n")
            f.write(f"- 问题：{issue['issueDesc']}\n")
            f.write(f"- 影响：{issue['impact']}\n")
            f.write(f"- 问开发：{issue['questionToDev']}\n")
            f.write(f"- 建议：{issue['suggestion']}\n")
            f.write(f"- 状态：{issue['status']}\n\n")


def write_report_md(issues: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write("# Contract Check Report\n\n")
        f.write(f"Total issues: {len(issues)}\n\n")
        f.write("| " + " | ".join(ISSUE_FIELDS) + " |\n")
        f.write("| " + " | ".join(["---"] * len(ISSUE_FIELDS)) + " |\n")
        for issue in issues:
            f.write("| " + " | ".join(md_escape(issue.get(field, "")) for field in ISSUE_FIELDS) + " |\n")


def write_report_csv(issues: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=ISSUE_FIELDS)
        writer.writeheader()
        writer.writerows(issues)


def write_json(issues: list[dict[str, Any]], path: Path) -> None:
    path.write_text(json.dumps(issues, ensure_ascii=False, indent=2), encoding="utf-8")


def write_change_diff(changes: list[dict[str, str]], output_dir: Path) -> None:
    (output_dir / "api_change_diff.json").write_text(
        json.dumps(changes, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    with (output_dir / "api_change_diff.md").open("w", encoding="utf-8") as f:
        f.write("# API Change Diff\n\n")
        if not changes:
            f.write("No interface changes detected.\n")
            return
        f.write("| " + " | ".join(CHANGE_FIELDS) + " |\n")
        f.write("| " + " | ".join(["---"] * len(CHANGE_FIELDS)) + " |\n")
        for change in changes:
            f.write("| " + " | ".join(md_escape(change.get(field, "")) for field in CHANGE_FIELDS) + " |\n")


def write_summary(issues: list[dict[str, Any]], path: Path, changes: list[dict[str, str]] | None = None) -> None:
    summary = {
        "total": len(issues),
        "bySeverity": dict(Counter(issue["severity"] for issue in issues)),
        "byIssueType": dict(Counter(issue["issueType"] for issue in issues)),
        "byModule": dict(Counter(issue["module"] for issue in issues)),
    }
    if changes is not None:
        summary["changeScope"] = {
            "total": len(changes),
            "byChangeType": dict(Counter(change["changeType"] for change in changes)),
            "checked": len([change for change in changes if change["changeType"] in {"added", "changed"}]),
            "ignoredRemoved": len([change for change in changes if change["changeType"] == "removed"]),
        }
    path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def detect_input(path: Path) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml", ".json"}:
        return "openapi"
    if suffix == ".csv" or name == "api_interface_list.csv":
        return "interface_csv"
    if suffix == ".xlsx" or name == "api_interface_list.xlsx":
        return "interface_xlsx"
    raise ValueError(f"Unsupported input type: {path}")


def parse_args() -> argparse.Namespace:
    default_rules = Path(__file__).resolve().parents[1] / "rules" / "contract_rules.yaml"
    parser = argparse.ArgumentParser(description="Check API contract gaps from OpenAPI or analyzer interface list.")
    parser.add_argument("--input", required=True, type=Path, help="OpenAPI JSON/YAML or api_interface_list.csv/xlsx")
    parser.add_argument("--base", type=Path, help="Baseline OpenAPI or interface list. When set, only added/changed interfaces are checked.")
    parser.add_argument("--output-dir", default=Path("output/contract"), type=Path, help="Output directory")
    parser.add_argument("--rules", default=default_rules, type=Path, help="Contract rule YAML")
    return parser.parse_args()


def load_interface_input(path: Path, input_type: str) -> list[dict[str, str]]:
    if input_type == "interface_csv":
        return load_csv_rows(path)
    if input_type == "interface_xlsx":
        return load_xlsx_rows(path)
    raise ValueError(f"{path} is not an interface list")


def main() -> int:
    args = parse_args()
    if not args.input.exists():
        raise FileNotFoundError(args.input)
    if args.base and not args.base.exists():
        raise FileNotFoundError(args.base)
    rules = load_rules(args.rules)
    input_type = detect_input(args.input)
    changes: list[dict[str, str]] | None = None

    if args.base:
        base_type = detect_input(args.base)
        if base_type != input_type:
            raise ValueError(f"--base and --input must have the same type, got {base_type} and {input_type}")
        if input_type == "openapi":
            base_spec = load_yaml_or_json(args.base)
            current_spec = load_yaml_or_json(args.input)
            include_keys, changes = diff_openapi(base_spec, current_spec)
            issues = dedupe_issues(check_openapi(current_spec, rules, include_keys=include_keys))
        else:
            base_rows = load_interface_input(args.base, base_type)
            current_rows = load_interface_input(args.input, input_type)
            include_keys, changes = diff_interface_rows(base_rows, current_rows)
            issues = check_interface_rows(current_rows, rules, include_keys=include_keys)
    else:
        if input_type == "openapi":
            issues = dedupe_issues(check_openapi(load_yaml_or_json(args.input), rules))
        else:
            issues = check_interface_rows(load_interface_input(args.input, input_type), rules)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_dev_questions(issues, args.output_dir / "dev_contract_questions.md")
    write_json(issues, args.output_dir / "contract_check_report.json")
    write_summary(issues, args.output_dir / "contract_check_summary.json", changes=changes)
    write_report_md(issues, args.output_dir / "contract_check_report.md")
    write_report_csv(issues, args.output_dir / "contract_check_report.csv")
    if changes is not None:
        write_change_diff(changes, args.output_dir)

    result = {"issues": len(issues), "output_dir": str(args.output_dir.resolve())}
    if changes is not None:
        result["changes"] = len(changes)
        result["checked_changes"] = len([change for change in changes if change["changeType"] in {"added", "changed"}])
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
