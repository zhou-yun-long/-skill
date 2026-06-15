#!/usr/bin/env python3
"""Generate API interface inventory files from Swagger/OpenAPI JSON or YAML."""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from typing import Any

import yaml
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
JSON_MEDIA_HINTS = ("json", "*/*")

HEADERS = [
    "模块 tag",
    "summary",
    "method",
    "path",
    "operationId",
    "是否需要 bearer 鉴权",
    "path 参数",
    "query 参数",
    "header 参数",
    "requestBody DTO",
    "response DTO",
    "响应状态码",
    "自动化优先级建议",
    "契约问题",
]


def load_spec(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a valid OpenAPI/Swagger object")
    return data


def ref_name(ref: str) -> str:
    return ref.rstrip("/").split("/")[-1] if ref else ""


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
    if "allOf" in schema:
        labels = [schema_label(spec, item) for item in schema.get("allOf", [])]
        return " & ".join(label for label in labels if label) or "allOf"
    if "oneOf" in schema:
        labels = [schema_label(spec, item) for item in schema.get("oneOf", [])]
        return " | ".join(label for label in labels if label) or "oneOf"
    if "anyOf" in schema:
        labels = [schema_label(spec, item) for item in schema.get("anyOf", [])]
        return " | ".join(label for label in labels if label) or "anyOf"
    if schema.get("type") == "array":
        inner = schema_label(spec, schema.get("items"))
        return f"array[{inner or 'object'}]"
    schema_type = schema.get("type")
    props = schema.get("properties")
    if isinstance(props, dict) and props:
        keys = ", ".join(list(props.keys())[:8])
        suffix = "..." if len(props) > 8 else ""
        return f"{schema_type or 'object'}{{{keys}{suffix}}}"
    if schema_type:
        return str(schema_type)
    return "object"


def is_empty_dto(spec: dict[str, Any], schema: Any) -> bool:
    if not schema:
        return True
    if isinstance(schema, dict) and "$ref" in schema:
        schema = resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return False
    if any(schema.get(key) for key in ("allOf", "oneOf", "anyOf")):
        children = []
        for key in ("allOf", "oneOf", "anyOf"):
            children.extend(schema.get(key) or [])
        return all(is_empty_dto(spec, child) for child in children)
    if schema.get("type") == "array":
        return is_empty_dto(spec, schema.get("items"))
    props = schema.get("properties")
    if isinstance(props, dict):
        return len(props) == 0
    return schema.get("type") in (None, "object")


def pick_schema_from_content(content: Any) -> Any:
    if not isinstance(content, dict) or not content:
        return None
    for media_type, media_obj in content.items():
        if any(hint in str(media_type).lower() for hint in JSON_MEDIA_HINTS):
            if isinstance(media_obj, dict):
                return media_obj.get("schema")
    for media_obj in content.values():
        if isinstance(media_obj, dict) and media_obj.get("schema"):
            return media_obj.get("schema")
    return None


def normalize_param(param: dict[str, Any]) -> str:
    name = str(param.get("name", ""))
    required = "required" if param.get("required") else "optional"
    schema = param.get("schema") or {}
    param_type = schema.get("type") if isinstance(schema, dict) else None
    if not param_type:
        param_type = param.get("type", "")
    return f"{name} ({param_type or 'unknown'}, {required})"


def collect_parameters(path_item: dict[str, Any], operation: dict[str, Any]) -> dict[str, list[str]]:
    grouped = {"path": [], "query": [], "header": []}
    params = []
    if isinstance(path_item.get("parameters"), list):
        params.extend(path_item["parameters"])
    if isinstance(operation.get("parameters"), list):
        params.extend(operation["parameters"])
    seen = set()
    for param in params:
        if not isinstance(param, dict):
            continue
        location = param.get("in")
        name = param.get("name")
        if location not in grouped or not name:
            continue
        key = (location, name)
        if key in seen:
            continue
        seen.add(key)
        grouped[location].append(normalize_param(param))
    return grouped


def request_schema(spec: dict[str, Any], operation: dict[str, Any]) -> Any:
    body = operation.get("requestBody")
    if isinstance(body, dict):
        body = resolve_ref(spec, body)
        return pick_schema_from_content(body.get("content"))
    for param in operation.get("parameters") or []:
        if isinstance(param, dict) and param.get("in") == "body":
            return param.get("schema")
    return None


def response_schemas(spec: dict[str, Any], operation: dict[str, Any]) -> tuple[list[str], list[str], list[Any]]:
    responses = operation.get("responses") or {}
    if not isinstance(responses, dict):
        return [], [], []
    status_codes: list[str] = []
    labels: list[str] = []
    schemas: list[Any] = []
    for status, response in responses.items():
        status_codes.append(str(status))
        if isinstance(response, dict):
            response = resolve_ref(spec, response)
            schema = pick_schema_from_content(response.get("content"))
            if schema is None:
                schema = response.get("schema")
            if schema is not None:
                schemas.append(schema)
                labels.append(f"{status}: {schema_label(spec, schema)}")
    return status_codes, labels, schemas


def bearer_security_names(spec: dict[str, Any]) -> set[str]:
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
        in_value = str(scheme.get("in", "")).lower()
        param_name = str(scheme.get("name", "")).lower()
        if scheme_type == "http" and scheme_name == "bearer":
            names.add(str(name))
        elif "bearer" in bearer_format:
            names.add(str(name))
        elif scheme_type == "oauth2":
            names.add(str(name))
        elif scheme_type == "apikey" and in_value == "header" and param_name == "authorization":
            names.add(str(name))
    return names


def needs_bearer_auth(spec: dict[str, Any], operation: dict[str, Any], params: dict[str, list[str]]) -> bool:
    if any(item.lower().startswith("authorization ") for item in params.get("header", [])):
        return True
    security = operation.get("security", spec.get("security"))
    if security == []:
        return False
    if not isinstance(security, list):
        return False
    bearer_names = bearer_security_names(spec)
    for requirement in security:
        if not isinstance(requirement, dict):
            continue
        if not bearer_names:
            return True
        if any(name in bearer_names for name in requirement.keys()):
            return True
    return False


def infer_priority(method: str, path: str, operation: dict[str, Any], req_schema: Any) -> str:
    text = " ".join(
        [
            method,
            path,
            str(operation.get("operationId", "")),
            str(operation.get("summary", "")),
            " ".join(operation.get("tags") or []),
        ]
    ).lower()
    p0_keywords = [
        "login",
        "logout",
        "auth",
        "token",
        "password",
        "account",
        "user",
        "role",
        "permission",
        "payment",
        "pay",
        "order",
        "security",
        "注销",
        "账号",
        "密码",
        "权限",
        "支付",
        "订单",
    ]
    if any(keyword in text for keyword in p0_keywords):
        return "P0"
    if method.upper() in {"POST", "PUT", "PATCH", "DELETE"} or req_schema:
        return "P1"
    return "P2"


def contract_issues(
    spec: dict[str, Any],
    method: str,
    path: str,
    operation: dict[str, Any],
    req_schema: Any,
    resp_schemas: list[Any],
    status_codes: list[str],
) -> list[str]:
    text = " ".join(
        [
            path,
            str(operation.get("operationId", "")),
            str(operation.get("summary", "")),
            str(operation.get("description", "")),
            " ".join(operation.get("tags") or []),
        ]
    ).lower()
    issues = []
    if not operation.get("summary"):
        issues.append("缺少 summary，接口用途需补充")
    if req_schema is not None and is_empty_dto(spec, req_schema):
        issues.append("requestBody DTO 为空或缺少 properties，需确认入参契约")
    if not status_codes:
        issues.append("缺少 responses，需补充响应状态码和 DTO")
    elif not resp_schemas:
        issues.append("response DTO 为空，需确认响应结构")
    elif any(is_empty_dto(spec, schema) for schema in resp_schemas):
        issues.append("response DTO 存在空对象或缺少 properties，需确认响应契约")
    if any(k in text for k in ["captcha", "verifycode", "verification-code", "smscode", "imagecode", "验证码", "校验码"]):
        issues.append("验证码接口需确认绕过/测试环境固定码/依赖数据准备方式")
    if any(k in text for k in ["password", "pwd", "密码"]):
        issues.append("密码接口需确认加密、复杂度、脱敏和失败锁定规则")
    if any(k in text for k in ["oauth", "sso", "third", "social", "wechat", "weixin", "alipay", "github", "三方", "第三方", "微信", "支付宝"]):
        issues.append("三方登录接口需确认 mock、回调、token 换取和测试账号策略")
    if any(k in text for k in ["delete-account", "cancel-account", "close-account", "注销", "销户", "账号注销"]):
        issues.append("账号注销接口需确认幂等性、冷静期、数据清理和恢复规则")
    if method.upper() == "DELETE" and any(k in text for k in ["account", "user", "账号", "用户"]):
        issues.append("账号/用户删除接口需确认是否等同账号注销及审计要求")
    return issues


def analyze(spec: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return rows
    for path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        path_tags = path_item.get("tags") or []
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            params = collect_parameters(path_item, operation)
            req_schema = request_schema(spec, operation)
            status_codes, resp_labels, resp_schema_values = response_schemas(spec, operation)
            issues = contract_issues(spec, method, path, operation, req_schema, resp_schema_values, status_codes)
            tags = operation.get("tags") or path_tags or ["未分组"]
            row = {
                "模块 tag": str(tags[0]) if tags else "未分组",
                "summary": operation.get("summary") or operation.get("description") or "",
                "method": method.upper(),
                "path": path,
                "operationId": operation.get("operationId") or generated_operation_id(method, path),
                "是否需要 bearer 鉴权": "是" if needs_bearer_auth(spec, operation, params) else "否",
                "path 参数": "\n".join(params["path"]),
                "query 参数": "\n".join(params["query"]),
                "header 参数": "\n".join(params["header"]),
                "requestBody DTO": schema_label(spec, req_schema),
                "response DTO": "\n".join(resp_labels),
                "响应状态码": ", ".join(status_codes),
                "自动化优先级建议": infer_priority(method, path, operation, req_schema),
                "契约问题": "\n".join(issues),
            }
            rows.append(row)
    return rows


def write_csv(rows: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=HEADERS)
        writer.writeheader()
        writer.writerows(rows)


def write_xlsx(rows: list[dict[str, Any]], path: Path) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "API Interface List"
    ws.append(HEADERS)
    header_fill = PatternFill("solid", fgColor="1F4E78")
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = Font(color="FFFFFF", bold=True)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for row in rows:
        ws.append([row.get(header, "") for header in HEADERS])
    widths = {
        "A": 18,
        "B": 28,
        "C": 10,
        "D": 38,
        "E": 28,
        "F": 18,
        "G": 26,
        "H": 26,
        "I": 26,
        "J": 32,
        "K": 40,
        "L": 16,
        "M": 18,
        "N": 48,
    }
    for col, width in widths.items():
        ws.column_dimensions[col].width = width
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    wb.save(path)


def md_escape(value: Any) -> str:
    text = str(value or "")
    text = text.replace("|", "\\|")
    text = re.sub(r"\s*\n\s*", "<br>", text)
    return text


def write_markdown(rows: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write("# API Interface List\n\n")
        f.write(f"Total interfaces: {len(rows)}\n\n")
        f.write("| " + " | ".join(HEADERS) + " |\n")
        f.write("| " + " | ".join(["---"] * len(HEADERS)) + " |\n")
        for row in rows:
            f.write("| " + " | ".join(md_escape(row.get(header, "")) for header in HEADERS) + " |\n")


def write_todo(rows: list[dict[str, Any]], path: Path) -> None:
    todo_rows = [row for row in rows if str(row.get("契约问题", "")).strip()]
    with path.open("w", encoding="utf-8") as f:
        f.write("# API Contract TODO\n\n")
        if not todo_rows:
            f.write("No contract TODOs detected.\n")
            return
        for index, row in enumerate(todo_rows, start=1):
            f.write(f"## {index}. {row['method']} {row['path']}\n\n")
            f.write(f"- 模块 tag: {row['模块 tag']}\n")
            f.write(f"- summary: {row['summary'] or '未提供'}\n")
            f.write(f"- operationId: {row['operationId'] or '未提供'}\n")
            f.write(f"- 自动化优先级建议: {row['自动化优先级建议']}\n")
            f.write("- 待确认项:\n")
            for issue in str(row["契约问题"]).splitlines():
                if issue.strip():
                    f.write(f"  - {issue.strip()}\n")
            f.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Parse OpenAPI/Swagger JSON/YAML and generate API interface lists.")
    parser.add_argument("input", type=Path, help="Path to openapi.json/openapi.yaml/openapi.yml")
    parser.add_argument("--output-dir", type=Path, default=Path("."), help="Directory for generated files")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.input.exists():
        raise FileNotFoundError(args.input)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    spec = load_spec(args.input)
    rows = analyze(spec)
    write_xlsx(rows, args.output_dir / "api_interface_list.xlsx")
    write_csv(rows, args.output_dir / "api_interface_list.csv")
    write_markdown(rows, args.output_dir / "api_interface_list.md")
    write_todo(rows, args.output_dir / "api_contract_todo.md")
    print(json.dumps({"interfaces": len(rows), "output_dir": str(args.output_dir.resolve())}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
