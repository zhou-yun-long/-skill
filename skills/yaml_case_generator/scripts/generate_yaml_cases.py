#!/usr/bin/env python3
"""Generate YAML API test case drafts from OpenAPI and confirmed contracts."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import yaml


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}


def load_structured_file(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    if not path.exists():
        raise FileNotFoundError(path)
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain an object")
    return data


def save_yaml(data: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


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


def ref_name(schema: Any) -> str:
    if isinstance(schema, dict) and "$ref" in schema:
        return str(schema["$ref"]).rstrip("/").split("/")[-1]
    return ""


def pick_json_schema(content: Any) -> Any:
    if not isinstance(content, dict):
        return None
    for media_type, media_obj in content.items():
        if "json" in str(media_type).lower() and isinstance(media_obj, dict):
            return media_obj.get("schema")
    for media_obj in content.values():
        if isinstance(media_obj, dict) and media_obj.get("schema"):
            return media_obj.get("schema")
    return None


def request_schema(operation: dict[str, Any]) -> Any:
    body = operation.get("requestBody")
    if isinstance(body, dict):
        return pick_json_schema(body.get("content"))
    for param in operation.get("parameters") or []:
        if isinstance(param, dict) and param.get("in") == "body":
            return param.get("schema")
    return None


def response_schemas(operation: dict[str, Any]) -> list[Any]:
    responses = operation.get("responses") or {}
    if not isinstance(responses, dict):
        return []
    result = []
    for response in responses.values():
        if isinstance(response, dict):
            schema = pick_json_schema(response.get("content")) or response.get("schema")
            if schema is not None:
                result.append(schema)
    return result


def schema_name(schema: Any) -> str:
    direct_ref = ref_name(schema)
    if direct_ref:
        return direct_ref
    if isinstance(schema, dict):
        for union_key in ("allOf", "oneOf", "anyOf"):
            for item in schema.get(union_key) or []:
                name = ref_name(item)
                if name:
                    return name
        if schema.get("title"):
            return str(schema["title"])
        if schema.get("type"):
            return str(schema["type"])
    return ""


def schema_fields_from_openapi(spec: dict[str, Any], schema: Any) -> dict[str, Any]:
    if not schema:
        return {}
    schema = resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return {}
    if schema.get("type") == "array":
        return {}
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    required = set(schema.get("required") or [])
    fields: dict[str, Any] = {}
    for name, prop in props.items():
        if not isinstance(prop, dict):
            fields[name] = {"type": "string", "required": name in required}
            continue
        resolved = resolve_ref(spec, prop)
        if not isinstance(resolved, dict):
            resolved = prop
        fields[name] = {
            "type": resolved.get("type") or ("array" if resolved.get("items") else "string"),
            "required": name in required,
            "example": resolved.get("example"),
            "enum": resolved.get("enum"),
        }
    return fields


def contract_fields(contract: dict[str, Any], dto_name: str) -> dict[str, Any]:
    fields = ((contract.get("contracts") or {}).get(dto_name) or {}).get("fields") or {}
    return fields if isinstance(fields, dict) else {}


def merged_request_fields(spec: dict[str, Any], contract: dict[str, Any], schema: Any) -> tuple[str, dict[str, Any], bool]:
    dto_name = schema_name(schema)
    confirmed = contract_fields(contract, dto_name)
    if confirmed:
        return dto_name, confirmed, True
    return dto_name, schema_fields_from_openapi(spec, schema), False


def module_name(path_item: dict[str, Any], operation: dict[str, Any], path: str) -> str:
    tags = operation.get("tags") or path_item.get("tags") or []
    if tags:
        return str(tags[0])
    parts = [part for part in path.strip("/").split("/") if part and not part.startswith("{")]
    return parts[0] if parts else "default"


def normalized_module(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", value).strip("_").lower() or "default"


def case_id(module: str, method: str, path: str, index: int) -> str:
    clean_path = path.replace("/api/", "/").replace("{", "").replace("}", "")
    clean_path = re.sub(r"[^a-zA-Z0-9]+", "-", clean_path).strip("-").upper()
    return f"{normalized_module(module).upper()}-{method.upper()}-{clean_path}-{index:03d}"


def text_blob(*values: Any) -> str:
    return " ".join(str(value or "") for value in values).lower()


def priority(path: str, method: str, summary: str, operation_id: str) -> str:
    text = text_blob(path, summary, operation_id)
    if any(keyword in text for keyword in ["health", "login/password", "refresh", "sessions", "user/me", "/me"]):
        return "P0"
    if any(keyword in text for keyword in ["register", "password", "bind", "code/send", "captcha", "验证码"]):
        return "P1"
    if any(keyword in text for keyword in ["wechat", "google", "apple", "deactivate", "delete", "注销"]):
        return "P2"
    if method.upper() in {"POST", "PUT", "PATCH"}:
        return "P1"
    return "P2"


def is_high_risk(path: str, method: str, summary: str, operation_id: str) -> bool:
    text = text_blob(path, summary, operation_id)
    return method.upper() == "DELETE" or any(keyword in text for keyword in ["deactivate", "delete", "remove", "注销", "删除"])


def is_third_party(path: str, summary: str, operation_id: str) -> bool:
    text = text_blob(path, summary, operation_id)
    return any(keyword in text for keyword in ["wechat", "weixin", "google", "apple", "oauth", "sso", "third", "social", "三方", "第三方"])


def value_for_field(name: str, meta: Any) -> Any:
    if isinstance(meta, dict):
        if meta.get("example") is not None:
            return meta["example"]
        enum_values = meta.get("enum")
        if isinstance(enum_values, list) and enum_values:
            return enum_values[0]
        field_type = str(meta.get("type") or "string").lower()
    else:
        field_type = "string"
    lowered = name.lower()
    if "password" in lowered or "pwd" in lowered:
        return "${accounts.registered_user.password}"
    if "token" in lowered:
        return f"${{{name}}}"
    if "code" in lowered or "captcha" in lowered:
        return "${test_code.default}"
    if field_type in {"integer", "number"}:
        return 1
    if field_type == "boolean":
        return True
    if field_type == "array":
        return []
    if field_type == "object":
        return {}
    return f"${{{name}}}"


def request_json(fields: dict[str, Any]) -> dict[str, Any]:
    return {name: value_for_field(name, meta) for name, meta in fields.items()}


def path_params(path: str) -> dict[str, str]:
    return {name: f"${{{name}}}" for name in re.findall(r"{([^}]+)}", path)}


def query_params(operation: dict[str, Any]) -> dict[str, Any]:
    params = {}
    for param in operation.get("parameters") or []:
        if isinstance(param, dict) and param.get("in") == "query" and param.get("name"):
            name = str(param["name"])
            params[name] = value_for_field(name, param.get("schema") or {})
    return params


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
        header_name = str(scheme.get("name", "")).lower()
        in_value = str(scheme.get("in", "")).lower()
        if scheme_type == "http" and scheme_name == "bearer":
            names.add(str(name))
        elif scheme_type == "apikey" and in_value == "header" and header_name == "authorization":
            names.add(str(name))
        elif scheme_type == "oauth2":
            names.add(str(name))
    return names


def needs_auth(spec: dict[str, Any], operation: dict[str, Any]) -> bool:
    security = operation.get("security", spec.get("security"))
    if security == []:
        return False
    if not isinstance(security, list):
        return False
    bearer_names = bearer_security_names(spec)
    for requirement in security:
        if not isinstance(requirement, dict):
            continue
        if not bearer_names or any(name in bearer_names for name in requirement.keys()):
            return True
    return False


def headers(spec: dict[str, Any], contract: dict[str, Any], operation: dict[str, Any], method: str, has_body: bool) -> dict[str, str]:
    result = {}
    if method.upper() in {"POST", "PUT", "PATCH"} or has_body:
        result["Content-Type"] = "application/json"
    if needs_auth(spec, operation):
        template = ((contract.get("global") or {}).get("token_header_template")) or "Bearer ${accessToken}"
        result["Authorization"] = str(template)
    return result


def success_status(operation: dict[str, Any]) -> int:
    responses = operation.get("responses") or {}
    for code in ("200", "201", "202", "204"):
        if code in responses:
            return int(code)
    return 200


def default_asserts(contract: dict[str, Any], operation: dict[str, Any], path: str, summary: str, response_schema_values: list[Any]) -> list[dict[str, Any]]:
    asserts: list[dict[str, Any]] = [{"type": "status_code", "expected": success_status(operation)}]
    global_cfg = contract.get("global") or {}
    success_code_path = global_cfg.get("success_code_path", "$.code")
    if success_code_path:
        asserts.append(
            {
                "type": "json_equals",
                "path": success_code_path,
                "expected": global_cfg.get("success_code_value", 0),
            }
        )
    text = text_blob(path, summary, operation.get("operationId"))
    if "login" in text:
        asserts.extend(
            [
                {"type": "json_exists", "path": "$.data.accessToken"},
                {"type": "json_exists", "path": "$.data.refreshToken"},
                {"type": "json_exists", "path": "$.data.sessionId"},
                {"type": "json_exists", "path": "$.data.user.id"},
            ]
        )
    elif "refresh" in text:
        asserts.extend(
            [
                {"type": "json_exists", "path": "$.data.accessToken"},
                {"type": "json_exists", "path": "$.data.refreshToken"},
            ]
        )
    elif "/user/me" in path or path.endswith("/me"):
        asserts.append({"type": "json_exists", "path": "$.data.id"})
    elif "list" in text or "page" in text or "sessions" in text:
        asserts.append({"type": "json_type", "path": "$.data", "expected": "array"})
    elif any(schema_name(schema).lower() == "array" for schema in response_schema_values):
        asserts.append({"type": "json_type", "path": "$.data", "expected": "array"})
    return asserts


def extract_rules(path: str, summary: str, operation_id: str) -> dict[str, str]:
    text = text_blob(path, summary, operation_id)
    if "login" in text:
        return {
            "accessToken": "$.data.accessToken",
            "refreshToken": "$.data.refreshToken",
            "sessionId": "$.data.sessionId",
        }
    if "refresh" in text:
        return {
            "accessToken": "$.data.accessToken",
            "refreshToken": "$.data.refreshToken",
        }
    if "verify" in text and "reset" in text:
        return {"resetToken": "$.data.resetToken"}
    if "verify" in text and "change" in text:
        return {"changeToken": "$.data.changeToken"}
    if "deactivate/verify" in text:
        return {"deactivateToken": "$.data.deactivateToken"}
    if any(keyword in text for keyword in ["create", "add", "新增", "创建"]):
        return {"createdId": "$.data.id"}
    return {}


def load_diff_filter(path: Path | None) -> set[tuple[str, str]] | None:
    if path is None:
        return None
    if not path.exists():
        raise FileNotFoundError(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"{path} must contain a list from api_change_diff.json")
    result = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        if item.get("changeType") not in {"added", "changed"}:
            continue
        method = str(item.get("method") or "").upper()
        api_path = str(item.get("path") or "")
        if method and api_path:
            result.add((method, api_path))
    return result


def generate_cases(
    spec: dict[str, Any],
    contract: dict[str, Any],
    module_filter: str = "",
    diff_filter: set[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    cases = []
    index = 1
    wanted_module = normalized_module(module_filter) if module_filter else ""
    paths = spec.get("paths") or {}
    for path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            if diff_filter is not None and (method.upper(), path) not in diff_filter:
                continue
            module = module_name(path_item, operation, path)
            if wanted_module and normalized_module(module) != wanted_module:
                continue
            summary = operation.get("summary") or operation.get("operationId") or f"{method.upper()} {path}"
            operation_id = str(operation.get("operationId") or "")
            req_schema = request_schema(operation)
            req_dto, fields, from_contract = merged_request_fields(spec, contract, req_schema)
            body = request_json(fields)
            path_param_values = path_params(path)
            query_param_values = query_params(operation)
            response_schema_values = response_schemas(operation)
            needs_contract = False
            todos = []
            if req_schema is not None and not fields:
                needs_contract = True
                todos.append(f"{req_dto or 'requestBody'} 字段未定义，需要开发确认请求字段")
            if is_third_party(path, summary, operation_id) and not from_contract:
                needs_contract = True
                todos.append("三方登录接口需要确认 mock code/token 和绑定流程契约")
            risky = is_high_risk(path, method, summary, operation_id)
            case = {
                "id": case_id(module, method, path, index),
                "name": f"{summary}成功",
                "module": normalized_module(module),
                "priority": priority(path, method, summary, operation_id),
                "type": "single",
                "enabled": not (needs_contract or risky),
                "needs_contract": needs_contract,
                "request": {
                    "method": method.upper(),
                    "path": path,
                    "headers": headers(spec, contract, operation, method, bool(body)),
                },
                "asserts": default_asserts(contract, operation, path, summary, response_schema_values),
            }
            if path_param_values:
                case["request"]["path_params"] = path_param_values
            if query_param_values:
                case["request"]["query"] = query_param_values
            if body:
                case["request"]["json"] = body
            extracted = extract_rules(path, summary, operation_id)
            if extracted:
                case["extract"] = extracted
            if todos:
                case["contract_todo"] = todos
            if risky:
                case["risk"] = "高风险接口，默认禁用，需要确认测试环境、专用账号和数据恢复策略后再启用"
            cases.append(case)
            index += 1
    return cases


def has_operation(spec: dict[str, Any], method: str, path: str) -> bool:
    path_item = (spec.get("paths") or {}).get(path)
    return isinstance(path_item, dict) and isinstance(path_item.get(method.lower()), dict)


def generate_auth_flow_case(spec: dict[str, Any], contract: dict[str, Any]) -> dict[str, Any]:
    login_path = "/api/auth/login/password" if has_operation(spec, "POST", "/api/auth/login/password") else "/auth/login/password"
    me_path = "/api/user/me" if has_operation(spec, "GET", "/api/user/me") else "/user/me"
    refresh_path = "/api/auth/refresh" if has_operation(spec, "POST", "/api/auth/refresh") else "/auth/refresh"
    sessions_path = "/api/auth/sessions" if has_operation(spec, "GET", "/api/auth/sessions") else "/auth/sessions"
    logout_path = "/api/auth/sessions/current" if has_operation(spec, "DELETE", "/api/auth/sessions/current") else "/auth/sessions/current"
    required_steps = [
        ("POST", login_path, "密码登录"),
        ("GET", me_path, "获取当前用户信息"),
        ("POST", refresh_path, "刷新 Token"),
        ("GET", sessions_path, "查询会话列表"),
        ("DELETE", logout_path, "注销当前会话"),
    ]
    missing_steps = [f"{method} {path}（{name}）" for method, path, name in required_steps if not has_operation(spec, method, path)]
    enabled = not missing_steps
    token_header = ((contract.get("global") or {}).get("token_header_template")) or "Bearer ${accessToken}"
    return {
        "id": "AUTH-FLOW-LOGIN-REFRESH-SESSION-001",
        "name": "Auth 登录-获取用户信息-刷新Token-查询会话-注销会话主链路",
        "module": "auth",
        "priority": "P0",
        "type": "flow",
        "enabled": enabled,
        "needs_contract": not enabled,
        "contract_todo": [] if enabled else ["Auth 主链路缺少接口或路径不一致：" + "；".join(missing_steps)],
        "steps": [
            {
                "name": "密码登录",
                "request": {
                    "method": "POST",
                    "path": login_path,
                    "headers": {"Content-Type": "application/json"},
                    "json": {
                        "identifier": "${accounts.registered_user.identifier}",
                        "password": "${accounts.registered_user.password}",
                    },
                },
                "asserts": [
                    {"type": "status_code", "expected": 200},
                    {"type": "json_exists", "path": "$.data.accessToken"},
                    {"type": "json_exists", "path": "$.data.refreshToken"},
                ],
                "extract": {
                    "accessToken": "$.data.accessToken",
                    "refreshToken": "$.data.refreshToken",
                    "sessionId": "$.data.sessionId",
                },
            },
            {
                "name": "获取当前用户信息",
                "request": {"method": "GET", "path": me_path, "headers": {"Authorization": token_header}},
                "asserts": [{"type": "status_code", "expected": 200}, {"type": "json_exists", "path": "$.data.id"}],
            },
            {
                "name": "刷新 Token",
                "request": {
                    "method": "POST",
                    "path": refresh_path,
                    "headers": {"Content-Type": "application/json"},
                    "json": {"refreshToken": "${refreshToken}"},
                },
                "asserts": [{"type": "status_code", "expected": 200}, {"type": "json_exists", "path": "$.data.accessToken"}],
                "extract": {"accessToken": "$.data.accessToken", "refreshToken": "$.data.refreshToken"},
            },
            {
                "name": "查询会话列表",
                "request": {"method": "GET", "path": sessions_path, "headers": {"Authorization": token_header}},
                "asserts": [{"type": "status_code", "expected": 200}],
            },
            {
                "name": "注销当前会话",
                "request": {"method": "DELETE", "path": logout_path, "headers": {"Authorization": token_header}},
                "asserts": [{"type": "status_code", "expected": 200}],
            },
        ],
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate YAML API test case drafts from OpenAPI.")
    parser.add_argument("--openapi", required=True, type=Path, help="OpenAPI JSON/YAML file")
    parser.add_argument("--contract", type=Path, help="confirmed_contract.yaml")
    parser.add_argument("--module", default="", help="Only generate cases for one module/tag")
    parser.add_argument("--diff", type=Path, help="api_change_diff.json from api_contract_checker")
    parser.add_argument("--output", required=True, type=Path, help="Output YAML case file")
    parser.add_argument("--with-auth-flow", action="store_true", help="Append Auth main flow case")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    spec = load_structured_file(args.openapi)
    contract = load_structured_file(args.contract)
    diff_filter = load_diff_filter(args.diff)
    cases = generate_cases(spec, contract, module_filter=args.module, diff_filter=diff_filter)
    if args.with_auth_flow and (not args.module or normalized_module(args.module) == "auth"):
        cases.append(generate_auth_flow_case(spec, contract))
    save_yaml(cases, args.output)
    print(json.dumps({"cases": len(cases), "output": str(args.output.resolve())}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
