"""请求/响应体解析与回写 — 支持 JSON / urlencoded / raw."""

import ast
import json
import re
import urllib.parse
import warnings

_DOUBLE_QUOTED_RE = re.compile(r'^"(?:[^"\\]|\\.)*"$', re.DOTALL)
_SINGLE_QUOTED_RE = re.compile(r"^'(?:[^'\\]|\\.)*'$", re.DOTALL)


def is_quoted_body_text(text: str) -> bool:
    """判断文本是否为整体被一对单引号或双引号包裹的字符串."""
    s = (text or "").strip()
    if len(s) < 2 or s[0] != s[-1] or s[0] not in ('"', "'"):
        return False
    if s[0] == '"':
        return bool(_DOUBLE_QUOTED_RE.fullmatch(s))
    return bool(_SINGLE_QUOTED_RE.fullmatch(s))


def unquote_body_text(text: str) -> tuple[str, bool]:
    """若文本为整体带引号的字符串，剥离外层引号并做常规反转义，返回 (结果, 是否带引号)."""
    s = (text or "").strip()
    if not is_quoted_body_text(s):
        return text, False
    if s[0] == '"':
        try:
            parsed = json.loads(s)
            if isinstance(parsed, str):
                return parsed, True
        except json.JSONDecodeError:
            pass
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            val = ast.literal_eval(s)
        if isinstance(val, str):
            return val, True
    except (SyntaxError, ValueError):
        pass
    return s[1:-1], True


class BodyParser:
    def _parse_content(self, content: str, content_type: str, fmt: str = None) -> dict:
        if fmt is None:
            fmt = self._detect(content_type)
        if fmt == "json":
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError:
                unquoted, _ = unquote_body_text(content)
                return {"_raw": unquoted}
            if isinstance(parsed, (dict, list)):
                return parsed
            if isinstance(parsed, str):
                return {"_raw": parsed}
            return {"_raw": content}
        elif fmt == "urlencoded":
            return dict(urllib.parse.parse_qsl(content))
        else:
            unquoted, _ = unquote_body_text(content)
            return {"_raw": unquoted}

    def parse(self, flow, fmt: str = None) -> dict:
        content = flow.request.text or ""
        return self._parse_content(content, flow.request.headers.get("Content-Type", ""), fmt)

    def write(self, flow, data: dict, fmt: str):
        if "_raw" in data and len(data) == 1:
            flow.request.content = data["_raw"].encode("utf-8")
            return
        if fmt == "json":
            flow.request.content = json.dumps(data, ensure_ascii=False).encode("utf-8")
        elif fmt == "urlencoded":
            flow.request.content = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
        else:
            flow.request.content = json.dumps(data, ensure_ascii=False).encode("utf-8")

    def parse_response(self, flow, fmt: str = None) -> dict:
        content = flow.response.text or ""
        return self._parse_content(content, flow.response.headers.get("Content-Type", ""), fmt)

    def write_response(self, flow, data: dict, fmt: str):
        if "_raw" in data and len(data) == 1:
            flow.response.content = data["_raw"].encode("utf-8")
            return
        if fmt == "json":
            flow.response.content = json.dumps(data, ensure_ascii=False).encode("utf-8")
        elif fmt == "urlencoded":
            flow.response.content = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
        else:
            flow.response.content = json.dumps(data, ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _detect(content_type: str) -> str:
        ct = content_type.lower()
        if "json" in ct:
            return "json"
        if "urlencoded" in ct:
            return "urlencoded"
        return "raw"
