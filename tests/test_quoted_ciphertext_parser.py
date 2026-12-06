# -*- coding: utf-8 -*-
"""针对带引号密文请求体解析的单元测试（Issue #10）。"""

from __future__ import annotations

import json
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analyzer.crypto_detector import detect_from_request
from body_parser import BodyParser
from core.crypto_verify import verify_fields_on_body
from core.field_targets import collect_side_fields
from sdk.crypto.aes import aes_encrypt
from sdk.parser.json_parser import parse as json_parse
from web.routers.http_parse import ParseBody, api_parse_http
from web.services.http_parse import parse_http_raw


def _make_flow(body: str, content_type: str = "") -> types.SimpleNamespace:
    headers = {"Host": "example.com"}
    if content_type:
        headers["Content-Type"] = content_type
    raw_bytes = body.encode("utf-8")
    req = types.SimpleNamespace(
        text=body,
        content=raw_bytes,
        headers=headers,
        method="POST",
        url="https://example.com/api/submit",
    )
    resp = types.SimpleNamespace(
        text=body,
        content=raw_bytes,
        headers=headers,
        status_code=200,
    )
    return types.SimpleNamespace(request=req, response=resp)


def _body_children(parsed: dict) -> list[dict]:
    for node in parsed.get("tree") or []:
        if node.get("key") == "Body":
            return node.get("children") or []
    return []


class TestQuotedCiphertextParser(unittest.TestCase):
    KEY = "1234567890abcdef"
    PLAIN = '{"user":"alice","action":"login"}'

    def setUp(self) -> None:
        self.b64_cipher = aes_encrypt(self.PLAIN, self.KEY)
        self.hex_cipher = aes_encrypt(self.PLAIN, self.KEY, output="hex")

    def test_web_parser_double_quoted_json_ct(self) -> None:
        raw = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n"
            "Content-Type: application/json\n\n"
            f'"{self.b64_cipher}"'
        )
        res = parse_http_raw(raw)
        self.assertTrue(res["ok"])
        self.assertEqual(res["body_format"], "json")
        self.assertEqual(res["fields"].get("原始"), self.b64_cipher)
        children = _body_children(res)
        self.assertEqual(children, [{"key": "原始", "value": self.b64_cipher}])

    def test_web_parser_double_quoted_without_ct(self) -> None:
        raw = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n\n"
            f'"{self.b64_cipher}"'
        )
        res = parse_http_raw(raw)
        self.assertTrue(res["ok"])
        self.assertEqual(res["fields"].get("原始"), self.b64_cipher)
        children = _body_children(res)
        self.assertEqual(children, [{"key": "原始", "value": self.b64_cipher}])

    def test_web_parser_single_quoted_with_and_without_ct(self) -> None:
        for ct_line in ("Content-Type: application/json\n", ""):
            raw = (
                "POST /api/login HTTP/1.1\n"
                "Host: example.com\n"
                f"{ct_line}\n"
                f"'{self.b64_cipher}'"
            )
            res = parse_http_raw(raw)
            self.assertTrue(res["ok"])
            self.assertNotEqual(res["body_format"], "form")
            self.assertEqual(res["fields"].get("原始"), self.b64_cipher)
            children = _body_children(res)
            self.assertEqual(children, [{"key": "原始", "value": self.b64_cipher}])

    def test_web_parser_quoted_hex_and_escaped_ciphertext(self) -> None:
        escaped_inner = "abc\\/def+123=="
        json_escaped = '"abc\\/def+123\\u003d\\u003d"'
        raw_escaped = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n"
            "Content-Type: application/json\n\n"
            f"{json_escaped}"
        )
        res_esc = parse_http_raw(raw_escaped)
        self.assertEqual(res_esc["fields"].get("原始"), "abc/def+123==")

        raw_hex = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n"
            "Content-Type: application/json\n\n"
            f'"{self.hex_cipher}"'
        )
        res_hex = parse_http_raw(raw_hex)
        self.assertEqual(res_hex["fields"].get("原始"), self.hex_cipher)
        self.assertNotEqual(escaped_inner, "")

    def test_web_parser_normal_json_and_invalid_boundaries(self) -> None:
        raw_obj = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n"
            "Content-Type: application/json\n\n"
            + json.dumps({"data": self.b64_cipher})
        )
        res_obj = parse_http_raw(raw_obj)
        self.assertEqual(res_obj["body_format"], "json")
        self.assertEqual(res_obj["fields"], {"data": self.b64_cipher})

        raw_bad = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n\n"
            '"unclosed_cipher'
        )
        res_bad = parse_http_raw(raw_bad)
        self.assertTrue(res_bad["ok"])
        self.assertEqual(res_bad["fields"], {})
        self.assertEqual(_body_children(res_bad), [{"key": "原始", "value": '"unclosed_cipher'}])

        # 路由接口与响应体带引号密文回归
        raw_with_resp = (
            "POST /api/login HTTP/1.1\n"
            "Host: example.com\n"
            "Content-Type: application/json\n\n"
            f'"{self.b64_cipher}"\n\n'
            "HTTP/1.1 200 OK\n"
            "Content-Type: application/json\n\n"
            f'"{self.b64_cipher}"'
        )
        api_res = api_parse_http(ParseBody(raw=raw_with_resp, include_response=True))
        self.assertEqual(api_res["fields"], {"原始": self.b64_cipher})
        self.assertEqual(api_res["response"]["fields"], {"原始": self.b64_cipher})

    def test_body_parser_and_json_parser_quoted_ciphertext(self) -> None:
        bp = BodyParser()
        for body in (f'"{self.b64_cipher}"', f"'{self.b64_cipher}'"):
            for ct in ("application/json", "text/plain", ""):
                flow = _make_flow(body, ct)
                parsed_req = bp.parse(flow)
                self.assertIsInstance(parsed_req, dict)
                self.assertEqual(parsed_req, {"_raw": self.b64_cipher})

                parsed_resp = bp.parse_response(flow)
                self.assertIsInstance(parsed_resp, dict)
                self.assertEqual(parsed_resp, {"_raw": self.b64_cipher})

        self.assertEqual(json_parse(f'"{self.b64_cipher}"'), {"_raw": self.b64_cipher})
        self.assertEqual(json_parse(f"'{self.b64_cipher}'"), {"_raw": self.b64_cipher})
        self.assertEqual(json_parse('{"data":"abc"}'), {"data": "abc"})

        # 回写回归：_raw 原样写回 bytes
        flow_w = _make_flow(f'"{self.b64_cipher}"', "application/json")
        bp.write(flow_w, {"_raw": self.PLAIN}, "json")
        self.assertEqual(flow_w.request.content, self.PLAIN.encode("utf-8"))

    def test_crypto_detector_quoted_ciphertext(self) -> None:
        for body in (f'"{self.b64_cipher}"', f"'{self.b64_cipher}'", self.b64_cipher):
            res = detect_from_request(body)
            self.assertIn("_raw", res)
            labels = [item[0] for item in res["_raw"]]
            self.assertIn("Base64", labels)
            self.assertIn("疑似AES/SM4", labels)

        hex_res = detect_from_request(f'"{self.hex_cipher}"')
        self.assertIn("_raw", hex_res)
        self.assertIn("Hex", [item[0] for item in hex_res["_raw"]])

        obj_res = detect_from_request(json.dumps({"data": self.b64_cipher}))
        self.assertIn("data", obj_res)
        self.assertIn("Base64", [item[0] for item in obj_res["data"]])

    def test_field_targets_quoted_ciphertext(self) -> None:
        for body in (f'"{self.b64_cipher}"', f"'{self.b64_cipher}'"):
            flow = {
                "method": "POST",
                "url": "https://example.com/api/login",
                "request_headers": {"Content-Type": "application/json"},
                "request_body": body,
            }
            fields = collect_side_fields(flow, 0, "request")
            raw_fields = [f for f in fields if f["path"] == "(raw)"]
            self.assertEqual(len(raw_fields), 1)
            self.assertTrue(self.b64_cipher[:32] in raw_fields[0]["preview"])

        # 无 Content-Type 时单引号 Base64（含 = / +）也不应误判为 form
        flow_no_ct = {
            "method": "POST",
            "url": "https://example.com/api/login",
            "request_headers": {},
            "request_body": f"'{self.b64_cipher}'",
        }
        fields_no_ct = collect_side_fields(flow_no_ct, 0, "request")
        raw_no_ct = [f for f in fields_no_ct if f["path"] == "(raw)"]
        self.assertEqual(len(raw_no_ct), 1)
        self.assertEqual(raw_no_ct[0]["scope"], "📋 Body")

    def test_crypto_verify_quoted_raw_body(self) -> None:
        # 含 = 填充的 Base64 与 Hex 密文带引号时也应正确验证
        b64_padded = aes_encrypt("hello", self.KEY)
        self.assertIn("=", b64_padded)
        steps_b64 = [
            {
                "type": "🔓 解密字段",
                "params": {
                    "field": "原始",
                    "algo": "AES",
                    "mode": "ECB",
                    "key": self.KEY,
                    "padding": "PKCS7",
                },
            }
        ]
        for body in (f'"{b64_padded}"', f"'{b64_padded}'"):
            side, after = verify_fields_on_body(steps_b64, body, side="request", role="decrypt")
            self.assertTrue(side.ok, side.message)
            self.assertEqual(after, "hello")

        steps_hex = [
            {
                "type": "🔓 解密字段",
                "params": {
                    "field": "原始",
                    "algo": "AES",
                    "mode": "ECB",
                    "key": self.KEY,
                    "padding": "PKCS7",
                    "input_fmt": "hex",
                },
            }
        ]
        for body in (f'"{self.hex_cipher}"', f"'{self.hex_cipher}'"):
            side, after = verify_fields_on_body(steps_hex, body, side="request", role="decrypt")
            self.assertTrue(side.ok, side.message)
            self.assertEqual(after, self.PLAIN)


if __name__ == "__main__":
    unittest.main()
