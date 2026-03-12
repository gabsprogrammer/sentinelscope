"""
SentinelScope - Python SAST Rule Tests
Tests for Python security analysis rules.
"""

import ast
import pytest

from packages.rules_python.rules import (
    EvalExecRule,
    SubprocessRule,
    PickleRule,
    YamlLoadRule,
    HardcodedSecretRule,
    SQLInjectionRule,
    TLSVerifyRule,
    DebugModeRule,
    CORSPermissiveRule,
    JWTWeakRule,
    PathTraversalRule,
)


def run_rule(rule_class, source: str) -> list:
    """Helper to run a single rule against source code."""
    rule = rule_class()
    tree = ast.parse(source)
    return rule.check(tree, source, "test_file.py")


class TestEvalExecRule:
    def test_detects_eval(self):
        findings = run_rule(EvalExecRule, 'result = eval(user_input)')
        assert len(findings) >= 1
        assert "eval" in findings[0].evidence.lower()

    def test_detects_exec(self):
        findings = run_rule(EvalExecRule, 'exec(code_string)')
        assert len(findings) >= 1

    def test_safe_code(self):
        findings = run_rule(EvalExecRule, 'result = calculate(x)')
        assert len(findings) == 0


class TestSubprocessRule:
    def test_detects_shell_true(self):
        source = 'import subprocess\nsubprocess.call("ls", shell=True)'
        findings = run_rule(SubprocessRule, source)
        assert len(findings) >= 1

    def test_detects_os_system(self):
        source = 'import os\nos.system("rm -rf /")'
        findings = run_rule(SubprocessRule, source)
        assert len(findings) >= 1

    def test_safe_subprocess(self):
        source = 'import subprocess\nsubprocess.run(["ls", "-la"])'
        findings = run_rule(SubprocessRule, source)
        assert len(findings) == 0


class TestPickleRule:
    def test_detects_pickle_load(self):
        source = 'import pickle\ndata = pickle.loads(user_data)'
        findings = run_rule(PickleRule, source)
        assert len(findings) >= 1

    def test_safe_json(self):
        source = 'import json\ndata = json.loads(user_data)'
        findings = run_rule(PickleRule, source)
        assert len(findings) == 0


class TestYamlLoadRule:
    def test_detects_unsafe_yaml(self):
        source = 'import yaml\ndata = yaml.load(content)'
        findings = run_rule(YamlLoadRule, source)
        assert len(findings) >= 1

    def test_safe_yaml(self):
        source = 'import yaml\ndata = yaml.safe_load(content)'
        findings = run_rule(YamlLoadRule, source)
        assert len(findings) == 0


class TestHardcodedSecretRule:
    def test_detects_password(self):
        source = 'password = "super_secret_123"'
        findings = run_rule(HardcodedSecretRule, source)
        assert len(findings) >= 1

    def test_detects_api_key(self):
        source = 'API_KEY = "abcdefghij1234567890"'
        findings = run_rule(HardcodedSecretRule, source)
        assert len(findings) >= 1

    def test_ignores_placeholders(self):
        source = 'password = "changeme"'
        findings = run_rule(HardcodedSecretRule, source)
        assert len(findings) == 0

    def test_ignores_comments(self):
        source = '# password = "secret123456"'
        findings = run_rule(HardcodedSecretRule, source)
        assert len(findings) == 0


class TestSQLInjectionRule:
    def test_detects_format_string(self):
        source = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'
        findings = run_rule(SQLInjectionRule, source)
        assert len(findings) >= 1

    def test_safe_parameterized(self):
        source = 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
        findings = run_rule(SQLInjectionRule, source)
        assert len(findings) == 0


class TestTLSVerifyRule:
    def test_detects_verify_false(self):
        source = 'requests.get(url, verify=False)'
        findings = run_rule(TLSVerifyRule, source)
        assert len(findings) >= 1

    def test_safe_verify(self):
        source = 'requests.get(url, verify=True)'
        findings = run_rule(TLSVerifyRule, source)
        assert len(findings) == 0


class TestDebugModeRule:
    def test_detects_debug_true(self):
        source = 'DEBUG = True'
        findings = run_rule(DebugModeRule, source)
        assert len(findings) >= 1

    def test_detects_flask_debug(self):
        source = 'app.run(debug=True)'
        findings = run_rule(DebugModeRule, source)
        assert len(findings) >= 1


class TestCORSPermissiveRule:
    def test_detects_wildcard_cors(self):
        source = 'allow_origins=["*"]'
        findings = run_rule(CORSPermissiveRule, source)
        assert len(findings) >= 1


class TestJWTWeakRule:
    def test_detects_algorithm_none(self):
        source = 'jwt.decode(token, algorithms=["none"])'
        findings = run_rule(JWTWeakRule, source)
        assert len(findings) >= 1


class TestPathTraversalRule:
    def test_detects_fstring_open(self):
        source = 'data = open(f"/uploads/{filename}").read()'
        findings = run_rule(PathTraversalRule, source)
        assert len(findings) >= 1
