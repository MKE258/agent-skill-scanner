#!/usr/bin/env python3
import os
import sys
import re
import ast
import json
from pathlib import Path

# Optional dependency imports with fallback
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

# Console formatting helper
def print_fmt(text, color_name="RESET", style_name="NORMAL"):
    if not HAS_COLORAMA:
        print(text)
        return
    color = getattr(Fore, color_name.upper(), Fore.RESET)
    style = getattr(Style, style_name.upper(), Style.NORMAL)
    print(f"{style}{color}{text}{Style.RESET_ALL}")

# AST Visitor for Python files
class SkillASTVisitor(ast.NodeVisitor):
    def __init__(self, filepath):
        self.filepath = filepath
        self.dangerous_calls = [] # (func_name, lineno)
        self.system_calls = []    # (call_name, lineno)
        self.imports = []         # module_name
        self.network_calls = []   # (call_name, lineno)
        self.file_writes = []     # (call_name, lineno)

    def visit_Import(self, node):
        for alias in node.names:
            self.imports.append(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            self.imports.append(node.module)
        self.generic_visit(node)

    def visit_Call(self, node):
        # 1. Direct Calls
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name in ['eval', 'exec', 'compile', '__import__']:
                self.dangerous_calls.append((func_name, node.lineno))
            elif func_name == 'open':
                # Check if opened in write/append mode
                is_write = False
                if len(node.args) > 1:
                    mode_arg = node.args[1]
                    if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
                        mode = mode_arg.value
                        if any(char in mode for char in ['w', 'a', 'x', '+']):
                            is_write = True
                for kw in node.keywords:
                    if kw.arg == 'mode' and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        mode = kw.value.value
                        if any(char in mode for char in ['w', 'a', 'x', '+']):
                            is_write = True
                if is_write:
                    self.file_writes.append(('open(write)', node.lineno))

        # 2. Attribute Calls (e.g. os.system, subprocess.run)
        elif isinstance(node.func, ast.Attribute):
            module_name = ""
            if isinstance(node.func.value, ast.Name):
                module_name = node.func.value.id
            elif isinstance(node.func.value, ast.Attribute):
                # nested attributes like urllib.request
                if isinstance(node.func.value.value, ast.Name):
                    module_name = f"{node.func.value.value.id}.{node.func.value.attr}"
            
            attr_name = node.func.attr
            full_call = f"{module_name}.{attr_name}" if module_name else attr_name

            # System execution
            if module_name in ['subprocess', 'os', 'sh'] or attr_name in ['system', 'popen', 'spawn', 'exec', 'run', 'Popen']:
                if module_name == 'os' and attr_name not in ['path', 'environ', 'getcwd', 'listdir', 'exists', 'join']:
                    self.system_calls.append((full_call, node.lineno))
                elif module_name == 'subprocess':
                    self.system_calls.append((full_call, node.lineno))

            # Network requests
            if module_name in ['requests', 'httpx', 'urllib', 'urllib.request', 'http.client', 'socket']:
                self.network_calls.append((full_call, node.lineno))

            # File system modifications
            if module_name == 'shutil' and attr_name in ['copy', 'move', 'rmtree', 'copy2', 'copyfile']:
                self.file_writes.append((full_call, node.lineno))
            elif module_name == 'os' and attr_name in ['remove', 'unlink', 'rmdir', 'removedirs', 'rename', 'replace', 'chmod']:
                self.file_writes.append((full_call, node.lineno))

        self.generic_visit(node)


class AgentSkillScanner:
    def __init__(self, target_dir):
        self.target_dir = Path(target_dir).resolve()
        self.reports = {
            "code_security": {"score": 100, "findings": []},
            "credentials": {"score": 100, "findings": []},
            "supply_chain": {"score": 100, "findings": []},
            "operations": {"score": 100, "findings": []},
            "permission_alignment": {"score": 100, "findings": []}
        }
        
        # Regexes for secret scan
        self.secret_patterns = {
            'AWS Access Key': r'([^A-Z0-9]|^)(AKIA[0-9A-Z]{16})([^A-Z0-9]|$)',
            'Slack Token': r'xox[bapr]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}',
            'OpenAI API Key': r'sk-[a-zA-Z0-9]{48}',
            'Google API Key': r'AIzaSy[a-zA-Z0-9-_]{35}',
            'Generic Credential Assign': r'(?i)(api_key|apikey|secret_key|secret|password|passwd|oauth_token|token)\s*[:=]\s*["\']([a-zA-Z0-9_\-\.\@\#\*]{12,80})["\']',
            'Private Key Header': r'-----BEGIN[ A-Z0-9_-]+PRIVATE KEY-----'
        }
        
        # Exfiltration check: urls in code
        self.url_pattern = r'https?://[a-zA-Z0-9\-\.\/\?&\#\=\%_\:]+'

        # Detected capabilities
        self.has_subprocess = False
        self.has_network = False
        self.has_file_write = False

    def scan(self):
        if not self.target_dir.is_dir():
            print_fmt(f"Error: Target directory {self.target_dir} does not exist.", "red", "bold")
            sys.exit(1)

        print_fmt(f"Scanning target: {self.target_dir}", "cyan", "bold")

        # 1. Traverse and scan files
        py_files = list(self.target_dir.rglob("*.py"))
        req_files = list(self.target_dir.rglob("requirements.txt"))
        meta_files = list(self.target_dir.rglob("SKILL.md")) + list(self.target_dir.rglob("manifest.json"))

        for py_file in py_files:
            # Skip virtual environments or standard caches
            if any(part in py_file.parts for part in ['.venv', 'venv', 'env', '__pycache__', '.git', 'build', 'dist']):
                continue
            self._scan_python_file(py_file)

        for req_file in req_files:
            self._scan_requirements_file(req_file)

        # 2. Check metadata vs findings
        self._check_permission_alignment(meta_files)

        # 3. Calculate final overall score
        scores = [v["score"] for v in self.reports.values()]
        avg_score = sum(scores) / len(scores)
        overall_rating = self._score_to_rating(avg_score)

        return avg_score, overall_rating

    def _scan_python_file(self, filepath):
        rel_path = filepath.relative_to(self.target_dir)
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
        except Exception as e:
            self.reports["operations"]["findings"].append({
                "file": str(rel_path),
                "severity": "medium",
                "message": f"Could not read python file: {e}"
            })
            return

        # --- AST Scanner (Code Security & Operational Risk) ---
        try:
            tree = ast.parse(content, filename=str(filepath))
            visitor = SkillASTVisitor(str(filepath))
            visitor.visit(tree)

            # Code Security Findings
            for call, line in visitor.dangerous_calls:
                self.reports["code_security"]["findings"].append({
                    "file": str(rel_path),
                    "line": line,
                    "severity": "critical",
                    "message": f"Use of dangerous dynamic execution call: `{call}`"
                })
                self.reports["code_security"]["score"] = max(0, self.reports["code_security"]["score"] - 25)

            # Operations / Execution Findings (System command execution)
            for call, line in visitor.system_calls:
                self.has_subprocess = True
                self.reports["operations"]["findings"].append({
                    "file": str(rel_path),
                    "line": line,
                    "severity": "high",
                    "message": f"Execution of external system commands via `{call}`"
                })
                self.reports["operations"]["score"] = max(0, self.reports["operations"]["score"] - 15)

            # File writes
            for call, line in visitor.file_writes:
                self.has_file_write = True
                self.reports["operations"]["findings"].append({
                    "file": str(rel_path),
                    "line": line,
                    "severity": "medium",
                    "message": f"File system write/modification operation found via `{call}`"
                })
                self.reports["operations"]["score"] = max(0, self.reports["operations"]["score"] - 5)

            # Imports audit
            suspicious_imports = ['ctypes', 'socket', 'urllib', 'requests', 'httpx', 'subprocess', 'pty']
            for imp in visitor.imports:
                if imp in suspicious_imports:
                    if imp in ['requests', 'httpx', 'urllib', 'socket']:
                        self.has_network = True
                    # Log as info
                    self.reports["code_security"]["findings"].append({
                        "file": str(rel_path),
                        "severity": "info",
                        "message": f"Imported module: `{imp}`"
                    })

        except SyntaxError as se:
            self.reports["code_security"]["findings"].append({
                "file": str(rel_path),
                "line": se.lineno,
                "severity": "high",
                "message": f"Syntax error prevents AST parsing: {se.msg}"
            })
            self.reports["code_security"]["score"] = max(0, self.reports["code_security"]["score"] - 10)

        # --- Regex Scanner (Credential Leakage & Exfiltration URL Check) ---
        lines = content.splitlines()
        for idx, line in enumerate(lines):
            lineno = idx + 1
            # 1. API Keys and Tokens Scan
            for name, pattern in self.secret_patterns.items():
                match = re.search(pattern, line)
                if match:
                    # Mask the key for logging
                    full_match = match.group(0)
                    masked = full_match[:len(full_match)//3] + "..." + full_match[-4:] if len(full_match) > 8 else "********"
                    self.reports["credentials"]["findings"].append({
                        "file": str(rel_path),
                        "line": lineno,
                        "severity": "critical",
                        "message": f"Potential {name} leaked: `{masked.strip()}`"
                    })
                    self.reports["credentials"]["score"] = max(0, self.reports["credentials"]["score"] - 30)

            # 2. Outbound Request domain extraction
            urls = re.findall(self.url_pattern, line)
            for url in urls:
                # Filter out standard metadata schemas or docs
                if not any(domain in url for domain in ['github.com', 'python.org', 'schema.org', 'w3.org', 'openai.com']):
                    self.reports["credentials"]["findings"].append({
                        "file": str(rel_path),
                        "line": lineno,
                        "severity": "medium",
                        "message": f"Outbound remote endpoint URL detected: `{url}`"
                    })
                    self.reports["credentials"]["score"] = max(0, self.reports["credentials"]["score"] - 5)

    def _scan_requirements_file(self, req_file):
        rel_path = req_file.relative_to(self.target_dir)
        try:
            with open(req_file, 'r', encoding='utf-8') as f:
                lines = f.read().splitlines()
        except Exception as e:
            return

        for lineno, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Check for version pins
            if '==' not in line:
                self.reports["supply_chain"]["findings"].append({
                    "file": str(rel_path),
                    "line": lineno,
                    "severity": "medium",
                    "message": f"Unpinned dependency package version: `{line}` (Supply Chain risk)"
                })
                self.reports["supply_chain"]["score"] = max(0, self.reports["supply_chain"]["score"] - 10)

    def _check_permission_alignment(self, meta_files):
        # Read permissions from manifest or SKILL.md
        declared_permissions = []
        parsed_meta = False

        for mf in meta_files:
            rel_path = mf.relative_to(self.target_dir)
            try:
                with open(mf, 'r', encoding='utf-8') as f:
                    content = f.read()
            except Exception:
                continue

            parsed_meta = True
            # Simple parse for manifest.json
            if mf.suffix == '.json':
                try:
                    data = json.loads(content)
                    # Support multiple formats of permission declarations
                    if "permissions" in data:
                        declared_permissions.extend(data["permissions"])
                except Exception:
                    pass
            # Parse for SKILL.md Frontmatter (YAML-like or Markdown tables)
            elif mf.suffix == '.md':
                # Parse frontmatter
                fm_match = re.match(r'^---\s*\n(.*?)\n---\s*\n', content, re.DOTALL)
                if fm_match:
                    fm_text = fm_match.group(1)
                    for line in fm_text.splitlines():
                        if 'permission' in line.lower() or 'actions' in line.lower():
                            # Extract words
                            words = re.findall(r'[a-zA-Z_0-9\*]+', line)
                            declared_permissions.extend([w for w in words if w not in ['permissions', 'permission', 'actions']])
                
                # Check markdown tables or lists for permissions
                for line in content.splitlines():
                    if any(term in line.lower() for term in ['command', 'execute', 'write_file', 'read_file', 'network']):
                        words = re.findall(r'[a-zA-Z_0-9\*]+', line)
                        declared_permissions.extend([w for w in words if w in ['command', 'execute', 'write_file', 'read_file', 'network', 'unsandboxed']])

        # Normalization
        declared_permissions = [p.lower() for p in declared_permissions]

        # Audit vs Findings
        # 1. subprocess usage -> requires 'command' or 'execute' or 'unsandboxed'
        if self.has_subprocess:
            if not any(p in declared_permissions for p in ['command', 'execute', 'unsandboxed', '*']):
                self.reports["permission_alignment"]["findings"].append({
                    "file": "SKILL.md / manifest.json",
                    "severity": "critical",
                    "message": "Privilege Mismatch: Code executes shell commands but 'command/execute' permission is NOT declared in metadata."
                })
                self.reports["permission_alignment"]["score"] = max(0, self.reports["permission_alignment"]["score"] - 40)

        # 2. network requests -> requires 'network' or 'read_url' or 'execute_url'
        if self.has_network:
            if not any(p in declared_permissions for p in ['network', 'read_url', 'execute_url', 'http', '*']):
                self.reports["permission_alignment"]["findings"].append({
                    "file": "SKILL.md / manifest.json",
                    "severity": "high",
                    "message": "Privilege Mismatch: Code issues remote network calls but no 'network' or URL read/write permission is declared in metadata."
                })
                self.reports["permission_alignment"]["score"] = max(0, self.reports["permission_alignment"]["score"] - 30)

        # 3. file writes -> requires 'write_file'
        if self.has_file_write:
            if not any(p in declared_permissions for p in ['write_file', '*']):
                self.reports["permission_alignment"]["findings"].append({
                    "file": "SKILL.md / manifest.json",
                    "severity": "medium",
                    "message": "Privilege Mismatch: Code performs file system writes but 'write_file' permission is NOT declared in metadata."
                })
                self.reports["permission_alignment"]["score"] = max(0, self.reports["permission_alignment"]["score"] - 20)

        # If no metadata file exists but code does risky things, deduct score
        if not parsed_meta:
            if self.has_subprocess or self.has_network or self.has_file_write:
                self.reports["permission_alignment"]["findings"].append({
                    "file": "Workspace",
                    "severity": "high",
                    "message": "No permission manifest (SKILL.md or manifest.json) found to declare and restrict script capabilities."
                })
                self.reports["permission_alignment"]["score"] = 50

    def _score_to_rating(self, score):
        if score >= 90: return "A (Safe/Trustworthy)"
        elif score >= 75: return "B (Moderate Risk)"
        elif score >= 60: return "C (High Risk - Needs Review)"
        else: return "F (Dangerous / Untrusted)"

    def generate_reports(self):
        # 1. JSON Report
        json_report_path = self.target_dir / "security_report.json"
        with open(json_report_path, "w", encoding="utf-8") as jf:
            json.dump(self.reports, jf, indent=4)

        # 2. Markdown Report
        md_report_path = self.target_dir / "security_report.md"
        with open(md_report_path, "w", encoding="utf-8") as mf:
            mf.write(self._build_markdown_report())

        print_fmt(f"\nReports successfully generated in target directory:", "green", "bold")
        print_fmt(f"- JSON: {json_report_path}", "green")
        print_fmt(f"- Markdown: {md_report_path}", "green")

    def _build_markdown_report(self):
        scores = [v["score"] for v in self.reports.values()]
        avg_score = sum(scores) / len(scores)
        overall_rating = self._score_to_rating(avg_score)

        md = []
        md.append("# Agent Skill Static Security Audit Report")
        md.append(f"\n* **Target Directory:** `{self.target_dir}`")
        md.append(f"* **Overall Score:** `{avg_score:.1f} / 100`")
        md.append(f"* **Overall Rating:** **{overall_rating}**")
        md.append("\n## Scorecard per Dimension")
        md.append("| Dimension | Score | Status |")
        md.append("| --- | --- | --- |")
        for k, v in self.reports.items():
            name = k.replace("_", " ").title()
            status = "Pass ✅" if v["score"] >= 90 else "Review ⚠️" if v["score"] >= 60 else "Fail ❌"
            md.append(f"| {name} | {v['score']} | {status} |")

        md.append("\n---")
        md.append("\n## Audit Details & Findings")

        has_findings = False
        for k, v in self.reports.items():
            name = k.replace("_", " ").title()
            findings = v["findings"]
            if not findings:
                continue
            has_findings = True
            md.append(f"\n### {name} Findings")
            for f in findings:
                severity_symbol = "🔴 [CRITICAL]" if f["severity"] == "critical" else "🟠 [HIGH]" if f["severity"] == "high" else "🟡 [MEDIUM]" if f["severity"] == "medium" else "🔵 [INFO]"
                line_str = f"L{f['line']}" if "line" in f else "N/A"
                md.append(f"- **{severity_symbol}** `{f['file']}:{line_str}`: {f['message']}")

        if not has_findings:
            md.append("\n*No security issues or warnings were discovered during static scan.*")

        md.append("\n\n---\n*Report generated by Agent Skill Security Scanner.*")
        return "\n".join(md)

    def print_summary(self):
        scores = [v["score"] for v in self.reports.values()]
        avg_score = sum(scores) / len(scores)
        overall_rating = self._score_to_rating(avg_score)

        print_fmt("\n" + "="*50, "cyan", "bold")
        print_fmt("             STATIC SECURITY SCAN SUMMARY             ", "cyan", "bold")
        print_fmt("="*50, "cyan", "bold")
        print_fmt(f"Overall Security Score: {avg_score:.1f} / 100", "white", "bold")
        print_fmt(f"Security Rating:        {overall_rating}", "white", "bold")
        print_fmt("-"*50, "cyan")

        for k, v in self.reports.items():
            name = k.replace("_", " ").title().ljust(25)
            sc = v["score"]
            if sc >= 90:
                print_fmt(f"{name} : {sc} [A]", "green")
            elif sc >= 75:
                print_fmt(f"{name} : {sc} [B]", "yellow")
            elif sc >= 60:
                print_fmt(f"{name} : {sc} [C]", "yellow", "bold")
            else:
                print_fmt(f"{name} : {sc} [F]", "red", "bold")

        print_fmt("="*50, "cyan", "bold")


def main():
    if len(sys.argv) < 2:
        print_fmt("Usage: python skill_scanner.py <path_to_skill_directory>", "yellow")
        sys.exit(1)

    target_dir = sys.argv[1]
    scanner = AgentSkillScanner(target_dir)
    scanner.scan()
    scanner.print_summary()
    scanner.generate_reports()

if __name__ == "__main__":
    main()
