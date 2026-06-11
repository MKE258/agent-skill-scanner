# Agent Skill Security Scanner

A lightweight static security analysis tool to audit Agent Skills, tool scripts, and MCP (Model Context Protocol) servers across 5 key dimensions.

## 5-Dimension Audit Framework
1. **Code Security (代码安全)**: Static AST inspection for arbitrary code execution (`eval`, `exec`), dynamic code load, and dangerous constructs.
2. **Credential Leakage (凭证泄露)**: Regex-based pattern matching for API keys, private keys, database credentials, and unverified outbound API requests.
3. **Supply Chain Risk (供应链风险)**: Dependency checks (such as unpinned versions, suspicious external libraries, or Typosquatting vulnerability detection).
4. **Operational & Execution Risk (运行风险)**: Detection of dangerous system commands (`subprocess`, `os.system`), file operations outside sandbox boundaries, or infinite loops.
5. **Permission & Metadata Alignment (权限一致性)**: Compares declared permissions in `SKILL.md` or `manifest.json` against what the actual code implements (Privilege Mismatch check).

## Installation

Ensure you have Python 3.8+ installed.

```bash
pip install -r requirements.txt
```

## Usage

Scan a local directory:
```bash
python skill_scanner.py <path_to_skill_directory>
```

Output is printed to the console (with ANSI colors) and saved as a markdown report (`security_report.md`) and a JSON file (`security_report.json`) inside the target directory.
