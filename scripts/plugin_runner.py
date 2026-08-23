#!/usr/bin/env python3
"""
Alfannan Multi-Language Plugin Runner
Discovers and runs Python/Ruby/Node.js plugins for the Go framework
Protocol: JSON on stdout, status on stderr
"""
import sys
import json
import os
import subprocess
import importlib.util
from typing import Dict, List

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))

PLUGINS = {
    "banking": {
        "file": "banking_scanner.py",
        "description": "Banking security scanner (SWIFT, ISO20022, PCI-DSS, PSD2, fraud, cards)",
        "languages": ["python3"],
    },
    "enterprise": {
        "file": "enterprise_scanner.py",
        "description": "Enterprise security scanner (SSRF deep, JWT, Log4j, WAF bypass, compliance)",
        "languages": ["python3"],
    },
    "exploit": {
        "file": "exploit_runner.py",
        "description": "Exploit engine (SQLi, XSS, LFI, RCE, SSRF)",
        "languages": ["python3"],
    },
}

def list_plugins() -> Dict:
    return {
        name: {
            "description": info["description"],
            "languages": info["languages"],
            "file": info["file"],
        }
        for name, info in PLUGINS.items()
    }

def run_plugin(plugin_name: str, target: str, args: List[str] = None) -> Dict:
    if plugin_name not in PLUGINS:
        return {"error": f"Plugin '{plugin_name}' not found", "available": list(PLUGINS.keys())}

    info = PLUGINS[plugin_name]
    script_path = os.path.join(PLUGIN_DIR, info["file"])

    if not os.path.exists(script_path):
        return {"error": f"Script not found: {script_path}"}

    cmd = ["python3", script_path, target]
    if args:
        cmd.extend(args)

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            return {"error": f"Plugin returned code {result.returncode}: {result.stderr}"}
        return json.loads(result.stdout)
    except json.JSONDecodeError as e:
        return {"error": f"Invalid JSON from plugin: {e}", "raw": result.stdout[:500]}
    except subprocess.TimeoutExpired:
        return {"error": f"Plugin timed out after 300s"}
    except Exception as e:
        return {"error": str(e)}

def run_all_plugins(target: str) -> Dict:
    all_results = {}
    for name in PLUGINS:
        result = run_plugin(name, target)
        all_results[name] = result
    return all_results

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:", file=sys.stderr)
        print("  plugin_runner.py list                        List available plugins", file=sys.stderr)
        print("  plugin_runner.py run <plugin> <target>       Run a specific plugin", file=sys.stderr)
        print("  plugin_runner.py all <target>                Run all plugins", file=sys.stderr)
        sys.exit(1)

    command = sys.argv[1]

    if command == "list":
        print(json.dumps(list_plugins(), indent=2))
    elif command == "run" and len(sys.argv) >= 4:
        plugin = sys.argv[2]
        target = sys.argv[3]
        args = sys.argv[4:] if len(sys.argv) > 4 else None
        result = run_plugin(plugin, target, args)
        print(json.dumps(result, indent=2))
    elif command == "all" and len(sys.argv) >= 3:
        target = sys.argv[2]
        result = run_all_plugins(target)
        print(json.dumps(result, indent=2))
    else:
        print(f"Unknown command: {command}", file=sys.stderr)
        sys.exit(1)
