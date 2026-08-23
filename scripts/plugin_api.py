#!/usr/bin/env python3
"""
Alfannan Plugin System - gRPC Plugin API with Hot-Reload
Part of the Alfannan (Tammam) framework
"""

import asyncio
import hashlib
import importlib
import importlib.util
import inspect
import json
import logging
import os
import sys
import time
import traceback
from concurrent import futures
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

logging.basicConfig(level=logging.INFO, format="[Plugin] %(message)s")
logger = logging.getLogger("plugin_api")

try:
    import grpc
    from grpc import aio as grpc_aio
    GRPC_AVAILABLE = True
except ImportError:
    GRPC_AVAILABLE = False
    logger.warning("gRPC not available, using HTTP fallback")

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    import uvicorn
    API_AVAILABLE = True
except ImportError:
    API_AVAILABLE = False
    logger.warning("FastAPI not available, using basic HTTP server")


@dataclass
class Plugin:
    name: str
    version: str
    author: str
    description: str
    module: Any
    functions: Dict[str, Callable]
    enabled: bool = True
    loaded_at: float = 0.0
    hash: str = ""
    path: str = ""


class PluginManager:
    def __init__(self, plugin_dir: str = "scripts"):
        self.plugin_dir = Path(plugin_dir)
        self.plugins: Dict[str, Plugin] = {}
        self.hooks: Dict[str, List[Callable]] = {
            "pre_scan": [],
            "post_scan": [],
            "pre_exploit": [],
            "post_exploit": [],
            "pre_report": [],
            "post_report": [],
            "on_result": [],
            "on_error": [],
        }
        self.watcher_task = None
        self.running = True

    def discover_plugins(self) -> List[Path]:
        if not self.plugin_dir.exists():
            logger.warning(f"Plugin directory {self.plugin_dir} not found")
            return []

        plugin_files = []
        for f in self.plugin_dir.glob("*.py"):
            if f.name.startswith("_"):
                continue
            if f.name == "plugin_api.py":
                continue
            plugin_files.append(f)

        return plugin_files

    def load_plugin(self, path: Path) -> Optional[Plugin]:
        try:
            module_name = f"alfannan_plugin_{path.stem}"

            spec = importlib.util.spec_from_file_location(module_name, path)
            if spec is None or spec.loader is None:
                logger.error(f"Failed to load {path.name}: invalid spec")
                return None

            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)

            plugin_name = getattr(module, "PLUGIN_NAME", path.stem)
            plugin_version = getattr(module, "PLUGIN_VERSION", "1.0.0")
            plugin_author = getattr(module, "PLUGIN_AUTHOR", "unknown")
            plugin_desc = getattr(module, "PLUGIN_DESCRIPTION", "")

            functions = {}
            for name, func in inspect.getmembers(module, inspect.isfunction):
                if hasattr(func, "_plugin_action"):
                    action = func._plugin_action
                    if action not in functions:
                        functions[action] = func
                    if action in self.hooks:
                        self.hooks[action].append(func)

            plugin = Plugin(
                name=plugin_name,
                version=plugin_version,
                author=plugin_author,
                description=plugin_desc,
                module=module,
                functions=functions,
                loaded_at=time.time(),
                hash=self._hash_file(path),
                path=str(path),
            )

            self.plugins[plugin_name] = plugin
            logger.info(f"Loaded plugin: {plugin_name} v{plugin_version} by {plugin_author}")
            return plugin

        except Exception as e:
            logger.error(f"Failed to load plugin {path.name}: {e}")
            logger.debug(traceback.format_exc())
            return None

    def unload_plugin(self, name: str) -> bool:
        if name not in self.plugins:
            return False

        plugin = self.plugins[name]

        for hook_name, hooks in self.hooks.items():
            func = plugin.functions.get(hook_name)
            if func and func in hooks:
                hooks.remove(func)

        module_name = plugin.module.__name__
        if module_name in sys.modules:
            del sys.modules[module_name]

        del self.plugins[name]
        logger.info(f"Unloaded plugin: {name}")
        return True

    def reload_plugin(self, name: str) -> bool:
        if name not in self.plugins:
            return False

        path = Path(self.plugins[name].path)
        self.unload_plugin(name)
        plugin = self.load_plugin(path)
        return plugin is not None

    def load_all(self) -> int:
        count = 0
        for path in self.discover_plugins():
            if self.load_plugin(path):
                count += 1
        return count

    def run_hook(self, hook: str, *args, **kwargs) -> List[Any]:
        results = []
        if hook in self.hooks:
            for func in self.hooks[hook]:
                try:
                    result = func(*args, **kwargs)
                    if result is not None:
                        results.append(result)
                except Exception as e:
                    logger.error(f"Hook {hook} error: {e}")
        return results

    def get_plugin(self, name: str) -> Optional[Plugin]:
        return self.plugins.get(name)

    def list_plugins(self) -> List[Dict]:
        return [
            {
                "name": p.name,
                "version": p.version,
                "author": p.author,
                "description": p.description,
                "enabled": p.enabled,
                "functions": list(p.functions.keys()),
                "loaded_at": p.loaded_at,
            }
            for p in self.plugins.values()
        ]

    def _hash_file(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def start_watcher(self, interval: int = 5):
        async def _watch():
            file_hashes = {}
            for path in self.discover_plugins():
                file_hashes[str(path)] = self._hash_file(path)

            while self.running:
                await asyncio.sleep(interval)
                for path in self.discover_plugins():
                    current_hash = self._hash_file(path)
                    path_str = str(path)

                    if path_str in file_hashes and file_hashes[path_str] != current_hash:
                        logger.info(f"Detected change in {path.name}, reloading...")
                        self.reload_plugin(path.stem)
                        file_hashes[path_str] = current_hash
                    elif path_str not in file_hashes:
                        self.load_plugin(path)
                        file_hashes[path_str] = current_hash

        self.watcher_task = asyncio.create_task(_watch())

    def stop_watcher(self):
        self.running = False
        if self.watcher_task:
            self.watcher_task.cancel()


def plugin_action(action: str):
    """Decorator to mark a function as a plugin action"""

    def decorator(func):
        func._plugin_action = action
        return func

    return decorator


class PluginAPIServer:
    def __init__(self, manager: PluginManager, host: str = "0.0.0.0", port: int = 50051):
        self.manager = manager
        self.host = host
        self.port = port
        self.server = None

    async def start(self):
        if GRPC_AVAILABLE:
            await self._start_grpc()
        elif API_AVAILABLE:
            await self._start_http()
        else:
            await self._start_basic_http()

    async def _start_grpc(self):
        self.server = grpc_aio.server(futures.ThreadPoolExecutor(max_workers=10))
        self.server.add_insecure_port(f"{self.host}:{self.port}")
        await self.server.start()
        logger.info(f"gRPC Plugin API server started on {self.host}:{self.port}")

    async def _start_http(self):
        from fastapi import FastAPI

        app = FastAPI(title="Alfannan Plugin API")

        @app.get("/plugins")
        async def list_plugins():
            return self.manager.list_plugins()

        @app.get("/plugins/{name}")
        async def get_plugin(name: str):
            plugin = self.manager.get_plugin(name)
            if not plugin:
                raise HTTPException(404, f"Plugin {name} not found")
            return {
                "name": plugin.name,
                "version": plugin.version,
                "author": plugin.author,
                "description": plugin.description,
                "enabled": plugin.enabled,
                "functions": list(plugin.functions.keys()),
            }

        @app.post("/plugins/{name}/reload")
        async def reload_plugin(name: str):
            success = self.manager.reload_plugin(name)
            return {"success": success}

        @app.post("/plugins/reload-all")
        async def reload_all():
            self.manager.load_all()
            return {"count": len(self.manager.plugins)}

        @app.get("/hooks")
        async def list_hooks():
            return {hook: len(funcs) for hook, funcs in self.manager.hooks.items()}

        @app.post("/hooks/{hook}/run")
        async def run_hook(hook: str):
            results = self.manager.run_hook(hook)
            return {"hook": hook, "results": results, "count": len(results)}

        config = uvicorn.Config(app, host=self.host, port=self.port, log_level="info")
        self.server = uvicorn.Server(config)
        await self.server.serve()

    async def _start_basic_http(self):
        import asyncio

        async def handle(reader, writer):
            request = (await reader.read(4096)).decode()
            if "GET /plugins" in request:
                data = json.dumps(self.manager.list_plugins()).encode()
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(data)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + data
                writer.write(response)
            elif "POST /reload" in request:
                self.manager.load_all()
                data = json.dumps({"status": "reloaded"}).encode()
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(data)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + data
                writer.write(response)
            else:
                data = json.dumps({"status": "ok"}).encode()
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(data)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + data
                writer.write(response)
            await writer.drain()
            writer.close()

        self.server = await asyncio.start_server(handle, self.host, self.port)
        logger.info(f"Basic Plugin API server started on {self.host}:{self.port}")

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()


async def main():
    plugin_dir = os.environ.get("TAMMAM_SCRIPTS", "scripts")

    manager = PluginManager(plugin_dir)
    count = manager.load_all()
    logger.info(f"Loaded {count} plugins")

    manager.start_watcher(interval=5)

    api_host = os.environ.get("PLUGIN_API_HOST", "0.0.0.0")
    api_port = int(os.environ.get("PLUGIN_API_PORT", "50051"))

    server = PluginAPIServer(manager, api_host, api_port)
    await server.start()

    try:
        await asyncio.Event().wait()
    except KeyboardInterrupt:
        logger.info("Shutting down...")
    finally:
        manager.stop_watcher()
        await server.stop()


if __name__ == "__main__":
    asyncio.run(main())
