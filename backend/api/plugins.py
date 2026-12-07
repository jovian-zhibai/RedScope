from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.core.plugin_manager import plugin_manager
from backend.core.rbac import require_manager
from backend.models.scan_task import Plugin

router = APIRouter()


@router.get("")
async def list_plugins():
    plugins = plugin_manager.list_plugins()
    return {"items": [
        {
            "name": p.name, "display_name": p.display_name, "version": p.version,
            "description": p.description, "category": p.category,
            "docker_image": p.docker_image, "local_binary": p.local_binary,
            "proxy_supported": p.proxy.supported,
            "is_enabled": getattr(p, "enabled", True),
            "inputs": [{"name": i.name, "type": i.type, "required": i.required,
                        "default": i.default, "description": i.description, "options": i.options}
                       for i in p.inputs],
        }
        for p in plugins
    ]}


@router.get("/categories")
async def list_categories():
    plugins = plugin_manager.list_plugins()
    categories = {}
    for p in plugins:
        categories.setdefault(p.category, []).append(p.display_name)
    return categories


@router.post("/reload")
async def reload_plugins(_=Depends(require_manager)):
    plugin_manager.load_all()
    count = len(plugin_manager.list_plugins())
    return {"status": "reloaded", "count": count}


class ToggleRequest(BaseModel):
    """显式设置开关状态。

    不传 enabled 时保持原来的「翻转」语义（兼容旧调用），
    传了就是幂等设置 —— 这样自检脚本、批量运维、前端重试
    都不会因为「多点了一次」把状态翻回去。
    """
    enabled: bool | None = None


@router.put("/{plugin_id}/toggle")
async def toggle_plugin(
    plugin_id: str,
    req: ToggleRequest | None = None,
    _=Depends(require_manager),
    db: AsyncSession = Depends(get_db),
):
    # 原来写的是 (Plugin.id == int(plugin_id) if plugin_id.isdigit() else False)
    # | (Plugin.name == plugin_id)。plugin_id 不是数字时，左边是 Python 的
    # False，False | SQLAlchemy 表达式直接抛 TypeError → 500。
    # 按名字切换插件是个常用路径，等于这个功能一直是坏的。
    from sqlalchemy import or_
    if plugin_id.isdigit():
        cond = or_(Plugin.id == int(plugin_id), Plugin.name == plugin_id)
    else:
        cond = Plugin.name == plugin_id
    result = await db.execute(select(Plugin).where(cond))
    plugin = result.scalar_one_or_none()
    if not plugin:
        raise HTTPException(404, "插件不存在")
    # 有显式值时按值设置（幂等），没有才翻转
    if req is not None and req.enabled is not None:
        plugin.is_enabled = req.enabled
    else:
        plugin.is_enabled = not plugin.is_enabled
    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据

    # 同步内存。扫描调度读的是 plugin_manager 里的对象，
    # 只改库不改内存的话，界面显示已禁用、扫描照样执行。
    plugin_manager.set_enabled(plugin.name, plugin.is_enabled)

    return {"name": plugin.name, "is_enabled": plugin.is_enabled}


class CustomPluginCreate(BaseModel):
    name: str
    display_name: str = ""
    command: str
    docker_image: str = ""
    category: str = "custom"
    description: str = ""
    output_format: str = "text"
    inputs: list = []
    run_mode: str = "docker"
    output_path: str = "/output/result.json"
    proxy_supported: bool = False
    proxy_flag: str = ""
    local_binary: str = ""


class PluginImportBundle(BaseModel):
    filename: str
    content: dict


class PluginImportRequest(BaseModel):
    plugins: list[PluginImportBundle] = []


@router.post("/custom")
async def add_custom_plugin(req: CustomPluginCreate, _=Depends(require_manager)):
    import yaml
    from pathlib import Path

    name = req.name.strip()
    if not name or not name.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(400, "工具名称只能包含字母、数字、连字符和下划线")

    command = req.command.strip()
    if not command:
        raise HTTPException(400, "执行命令不能为空")
    dangerous_patterns = [";", "&&", "||", "|", "`", "$(", ">>", "<<", "rm ", "chmod ", "chown ", "curl ", "wget "]
    cmd_lower = command.lower()
    for pat in dangerous_patterns:
        if pat in cmd_lower and pat not in ("{target}", "{url}", "{domain}", "{extra_args}", "{proxy_url}"):
            raise HTTPException(400, f"命令模板包含危险字符: {pat}")

    plugin_dir = Path("/app/plugins/custom")
    plugin_dir.mkdir(parents=True, exist_ok=True)
    plugin_file = plugin_dir / f"{name}.yaml"

    if plugin_file.exists():
        raise HTTPException(400, f"工具 {name} 已存在")

    run_mode = req.run_mode or "docker"
    yaml_plugin = {
        "name": name,
        "display_name": req.display_name or name,
        "version": "1.0.0",
        "description": req.description,
        "category": req.category,
        "inputs": [
            {"name": "target", "type": "string", "required": True, "description": "目标"},
            {"name": "extra_args", "type": "string", "required": False},
        ],
        "command": req.command,
        "output": {
            "format": req.output_format or "json",
            "path": req.output_path,
        },
        "proxy": {
            "supported": req.proxy_supported,
            "flag": req.proxy_flag,
        },
    }

    if run_mode == "docker":
        yaml_plugin["docker"] = {"image": req.docker_image}
    else:
        yaml_plugin["local"] = {"binary": req.local_binary, "check_command": f"{req.local_binary.split()[0] if req.local_binary else ''} --help"}

    yaml_content = {"plugin": yaml_plugin}

    with open(plugin_file, "w") as f:
        yaml.dump(yaml_content, f, allow_unicode=True, default_flow_style=False)

    plugin_manager.load_all()
    return {"name": name, "file": str(plugin_file)}


@router.get("/export")
async def export_plugins(_=Depends(require_manager)):
    """Export all custom plugins as a JSON bundle for sharing."""
    import yaml
    from pathlib import Path

    custom_dir = Path("/app/plugins/custom")
    plugins_data = []
    if custom_dir.exists():
        for yaml_file in sorted(custom_dir.glob("*.yaml")):
            with open(yaml_file) as f:
                data = yaml.safe_load(f)
            plugins_data.append({"filename": yaml_file.name, "content": data})

    return {"version": "1.0", "count": len(plugins_data), "plugins": plugins_data}


@router.post("/import")
async def import_plugins(req: PluginImportRequest, _=Depends(require_manager)):
    """Import plugins from a shared JSON bundle."""
    import yaml
    from pathlib import Path

    plugins_data = req.plugins
    if not plugins_data:
        raise HTTPException(400, "没有可导入的插件数据")

    custom_dir = Path("/app/plugins/custom")
    custom_dir.mkdir(parents=True, exist_ok=True)

    imported = []
    skipped = []
    for p in plugins_data:
        filename = p.filename
        content = p.content
        if not filename or not content:
            continue

        name = filename.replace(".yaml", "")
        if not name.replace("-", "").replace("_", "").isalnum():
            skipped.append(f"{name}: 名称不合法")
            continue

        plugin_file = custom_dir / filename
        if plugin_file.exists():
            skipped.append(f"{name}: 已存在")
            continue

        with open(plugin_file, "w") as f:
            yaml.dump(content, f, allow_unicode=True, default_flow_style=False)
        imported.append(name)

    plugin_manager.load_all()
    return {"imported": imported, "skipped": skipped, "total_loaded": len(plugin_manager.list_plugins())}
