"""FastAPI 应用入口.

启动顺序:
  1. 初始化日志
  2. 校验配置
  3. 创建 FastAPI 实例
  4. 注册中间件
  5. 注册全局异常处理器
  6. 注册路由
  7. 挂载静态文件 (前端)
  8. lifespan 钩子 (启动时连 Milvus, 关闭时断开)

启动方式:
  开发: uvicorn app.main:app --reload
  生产: uvicorn app.main:app --workers 4
"""

from contextlib import asynccontextmanager, nullcontext
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from loguru import logger

from app.api.middleware import setup_middlewares
from app.api.v1 import aiops, chat, documents, health, metrics, runs, secops, skills, webhook
from app.config import settings
from app.core.mcp_client import mcp_client_manager
from app.core.milvus import milvus_manager
from app.db.session import close_db, init_db
from app.exceptions import AppException
from app.logging_config import setup_logging
from app.schemas.common import ApiResponse
from app.services.alert_worker import workers


# ============================================================
# Lifespan: 启动/关闭钩子
# ============================================================
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """应用生命周期管理.

    yield 之前: 启动时执行 (连数据库、初始化资源)
    yield 之后: 关闭时执行 (清理资源)
    """
    # ==================== 启动 ====================
    logger.info("=" * 60)
    logger.info(f"启动 {settings.app_name} v{settings.app_version}")
    logger.info(f"运行模式: {'DEBUG' if settings.debug else 'PRODUCTION'}")
    logger.info("=" * 60)

    # 1. 校验配置 (无效时直接抛错, 让 uvicorn 退出)
    settings.validate_runtime()

    # 2. 连接 Milvus (无 Docker/演示环境: 失败降级为 warning, RAG 检索不可用但主流程可跑)
    try:
        milvus_manager.connect()
    except Exception as exc:  # pragma: no cover - 演示降级路径
        logger.warning(
            f"[startup] Milvus 连接失败, RAG 检索/经验库不可用 (诊断主流程不受影响): "
            f"{type(exc).__name__}: {exc}"
        )

    # 3. 加载 MCP 工具 (可选依赖, 失败仅 warning)
    await mcp_client_manager.connect(fail_silently=True)

    # 4. 持久化 (可选依赖: init 失败自动降级为禁用, 诊断流程不受影响)
    db_ready = await init_db()
    if not db_ready:
        logger.warning("[startup] 持久化不可用, 告警/诊断记录将不落库 (仅 JSONL history)")

    try:
        # 退出上下文时先收回消费者，避免它们在数据库和 MCP 关闭后回写。
        async with workers(webhook._append_history) if db_ready else nullcontext() as wake:
            app.state.alert_wakeup = wake
            logger.info("应用就绪, 等待请求...")
            yield
    finally:
        await mcp_client_manager.close()
        milvus_manager.disconnect()
        await close_db()
        logger.info("应用已关闭")


# ============================================================
# 创建 FastAPI 实例
# ============================================================
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="企业级多智能体智能运维诊断平台 - 基于 LangGraph + RAG + MCP",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)


# ============================================================
# 中间件
# ============================================================
setup_middlewares(app)


# ============================================================
# 全局异常处理器
# ============================================================
@app.exception_handler(AppException)
async def handle_app_exception(request: Request, exc: AppException) -> JSONResponse:
    """处理业务异常."""
    logger.warning(f"业务异常: {exc.code} - {exc.message}")
    return JSONResponse(
        status_code=exc.status_code,
        content=ApiResponse.error(
            code=exc.code, message=exc.message, detail=exc.detail
        ).model_dump(),
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """处理 Pydantic 校验失败."""
    # Pydantic 的 input/ctx 可能包含整段告警或附件，错误响应和日志只保留定位信息。
    errors = [{key: item[key] for key in ("loc", "type", "msg")} for item in exc.errors()]
    logger.warning(f"参数校验失败，共 {len(errors)} 项")
    return JSONResponse(
        status_code=422,
        content=ApiResponse.error(
            code="VALIDATION_ERROR",
            message="请求参数校验失败",
            detail=errors,
        ).model_dump(),
    )


@app.exception_handler(Exception)
async def handle_unexpected_exception(
    request: Request, exc: Exception
) -> JSONResponse:
    """兜底: 处理所有未捕获异常."""
    logger.exception(f"未预期的异常: {exc}")
    return JSONResponse(
        status_code=500,
        content=ApiResponse.error(
            code="INTERNAL_ERROR",
            message="服务内部错误, 请稍后重试或联系管理员",
            detail=str(exc) if settings.debug else None,
        ).model_dump(),
    )


# ============================================================
# 路由注册
# ============================================================
API_PREFIX = "/api/v1"

app.include_router(health.router, prefix=API_PREFIX)
app.include_router(metrics.router)  # /metrics 挂全局, 不带 /api/v1 前缀 (Prometheus 抓取约定)
app.include_router(chat.router, prefix=API_PREFIX)
app.include_router(aiops.router, prefix=API_PREFIX)
app.include_router(documents.router, prefix=API_PREFIX)
app.include_router(skills.router, prefix=API_PREFIX)
app.include_router(webhook.router, prefix=API_PREFIX)
app.include_router(secops.router, prefix=API_PREFIX)
app.include_router(runs.router, prefix=API_PREFIX)
app.include_router(runs.alerts_router, prefix=API_PREFIX)


# ============================================================
# 静态文件 (前端)
# ============================================================
FRONTEND_DIR = Path(__file__).parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount(
        "/",
        StaticFiles(directory=str(FRONTEND_DIR), html=True),
        name="frontend",
    )
else:
    logger.warning(f"前端目录不存在: {FRONTEND_DIR} (将在阶段 5 创建)")

    @app.get("/", include_in_schema=False)
    async def root() -> ApiResponse[dict]:
        """临时根路由 (前端目录还没创建时使用)."""
        return ApiResponse.success(
            data={
                "name": settings.app_name,
                "version": settings.app_version,
                "docs": "/docs",
                "health": f"{API_PREFIX}/health",
            },
            message="服务运行中, 前端目录将在阶段 5 创建",
        )


# ============================================================
# 启动时初始化日志
# ============================================================
setup_logging()
