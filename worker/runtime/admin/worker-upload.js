import { createStructuredConfigError } from "../../core/errors.js";
import { getUtf8ByteLength } from "../../core/primitives.js";
import { formatCloudflareWorkerPlacementPermissionHintEntries } from "./worker-placement-model.js";

const ADMIN_WORKER_UPLOAD_MAX_BYTES = 3 * 1024 * 1024;

export function normalizeCloudflareWorkerScriptUploadFileName(fileName = "worker.js") {
  const basename =
    String(fileName || "")
      .trim()
      .split(/[\\/]+/)
      .pop() || "";
  return basename && /\.js$/i.test(basename) ? basename : "";
}

export function detectCloudflareWorkerScriptUploadSyntax(scriptContent = "") {
  const text = String(scriptContent || "");
  if (!text) return "service-worker";
  if (
    /(?:^|[;\n}]|\*\/)\s*export(?:\s*[{*]|\s+(?:default|const|let|var|class|function|async)\b)/m.test(
      text,
    )
  )
    return "module";
  if (/(?:^|[;\n}]|\*\/)\s*import\s*(?:[{*]|["']|[\w$]+\s*(?:,|\s+from\b))/m.test(text))
    return "module";
  return "service-worker";
}

export function validateUploadedWorkerScriptSource(scriptContent = "", fileName = "worker.js") {
  // 上传文件名只用于展示：任意 .js 名字都收，缺省落成 worker.js，不再要求必须叫 worker.js。
  const normalizedFileName = normalizeCloudflareWorkerScriptUploadFileName(fileName) || "worker.js";
  const normalizedScriptContent = String(scriptContent || "");
  const contentLength = getUtf8ByteLength(normalizedScriptContent);
  if (!normalizedScriptContent.trim())
    throw createStructuredConfigError("WORKER_UPLOAD_EMPTY", "Worker 脚本不能为空", 400);
  if (contentLength > ADMIN_WORKER_UPLOAD_MAX_BYTES)
    throw createStructuredConfigError(
      "WORKER_UPLOAD_TOO_LARGE",
      `Worker 脚本体积超过限制（${contentLength} bytes）`,
      400,
      {
        contentLength,
        maxBytes: ADMIN_WORKER_UPLOAD_MAX_BYTES,
      },
    );
  return {
    fileName: normalizedFileName,
    scriptContent: normalizedScriptContent,
    contentLength,
    syntax: detectCloudflareWorkerScriptUploadSyntax(normalizedScriptContent),
  };
}

export function buildCloudflareWorkerScriptUploadMetadata(fileName = "", syntax = "module") {
  const normalizedFileName = normalizeCloudflareWorkerScriptUploadFileName(fileName) || "worker.js";
  return syntax === "module"
    ? { main_module: normalizedFileName }
    : { body_part: normalizedFileName };
}

export function buildCloudflareWorkerScriptUploadContentType(syntax = "module") {
  return syntax === "module" ? "application/javascript+module" : "application/javascript";
}

function getCloudflareWorkerScriptUpdatePermissionEntries() {
  return [
    {
      scope: "账号",
      permission: "Workers Scripts Write",
      alternative: "",
      note: "这是账号级 Worker 脚本编辑权限，用于上传 .js 文件并仅更新脚本代码，不修改 bindings 或 settings",
    },
  ];
}

function buildCloudflareWorkerScriptUpdatePermissionMessage(operation = "更新") {
  const entries = formatCloudflareWorkerPlacementPermissionHintEntries(
    getCloudflareWorkerScriptUpdatePermissionEntries(),
  );
  return entries.length > 0
    ? `Cloudflare Worker 脚本${operation}失败：API Token 权限不足。至少需要：${entries.join("；")}`
    : `Cloudflare Worker 脚本${operation}失败：API Token 权限不足`;
}

export function createCloudflareWorkerScriptUpdatePermissionError(
  code = "WORKER_SCRIPT_UPDATE_FORBIDDEN",
  operation = "更新",
) {
  return createStructuredConfigError(
    code,
    buildCloudflareWorkerScriptUpdatePermissionMessage(operation),
    403,
    { requiredPermissions: getCloudflareWorkerScriptUpdatePermissionEntries() },
  );
}

export function normalizeCloudflareWorkerScriptUpdateErrorMessage(error) {
  const message = String(error?.message || error || "").trim() || "Worker 脚本更新失败";
  const status = Number(error?.status) || Number(/cf_api_http_(\d+)/i.exec(message)?.[1] || 0);
  const errorCode = String(error?.code || "")
    .trim()
    .toUpperCase();
  if (errorCode === "WORKER_SCRIPT_UPDATE_FORBIDDEN" && String(error?.message || "").trim())
    return error.message;
  if (errorCode === "WORKER_PLACEMENT_SCRIPT_DISCOVERY_FORBIDDEN")
    return String(error?.message || "")
      .replace("Cloudflare Worker 放置读取失败", "Cloudflare Worker 脚本定位失败")
      .trim();
  if (
    errorCode === "WORKER_PLACEMENT_SCRIPT_UNRESOLVED" ||
    errorCode === "WORKER_PLACEMENT_HOST_INVALID" ||
    errorCode === "WORKER_PLACEMENT_CONFIG_REQUIRED"
  )
    return message;
  if (status === 401) return "Cloudflare Worker 和 HTML 更新失败：API Token 无效";
  if (status === 403) return buildCloudflareWorkerScriptUpdatePermissionMessage("更新");
  if (status === 404) return "Cloudflare Worker 和 HTML 更新失败：未找到目标 Worker 脚本";
  return message;
}
