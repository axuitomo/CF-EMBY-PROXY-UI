import { jsonError, jsonResponse } from "../../core/http.js";
import {
  escapeSqlLike,
  getUtf8ByteLength,
  isLikelyColoCode,
  isLikelyIpAddress,
} from "../../core/primitives.js";
import { Config } from "../config/defaults.js";
import {
  buildOffsetDayWindow,
  normalizeScheduleUtcOffsetMinutes,
} from "../maintenance/time-model.js";
import { D1_LIKE_PATTERN_MAX_BYTES } from "../proxy/constants.js";
import {
  LOGS_FTS_TABLE,
  buildFtsMatchQuery,
  buildLogPageCursorFromRow,
  normalizeLogDeliveryModeFilter,
  normalizeLogPageCursor,
  normalizeLogRequestGroupFilter,
  normalizeLogSearchMode,
  normalizeLogStatusGroupFilter,
  normalizeProtocolFailureReason,
} from "./log-model.js";

export function buildLogQueryPlanner() {
  const planner = {
    buildResponse(payload = {}) {
      return jsonResponse(payload);
    },
    buildRange(startTs, endTs) {
      return {
        startDate: new Date(startTs).toISOString(),
        endDate: new Date(endTs).toISOString(),
      };
    },
    normalizeRequest(data = {}, options = {}) {
      const { page = 1, pageSize = 50, filters = {} } = data;
      const safePage = Math.max(1, parseInt(page, 10) || 1);
      const safePageSize = Math.min(200, Math.max(1, parseInt(pageSize, 10) || 50));
      const requestedPaginationMode = String(data?.paginationMode || "")
        .trim()
        .toLowerCase();
      const requestedPageCursor = normalizeLogPageCursor(data?.pageCursor);
      const useSeekPagination =
        requestedPaginationMode !== "offset" && (safePage === 1 || !!requestedPageCursor);
      const offset = (safePage - 1) * safePageSize;
      const now = Date.now();
      const defaultWindowMs = Config.Defaults.LogQueryDefaultDays * 24 * 60 * 60 * 1e3;
      const utcOffsetMinutes = normalizeScheduleUtcOffsetMinutes(
        options?.scheduleUtcOffsetMinutes ?? options?.utcOffsetMinutes,
      );
      const parseDateBoundary = (value, boundary = "start") => {
        if (value === void 0 || value === null || value === "") return null;
        if (typeof value === "number") return Number.isFinite(value) ? value : null;
        const text = String(value).trim();
        if (!text) return null;
        const dateOnlyMatch = text.match(/^(\d{4})-(\d{2})-(\d{2})$/);
        if (dateOnlyMatch) {
          const year = Number(dateOnlyMatch[1]);
          const month = Number(dateOnlyMatch[2]);
          const day = Number(dateOnlyMatch[3]);
          const probe = new Date(Date.UTC(year, month - 1, day));
          if (
            probe.getUTCFullYear() !== year ||
            probe.getUTCMonth() !== month - 1 ||
            probe.getUTCDate() !== day
          )
            return null;
          const anchorTs = Date.UTC(year, month - 1, day) - utcOffsetMinutes * 60 * 1e3;
          const dayWindow = buildOffsetDayWindow(anchorTs, utcOffsetMinutes);
          return boundary === "end" ? dayWindow.endTs : dayWindow.startTs;
        }
        const ts = new Date(text).getTime();
        return Number.isFinite(ts) ? ts : null;
      };
      let startTs = parseDateBoundary(filters.startDate, "start");
      let endTs = parseDateBoundary(filters.endDate, "end");
      if (!Number.isFinite(endTs)) endTs = now;
      if (!Number.isFinite(startTs)) startTs = Math.max(0, endTs - defaultWindowMs);
      // oxlint-disable-next-line no-self-assign -- array destructuring swap, not a self-assignment
      if (startTs > endTs) [startTs, endTs] = [Math.max(0, endTs - defaultWindowMs), endTs];
      return {
        filters,
        safePage,
        safePageSize,
        requestedPageCursor,
        useSeekPagination,
        offset,
        startTs,
        endTs,
      };
    },
    resolveSearch(filters = {}, runtimeConfig = {}, logReadiness = {}) {
      const requestedSearchMode = String(filters.searchMode || "")
        .trim()
        .toLowerCase();
      const searchModeExplicitlyRequested =
        requestedSearchMode === "fts" || requestedSearchMode === "like";
      let effectiveSearchMode = normalizeLogSearchMode(
        filters.searchMode || runtimeConfig.logSearchMode,
      );
      let searchFallbackReason = "";
      if (effectiveSearchMode === "fts" && logReadiness.ftsReady !== true) {
        if (searchModeExplicitlyRequested)
          return {
            errorResponse: jsonError(
              "LOG_FTS_NOT_READY",
              "FTS5 虚拟表尚未初始化，请先点击“初始化日志表”",
              400,
              {
                searchMode: "fts",
                effectiveSearchMode: "fts",
                searchFallbackReason: "",
              },
            ),
          };
        effectiveSearchMode = "like";
        searchFallbackReason = "fts_not_ready";
      }
      return {
        effectiveSearchMode,
        searchFallbackReason,
      };
    },
    buildBasePayload(requestState = {}, logReadiness = {}, payload = {}) {
      return {
        page: requestState.safePage,
        pageSize: requestState.safePageSize,
        paginationMode: requestState.useSeekPagination ? "seek" : "offset",
        pageCursor: requestState.requestedPageCursor,
        revisions: { logsRevision: logReadiness.revision },
        range: planner.buildRange(requestState.startTs, requestState.endTs),
        ...payload,
      };
    },
    buildDisabledResponse(
      requestState = {},
      logReadiness = {},
      effectiveSearchMode = "",
      searchFallbackReason = "",
    ) {
      return planner.buildResponse(
        planner.buildBasePayload(requestState, logReadiness, {
          logs: [],
          total: 0,
          totalPages: 1,
          searchMode: effectiveSearchMode,
          effectiveSearchMode,
          searchFallbackReason,
          totalExact: true,
          hasPrevPage: false,
          hasNextPage: false,
          nextCursor: null,
          disabled: true,
        }),
      );
    },
    buildSuccessResponse(requestState = {}, logReadiness = {}, payload = {}) {
      return planner.buildResponse(
        planner.buildBasePayload(requestState, logReadiness, {
          logs: payload.logs,
          total: payload.total,
          totalPages: payload.totalPages,
          searchMode: payload.searchMode,
          effectiveSearchMode: payload.effectiveSearchMode,
          searchFallbackReason: payload.searchFallbackReason,
          totalExact: requestState.useSeekPagination !== true,
          hasPrevPage: payload.hasPrevPage,
          hasNextPage: payload.hasNextPage,
          nextCursor: payload.nextCursor,
        }),
      );
    },
    buildDisplayState(runtimeConfig = {}) {
      return {
        displayClientIp: runtimeConfig.logDisplayClientIp !== false,
        displayColo: runtimeConfig.logDisplayColo !== false,
        displayUa: runtimeConfig.logDisplayUa !== false,
      };
    },
    buildSqlPlan(filters = {}, requestState = {}, runtimeConfig = {}, effectiveSearchMode = "") {
      const { startTs, endTs } = requestState;
      const displayState = planner.buildDisplayState(runtimeConfig);
      const requestGroup = normalizeLogRequestGroupFilter(filters.requestGroup);
      const statusGroup = normalizeLogStatusGroupFilter(filters.statusGroup);
      const whereClause = ["proxy_logs.timestamp >= ?", "proxy_logs.timestamp <= ?"];
      /** @type {(number | string)[]} */
      const params = [startTs, endTs];
      const append = (clause, ...nextParams) => {
        whereClause.push(clause);
        if (nextParams.length > 0) params.push(...nextParams);
      };
      const lowerRequestPath = "LOWER(proxy_logs.request_path)";
      const keyword = String(filters.keyword || "").trim();
      let useFtsKeyword = false;
      if (keyword) {
        const maxKeywordWindowMs = Config.Defaults.LogKeywordMaxWindowDays * 24 * 60 * 60 * 1e3;
        if (endTs - startTs > maxKeywordWindowMs)
          return {
            errorResponse: jsonError(
              "LOG_QUERY_RANGE_TOO_WIDE",
              `关键词搜索必须限制在 ${Config.Defaults.LogKeywordMaxWindowDays} 天内`,
              400,
              { maxWindowDays: Config.Defaults.LogKeywordMaxWindowDays },
            ),
          };
        if (/^\d{3}$/.test(keyword)) append("proxy_logs.status_code = ?", Number(keyword));
        else if (isLikelyIpAddress(keyword) || isLikelyColoCode(keyword)) {
          const exactClauses = [];
          const exactParams = [];
          if (displayState.displayClientIp) {
            exactClauses.push("proxy_logs.client_ip = ?");
            exactParams.push(keyword);
          }
          if (displayState.displayColo) {
            const coloKeyword = isLikelyColoCode(keyword) ? keyword.toUpperCase() : keyword;
            exactClauses.push("COALESCE(proxy_logs.inbound_colo, proxy_logs.inbound_ip, '') = ?");
            exactParams.push(coloKeyword);
            exactClauses.push("COALESCE(proxy_logs.outbound_colo, proxy_logs.outbound_ip, '') = ?");
            exactParams.push(coloKeyword);
          }
          append(exactClauses.length ? `(${exactClauses.join(" OR ")})` : "1 = 0", ...exactParams);
        } else if (effectiveSearchMode === "fts") {
          append(`${LOGS_FTS_TABLE} MATCH ?`, buildFtsMatchQuery(keyword));
          useFtsKeyword = true;
        } else {
          const likeKeyword = `%${escapeSqlLike(keyword)}%`;
          if (getUtf8ByteLength(likeKeyword) > D1_LIKE_PATTERN_MAX_BYTES)
            return {
              errorResponse: jsonError("LOG_QUERY_KEYWORD_TOO_LONG", "LIKE 搜索关键词过长", 400, {
                maxPatternBytes: D1_LIKE_PATTERN_MAX_BYTES,
              }),
            };
          const likeClauses = [
            "proxy_logs.node_name LIKE ? ESCAPE '\\'",
            "proxy_logs.request_path LIKE ? ESCAPE '\\'",
            "proxy_logs.detail_json LIKE ? ESCAPE '\\'",
          ];
          params.push(likeKeyword, likeKeyword, likeKeyword);
          if (displayState.displayClientIp) {
            likeClauses.push("proxy_logs.client_ip LIKE ? ESCAPE '\\'");
            params.push(likeKeyword);
          }
          if (displayState.displayUa) {
            likeClauses.push("proxy_logs.user_agent LIKE ? ESCAPE '\\'");
            params.push(likeKeyword);
          }
          likeClauses.push("proxy_logs.error_detail LIKE ? ESCAPE '\\'");
          params.push(likeKeyword);
          append(`(${likeClauses.join(" OR ")})`);
        }
      }
      if (filters.category) append("proxy_logs.category = ?", String(filters.category));
      if (requestGroup === "playback_info") {
        append("proxy_logs.category = ?", "api");
        append(
          `(${lowerRequestPath} LIKE ? ESCAPE '\\' OR ${lowerRequestPath} LIKE ? ESCAPE '\\')`,
          "%/playbackinfo%",
          "%/sessions/playing%",
        );
      } else if (requestGroup === "image") append("proxy_logs.category = ?", "image");
      else if (requestGroup === "api") {
        append("proxy_logs.category = ?", "api");
        append(`${lowerRequestPath} NOT LIKE ? ESCAPE '\\'`, "%/playbackinfo%");
        append(`${lowerRequestPath} NOT LIKE ? ESCAPE '\\'`, "%/sessions/playing%");
        append(`${lowerRequestPath} NOT LIKE ? ESCAPE '\\'`, "%/users/authenticate%");
      } else if (requestGroup === "auth") {
        append("proxy_logs.category = ?", "api");
        append(`${lowerRequestPath} LIKE ? ESCAPE '\\'`, "%/users/authenticate%");
      }
      if (statusGroup === "4xx")
        append("proxy_logs.status_code >= ? AND proxy_logs.status_code < ?", 400, 500);
      else if (statusGroup === "5xx")
        append("proxy_logs.status_code >= ? AND proxy_logs.status_code < ?", 500, 600);
      const deliveryModeFilter = normalizeLogDeliveryModeFilter(filters.deliveryMode || "");
      if (deliveryModeFilter) {
        const deliveryModeExpr =
          "LOWER(COALESCE(CAST(json_extract(proxy_logs.detail_json, '$.deliveryMode') AS TEXT), ''))";
        const legacyPatterns =
          deliveryModeFilter === "direct"
            ? ["Direct=entry_307", "Redirect=client_redirect"]
            : ["Redirect=proxied_follow", "Flow=managed", "Flow=passthrough"];
        append(
          `(
          ${deliveryModeExpr} = ?
          OR (
            COALESCE(proxy_logs.detail_json, '') = ''
            AND (${legacyPatterns.map(() => "proxy_logs.error_detail LIKE ? ESCAPE '\\'").join(" OR ")})
          )
        )`,
          deliveryModeFilter,
          ...legacyPatterns.map((pattern) => `%${escapeSqlLike(pattern)}%`),
        );
      }
      const protocolFailureReasonFilter = normalizeProtocolFailureReason(
        filters.protocolFailureReason || "",
      );
      if (protocolFailureReasonFilter)
        append(
          `(
          LOWER(COALESCE(CAST(json_extract(proxy_logs.detail_json, '$.protocolFailureReason') AS TEXT), '')) = ?
          OR (
            COALESCE(proxy_logs.detail_json, '') = ''
            AND proxy_logs.error_detail LIKE ? ESCAPE '\\'
          )
        )`,
          protocolFailureReasonFilter,
          `%${escapeSqlLike(protocolFailureReasonFilter)}%`,
        );
      if (filters.playbackMode) {
        const legacyPlaybackMode = String(filters.playbackMode || "").trim();
        if (!normalizeLogDeliveryModeFilter(legacyPlaybackMode))
          append(
            "proxy_logs.error_detail LIKE ? ESCAPE '\\'",
            `%${escapeSqlLike(`Playback=${legacyPlaybackMode}`)}%`,
          );
      }
      const fromClause = useFtsKeyword
        ? `FROM proxy_logs INNER JOIN ${LOGS_FTS_TABLE} ON ${LOGS_FTS_TABLE}.rowid = proxy_logs.id`
        : "FROM proxy_logs";
      const selectClause = `SELECT proxy_logs.*,
          ${displayState.displayClientIp ? "NULLIF(proxy_logs.client_ip, '') AS client_ip" : "NULL AS client_ip"},
          ${displayState.displayColo ? "COALESCE(proxy_logs.inbound_colo, proxy_logs.inbound_ip, proxy_logs.client_ip, '') AS inbound_colo,\n        COALESCE(proxy_logs.outbound_colo, proxy_logs.outbound_ip, '') AS outbound_colo" : "'' AS inbound_colo,\n        '' AS outbound_colo"},
          ${displayState.displayUa ? "proxy_logs.user_agent AS user_agent" : "NULL AS user_agent"},
          proxy_logs.detail_json AS detail_json`;
      return {
        searchMode: effectiveSearchMode,
        useFtsKeyword,
        whereClause,
        params,
        fromClause,
        selectClause,
        orderByClause: "ORDER BY proxy_logs.timestamp DESC, proxy_logs.id DESC",
      };
    },
    async executeSqlPlan(db, requestState = {}, sqlPlan = {}) {
      const { safePage, safePageSize, requestedPageCursor, useSeekPagination, offset } =
        requestState;
      const {
        whereClause = [],
        params = [],
        fromClause = "",
        selectClause = "",
        orderByClause = "",
        useFtsKeyword = false,
        searchMode = "",
      } = sqlPlan;
      const where = "WHERE " + whereClause.join(" AND ");
      let total = 0;
      let totalPages = 1;
      let hasPrevPage = safePage > 1;
      let hasNextPage = false;
      let nextCursor = null;
      let logs = [];
      try {
        if (useSeekPagination) {
          const pagedWhereClause = whereClause.slice();
          const pagedParams = params.slice();
          if (requestedPageCursor) {
            pagedWhereClause.push(
              "(proxy_logs.timestamp < ? OR (proxy_logs.timestamp = ? AND proxy_logs.id < ?))",
            );
            pagedParams.push(
              requestedPageCursor.timestamp,
              requestedPageCursor.timestamp,
              requestedPageCursor.id,
            );
          }
          const pagedWhere = "WHERE " + pagedWhereClause.join(" AND ");
          const logsResult = await db
            .prepare(`${selectClause} ${fromClause} ${pagedWhere} ${orderByClause} LIMIT ?`)
            .bind(...pagedParams, safePageSize + 1)
            .all();
          const rawRows = Array.isArray(logsResult?.results) ? logsResult.results : [];
          hasNextPage = rawRows.length > safePageSize;
          logs = hasNextPage ? rawRows.slice(0, safePageSize) : rawRows;
          nextCursor = hasNextPage ? buildLogPageCursorFromRow(logs[logs.length - 1]) : null;
          total = null;
          totalPages = hasNextPage ? safePage + 1 : safePage;
        } else {
          total =
            (
              await db
                .prepare(`SELECT COUNT(*) as total ${fromClause} ${where}`)
                .bind(...params)
                .first()
            )?.total || 0;
          const logsResult = await db
            .prepare(`${selectClause} ${fromClause} ${where} ${orderByClause} LIMIT ? OFFSET ?`)
            .bind(...params, safePageSize, offset)
            .all();
          logs = Array.isArray(logsResult?.results) ? logsResult.results : [];
          totalPages = Math.ceil(total / safePageSize) || 1;
          hasPrevPage = safePage > 1;
          hasNextPage = safePage < totalPages;
        }
      } catch (error) {
        const message = String(error?.message || error || "");
        if (useFtsKeyword && /no such table:\s*proxy_logs_fts/i.test(message))
          return {
            errorResponse: jsonError(
              "LOG_FTS_NOT_READY",
              "FTS5 虚拟表尚未初始化，请先点击“初始化日志表”",
              400,
              { searchMode },
            ),
          };
        if (useFtsKeyword && /fts5/i.test(message))
          return {
            errorResponse: jsonError(
              "LOG_FTS_QUERY_INVALID",
              "FTS 查询语法无效，请检查引号、布尔表达式或前缀写法",
              400,
              { detail: message },
            ),
          };
        throw error;
      }
      return {
        logs,
        total,
        totalPages,
        hasPrevPage,
        hasNextPage,
        nextCursor,
        searchMode,
      };
    },
  };
  return planner;
}
