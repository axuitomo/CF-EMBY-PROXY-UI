export interface WorkerEnv {
  ENI_KV?: KVNamespace;
  KV?: KVNamespace;
  EMBY_KV?: KVNamespace;
  EMBY_PROXY?: KVNamespace;
  DB?: D1Database;
  D1?: D1Database;
  PROXY_LOGS?: D1Database;
  ASSETS?: Fetcher;
  HOST?: string;
  LEGACY_HOST?: string;
  ADMIN_PATH?: string;
  ADMIN_PASS?: string;
  JWT_SECRET?: string;
  TMDB_API_READ_TOKEN?: string;
  TMDB_API_KEY?: string;
  TMDB_LANGUAGE?: string;
}
