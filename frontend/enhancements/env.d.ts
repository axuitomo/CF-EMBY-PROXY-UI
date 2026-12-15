interface AdminEnhancementError extends Error {
  code?: string | null;
  status?: number | null;
  details?: unknown;
}

interface Window {
  __ADMIN_RUNTIME_ENHANCEMENTS_READY__?: boolean;
  __ADMIN_BOOTSTRAP__?: Record<string, any>;
  App?: Record<string, any>;
  lucide?: {
    createIcons?: (options?: Record<string, any>) => void;
    icons?: Record<string, any>;
  };
  Chart?: any;
  Vue?: any;
}
