export function normalizeCloudflareQuotaPlanOverride(value = "") {
  const normalizedValue = String(value || "")
    .trim()
    .toLowerCase();
  if (normalizedValue === "paid") return "paid";
  if (normalizedValue === "free") return "free";
  return "";
}
