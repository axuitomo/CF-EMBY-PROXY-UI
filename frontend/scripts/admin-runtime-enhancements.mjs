import { readFileSync } from "node:fs";

const styleBody = readFileSync(
  new URL("../enhancements/admin-enhancements.css", import.meta.url),
  "utf8",
);
const scriptBody = readFileSync(
  new URL("../enhancements/admin-enhancements.js", import.meta.url),
  "utf8",
);

const ADMIN_RUNTIME_ENHANCEMENT_STYLE = `<style data-admin-runtime-enhancements="1">\n${styleBody}</style>`;
// 这段脚本被注入到 </head> 前，早于 <body> 里定义 window.App 的编译 bundle。
// 因此补丁不能同步应用：入口只装事件与观察器，真正打补丁的是 scheduleShellRefresh() 排的那一帧。
const ADMIN_RUNTIME_ENHANCEMENT_SCRIPT = `<script data-admin-runtime-enhancements="1">\n${scriptBody}</script>`;

export { ADMIN_RUNTIME_ENHANCEMENT_STYLE, ADMIN_RUNTIME_ENHANCEMENT_SCRIPT };
