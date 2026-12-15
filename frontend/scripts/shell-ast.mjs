import { parse as parseJs } from "acorn";
import { parse as parseHtml } from "parse5";

/**
 * @param {any} node
 * @returns {Map<string, string>}
 */
export function getElementAttributesMap(node) {
  const attributes = new Map();
  if (!("attrs" in node)) return attributes;
  for (const attr of node.attrs || []) {
    const name = String(attr?.name || "").toLowerCase();
    if (name && !attributes.has(name)) {
      attributes.set(name, String(attr?.value ?? ""));
    }
  }
  return attributes;
}

/**
 * @param {any} node
 * @returns {string}
 */
export function getElementTextContent(node) {
  if (!("childNodes" in node)) return "";
  let content = "";
  for (const child of node.childNodes || []) {
    if (child.nodeName === "#text" && "value" in child) content += child.value || "";
  }
  return content;
}

/**
 * Iterate HTML elements from a parsed document or fragment tree.
 *
 * @param {any} root
 * @yields {{ tagName: string, attributes: Map<string, string>, content: string }}
 * @returns {Generator<{ tagName: string, attributes: Map<string, string>, content: string }>}
 */
export function* iterateHtmlNodes(root) {
  const stack = [...(root?.childNodes || [])].reverse();
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node || !("tagName" in node) || !node.tagName) continue;
    const tagName = String(node.tagName).toLowerCase();
    yield {
      tagName,
      attributes: getElementAttributesMap(node),
      content: getElementTextContent(node),
    };
    const children = "childNodes" in node ? node.childNodes || [] : [];
    for (let index = children.length - 1; index >= 0; index -= 1) {
      stack.push(children[index]);
    }
  }
}

/**
 * @param {string} [html]
 * @yields {{ tagName: string, attributes: Map<string, string>, content: string }}
 * @returns {Generator<{ tagName: string, attributes: Map<string, string>, content: string }>}
 */
export function* iterateHtmlElements(html = "") {
  yield* iterateHtmlNodes(parseHtml(String(html || "")));
}

/**
 * Collect exact character ranges for matching HTML elements using parse5 source locations.
 *
 * @param {string} [html]
 * @param {string[]} [tagNames]
 * @returns {Array<{ tagName: string, attributes: Map<string, string>, startOffset: number, endOffset: number, contentStart: number, contentEnd: number }>}
 */
export function findHtmlElementBlocks(html = "", tagNames = ["style", "script"]) {
  const wanted = new Set(tagNames.map((name) => String(name || "").toLowerCase()));
  const root = parseHtml(String(html || ""), { sourceCodeLocationInfo: true });
  /** @type {Array<{ tagName: string, attributes: Map<string, string>, startOffset: number, endOffset: number, contentStart: number, contentEnd: number }>} */
  const blocks = [];
  const stack = [...(root.childNodes || [])].reverse();
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node || !("tagName" in node) || !node.tagName) continue;
    const tagName = String(node.tagName).toLowerCase();
    const loc = node.sourceCodeLocation;
    if (wanted.has(tagName) && loc?.startTag && loc?.endTag) {
      blocks.push({
        tagName,
        attributes: getElementAttributesMap(node),
        startOffset: loc.startOffset,
        endOffset: loc.endOffset,
        contentStart: loc.startTag.endOffset,
        contentEnd: loc.endTag.startOffset,
      });
    }
    const children = "childNodes" in node ? node.childNodes || [] : [];
    for (let index = children.length - 1; index >= 0; index -= 1) {
      stack.push(children[index]);
    }
  }
  return blocks.sort((left, right) => left.contentStart - right.contentStart);
}

/**
 * @param {string} [scriptBody]
 */
export function parseScriptAst(scriptBody = "") {
  const source = String(scriptBody || "");
  try {
    return parseJs(source, { ecmaVersion: "latest", sourceType: "script" });
  } catch {
    return parseJs(source, { ecmaVersion: "latest", sourceType: "module" });
  }
}

/**
 * @param {string} [rawType]
 * @returns {boolean}
 */
export function isExecutableInlineScriptType(rawType = "") {
  const type = String(rawType || "")
    .trim()
    .toLowerCase()
    .split(";")[0];
  return (
    !type ||
    type === "module" ||
    type === "text/javascript" ||
    type === "application/javascript" ||
    type === "text/ecmascript" ||
    type === "application/ecmascript"
  );
}
