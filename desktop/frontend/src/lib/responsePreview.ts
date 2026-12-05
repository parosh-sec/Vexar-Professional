import { api, copyText } from "./api";
import { notify } from "./toast";
import { prettyJsonText } from "./comparisonJson";

const MAX_TEXT = 256 * 1024;
const raster = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/avif"]);
const elements = new Set("article aside header footer main nav section div span p br hr h1 h2 h3 h4 h5 h6 b i em strong small pre code ul ol li table thead tbody tfoot tr th td figure figcaption img blockquote dl dt dd a time sup sub details summary caption".split(" "));
const omit = new Set(["script","noscript","iframe","frame","object","embed","template","svg","math","meta","base","title"]);
const policy = "default-src 'none'; img-src data:; style-src 'unsafe-inline' data:; base-uri 'none'; form-action 'none'";

function escapeText(s: string) {
  return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

async function offlineHtml(input: string, base: string) {
  // Template contents are inert, including image and stylesheet loads.
  const template = document.createElement("template");
  template.innerHTML = input;
  const refs = [...new Set(Array.from(template.content.querySelectorAll("img[src],link[rel~=stylesheet][href]"),
    el => el.getAttribute(el.localName === "img" ? "src" : "href") || ""))];
  const assets = base && refs.length ? await api.capturedPreviewAssets(base, refs.slice(0, 32)) : {};
  const captured = new Map(Object.entries(assets));
  const owner = template.content.ownerDocument;
  const output = owner.createElement("div");
  let depthLimited = false;
  let missing = 0;
  let assetBudget = 5 * 1024 * 1024;
  function append(node: Node, parent: Node, depth: number) {
    if (depth > 100) { depthLimited = true; return; }
    if (node.nodeType === Node.TEXT_NODE) {
      parent.appendChild(owner.createTextNode(node.textContent || ""));
      return;
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    const source = node as Element;
    const tag = source.localName;
    if (source.namespaceURI !== "http://www.w3.org/1999/xhtml" || omit.has(tag)) return;
    if (tag === "link") {
      if (!source.getAttribute("rel")?.toLowerCase().split(/\s+/).includes("stylesheet")) return;
      const data = captured.get(source.getAttribute("href") || "");
      if (data?.startsWith("data:text/css;base64,") && data.length <= assetBudget) {
        assetBudget -= data.length;
        const link = owner.createElement("link");
        link.rel = "stylesheet";
        link.href = data;
        parent.appendChild(link);
      } else missing++;
      return;
    }
    if (tag === "style") {
      const style = owner.createElement("style");
      style.textContent = source.textContent;
      parent.appendChild(style);
      return;
    }
    let target = parent;
    if (elements.has(tag)) {
      const el = owner.createElement(tag);
      for (const attr of ["class","id","style","alt","title","width","height","colspan","rowspan","dir","lang"]) {
        if (source.hasAttribute(attr)) el.setAttribute(attr,source.getAttribute(attr)!);
      }
      if (tag === "img") {
        const src = source.getAttribute("src") || "";
        const data = captured.get(src) || src;
        if (data.length <= assetBudget && /^data:image\/(png|jpeg|gif|webp|avif);base64,[A-Za-z0-9+/=\s]+$/i.test(data)) {
          assetBudget -= data.length;
          el.setAttribute("src", data);
        }
        else missing++;
      }
      parent.appendChild(el);
      target=el;
    }
    for (const child of source.childNodes) append(child,target,depth+1);
  }
  for (const child of template.content.childNodes) append(child,output,0);
  const note = missing ? '<p role="status">'+missing+' image or stylesheet reference(s) unavailable in the capture.</p>' : '';
  return note + (depthLimited ? "<p>Partial preview: nested markup limit reached.</p>" : "") + output.innerHTML;
}

export async function responsePreview(body: string, mime: string, binary: boolean, rawBase64: string | undefined, base: string, note?: string) {
  const type = mime.split(";")[0].trim().toLowerCase();
  let content: string;
  if (raster.has(type) && rawBase64 && rawBase64.length <= 6*1024*1024) {
    const bytes = atob(rawBase64);
    const sep = /\r?\n\r?\n/.exec(bytes);
    content = sep ? '<img alt="Captured image" style="max-width:100%" src="data:'+type+';base64,'+btoa(bytes.slice(sep.index+sep[0].length))+'">' : "Image body is unavailable.";
  } else if (binary || raster.has(type)) {
    content = "No inline preview for this binary format or size. Inspect the Hex view.";
  } else if (!body) {
    content = "This response has no captured body.";
  } else if (type==="text/html" || type==="application/xhtml+xml" || (!type && /^\s*(?:<!doctype html|<html[\s>])/i.test(body))) {
    content = await offlineHtml(body.slice(0,MAX_TEXT),base);
  } else {
    let text = body.slice(0,MAX_TEXT);
    if (body.length<=MAX_TEXT && (type.includes("json") || /^[\s]*[\[{]/.test(body))) {
      try { const formatted = prettyJsonText(text);
        if (formatted.length <= 4 * MAX_TEXT) text = formatted; } catch { /* Show the captured text for malformed JSON. */ }
    }
    content = '<pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+escapeText(text)+'</pre>';
  }
  if (!binary && body.length>MAX_TEXT) content='<p>Partial preview (first 262,144 characters).</p>'+content;
  if (note) content = "<p>"+escapeText(note)+"</p>"+content;
  return '<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="'+policy+'"><meta name="referrer" content="no-referrer">'+content;
}

export async function shareResponseSnapshot(getDocument: () => Promise<string>, open: boolean) {
  try {
    const url = await api.responseSnapshot(await getDocument(), open);
    if (!open && !await copyText(url)) throw new Error("Clipboard unavailable");
    notify(open ? "Snapshot sent to the system browser." : "Local preview link copied (valid for up to 10 minutes).", "ok");
  } catch (error) {
    notify(`Response snapshot failed: ${error}`, "error");
  }
}
