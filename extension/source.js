const reportId = new URLSearchParams(location.search).get("id");
const status = document.querySelector("#source-status");
const loadButton = document.querySelector("#load-source");
const search = document.querySelector("#file-search");
const extensionFilter = document.querySelector("#extension-filter");
const count = document.querySelector("#file-count");
const list = document.querySelector("#file-list");
const title = document.querySelector("#source-title");
const meta = document.querySelector("#source-meta");
const code = document.querySelector("#source-code");
const imagePanel = document.querySelector("#image-panel");
const imagePreview = document.querySelector("#image-preview");
const imageStatus = document.querySelector("#image-status");
const imageMetadata = document.querySelector("#image-metadata");
const more = document.querySelector("#load-more");
const viewControls = document.querySelector("#source-view-controls");
const prettyButton = document.querySelector("#view-pretty");
const rawButton = document.querySelector("#view-raw");
const back = document.querySelector("#back-report");
const archiveName = document.querySelector("#archive-name");
const archiveId = document.querySelector("#archive-id");
const archiveSha256 = document.querySelector("#archive-sha256");
const archiveFiles = document.querySelector("#archive-files");
const archiveCaptured = document.querySelector("#archive-captured");
const archiveVerify = document.querySelector("#archive-verify");
const fileHashStatus = document.querySelector("#file-hash-status");
const fileSha256 = document.querySelector("#file-sha256");
const fileSha512 = document.querySelector("#file-sha512");
const fileCrc32 = document.querySelector("#file-crc32");
const fileStorage = document.querySelector("#file-storage");
const validId = reportId && /^(?:[0-9a-f]{32}|[0-9a-f-]{36})$/.test(reportId);
if (!validId) { status.textContent = "Invalid report ID."; loadButton.disabled = true; }
else if (!document.body.dataset.sourceSnapshot) back.href = `report.html?id=${encodeURIComponent(reportId)}`;

let files = [];
let selected = null;
let nextOffset = null;
let lineNumber = 0;
let currentLine = null;
let blockComment = false;
let jsonState = { stack: [], inString: false, escape: false, stringType: "string" };
let loadingFile = false;
let binaryMode = false;
let imageUrl = null;
let selectionSerial = 0;
let sourceText = "";
let viewMode = "pretty";
let formatError = null;
const maxPrettyChars = 4 * 1024 * 1024;
const sourcePageLines = 1200;
let displayLines = [];
let renderedLineCount = 0;
const version = /Chrome\/(\d+)/.exec(navigator.userAgent)?.[1];
const browserVersion = version ? `${version}.0.0.0` : "120.0.0.0";
const snapshotPath = document.body.dataset.sourceSnapshot;
if (validId && snapshotPath && location.protocol === "file:") {
  setStatus("Serve this example over local HTTP to load its source snapshot (see the example README).");
  loadButton.disabled = true;
}
const session = !snapshotPath && typeof chrome !== "undefined" && chrome.runtime?.connectNative
  ? openHostSession() : null;
let snapshotPromise = null;
const snapshotBytes = new Map();
const noExtensionValue = "__NO_EXTENSION__";

async function sourceMessage(operation, fields) {
  if (snapshotPath) {
    snapshotPromise ||= fetch(snapshotPath).then(response => {
      if (!response.ok) throw new Error(`Source snapshot returned HTTP ${response.status}`);
      return response.json();
    });
    const snapshot = await snapshotPromise;
    if (snapshot.sha256 !== document.body.dataset.sourceSha256) {
      throw new Error("Source snapshot does not match this report.");
    }
    if (operation === "list_source") {
      const offset = fields.data.offset;
      const files = snapshot.files.slice(offset, offset + 1000);
      return { files, total: snapshot.files.length,
        next_offset: offset + files.length < snapshot.files.length ? offset + files.length : null };
    }
    const path = fields.data.path;
    const snapshotFile = snapshot.files.find(file => file.path === path);
    if (!snapshotFile) throw new Error("Source file not found.");
    if (operation === "get_source_file_hash") {
      if (!snapshotFile.sha256 || !snapshotFile.sha512) {
        throw new Error("File hashes were not captured in this saved snapshot.");
      }
      return snapshotFile;
    }
    if (operation === "get_source_image_metadata") {
      const metadata = snapshot.image_metadata?.[path];
      if (!metadata) throw new Error("ExifTool metadata is not available in this saved snapshot.");
      return metadata;
    }
    if (operation === "get_source_binary_chunk") {
      const hex = snapshot.binary_previews?.[path];
      if (typeof hex !== "string") throw new Error("Binary bytes are not in this saved snapshot.");
      const offset = fields.data.offset;
      const captured = hex.length / 2;
      if (!Number.isSafeInteger(offset) || offset < 0 || offset > captured) throw new Error("Invalid binary offset.");
      const length = fields.data.image ? 262144 : 4096;
      const end = Math.min(offset + length, captured);
      return { path, offset, hex: hex.slice(offset * 2, end * 2),
        bytes: snapshot.files.find(file => file.path === path).bytes,
        image_mime: snapshot.binary_mime?.[path] || null,
        next_offset: end < captured ? end : null,
        preview_truncated: captured < snapshot.files.find(file => file.path === path).bytes };
    }
    const text = snapshot.sources[path];
    if (typeof text !== "string") throw new Error("Source is not UTF-8 text; binary preview is disabled.");
    let bytes = snapshotBytes.get(path);
    if (!bytes) { bytes = new TextEncoder().encode(text); snapshotBytes.set(path, bytes); }
    const offset = fields.data.offset;
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > bytes.length) {
      throw new Error("Invalid source offset.");
    }
    const proposed = Math.min(offset + 65536, bytes.length);
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let end = proposed;
    let chunk;
    while (end <= Math.min(proposed + 4, bytes.length)) {
      try { chunk = decoder.decode(bytes.subarray(offset, end)); break; }
      catch { end += 1; }
    }
    if (chunk == null) throw new Error("Invalid UTF-8 source chunk.");
    return { path, offset, text: chunk, bytes: bytes.length,
      next_offset: end < bytes.length ? end : null };
  }
  if (!session) throw new Error("Open the installed extension to view source.");
  return session.message(operation, fields);
}

function setStatus(message) { status.textContent = message; }

function setHashDetails(file, message = "Hashing verified entry bytes…") {
  if (!fileHashStatus) return;
  fileHashStatus.textContent = message;
  fileSha256.textContent = file?.sha256 || "—";
  fileSha512.textContent = file?.sha512 || "—";
  fileCrc32.textContent = file?.crc32 || "—";
  fileStorage.textContent = file?.compression && Number.isSafeInteger(file.compressed_bytes)
    ? `${file.compression} · ${file.compressed_bytes.toLocaleString()} compressed bytes`
    : "—";
}

async function loadIdentity() {
  if (!archiveName) return false;
  archiveSha256.textContent = document.body.dataset.sourceSha256 || "—";
  try {
    const report = snapshotPath
      ? await fetch("report.json").then(response => {
          if (!response.ok) throw new Error("Report metadata unavailable");
          return response.json();
        })
      : await session.message("get_report", { data: { id: reportId } });
    const sha256 = report?.result?.acquisition?.sha256;
    if (snapshotPath && sha256 !== document.body.dataset.sourceSha256) {
      throw new Error("Saved report and source snapshot identify different archives");
    }
    archiveName.textContent = report.item?.name || report.result?.analysis?.name || "Saved analysis";
    archiveId.textContent = report.item?.id || report.result?.analysis?.extension_id || "—";
    archiveSha256.textContent = sha256 || "—";
    const captured = report.captured_at_ms || report.captured_at;
    archiveCaptured.textContent = captured ? new Date(captured).toLocaleString() : "—";
    return true;
  } catch (error) {
    archiveVerify.textContent = error.message;
    setStatus(error.message);
    loadButton.disabled = true;
    return false;
  }
}

async function loadFileHash(file, serial) {
  setHashDetails(null);
  try {
    const result = await sourceMessage("get_source_file_hash", {
      data: { id: reportId, path: file.path }, browser_version: browserVersion
    });
    if (serial !== selectionSerial) return;
    if (result.path !== file.path || result.bytes !== file.bytes ||
        !/^[0-9a-f]{64}$/.test(result.sha256) || !/^[0-9a-f]{128}$/.test(result.sha512) ||
        !/^[0-9a-f]{8}$/.test(result.crc32)) {
      throw new Error("File digest does not match the archive inventory.");
    }
    file.sha256 = result.sha256;
    setHashDetails(result, snapshotPath
      ? "Hashes from complete saved entry bytes" : "SHA-256 + SHA-512 calculated");
  } catch (error) {
    if (serial === selectionSerial) setHashDetails(null, error.message);
  }
}

function fileExtension(path) {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 && dot < name.length - 1 ? name.slice(dot + 1).toLowerCase() : null;
}

function populateExtensionFilter() {
  const counts = new Map();
  for (const file of files) {
    const extension = fileExtension(file.path) ?? noExtensionValue;
    counts.set(extension, (counts.get(extension) || 0) + 1);
  }
  const all = document.createElement("option");
  all.value = "";
  all.textContent = `All extensions (${files.length.toLocaleString()})`;
  const options = [all];
  const extensions = [...counts.keys()].sort((a, b) => {
    if (a === noExtensionValue) return 1;
    if (b === noExtensionValue) return -1;
    return a.localeCompare(b);
  });
  for (const extension of extensions) {
    const option = document.createElement("option");
    option.value = extension;
    option.textContent = `${extension === noExtensionValue ? "No extension" : `.${extension}`} (${counts.get(extension).toLocaleString()})`;
    options.push(option);
  }
  extensionFilter.replaceChildren(...options);
  extensionFilter.disabled = false;
}

function renderFiles() {
  const needle = search.value.trim().toLowerCase();
  const extension = extensionFilter.value;
  const matched = files.filter(file =>
    (!needle || file.path.toLowerCase().includes(needle)) &&
    (!extension || (fileExtension(file.path) ?? noExtensionValue) === extension));
  count.textContent = `${matched.length.toLocaleString()} of ${files.length.toLocaleString()} files`;
  const fragment = document.createDocumentFragment();
  if (!matched.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No files match these filters.";
    fragment.append(empty);
  }
  for (const file of matched) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "source-file";
    button.textContent = file.path;
    button.title = `${file.bytes.toLocaleString()} uncompressed bytes`;
    if (file.path === selected?.path) button.setAttribute("aria-current", "true");
    button.addEventListener("click", () => selectFile(file));
    fragment.append(button);
  }
  list.replaceChildren(fragment);
}

function language(path) {
  const suffix = path.split(".").pop()?.toLowerCase();
  if (["js", "mjs", "cjs", "jsx", "ts", "tsx"].includes(suffix)) return "js";
  if (["html", "htm", "xml", "svg"].includes(suffix)) return "html";
  if (["css", "scss"].includes(suffix)) return "css";
  if (["json", "jsonc", "map"].includes(suffix)) return "json";
  return "text";
}

const keywords = new Set(["async", "await", "break", "case", "catch", "class", "const", "continue",
  "debugger", "default", "delete", "do", "else", "export", "extends", "false", "finally", "for",
  "from", "function", "get", "if", "import", "in", "instanceof", "let", "new", "null", "of",
  "return", "set", "static", "super", "switch", "this", "throw", "true", "try", "typeof",
  "undefined", "var", "void", "while", "yield"]);

function token(parent, type, value) {
  if (!value) return;
  if (!type) { parent.append(document.createTextNode(value)); return; }
  const span = document.createElement("span");
  span.className = `tok-${type}`;
  span.textContent = value;
  parent.append(span);
}

const jsonNumber = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const jsonLiteral = /(?:true|false|null)(?![\w$])/y;

function scanJsonString(line, start, openingQuote) {
  let index = start + (openingQuote ? 1 : 0);
  while (index < line.length) {
    const char = line[index++];
    if (jsonState.escape) jsonState.escape = false;
    else if (char === "\\") jsonState.escape = true;
    else if (char === '"') { jsonState.inString = false; break; }
  }
  return index;
}

function highlightJson(parent, line) {
  let index = 0;
  let plainStart = 0;
  const plain = end => { if (end > plainStart) token(parent, null, line.slice(plainStart, end)); };
  while (index < line.length) {
    if (jsonState.inString) {
      const end = scanJsonString(line, index, false);
      token(parent, jsonState.stringType, line.slice(index, end));
      index = plainStart = end;
      continue;
    }
    const char = line[index];
    if (char === '"') {
      plain(index);
      const frame = jsonState.stack.at(-1);
      jsonState.stringType = frame?.kind === "object" && frame.expectKey ? "json-key" : "string";
      if (jsonState.stringType === "json-key") frame.expectKey = false;
      jsonState.inString = true;
      jsonState.escape = false;
      const end = scanJsonString(line, index, true);
      token(parent, jsonState.stringType, line.slice(index, end));
      index = plainStart = end;
      continue;
    }
    if ("{}[]:,".includes(char)) {
      plain(index);
      token(parent, "json-punctuation", char);
      if (char === "{") jsonState.stack.push({ kind: "object", expectKey: true });
      else if (char === "[") jsonState.stack.push({ kind: "array" });
      else if (char === "}" || char === "]") jsonState.stack.pop();
      else if (char === "," && jsonState.stack.at(-1)?.kind === "object") {
        jsonState.stack.at(-1).expectKey = true;
      } else if (char === ":" && jsonState.stack.at(-1)?.kind === "object") {
        jsonState.stack.at(-1).expectKey = false;
      }
      index += 1;
      plainStart = index;
      continue;
    }
    let match = null;
    if (char === "-" || /[0-9]/.test(char)) {
      jsonNumber.lastIndex = index;
      match = jsonNumber.exec(line);
      if (match) {
        plain(index);
        token(parent, "number", match[0]);
      }
    } else if (char === "t" || char === "f" || char === "n") {
      jsonLiteral.lastIndex = index;
      match = jsonLiteral.exec(line);
      if (match) {
        plain(index);
        token(parent, "keyword", match[0]);
      }
    }
    if (match) { index += match[0].length; plainStart = index; }
    else index += 1;
  }
  plain(line.length);
}

function highlight(parent, line, mode) {
  if (mode === "text") { token(parent, null, line); return; }
  if (mode === "json") { highlightJson(parent, line); return; }
  const pattern = mode === "html"
    ? /(<!--|-->|<\/?[A-Za-z][\w:-]*|\b[\w:-]+(?==)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b\d+(?:\.\d+)?\b)/g
    : mode === "css"
      ? /(\/\*|\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[0-9a-fA-F]{3,8}\b|@[\w-]+|--[\w-]+|[\w-]+(?=\s*:)|\b\d+(?:\.\d+)?\b)/g
    : /(\/\*|\*\/|\/\/.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b[A-Za-z_$][\w$]*\b|\b\d+(?:\.\d+)?\b)/g;
  let pos = 0;
  for (const match of line.matchAll(pattern)) {
    const index = match.index;
    if (index > pos) token(parent, blockComment ? "comment" : null, line.slice(pos, index));
    const word = match[0];
    if (blockComment) {
      token(parent, "comment", word);
      if (word === "*/" || word === "-->") blockComment = false;
    } else if (word === "/*" || word === "<!--") {
      token(parent, "comment", word); blockComment = true;
    } else if (word.startsWith("//") && mode !== "html") {
      token(parent, "comment", line.slice(index)); pos = line.length; break;
    } else if (/^["'`]/.test(word)) token(parent, "string", word);
    else if (mode === "css" && word.startsWith("#")) token(parent, "number", word);
    else if (mode === "css" && (word.startsWith("@") || word.startsWith("--") ||
      /^\s*:/.test(line.slice(index + word.length)))) token(parent, "attr", word);
    else if (/^\d/.test(word)) token(parent, "number", word);
    else if (mode === "html" && word.startsWith("<")) token(parent, "tag", word);
    else if (mode === "html" && line.slice(index + word.length).startsWith("=")) token(parent, "attr", word);
    else if (keywords.has(word)) token(parent, "keyword", word);
    else token(parent, null, word);
    pos = index + word.length;
  }
  if (pos < line.length) token(parent, blockComment ? "comment" : null, line.slice(pos));
}

function newLine() {
  lineNumber += 1;
  currentLine = document.createElement("div");
  currentLine.className = "source-line";
  const number = document.createElement("span");
  number.className = "source-line-number";
  number.textContent = String(lineNumber);
  const text = document.createElement("span");
  text.className = "source-line-text";
  currentLine.append(number, text);
  code.append(currentLine);
}

function appendSourcePage() {
  const end = Math.min(renderedLineCount + sourcePageLines, displayLines.length);
  const mode = language(selected.path);
  for (let index = renderedLineCount; index < end; index += 1) {
    newLine();
    const segment = displayLines[index].replace(/\r$/, "");
    highlight(currentLine.lastChild, segment, mode);
  }
  renderedLineCount = end;
  updateMoreButton();
}

function updateMoreButton() {
  if (binaryMode) {
    more.hidden = nextOffset == null;
    more.textContent = "Load next hex page";
    return;
  }
  const moreLines = renderedLineCount < displayLines.length;
  more.hidden = !moreLines && nextOffset == null;
  more.textContent = moreLines ? "Show next lines" : "Load next chunk";
}

function updateViewControls() {
  viewControls.hidden = !selected || binaryMode || !sourceText || language(selected.path) === "text";
  prettyButton.setAttribute("aria-pressed", String(viewMode === "pretty"));
  rawButton.setAttribute("aria-pressed", String(viewMode === "raw"));
}

function renderSourceText() {
  code.replaceChildren();
  lineNumber = 0;
  currentLine = null;
  blockComment = false;
  jsonState = { stack: [], inString: false, escape: false, stringType: "string" };
  displayLines = [];
  renderedLineCount = 0;
  formatError = null;
  let display = sourceText;
  if (viewMode === "pretty" && language(selected.path) !== "text") {
    try {
      if (sourceText.length > maxPrettyChars) throw new Error("File exceeds the 4 million character display-formatting limit.");
      display = window.SourceFormatter.format(sourceText, language(selected.path));
    } catch (error) {
      formatError = error.message;
    }
  }
  displayLines = display.split("\n");
  appendSourcePage();
  updateViewControls();
}

function updateTextMeta() {
  const mode = formatError ? "original text (format unavailable)" :
    viewMode === "pretty" && language(selected.path) !== "text" ? "formatted display" : "original text";
  meta.textContent = `${selected.bytes.toLocaleString()} bytes · ${language(selected.path).toUpperCase()} · ${mode} · ${nextOffset == null ? "complete" : `through byte ${nextOffset.toLocaleString()}`}`;
}

function setViewMode(mode) {
  if (mode === viewMode || !selected || binaryMode || !sourceText) return;
  viewMode = mode;
  renderSourceText();
  updateTextMeta();
  if (formatError) setStatus(`Formatting failed; showing original source: ${formatError}`);
}

function decodeHex(hex) {
  if (!/^(?:[0-9a-f]{2})*$/i.test(hex)) throw new Error("Invalid binary bytes from source worker.");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function appendHex(hex, offset) {
  const bytes = decodeHex(hex);
  for (let index = 0; index < bytes.length; index += 16) {
    const row = bytes.subarray(index, index + 16);
    const line = document.createElement("div");
    line.className = "source-line";
    const address = document.createElement("span");
    address.className = "source-line-number";
    address.textContent = (offset + index).toString(16).padStart(8, "0");
    const values = document.createElement("span");
    values.className = "source-line-text hex-bytes";
    values.textContent = Array.from(row, byte => byte.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = document.createElement("span");
    ascii.className = "hex-ascii";
    ascii.textContent = Array.from(row, byte => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".").join("");
    line.append(address, values, ascii);
    code.append(line);
  }
}

async function loadImage(file, mime, serial) {
  const rasterTypes = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/x-icon"]);
  if (!rasterTypes.has(mime) || file.bytes > 4 * 1024 * 1024) return;
  imagePanel.hidden = false;
  imageStatus.textContent = "Loading image preview…";
  try {
    const parts = [];
    let offset = 0;
    do {
      const result = await sourceMessage("get_source_binary_chunk", {
        data: { id: reportId, path: file.path, offset, image: true }, browser_version: browserVersion
      });
      if (serial !== selectionSerial) return;
      if (result.offset !== offset || result.image_mime !== mime || result.bytes !== file.bytes || result.preview_truncated) {
        throw new Error("Image preview bytes are incomplete or inconsistent.");
      }
      const part = decodeHex(result.hex);
      parts.push(part);
      offset += part.length;
      if (offset > file.bytes) throw new Error("Image exceeds declared size.");
      if (result.next_offset == null) break;
      if (result.next_offset !== offset) throw new Error("Image chunk offset mismatch.");
    } while (true);
    if (offset !== file.bytes) throw new Error("Image preview bytes are incomplete.");
    const blob = new Blob(parts, { type: mime });
    imageUrl = URL.createObjectURL(blob);
    imagePreview.src = imageUrl;
    imagePreview.alt = `Preview of ${file.path}`;
    imageMetadata.replaceChildren();
    const addMetadata = (name, value) => {
      const key = document.createElement("dt");
      key.textContent = name;
      const entry = document.createElement("dd");
      entry.textContent = String(value);
      imageMetadata.append(key, entry);
    };
    addMetadata("Format", mime);
    addMetadata("Size", `${file.bytes.toLocaleString()} bytes`);
    try {
      await imagePreview.decode();
      if (serial !== selectionSerial) return;
      addMetadata("Dimensions", `${imagePreview.naturalWidth} × ${imagePreview.naturalHeight} px`);
    } catch {
      if (serial === selectionSerial) imageStatus.textContent = "Image decoder could not display this file.";
      return;
    }
    imageStatus.textContent = "Raster preview loaded. Reading local ExifTool metadata…";
    try {
      const metadata = await sourceMessage("get_source_image_metadata", {
        data: { id: reportId, path: file.path }, browser_version: browserVersion
      });
      if (serial !== selectionSerial) return;
      for (const tag of metadata.tags || []) {
        addMetadata(tag.name, tag.value);
      }
      imageStatus.textContent = `${(metadata.tags || []).length} ExifTool metadata fields${metadata.truncated ? " (list truncated)" : ""}.`;
    } catch (error) {
      if (serial === selectionSerial) imageStatus.textContent = error.message;
    }
  } catch (error) {
    if (serial === selectionSerial) imageStatus.textContent = error.message;
  }
}

async function loadBinaryChunk() {
  if (!selected || nextOffset === null || loadingFile) return;
  loadingFile = true;
  more.disabled = true;
  const file = selected;
  const offset = nextOffset;
  const serial = selectionSerial;
  setStatus(`Loading binary bytes from ${file.path} at ${offset.toLocaleString()}…`);
  try {
    const result = await sourceMessage("get_source_binary_chunk", {
      data: { id: reportId, path: file.path, offset, image: false }, browser_version: browserVersion
    });
    if (serial !== selectionSerial || nextOffset !== offset) return;
    if (result.offset !== offset || result.bytes !== file.bytes) throw new Error("Binary chunk does not match inventory.");
    appendHex(result.hex, offset);
    binaryMode = true;
    sourceText = "";
    updateViewControls();
    nextOffset = result.next_offset;
    updateMoreButton();
    meta.textContent = `${file.bytes.toLocaleString()} bytes · HEX · ${nextOffset == null ? "preview complete" : `through byte ${nextOffset.toLocaleString()}`}`;
    setStatus(result.preview_truncated ? "Saved snapshot contains only the first binary page." :
      nextOffset == null ? "Binary file loaded as inert hex." : "Hex page loaded. Continue for more bytes.");
    if (offset === 0 && result.image_mime) loadImage(file, result.image_mime, serial);
  } catch (error) {
    if (serial === selectionSerial) {
      setStatus(error.message);
      more.hidden = true;
      if (!code.childElementCount) code.textContent = error.message;
    }
  } finally {
    loadingFile = false;
    more.disabled = false;
  }
}

async function loadChunk() {
  if (!selected || nextOffset === null || loadingFile) return;
  loadingFile = true;
  more.disabled = true;
  const file = selected;
  const serial = selectionSerial;
  const autoLoad = file.bytes <= maxPrettyChars;
  try {
    do {
      const offset = nextOffset;
      setStatus(`Loading ${file.path} at byte ${offset.toLocaleString()}…`);
      const result = await sourceMessage("get_source_chunk", {
        data: { id: reportId, path: file.path, offset }, browser_version: browserVersion
      });
      if (serial !== selectionSerial || nextOffset !== offset) return;
      if (result.path !== file.path || result.offset !== offset || result.bytes !== file.bytes ||
          typeof result.text !== "string" ||
          (result.next_offset != null && (result.next_offset <= offset || result.next_offset > file.bytes))) {
        throw new Error("Source chunk does not match archive inventory.");
      }
      sourceText += result.text;
      nextOffset = result.next_offset;
    } while (autoLoad && nextOffset != null);
    renderSourceText();
    updateMoreButton();
    updateTextMeta();
    setStatus(formatError ? `Formatting failed; showing original source: ${formatError}` : nextOffset == null
      ? (snapshotPath ? "Source loaded from local snapshot." : "Source loaded. Temporary archive closes with this tab.")
      : "Chunk loaded. Continue to view the rest of this file.");
  } catch (error) {
    if (serial !== selectionSerial) return;
    if (error.message.includes("binary preview is disabled")) {
      loadingFile = false;
      await loadBinaryChunk();
      return;
    }
    setStatus(error.message);
    more.hidden = true;
    if (sourceText) {
      renderSourceText();
      updateTextMeta();
    } else if (!code.childElementCount) code.textContent = error.message;
  } finally {
    loadingFile = false; more.disabled = false;
    if (serial !== selectionSerial && selected && nextOffset === 0) loadChunk();
  }
}

function selectFile(file) {
  selectionSerial += 1;
  selected = file;
  title.textContent = file.path;
  meta.textContent = `${file.bytes.toLocaleString()} uncompressed bytes`;
  code.replaceChildren();
  if (imageUrl) { URL.revokeObjectURL(imageUrl); imageUrl = null; }
  imagePreview.removeAttribute("src");
  imagePanel.hidden = true;
  imageMetadata.replaceChildren();
  imageStatus.textContent = "";
  currentLine = null; lineNumber = 0; blockComment = false;
  binaryMode = false;
  sourceText = "";
  displayLines = [];
  renderedLineCount = 0;
  viewMode = "pretty";
  formatError = null;
  jsonState = { stack: [], inString: false, escape: false, stringType: "string" };
  nextOffset = 0;
  more.hidden = true;
  updateViewControls();
  renderFiles();
  loadChunk();
  loadFileHash(file, selectionSerial);
}

async function loadInventory() {
  loadButton.disabled = true;
  loadButton.textContent = "Loading archive files…";
  selectionSerial += 1;
  files = [];
  selected = null;
  nextOffset = null;
  sourceText = "";
  binaryMode = false;
  displayLines = [];
  renderedLineCount = 0;
  code.replaceChildren();
  if (imageUrl) { URL.revokeObjectURL(imageUrl); imageUrl = null; }
  imagePreview.removeAttribute("src");
  imagePanel.hidden = true;
  imageMetadata.replaceChildren();
  imageStatus.textContent = "";
  more.hidden = true;
  updateViewControls();
  title.textContent = "Select a file";
  meta.textContent = "";
  setHashDetails(null, "Select an archive file");
  if (archiveVerify) archiveVerify.textContent = "Verifying archive…";
  search.value = "";
  search.disabled = true;
  extensionFilter.disabled = true;
  extensionFilter.value = "";
  let offset = 0;
  try {
    do {
      setStatus(`Verifying archive and loading file list (${files.length.toLocaleString()} files)…`);
      const result = await sourceMessage("list_source", {
        data: { id: reportId, offset }, browser_version: browserVersion
      });
      files.push(...result.files);
      offset = result.next_offset;
      renderFiles();
    } while (offset != null);
    search.disabled = false;
    populateExtensionFilter();
    if (archiveFiles) archiveFiles.textContent = files.length.toLocaleString();
    if (archiveVerify) archiveVerify.textContent = snapshotPath
      ? "Saved snapshot matches report identity" : "Signed CRX and report hash verified";
    setStatus(`${files.length.toLocaleString()} archive files available. Select a file to view text, hex, or a raster preview.`);
    loadButton.textContent = "Refresh archive files";
  } catch (error) {
    setStatus(error.message);
    if (archiveVerify) archiveVerify.textContent = "Archive unavailable or verification failed";
    loadButton.textContent = "Retry archive files";
  }
  finally { loadButton.disabled = false; }
}

loadButton.addEventListener("click", loadInventory);
more.addEventListener("click", () => {
  if (binaryMode) loadBinaryChunk();
  else if (renderedLineCount < displayLines.length) appendSourcePage();
  else loadChunk();
});
search.addEventListener("input", renderFiles);
extensionFilter.addEventListener("change", renderFiles);
prettyButton.addEventListener("click", () => setViewMode("pretty"));
rawButton.addEventListener("click", () => setViewMode("raw"));
if (validId && !(snapshotPath && location.protocol === "file:")) {
  loadIdentity().then(ready => { if (ready) loadInventory(); });
}
