const $ = (id) => document.getElementById(id);
const controls = $("controls");
const target = $("target");
const token = document.querySelector('meta[name="edgeprobe-token"]').content;
const choices = [...document.querySelectorAll(".protocol input")];
const cloudflareSpeedOrigin = "https://h3.speed.cloudflare.com";
const live = new Set(["fetching", "planning", "screening", "running", "downloading", "stopping"]);
const protocolName = {
  tcp: "TCP", h1: "HTTP/1.1", h2: "HTTP/2", h3: "HTTP/3", wss: "WSS",
};

let state = {id: 0, phase: "idle"};
let starting = false;
let exiting = false;
let closed = false;
let pollTimer;
let shownResults = "";
let shownPrefixRun = 0;
let visibleScheme;
const presets = {
  standard: {limit: 44, rounds: 1, parallel: 8, protocols: ["tcp", "h1", "h2", "h3"], download: false, filter: false},
  quick: {limit: 22, rounds: 1, parallel: 12, protocols: ["h2", "h3"], download: false, filter: true},
  stability: {limit: 24, rounds: 5, parallel: 4, protocols: ["tcp", "h2", "h3"], download: false, filter: false},
  download: {limit: 12, rounds: 2, parallel: 2, protocols: ["h2", "h3"], download: true, filter: true},
};

function scope() {
  return document.querySelector('input[name="mode"]:checked').value;
}

function edgeDownloadEnabled() {
  return scope() === "edge" && $("download-enabled").checked;
}

function targetValue() {
  const value = target.value.trim();
  if (scope() === "edge" && (!value || edgeDownloadEnabled())) return cloudflareSpeedOrigin;
  return !value || value.includes("://") ? value : "https://" + value;
}

function targetURL() {
  const value = targetValue();
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.hostname && !url.username && !url.password && !url.hash) return url;
  } catch {
    // The field can remain incomplete while it is being edited.
  }
  return null;
}

function updateControls() {
  const edge = scope() === "edge";
  const scheme = targetURL()?.protocol;
  const echo = !edge && scheme === "wss:";
  for (const choice of choices) {
    const p = choice.value;
    const show = echo ? p === "wss" : p !== "wss" && (edge || p !== "tcp");
    const eligible = show && (scheme !== "http:" || p === "tcp" || p === "h1");
    choice.disabled = !eligible;
    choice.closest(".protocol").hidden = !show;
    if (!eligible) choice.checked = false;
  }
  const download = edgeDownloadEnabled();
  $("target-field").hidden = download;
  $("download-toggle").hidden = !edge;
  $("download-field").hidden = !download;
  $("bytes-field").hidden = edge ? !download : echo;
  $("file-bytes-label").textContent = edge ? "每次下载字节数" : "HTTPS 响应字节数";
  $("region-codes").hidden = $("region-choice").value !== "custom";
  target.placeholder = edge ? cloudflareSpeedOrigin : "https://probe.example.com/benchmark.bin";
  $("target-hint").textContent = edge
    ? "留空使用 Cloudflare 官方测速域名。"
    : "使用自有 HTTPS 文件地址，或输入 wss:// 回显地址。";
}

function selectPresetProtocols(preset) {
  const available = choices.filter((choice) => !choice.disabled);
  const selected = available.filter((choice) => preset.protocols.includes(choice.value));
  const defaults = selected.length ? selected : available.slice(0, 1);
  for (const choice of choices) choice.checked = defaults.includes(choice);
}

function applyPreset() {
  const preset = presets[$("preset").value];
  if (preset) {
    $("ip-limit").value = preset.limit;
    $("rounds").value = preset.rounds;
    $("parallel").value = scope() === "app" && preset === presets.standard ? 1 : preset.parallel;
    $("download-enabled").checked = preset.download;
    $("hide-failed").checked = preset.filter;
  }
  updateControls();
  if (preset) selectPresetProtocols(preset);
  visibleScheme = targetURL()?.protocol;
}

function plan() {
  const mode = scope();
  const url = targetURL();
  if (!url) return {message: "请输入有效的目标域名或 URL。", field: target};
  const allowed = mode === "edge" ? ["http:", "https:"] : ["https:", "wss:"];
  if (!allowed.includes(url.protocol)) {
    return {message: mode === "edge" ? "入口测速支持 HTTP 或 HTTPS URL。" : "应用复测需要 HTTPS 下载或 WSS 回显 URL。", field: target};
  }
  const selected = choices.filter((p) => p.checked && !p.disabled);
  if (!selected.length) return {message: "请至少选择一种适用的测试协议。", field: choices.find((p) => !p.disabled)};
  for (const [id, message] of [
    ["ip-limit", "候选 IP 数量应为 1–256 的整数。"],
    ["rounds", "每 IP 次数应为 1–100 的整数。"],
    ["parallel", "并发数应为 1–32 的整数。"],
  ]) {
    const field = $(id);
    if (!field.validity.valid || !Number.isInteger(field.valueAsNumber)) return {message, field};
  }
  const region = $("region-choice").value;
  const regions = region === "custom" ? $("region-codes").value.trim() : region;
  if (region === "custom" && !regions) {
    return {message: "请输入自定义机房代码，例如 HKG,NRT。", field: $("region-codes")};
  }

  const download = edgeDownloadEnabled();
  if (download && !selected.some((choice) => choice.value !== "tcp")) {
    return {message: "下载测试需要至少一种 HTTP 协议。", field: choices.find((p) => p.value === "h2")};
  }
  const bytes = $("file-bytes");
  if ((download || (mode === "app" && url.protocol === "https:")) &&
      (!bytes.validity.valid || !Number.isInteger(bytes.valueAsNumber))) {
    return {message: $("file-bytes-label").textContent + "应为 1–67108864 的整数。", field: bytes};
  }
  return {data: {
    mode, target: targetValue(), protocols: selected.map((p) => p.value), family: $("family").value,
    ip_limit: $("ip-limit").valueAsNumber, rounds: $("rounds").valueAsNumber, parallel: $("parallel").valueAsNumber,
    regions, download, bytes: bytes.valueAsNumber || 0,
  }};
}

async function api(path, method = "GET", data) {
  const headers = {"X-EdgeProbe-Token": token};
  if (data !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method, headers, body: data === undefined ? undefined : JSON.stringify(data),
    signal: AbortSignal.timeout(6500),
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new Error(payload?.error || "无法连接到本地 EdgeProbe。");
  }
  return response;
}

function showError(message) {
  $("configuration-error").textContent = message;
  $("configuration-error").hidden = !message;
}

async function start() {
  if (starting || closed || exiting || live.has(state.phase)) return;
  updateControls();
  const {data, message, field} = plan();
  if (!data) {
    showError(message);
    field?.focus({preventScroll: true});
    return;
  }

  starting = true;
  showError("");
  $("download-message").hidden = true;
  render();
  try {
    const response = await api("/api/test", "POST", data);
    state = await response.json();
  } catch (error) {
    showError(error.message === "Failed to fetch" ? "本地 EdgeProbe 无法连接。" : error.message);
  } finally {
    starting = false;
    render();
    schedulePoll();
  }
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (live.has(state.phase) && !closed && !exiting) pollTimer = setTimeout(refresh, 420);
}

function isStale(next) {
  if (state.finished > next.finished) return true;
  if (state.phase === "stopping" && live.has(next.phase) && next.phase !== "stopping") return true;
  return !live.has(state.phase) && live.has(next.phase);
}

async function refresh() {
  try {
    const next = await (await api("/api/state")).json();
    if (next.id > state.id || (next.id === state.id && !isStale(next))) state = next;
  } catch {
    if (!closed && !exiting) showError("本地 EdgeProbe 暂时无法连接。");
  } finally {
    render();
    schedulePoll();
  }
}

const phaseNames = {
  idle: "等待配置", fetching: "获取网段", planning: "生成候选", screening: "筛选机房",
  running: "测试中", downloading: "下载测速", stopping: "正在停止",
  done: "测试完成", stopped: "已停止", error: "测试失败", closed: "程序已退出",
};

function progressMessage(phase) {
  if (closed) return "可以关闭此页面。";
  switch (phase) {
    case "fetching":
      return "正在获取 Cloudflare 官方 IPv4 和 IPv6 网段。";
    case "planning":
      return "官方网段已下载，正在生成候选 IP。";
    case "screening":
      return "正在按已选协议识别候选地址的入口机房。";
    case "downloading":
      return "正在对通过入口测试的 HTTP 候选进行下载测速。";
    case "running":
      return "正在独立探测各协议，并记录系统 DNS 对照。";
    case "stopping":
      return "正在取消未完成的探测并保存已取得的样本。";
    case "done":
      return state.ok
        ? "成功 " + state.ok + " 次，失败 " + state.failed + " 次。"
        : "测试完成，本轮没有成功样本。";
    case "stopped":
      return "测试已停止。已完成的样本可以继续查看。";
    case "error":
      return state.message || "本轮测试失败。";
    default:
      return "选择协议或预设后，点击「开始测试」。";
  }
}

function render() {
  const phase = closed ? "closed" : starting ? "fetching" : state.phase;
  const busy = starting || live.has(phase);
  controls.disabled = busy || exiting || closed;
  $("phase").dataset.phase = phase;
  $("phase").textContent = phaseNames[phase];
  $("run-message").textContent = progressMessage(phase);
  $("stop").disabled = !live.has(state.phase) || phase === "stopping" || exiting || closed;
  $("start-run").disabled = busy || exiting || closed;
  $("quit").disabled = exiting || closed;
  const reset = starting ? {} : state;
  $("progress").max = reset.total || 1;
  $("progress").value = reset.finished || 0;
  $("progress-count").textContent = (reset.finished || 0) + " / " + (reset.total || 0);
  showPrefixes(reset);
  $("total-candidates").textContent = reset.addresses ? reset.candidates : "—";
  $("total-testing").textContent = reset.addresses ? reset.testing_ips : "—";
  $("total-ok").textContent = reset.total ? reset.ok : "—";
  $("total-failed").textContent = reset.total ? reset.failed : "—";

  $("output-directory").hidden = !reset.output_dir;
  $("result-path").textContent = reset.output_dir || "";
  for (const id of ["save-summary", "save-share", "result-protocol"]) {
    $(id).disabled = !reset.download || closed;
  }
  const key = reset.rows?.length > 1 ? String(reset.id) : "";
  if (key !== shownResults) {
    shownResults = key;
    replaceFilter(key ? reset.rows : []);
    renderRows();
  }
  if (!key) {
    $("table-area").hidden = true;
    $("empty").hidden = false;
    $("empty").textContent = phase === "stopped" || phase === "done"
      ? "本轮没有可汇总的样本。"
      : "测试完成后显示候选地址和统计结果。";
  }
}

function showPrefixes(status) {
  const visible = !!status.addresses;
  $("prefix-ready").hidden = !visible;
  if (!visible) {
    shownPrefixRun = 0;
    return;
  }
  if (shownPrefixRun === status.id) return;
  shownPrefixRun = status.id;
  $("total-addresses").textContent = BigInt(status.addresses).toLocaleString("zh-CN");
  $("addresses-v4").textContent = BigInt(status.ipv4_addresses).toLocaleString("zh-CN");
  $("addresses-v6").textContent = BigInt(status.ipv6_addresses).toLocaleString("zh-CN");
  $("prefix-v4").textContent = "IPv4 · " + status.ipv4 + " 个网段";
  $("prefix-v6").textContent = "IPv6 · " + status.ipv6 + " 个网段";
}

function rowsWithKeys(rows) {
  if (!rows?.length) return [];
  const [keys, ...values] = rows;
  return values.map((row) => Object.fromEntries(keys.map((key, i) => [key, row[i] || ""])));
}

function replaceFilter(rows) {
  const select = $("result-protocol");
  const selected = select.value;
  const protocols = [...new Set(rowsWithKeys(rows).map((row) => row.protocol))];
  select.replaceChildren(new Option("全部协议", ""));
  for (const name of protocols) select.add(new Option(protocolName[name] || name, name));
  select.value = protocols.includes(selected) ? selected : "";
}

function renderRows() {
  const filter = $("result-protocol").value;
  const hideFailed = $("hide-failed").checked;
  const rows = rowsWithKeys(state.rows).filter((row) =>
    (!filter || row.protocol === filter) && (!hideFailed || row.candidate === "dns" || Number(row.ok) > 0));
  if (!rows.length) $("empty").textContent = "没有符合筛选条件的结果。";
  const fragment = document.createDocumentFragment();
  for (const row of rows) {
    const tr = document.createElement("tr");
    addCell(tr, row.rank);
    const badge = document.createElement("span");
    badge.className = "tag";
    badge.textContent = protocolName[row.protocol] || row.protocol;
    addCell(tr, badge);
    if (row.address) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "address";
      button.textContent = row.address;
      button.title = "复制候选地址";
      button.addEventListener("click", () => copyAddress(row.address));
      addCell(tr, button);
    } else {
      addCell(tr, row.candidate === "dns" ? "系统 DNS" : "");
    }
    addCell(tr, row.colo);
    addCell(tr, row.availability === "" ? "" : Math.round(Number(row.availability) * 100) + "%");
    addCell(tr, row.latency_p50_ms);
    addCell(tr, row.mbps_p50);
    fragment.append(tr);
  }
  $("scores").replaceChildren(fragment);
  $("table-area").hidden = !rows.length;
  $("empty").hidden = !!rows.length;
}

function addCell(row, contents) {
  const cell = row.insertCell();
  if (contents instanceof Node) cell.append(contents);
  else cell.textContent = contents || "—";
}

async function copyAddress(address) {
  try {
    await navigator.clipboard.writeText(address);
    resultNotice("已复制 " + address);
  } catch {
    resultNotice("无法复制。可从汇总 CSV 获取候选地址。");
  }
}

function resultNotice(message) {
  $("download-message").textContent = message;
  $("download-message").hidden = !message;
}

async function download(name) {
  try {
    const hideFailed = $("hide-failed").checked ? "&hide_failed=1" : "";
    const response = await api("/api/download?file=" + encodeURIComponent(name) + hideFailed);
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    resultNotice("下载失败。可从本地结果目录打开 CSV。");
  }
}

function settingsChanged(event) {
  const field = event.target;
  if (field.id === "preset" || field.name === "mode") {
    applyPreset();
  } else {
    if (choices.includes(field) || ["ip-limit", "rounds", "parallel", "download-enabled", "hide-failed"].includes(field.id)) {
      $("preset").value = "custom";
    }
    updateControls();
    const scheme = targetURL()?.protocol;
    const preset = presets[$("preset").value];
    if (field === target && scheme !== visibleScheme && preset) selectPresetProtocols(preset);
    visibleScheme = scheme;
  }
  showError("");
  render();
  if (shownResults && (field.id === "hide-failed" || field.id === "preset" || field.name === "mode")) renderRows();
}
controls.addEventListener("input", settingsChanged);
controls.addEventListener("change", settingsChanged);
$("start-run").addEventListener("click", start);
$("stop").addEventListener("click", async () => {
  clearTimeout(pollTimer);
  try {
    state = await (await api("/api/stop", "POST")).json();
    render();
  } catch {
    showError("停止失败。");
  } finally {
    schedulePoll();
  }
});
$("quit").addEventListener("click", async () => {
  clearTimeout(pollTimer);
  exiting = true;
  render();
  try {
    await api("/api/quit", "POST");
    closed = true;
  } catch {
    showError("无法退出本地 EdgeProbe。");
  } finally {
    exiting = false;
    render();
    schedulePoll();
  }
});
$("result-protocol").addEventListener("change", renderRows);
$("save-summary").addEventListener("click", () => download("summary.csv"));
$("save-share").addEventListener("click", () => download("share.csv"));
applyPreset();
render();
refresh();
