const $ = (id) => document.getElementById(id);
const controls = $("controls");
const target = $("target");
const token = document.querySelector('meta[name="edgeprobe-token"]').content;
const choices = [...document.querySelectorAll(".protocol input")];
const scopeChoices = document.querySelectorAll('input[name="mode"]');
const live = new Set(["fetching", "running", "stopping"]);
const protocolName = {
  tcp: "TCP", h1: "HTTP/1.1", h2: "HTTP/2", h3: "HTTP/3", wss: "WSS",
};

let state = {id: 0, phase: "idle"};
let starting = false;
let exiting = false;
let closed = false;
let queued = false;
let planTimer;
let pollTimer;
let shownResults = "";

function scope() {
  return document.querySelector('input[name="mode"]:checked').value;
}

function targetValue() {
  const value = target.value.trim();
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
  $("bytes-field").hidden = edge || echo;
  target.placeholder = edge ? "https://probe.example.com" : "https://probe.example.com/benchmark.bin";
  $("target-hint").textContent = edge
    ? "填入你管理的 Tunnel 公开域名。"
    : "使用自有 HTTPS 文件地址，或输入 wss:// 回显地址。";
}

function plan() {
  const url = targetURL();
  const mode = scope();
  const protocols = choices.filter((p) => p.checked && !p.disabled).map((p) => p.value);
  if (!url || !protocols.length) return null;
  const allowed = mode === "edge" ? ["http:", "https:"] : ["https:", "wss:"];
  if (!allowed.includes(url.protocol)) return null;
  if (!$("per-prefix").validity.valid || !$("rounds").validity.valid ||
      (mode === "app" && url.protocol === "https:" && !$("file-bytes").validity.valid)) return null;
  return {
    mode, target: targetValue(), protocols, family: $("family").value,
    per_prefix: $("per-prefix").valueAsNumber, rounds: $("rounds").valueAsNumber,
    bytes: $("file-bytes").valueAsNumber || 0,
  };
}

function clearPlan() {
  clearTimeout(planTimer);
  queued = false;
}

function queueStart() {
  clearPlan();
  showError("");
  updateControls();
  if (!closed && !exiting && !starting && !live.has(state.phase)) {
    if (plan()) {
      queued = true;
      planTimer = setTimeout(start, 950);
    } else if (choices.some((p) => p.checked)) {
      showError("请填写可用的目标和采样设置。");
    }
  }
  render();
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
  clearPlan();
  if (starting || closed || exiting || live.has(state.phase)) return;
  const data = plan();
  if (!data) {
    showError("请检查目标 URL、协议与采样设置。");
    render();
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
  if (state.phase === "stopping" && (next.phase === "running" || next.phase === "fetching")) return true;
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
  idle: "等待配置", fetching: "获取网段", running: "测试中", stopping: "正在停止",
  done: "测试完成", stopped: "已停止", error: "测试失败", closed: "程序已退出",
};

function progressMessage(phase) {
  if (closed) return "可以关闭此页面。";
  if (queued) return "已选择协议，即将自动开始。";
  switch (phase) {
    case "fetching":
      return "正在获取 Cloudflare 官方 IPv4 和 IPv6 网段。";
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
      return "输入目标并选择你要测试的协议。";
  }
}

function render() {
  const phase = closed ? "closed" : starting ? "fetching" : state.phase;
  const busy = starting || live.has(phase);
  controls.disabled = busy || exiting || closed;
  $("phase").dataset.phase = phase;
  $("phase").textContent = queued ? "即将开始" : phaseNames[phase];
  $("run-message").textContent = progressMessage(phase);
  $("stop").disabled = !live.has(state.phase) || phase === "stopping" || exiting || closed;
  $("again").hidden = !state.id || !plan() || busy || queued || closed;
  $("quit").disabled = exiting || closed;
  const reset = starting ? {} : state;
  $("progress").max = reset.total || 1;
  $("progress").value = reset.finished || 0;
  $("progress-count").textContent = (reset.finished || 0) + " / " + (reset.total || 0);
  $("total-v4").textContent = reset.ipv4 || "—";
  $("total-v6").textContent = reset.ipv6 || "—";
  $("total-candidates").textContent = reset.candidates || "—";
  $("total-ok").textContent = reset.total ? reset.ok : "—";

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
  const rows = rowsWithKeys(state.rows).filter((row) => !filter || row.protocol === filter);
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
    const response = await api("/api/download?file=" + encodeURIComponent(name));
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

for (const radio of scopeChoices) {
  radio.addEventListener("change", () => {
    clearPlan();
    for (const choice of choices) choice.checked = false;
    updateControls();
    render();
  });
}
for (const choice of choices) choice.addEventListener("change", queueStart);
target.addEventListener("input", () => {
  clearPlan();
  showError("");
  updateControls();
  render();
});
target.addEventListener("change", queueStart);
target.addEventListener("keydown", (event) => {
  if (event.key === "Enter") queueStart();
});
for (const id of ["family", "rounds", "per-prefix", "file-bytes"]) {
  $(id).addEventListener("change", () => queued ? queueStart() : render());
}
$("again").addEventListener("click", start);
$("stop").addEventListener("click", async () => {
  clearPlan();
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
  clearPlan();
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
updateControls();
render();
refresh();
