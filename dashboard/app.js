const elements = {
  input: document.getElementById("reportInput"),
  status: document.getElementById("statusPanel"),
  sourceBadge: document.getElementById("sourceBadge"),
  engineLabel: document.getElementById("engineLabel"),
  forwardedState: document.getElementById("forwardedState"),
  blockedState: document.getElementById("blockedState"),
  enforcementState: document.getElementById("enforcementState"),
  totalPackets: document.getElementById("totalPackets"),
  forwardedPackets: document.getElementById("forwardedPackets"),
  droppedPackets: document.getElementById("droppedPackets"),
  totalBytes: document.getElementById("totalBytes"),
  tcpPackets: document.getElementById("tcpPackets"),
  udpPackets: document.getElementById("udpPackets"),
  packetMix: document.getElementById("packetMix"),
  dropRate: document.getElementById("dropRate"),
  filePair: document.getElementById("filePair"),
  appCount: document.getElementById("appCount"),
  appBars: document.getElementById("appBars"),
  ruleCount: document.getElementById("ruleCount"),
  rulesList: document.getElementById("rulesList"),
  domainCount: document.getElementById("domainCount"),
  domainsBody: document.getElementById("domainsBody"),
  threadMode: document.getElementById("threadMode"),
  threadStats: document.getElementById("threadStats")
};

function formatNumber(value) {
  return Number(value || 0).toLocaleString("en-US");
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  if (bytes < 1024) {
    return `${formatNumber(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

function percent(part, total) {
  if (!total) {
    return 0;
  }
  return Math.round((Number(part || 0) / Number(total || 0)) * 100);
}

function setStatus(message, tone = "neutral") {
  if (!message) {
    elements.status.hidden = true;
    elements.status.textContent = "";
    return;
  }
  elements.status.hidden = false;
  elements.status.textContent = message;
  elements.status.dataset.tone = tone;
}

function setBadge(text, tone = "neutral", title = "") {
  elements.sourceBadge.className = `badge ${tone}`;
  elements.sourceBadge.textContent = text;
  elements.sourceBadge.title = title || text;
}

function embeddedDemoReport() {
  const node = document.getElementById("demoReport");
  if (!node) {
    throw new Error("Demo report fallback is missing.");
  }
  return JSON.parse(node.textContent || "{}");
}

function toArray(value) {
  return Array.isArray(value) ? value : [];
}

function normalizeReport(report) {
  if (!report || typeof report !== "object" || Array.isArray(report)) {
    throw new Error("Report must be a JSON object.");
  }

  const required = [
    "input_file",
    "output_file",
    "total_packets",
    "total_bytes",
    "tcp_packets",
    "udp_packets",
    "forwarded_packets",
    "dropped_packets",
    "active_rules",
    "application_breakdown",
    "detected_domains"
  ];

  for (const key of required) {
    if (!(key in report)) {
      throw new Error(`Report is missing "${key}".`);
    }
  }

  if (typeof report.application_breakdown !== "object" || Array.isArray(report.application_breakdown)) {
    throw new Error("Report field \"application_breakdown\" must be an object.");
  }

  if (!Array.isArray(report.detected_domains)) {
    throw new Error("Report field \"detected_domains\" must be an array.");
  }

  return report;
}

function ruleGroups(rules) {
  return [
    ["Blocked IPs", toArray(rules?.blocked_ips)],
    ["Blocked Apps", toArray(rules?.blocked_apps)],
    ["Blocked Domains", toArray(rules?.blocked_domains)]
  ];
}

function activeRuleCount(rules) {
  return ruleGroups(rules).reduce((sum, group) => sum + group[1].length, 0);
}

function lowerList(values) {
  return toArray(values).map((value) => String(value).toLowerCase());
}

function appIsBlocked(app, report) {
  const name = String(app || "").toLowerCase();
  return lowerList(report.active_rules?.blocked_apps).includes(name);
}

function domainIsBlocked(domain, app, report) {
  const value = String(domain || "").toLowerCase();
  const appName = String(app || "").toLowerCase();
  const blockedDomains = lowerList(report.active_rules?.blocked_domains);
  const blockedApps = lowerList(report.active_rules?.blocked_apps);
  return blockedDomains.some((rule) => value.includes(rule)) || blockedApps.includes(appName);
}

function appTone(app, report) {
  const name = String(app || "").toLowerCase();
  const blockedByDomain = toArray(report.detected_domains)
    .some((item) => String(item.app || "").toLowerCase() === name && domainIsBlocked(item.domain, item.app, report));

  if (appIsBlocked(app, report) || blockedByDomain) {
    return "blocked";
  }
  if (name.includes("unknown")) {
    return "warn";
  }
  if (name.includes("http") || name.includes("dns")) {
    return "info";
  }
  return "forwarded";
}

function clearDashboard(message, tone = "neutral") {
  elements.engineLabel.textContent = "Awaiting DPI report";
  elements.forwardedState.textContent = "0 packets";
  elements.blockedState.textContent = "0 packets";
  elements.enforcementState.textContent = "No rules active";
  elements.totalPackets.textContent = "0";
  elements.forwardedPackets.textContent = "0";
  elements.droppedPackets.textContent = "0";
  elements.totalBytes.textContent = "0 B";
  elements.tcpPackets.textContent = "0";
  elements.udpPackets.textContent = "0";
  elements.packetMix.textContent = "TCP 0 / UDP 0";
  elements.dropRate.textContent = "0% drop rate";
  elements.filePair.textContent = "No files loaded";
  elements.appCount.textContent = "0 apps";
  elements.appBars.innerHTML = '<div class="empty">No application data loaded</div>';
  elements.ruleCount.textContent = "0 rules";
  elements.ruleCount.className = "badge neutral";
  elements.rulesList.innerHTML = '<div class="empty">No active rules loaded</div>';
  elements.domainCount.textContent = "0 domains";
  elements.domainsBody.innerHTML = '<tr><td colspan="3" class="empty">No domains loaded</td></tr>';
  elements.threadMode.textContent = "No thread data";
  elements.threadStats.innerHTML = '<div class="empty">No thread stats loaded</div>';
  setStatus(message, tone);
}

function renderMetrics(report) {
  const total = Number(report.total_packets || 0);
  const forwarded = Number(report.forwarded_packets || 0);
  const dropped = Number(report.dropped_packets || 0);
  const dropRate = percent(dropped, total);
  const rules = activeRuleCount(report.active_rules);

  elements.forwardedState.textContent = `${formatNumber(forwarded)} packets`;
  elements.blockedState.textContent = `${formatNumber(dropped)} packets`;
  elements.enforcementState.textContent = rules > 0 ? `${rules} rules active` : "Monitor only";
  elements.totalPackets.textContent = formatNumber(total);
  elements.forwardedPackets.textContent = formatNumber(forwarded);
  elements.droppedPackets.textContent = formatNumber(dropped);
  elements.totalBytes.textContent = formatBytes(report.total_bytes);
  elements.tcpPackets.textContent = formatNumber(report.tcp_packets);
  elements.udpPackets.textContent = formatNumber(report.udp_packets);
  elements.packetMix.textContent = `TCP ${formatNumber(report.tcp_packets)} / UDP ${formatNumber(report.udp_packets)}`;
  elements.dropRate.textContent = `${dropRate}% drop rate`;
  elements.filePair.textContent = `${report.input_file} -> ${report.output_file}`;
}

function renderApplications(report) {
  const entries = Object.entries(report.application_breakdown || {})
    .map(([app, count]) => [app, Number(count || 0)])
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const max = Math.max(1, ...entries.map((entry) => entry[1]));
  const total = Math.max(1, entries.reduce((sum, entry) => sum + entry[1], 0));

  elements.appCount.textContent = `${entries.length} apps`;
  elements.appBars.innerHTML = "";

  if (entries.length === 0) {
    elements.appBars.innerHTML = '<div class="empty">No application data in this report</div>';
    return;
  }

  for (const [app, count] of entries) {
    const tone = appTone(app, report);
    const width = Math.max(5, Math.round((count / max) * 100));
    const share = percent(count, total);
    const row = document.createElement("div");
    row.className = "app-row";
    row.innerHTML = `
      <div class="app-name"><span class="app-dot ${tone}" aria-hidden="true"></span><span></span></div>
      <div class="bar-track"><div class="bar-fill ${tone}" style="width:${width}%"></div></div>
      <div class="bar-value"></div>
      <div class="bar-share"></div>
    `;
    row.querySelector(".app-name span:last-child").textContent = app;
    row.querySelector(".bar-value").textContent = formatNumber(count);
    row.querySelector(".bar-share").textContent = `${share}%`;
    row.setAttribute("aria-label", `${app}: ${count} packets, ${share} percent`);
    elements.appBars.appendChild(row);
  }
}

function renderRules(report) {
  const groups = ruleGroups(report.active_rules);
  const totalRules = activeRuleCount(report.active_rules);

  elements.ruleCount.textContent = `${totalRules} rules`;
  elements.ruleCount.className = totalRules > 0 ? "badge alert" : "badge neutral";
  elements.rulesList.innerHTML = "";

  if (totalRules === 0) {
    elements.rulesList.innerHTML = '<div class="empty">No blocking rules active</div>';
    return;
  }

  for (const [title, values] of groups) {
    const group = document.createElement("div");
    group.className = "rule-group";
    group.innerHTML = '<div class="rule-title"></div><div class="token-list"></div>';
    group.querySelector(".rule-title").textContent = title;

    const list = group.querySelector(".token-list");
    if (values.length === 0) {
      const token = document.createElement("span");
      token.className = "token";
      token.textContent = "none";
      list.appendChild(token);
    } else {
      for (const value of values) {
        const token = document.createElement("span");
        token.className = "token";
        token.textContent = value;
        list.appendChild(token);
      }
    }

    elements.rulesList.appendChild(group);
  }
}

function renderDomains(report) {
  const domains = toArray(report.detected_domains);
  elements.domainCount.textContent = `${domains.length} domains`;
  elements.domainsBody.innerHTML = "";

  if (domains.length === 0) {
    elements.domainsBody.innerHTML = '<tr><td colspan="3" class="empty">No domains detected in this report</td></tr>';
    return;
  }

  for (const item of domains) {
    const row = document.createElement("tr");
    const domain = document.createElement("td");
    const app = document.createElement("td");
    const status = document.createElement("td");
    const appPill = document.createElement("span");
    const statusPill = document.createElement("span");
    const blocked = domainIsBlocked(item.domain, item.app, report);

    domain.textContent = String(item.domain || "unknown");
    appPill.className = "app-pill";
    appPill.textContent = String(item.app || "Unknown");
    statusPill.className = `status-pill ${blocked ? "blocked" : "forwarded"}`;
    statusPill.textContent = blocked ? "Blocked" : "Forwarded";

    app.appendChild(appPill);
    status.appendChild(statusPill);
    row.appendChild(domain);
    row.appendChild(app);
    row.appendChild(status);
    elements.domainsBody.appendChild(row);
  }
}

function tableCell(text, className = "") {
  const cell = document.createElement("td");
  cell.textContent = String(text);
  if (className) {
    cell.className = className;
  }
  return cell;
}

function buildTable(headers, rows) {
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const tbody = document.createElement("tbody");
  const headRow = document.createElement("tr");

  for (const header of headers) {
    const th = document.createElement("th");
    th.textContent = header.label;
    if (header.numeric) {
      th.className = "numeric";
    }
    headRow.appendChild(th);
  }

  for (const row of rows) {
    const tr = document.createElement("tr");
    row.forEach((value, index) => {
      tr.appendChild(tableCell(value, headers[index]?.numeric ? "numeric" : ""));
    });
    tbody.appendChild(tr);
  }

  thead.appendChild(headRow);
  table.appendChild(thead);
  table.appendChild(tbody);
  wrap.appendChild(table);
  return wrap;
}

function renderThreadSection(title, headers, rows) {
  const section = document.createElement("section");
  section.className = "thread-section";
  const heading = document.createElement("h3");
  heading.textContent = title;
  section.appendChild(heading);

  if (rows.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = `No ${title.toLowerCase()} stats present`;
    section.appendChild(empty);
  } else {
    section.appendChild(buildTable(headers, rows));
  }

  elements.threadStats.appendChild(section);
}

function renderThreads(report) {
  const stats = report.thread_stats;
  elements.threadStats.innerHTML = "";

  if (!stats) {
    elements.threadMode.textContent = "Single-threaded";
    elements.threadStats.innerHTML = '<div class="empty">No thread stats in this report</div>';
    return;
  }

  elements.threadMode.textContent = "Multi-threaded";

  renderThreadSection("Pipeline", [
    { label: "Stage" },
    { label: "Packets", numeric: true },
    { label: "Bytes", numeric: true },
    { label: "Failures", numeric: true }
  ], [
    ["Reader", formatNumber(stats.reader?.packets || 0), formatNumber(stats.reader?.bytes || 0), formatNumber(stats.reader?.enqueue_failures || 0)],
    ["Writer", formatNumber(stats.writer?.packets || 0), formatNumber(stats.writer?.bytes || 0), formatNumber(stats.writer?.write_failures || 0)]
  ]);

  renderThreadSection("Load Balancers", [
    { label: "LB" },
    { label: "Seen", numeric: true },
    { label: "Dispatched", numeric: true },
    { label: "Invalid", numeric: true },
    { label: "Failures", numeric: true },
    { label: "FP Distribution" }
  ], toArray(stats.load_balancers).map((lb) => [
    `LB ${lb.id ?? "-"}`,
    formatNumber(lb.packets_seen || 0),
    formatNumber(lb.packets_dispatched || 0),
    formatNumber(lb.invalid_packets || 0),
    formatNumber(lb.dispatch_failures || 0),
    toArray(lb.per_fast_path).map((value, index) => `FP${index}: ${formatNumber(value)}`).join(" / ") || "n/a"
  ]));

  renderThreadSection("Fast Paths", [
    { label: "FP" },
    { label: "Seen", numeric: true },
    { label: "Parsed", numeric: true },
    { label: "TCP", numeric: true },
    { label: "UDP", numeric: true },
    { label: "Forwarded", numeric: true },
    { label: "Dropped", numeric: true },
    { label: "Invalid", numeric: true },
    { label: "Bytes", numeric: true },
    { label: "Failures", numeric: true }
  ], toArray(stats.fast_paths).map((fp) => [
    `FP ${fp.id ?? "-"}`,
    formatNumber(fp.packets_seen || 0),
    formatNumber(fp.packets_parsed || 0),
    formatNumber(fp.tcp_packets || 0),
    formatNumber(fp.udp_packets || 0),
    formatNumber(fp.forwarded_packets || 0),
    formatNumber(fp.dropped_packets || 0),
    formatNumber(fp.invalid_packets || 0),
    formatBytes(fp.bytes_seen || 0),
    formatNumber(fp.output_push_failures || 0)
  ]));
}

function render(report, sourceLabel, sourceTone = "neutral", sourceTitle = "") {
  const normalized = normalizeReport(report);
  const engine = normalized.engine || "dpi";
  elements.engineLabel.textContent = `${engine} / ${normalized.input_file}`;
  setBadge(sourceLabel, sourceTone, sourceTitle);
  setStatus("");

  renderMetrics(normalized);
  renderApplications(normalized);
  renderRules(normalized);
  renderDomains(normalized);
  renderThreads(normalized);
}

async function loadSample() {
  try {
    const response = await fetch("sample_report.json", { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`Sample report unavailable: HTTP ${response.status}`);
    }
    const report = await response.json();
    render(report, "Sample data", "demo", "Loaded from dashboard/sample_report.json");
  } catch (error) {
    try {
      render(embeddedDemoReport(), "Sample data", "demo", "Using embedded demo fallback");
    } catch (fallbackError) {
      setBadge("No report", "alert");
      clearDashboard("Open through a local server or load a FlowSentinel JSON report.", "warning");
    }
  }
}

function handleFileUpload(event) {
  const file = event.target.files?.[0];
  if (!file) {
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    try {
      const report = JSON.parse(String(reader.result || ""));
      render(report, "Uploaded data", "uploaded", file.name);
    } catch (error) {
      setBadge("Invalid report", "alert");
      clearDashboard(error instanceof Error ? error.message : "Invalid JSON report.", "error");
    }
  };
  reader.onerror = () => {
    setBadge("Read failed", "alert");
    clearDashboard("Could not read selected report.", "error");
  };
  reader.readAsText(file);
}

elements.input.addEventListener("change", handleFileUpload);
clearDashboard("", "neutral");
loadSample();
