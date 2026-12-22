"use strict";

const IMPACT_OPTIONS = [
  { value: "availability", label: "Availability (hard)" },
  { value: "degraded", label: "Degraded (soft)" },
  { value: "management", label: "Management only" },
  { value: "monitoring", label: "Monitoring only" },
  { value: "informational", label: "Informational only" }
];

const IMPACT_HINTS = {
  availability: "The source stops working if the target is unavailable.",
  degraded: "The source keeps working with reduced function if the target is unavailable.",
  management: "Management/control-plane link only; the target being down does not stop the source.",
  monitoring: "Observability link only; no runtime impact.",
  informational: "Documentation or association only; no runtime impact."
};

const IPAM_ASSIGNMENTS = {
  dhcp: { label: "DHCP pool", css: "dhcp" },
  reservation: { label: "DHCP reservation", css: "reservation" },
  static: { label: "Static / hard-set", css: "static" }
};

const INVENTORY_COLUMNS_KEY = "cmdb.inventory.columns";

const INVENTORY_COLUMN_DEFS = [
  { key: "name", label: "Name", always: true, value: (ci) => ci.name || "" },
  { key: "type_name", label: "Type", value: (ci) => ci.type_name || "" },
  { key: "environment", label: "Environment", value: (ci) => ci.environment || "\u2014" },
  { key: "status", label: "Status", value: (ci) => ci.status || "\u2014" },
  { key: "technical_owner", label: "Owner", value: (ci) => ci.technical_owner || "\u2014" },
  { key: "criticality", label: "Criticality", value: (ci) => ci.criticality || "\u2014" },
  { key: "business_service", label: "Business service", value: (ci) => ci.business_service || "\u2014" },
  { key: "support_team", label: "Support team", value: (ci) => ci.support_team || "\u2014" },
  { key: "hosting_location", label: "Hosting location", value: (ci) => ci.hosting_location || "\u2014" },
  { key: "external_id", label: "External ID", value: (ci) => ci.external_id || "\u2014" },
  { key: "description", label: "Description", className: "inventory-description", value: (ci) => ci.description || "\u2014" },
  { key: "created_at", label: "Created", value: (ci) => formatAgentTime(ci.created_at) },
  { key: "updated_at", label: "Updated", value: (ci) => formatAgentTime(ci.updated_at) }
];

const DEFAULT_INVENTORY_COLUMNS = [
  "type_name",
  "environment",
  "status",
  "technical_owner",
  "criticality",
  "updated_at"
];

const INVENTORY_ATTRIBUTE_LABELS = {
  ip_address: "IP Address",
  management_ip: "Management IP",
  serial_number: "Serial Number",
  hostname: "Hostname",
  os_version: "OS Version",
  cpu_cores: "CPU Cores",
  vcpu: "vCPU",
  memory_gb: "Memory (GB)",
  kernel_version: "Kernel Version",
  mac_address: "MAC Address",
  vendor: "Vendor",
  model: "Model",
  architecture: "Architecture",
  url: "URL",
  version: "Version",
  external_id: "External ID"
};

const state = {
  dbPath: "",
  serverMode: false,
  csrfToken: "",
  authUser: null,
  lastDatabase: "",
  recentDatabases: [],
  theme: "system",
  types: [],
  categories: [],
  cis: [],
  relTypes: [],
  rels: [],
  ciTotal: 0,
  inventoryColumns: [...DEFAULT_INVENTORY_COLUMNS],
  unlockMode: "open",
  selectedTypeId: null,
  selectedType: null,
  editingFieldId: null,
  editingCiId: null,
  ciCustomFields: [],
  ciAttrs: {},
  importContent: "",
  importName: "",
  auditEntries: [],
  auditTotal: 0,
  auditOffset: 0,
  auditLimit: 50,
  scanResult: null,
  scanSelected: new Set(),
  scanActions: {},
  scanJobs: [],
  scanJobId: null,
  scanPoll: null,
  diagrams: [],
  diagram: null,
  diagramSelected: new Set(),
  diagramDrag: null,
  diagramDirty: false,
  agents: [],
  containers: [],
  containerTotal: 0,
  containerExpandedId: null,
  containerEvents: [],
  artifacts: [],
  artifactExpandedId: null,
  artifactEvents: [],
  selectedAgentId: null,
  agentDetail: null,
  agentApps: [],
  agentHistory: null,
  agentView: "software",
  agentTokens: [],
  agentTokenValue: "",
  agentDownloads: [],
  agentDownloadVersion: "",
  fleetAppResults: [],
  fleetAppTotal: 0,
  fleetAppQuery: "",
  cveAssessments: [],
  cveSummary: null,
  cveFilteredByCi: new Map(),
  cveCiMatches: new Map(),
  cveGroups: [],
  cveGroupsTotal: 0,
  cveGroupsLoading: false,
  cveGroupsFilterKey: "",
  cveGroupsSeq: 0,
  cveReloadSeq: 0,
  cveFilterTimer: null,
  cveModalMatches: [],
  cveModalMatchesTotal: 0,
  cveModalLoading: false,
  cveSources: [],
  cveHistory: [],
  cveView: "ci",
  cveAdvisory: null,
  cveSelectedCve: null,
  cveSyncState: null,
  cveSyncPoll: null,
  cveSourcesOpen: false,
  sbomImportOpen: false,
  cveCiExpanded: new Set(),
  cveMatchExpanded: new Set(),
  ipamSubnets: [],
  ipamSelectedSubnetId: null,
  ipamAddresses: [],
  ipamAddressQuery: "",
  ipamAssignmentFilter: "",
  ipamEditingAddressId: null,
  ipamEditingSubnetId: null,
  ipCalcFamily: "ipv4",
  ipCalcInitialized: false,
  mapGraph: null,
  mapParams: null,
  mapNodeIds: new Set(),
  mapRelTypes: new Set(),
  mapRelTypesInitialized: false,
  mapImpacts: new Set(["availability", "degraded"]),
  searchTimer: null
};

const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null) {
      continue;
    }
    if (key === "text") {
      node.textContent = String(value);
    } else if (key === "class") {
      node.className = value;
    } else if (key === "value") {
      node.value = value;
    } else if (key === "checked") {
      node.checked = Boolean(value);
    } else if (key === "disabled") {
      node.disabled = Boolean(value);
    } else if (key === "dataset") {
      Object.assign(node.dataset, value);
    } else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else {
      node.setAttribute(key, value);
    }
  }
  if (!Array.isArray(children)) {
    children = [children];
  }
  for (const child of children) {
    if (child === null || child === undefined) {
      continue;
    }
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== undefined && value !== null) {
      node.setAttribute(key, String(value));
    }
  }
  return node;
}

function show(node) {
  node.classList.remove("hidden");
}

function hide(node) {
  node.classList.add("hidden");
}

function clear(node) {
  node.replaceChildren();
}

function toast(message, type = "info") {
  const element = $("toast");
  element.textContent = message;
  element.className = `toast ${type}`;
  element.hidden = false;
  window.clearTimeout(toast._timer);
  toast._timer = window.setTimeout(() => {
    element.hidden = true;
  }, 4200);
}

function formatError(error) {
  if (!error) {
    return "Unknown error";
  }
  let text = error.message || String(error);
  if (error.detail) {
    text += ` (${error.detail})`;
  }
  return text;
}

function buildInfoText(info) {
  if (!info) {
    return "";
  }
  const parts = [];
  if (info.version) parts.push(`v${info.version}`);
  if (info.build_number) parts.push(`build ${info.build_number}`);
  if (info.build_commit) parts.push(`commit ${info.build_commit}`);
  if (info.build_date) parts.push(info.build_date);
  if (info.build_target) parts.push(info.build_target);
  if (info.build_type) parts.push(info.build_type);
  return parts.join(" \u00b7 ");
}

function renderBuildInfo(info) {
  const full = buildInfoText(info);
  if (!full) {
    return;
  }
  for (const id of ["app-version", "build-label"]) {
    const node = $(id);
    if (node) {
      node.textContent = full;
      node.title = full;
    }
  }
  const compact = [];
  if (info.version) compact.push(`v${info.version}`);
  if (info.build_number) compact.push(`build ${info.build_number}`);
  if (info.build_commit) compact.push(info.build_commit);
  const label = $("build-label");
  if (label && compact.length) {
    label.textContent = compact.join(" \u00b7 ");
  }
}

async function api(method, params = {}) {
  let response;
  if (typeof window.__cmdb_bridge === "function") {
    response = await window.__cmdb_bridge(JSON.stringify({ method, params }));
  } else {
    const http = await fetch("/api/v1/rpc", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": state.csrfToken
      },
      body: JSON.stringify({ method, params })
    });
    try {
      response = await http.json();
    } catch (error) {
      throw new Error("The server returned an invalid response.");
    }
    if (http.status === 401) {
      window.location.href = "/login";
      throw new Error("The session has expired. Sign in again.");
    }
    if (!http.ok && (!response || response.ok !== false)) {
      response = { ok: false, error: { message: "Request failed" } };
    }
  }
  if (!response || response.ok !== true) {
    const error = new Error(
      response && response.error && response.error.message
        ? response.error.message
        : "Request failed"
    );
    if (response && response.error) {
      error.code = response.error.code;
      error.detail = response.error.detail;
      error.line = response.error.line;
    }
    throw error;
  }
  return response.result;
}

function setError(element, message) {
  element.textContent = message || "";
}

function storedTheme() {
  try {
    const value = window.localStorage.getItem("cmdb.theme");
    return ["system", "light", "dark"].includes(value) ? value : null;
  } catch (error) {
    return null;
  }
}

function applyTheme(theme, persist = true) {
  const value = ["system", "light", "dark"].includes(theme) ? theme : "dark";
  state.theme = value;
  document.documentElement.setAttribute("data-theme", value);
  for (const id of ["theme-app", "theme-unlock"]) {
    const select = $(id);
    if (select) {
      select.value = value;
    }
  }
  if (persist) {
    try {
      window.localStorage.setItem("cmdb.theme", value);
    } catch (error) {
      /* The embedded webview may not expose localStorage. */
    }
  }
}

async function changeTheme(event) {
  const theme = event.target.value;
  applyTheme(theme);
  if (!state.dbPath) {
    return;
  }
  try {
    await api("prefs.set", { theme });
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function loadThemePreference() {
  try {
    const prefs = await api("prefs.get");
    if (prefs && prefs.persisted && prefs.theme) {
      applyTheme(prefs.theme, false);
    }
    /* Otherwise keep the pre-paint theme: saved local choice or APP_THEME. */
  } catch (error) {
    /* Keep the locally selected/system theme. */
  }
}

function renderRecentDatabases() {
  const wrap = $("recent-databases");
  const list = $("recent-database-list");
  clear(list);
  if (!state.recentDatabases.length) {
    hide(wrap);
    return;
  }
  show(wrap);
  for (const path of state.recentDatabases) {
    list.append(el("button", {
      type: "button",
      class: "recent-database",
      title: path,
      text: path,
      onclick: () => {
        $("db-path").value = path;
        $("passphrase").focus();
      }
    }));
  }
}

async function loadSettings() {
  try {
    const settings = await api("settings.get");
    state.lastDatabase = settings.last_database || "";
    state.recentDatabases = settings.recent_databases || [];
    if (!$("db-path").value && state.lastDatabase) {
      $("db-path").value = state.lastDatabase;
    }
    renderRecentDatabases();
  } catch (error) {
    /* Settings are optional. */
  }
}

function setUnlockMode(mode) {
  state.unlockMode = mode;
  const serverMode = mode === "server";
  $("mode-open").classList.toggle("active", mode === "open");
  $("mode-create").classList.toggle("active", mode === "create");
  $("mode-server").classList.toggle("active", serverMode);
  $("mode-open").setAttribute("aria-selected", mode === "open" ? "true" : "false");
  $("mode-create").setAttribute("aria-selected", mode === "create" ? "true" : "false");
  $("mode-server").setAttribute("aria-selected", serverMode ? "true" : "false");
  $("confirm-wrap").classList.toggle("hidden", mode !== "create");
  $("unlock-form").classList.toggle("hidden", serverMode);
  $("server-form").classList.toggle("hidden", !serverMode);
  $("unlock-submit").textContent = mode === "create"
    ? "Create encrypted database"
    : "Open encrypted database";
  if (serverMode) {
    $("server-url").focus();
  }
}

async function connectServer(event) {
  event.preventDefault();
  setError($("server-error"), "");
  const url = $("server-url").value.trim();
  if (!/^https?:\/\//i.test(url)) {
    setError($("server-error"), "Enter an http:// or https:// server URL.");
    return;
  }
  try {
    localStorage.setItem("cmdb.serverUrl", url);
  } catch (error) {
    /* The webview may not expose localStorage. */
  }
  try {
    const response = await window.__cmdb_bridge(
      JSON.stringify({ method: "app.connect_server", params: { url } })
    );
    if (!response || response.ok !== true) {
      throw new Error(
        response && response.error && response.error.message
          ? response.error.message
          : "Cannot connect to the server."
      );
    }
  } catch (error) {
    setError($("server-error"), formatError(error));
  }
}

async function browseDatabase() {
  try {
    const result = await api("dialog.choose_database", {
      mode: state.unlockMode === "create" ? "save" : "open",
      suggested_name: "inventory.cmdb"
    });
    if (result && result.path) {
      $("db-path").value = result.path;
    }
  } catch (error) {
    setError($("unlock-error"), formatError(error));
  }
}

async function submitUnlock(event) {
  event.preventDefault();
  const path = $("db-path").value.trim();
  const passphrase = $("passphrase").value;
  const confirm = $("passphrase2").value;
  setError($("unlock-error"), "");

  if (!path) {
    setError($("unlock-error"), "Choose a database file.");
    return;
  }
  if (passphrase.length < 12) {
    setError($("unlock-error"), "The passphrase must be at least 12 characters.");
    return;
  }
  if (state.unlockMode === "create" && passphrase !== confirm) {
    setError($("unlock-error"), "The passphrases do not match.");
    return;
  }

  const submit = $("unlock-submit");
  submit.disabled = true;
  try {
    let opened;
    if (state.unlockMode === "create") {
      opened = await api("db.create", { path, passphrase });
    } else {
      opened = await api("db.open", { path, passphrase });
    }
    $("passphrase").value = "";
    $("passphrase2").value = "";
    state.dbPath = path;
    await loadSettings();
    if (opened && opened.migrated) {
      const backup = opened.backup_path
        ? ` Pre-upgrade backup: ${opened.backup_path}`
        : "";
      toast(`Database upgraded.${backup}`, "success");
    }
    await enterApplication();
  } catch (error) {
    setError($("unlock-error"), formatError(error));
  } finally {
    submit.disabled = false;
  }
}

async function enterApplication() {
  hide($("unlock-screen"));
  show($("main-app"));
  $("db-path-label").textContent = state.serverMode ? "server" : state.dbPath;
  $("db-path-label").title = state.serverMode ? "Connected to cmdb-server" : state.dbPath;
  if (state.serverMode) {
    const admin = Boolean(state.authUser && state.authUser.is_admin);
    $("backup-db").classList.toggle("hidden", !admin);
    $("restore-db").classList.toggle("hidden", !admin);
    hide($("export-data"));
    hide($("ipam-export"));
    hide($("map-export"));
    show($("security-button"));
    $("users-button").classList.toggle("hidden", !admin);
    $("lock-button").textContent = "Sign out";
  } else {
    show($("backup-db"));
    hide($("restore-db"));
  }
  await loadAll();
  updateAgentUi();
  await loadThemePreference();
}

async function restoreBackup() {
  setError($("unlock-error"), "");
  try {
    const source = await api("dialog.choose_database", {
      mode: "open",
      suggested_name: "inventory.cmdb"
    });
    if (!source || !source.path) {
      return;
    }
    const destination = await api("dialog.choose_database", {
      mode: "save",
      suggested_name: "inventory-restored.cmdb"
    });
    if (!destination || !destination.path) {
      return;
    }
    const confirmed = await askConfirm(
      "Restore backup",
      `Restore "${source.path}" to "${destination.path}"? The destination must not exist.`,
      "Restore"
    );
    if (!confirmed) {
      return;
    }
    const result = await api("db.restore", {
      source: source.path,
      destination: destination.path
    });
    $("db-path").value = result.path;
    state.lastDatabase = result.path;
    toast("Backup restored. Enter its passphrase to open it.", "success");
    $("passphrase").focus();
  } catch (error) {
    setError($("unlock-error"), formatError(error));
  }
}

async function backupDatabase() {
  const button = $("backup-db");
  if (state.serverMode) {
    if (button) {
      button.disabled = true;
    }
    try {
      const response = await fetch("/api/v1/backup", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": state.csrfToken }
      });
      if (response.status === 401) {
        window.location.href = "/login";
        return;
      }
      if (!response.ok) {
        let message = "Backup failed.";
        try {
          const body = await response.json();
          if (body && body.error && body.error.message) {
            message = body.error.message;
          }
        } catch (error) {
          /* Keep generic message. */
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = el("a", {
        href: url,
        download: `cmdb-lite-backup-${new Date().toISOString().slice(0, 19).replace(/[-:T]/g, "")}.zip`
      });
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast("Encrypted server backup downloaded. Keep the .zip and passphrase safe.", "success");
    } catch (error) {
      toast(formatError(error), "error");
    } finally {
      if (button) {
        button.disabled = false;
      }
    }
    return;
  }
  try {
    const result = await api("db.backup");
    if (result && result.saved) {
      toast(`Backup written to ${result.path}`, "success");
    } else {
      toast("Backup cancelled.", "info");
    }
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function restoreServerBackup(event) {
  const input = event.target;
  const file = input && input.files && input.files[0];
  input.value = "";
  if (!file) {
    return;
  }
  if (file.size > 512 * 1024 * 1024) {
    toast("Server backup archives must be 512 MB or smaller.", "error");
    return;
  }
  const confirmed = await askConfirm(
    "Restore server database",
    `Restore "${file.name}"? This replaces the current server database using the configured server passphrase, revokes all sessions, and keeps a pre-restore backup on the server.`,
    "Restore database"
  );
  if (!confirmed) {
    return;
  }
  const button = $("restore-db");
  if (button) {
    button.disabled = true;
  }
  try {
    const response = await fetch("/api/v1/restore", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "X-CSRF-Token": state.csrfToken,
        "Content-Type": "application/zip"
      },
      body: file
    });
    if (response.status === 401) {
      window.location.href = "/login";
      return;
    }
    let payload = null;
    try {
      payload = await response.json();
    } catch (error) {
      payload = null;
    }
    if (!response.ok || !payload || payload.ok !== true) {
      throw new Error(
        payload && payload.error && payload.error.message
          ? payload.error.message
          : "Restore failed."
      );
    }
    toast("Database restored. Sign in again to continue.", "success");
    window.setTimeout(() => {
      window.location.href = "/login";
    }, 900);
  } catch (error) {
    toast(formatError(error), "error");
    if (button) {
      button.disabled = false;
    }
  }
}

async function lockApplication() {
  if (state.serverMode) {
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": state.csrfToken }
      });
    } catch (error) {
      /* Redirect to login even if the request fails. */
    }
    window.location.href = "/login";
    return;
  }
  try {
    await api("db.lock");
  } catch (error) {
    toast(formatError(error), "error");
  }
  state.dbPath = "";
  state.types = [];
  state.categories = [];
  state.cis = [];
  state.relTypes = [];
  state.rels = [];
  state.ciTotal = 0;
  state.selectedTypeId = null;
  state.selectedType = null;
  state.mapGraph = null;
  state.mapParams = null;
  state.mapNodeIds.clear();
  state.mapRelTypes.clear();
  state.mapRelTypesInitialized = false;
  state.mapImpacts = new Set(["availability", "degraded"]);
  state.scanResult = null;
  state.scanSelected.clear();
  state.scanJobs = [];
  state.scanJobId = null;
  window.clearInterval(state.scanPoll);
  state.scanPoll = null;
  window.clearInterval(state.cveSyncPoll);
  state.cveSyncPoll = null;
  state.cveAssessments = [];
  state.cveSummary = null;
  state.cveFilteredByCi = new Map();
  state.cveCiMatches.clear();
  state.cveGroups = [];
  state.cveGroupsTotal = 0;
  state.cveGroupsLoading = false;
  state.cveGroupsFilterKey = "";
  state.cveModalMatches = [];
  state.cveModalMatchesTotal = 0;
  state.cveModalLoading = false;
  state.cveSources = [];
  state.cveHistory = [];
  state.cveAdvisory = null;
  state.cveSelectedCve = null;
  state.cveSyncState = null;
  state.cveView = "ci";
  state.cveSourcesOpen = false;
  state.cveCiExpanded.clear();
  state.cveMatchExpanded.clear();
  hide($("cve-modal"));
  state.auditEntries = [];
  state.auditTotal = 0;
  state.auditOffset = 0;
  state.diagrams = [];
  state.diagram = null;
  state.diagramSelected.clear();
  state.diagramDirty = false;
  state.agents = [];
  state.containers = [];
  state.containerTotal = 0;
  state.containerExpandedId = null;
  state.containerEvents = [];
  state.artifacts = [];
  state.artifactExpandedId = null;
  state.artifactEvents = [];
  state.selectedAgentId = null;
  state.agentDetail = null;
  state.agentApps = [];
  state.agentHistory = null;
  state.agentTokens = [];
  state.agentTokenValue = "";
  state.agentDownloads = [];
  state.agentDownloadVersion = "";
  hide($("agent-downloads-card"));
  state.fleetAppResults = [];
  state.fleetAppTotal = 0;
  state.fleetAppQuery = "";
  state.ipamSubnets = [];
  state.ipamSelectedSubnetId = null;
  state.ipamAddresses = [];
  state.ipamAddressQuery = "";
  state.ipamAssignmentFilter = "";
  state.ipamEditingAddressId = null;
  state.ipamEditingSubnetId = null;
  $("fleet-app-search").value = "";
  renderFleetApps();
  hide($("agent-detail"));
  hide($("agent-enrollment-panel"));
  hide($("agent-token-result"));
  hide($("main-app"));
  show($("unlock-screen"));
  $("passphrase").value = "";
  $("passphrase2").value = "";
  $("db-path").value = state.lastDatabase;
  $("unlock-error").textContent = "";
  renderRecentDatabases();
}

async function loadAll() {
  try {
    const [typesResult, relTypesResult, categoriesResult] = await Promise.all([
      api("types.list", {}),
      api("relationships.types", {}),
      api("categories.list", {})
    ]);
    state.types = typesResult.items || [];
    state.categories = categoriesResult.items || [];
    state.relTypes = relTypesResult.items || [];
    renderTypeList();
    renderRelationshipSelects();
    renderMapRelTypes();
    renderMapImpacts();
    renderScanTypes();
    renderDiagramSelects();
    await loadCis();
    await loadRelationships();
    await loadIpamSubnets();
    await loadAgents();
    await loadAgentDownloads();
    await loadContainers();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function loadCis() {
  const query = $("ci-search").value.trim();
  const typeId = $("ci-type-filter").value;
  try {
    const result = await api("cis.list", {
      query,
      type_id: typeId,
      limit: 200,
      offset: 0,
      include_attrs: true
    });
    state.cis = result.items || [];
    state.ciTotal = result.total || 0;
    {
      const visibleIds = new Set(state.cis.map((ci) => ci.id));
      for (const id of [...state.mapNodeIds]) {
        if (!visibleIds.has(id)) {
          state.mapNodeIds.delete(id);
        }
      }
    }
    renderInventory();
    renderMapCiList();
    renderRelationshipSelects();
    renderDiagramSelects();
    if (state.ipamSelectedSubnetId) {
      renderIpamCiSelect();
    }
    if (state.sbomImportOpen) {
      renderSbomImportPanel();
    }
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function loadRelationships() {
  try {
    const result = await api("relationships.list", { limit: 200, offset: 0 });
    state.rels = result.items || [];
    renderRelationships();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function populateSelect(select, items, placeholder) {
  const previous = select.value;
  clear(select);
  if (placeholder !== null && placeholder !== undefined) {
    select.append(el("option", { value: "", text: placeholder }));
  }
  for (const item of items) {
    select.append(el("option", { value: item.value, text: item.label }));
  }
  if (previous && [...select.options].some((option) => option.value === previous)) {
    select.value = previous;
  }
}

function renderTypeFilter() {
  const select = $("ci-type-filter");
  const previous = select.value;
  clear(select);
  select.append(el("option", { value: "", text: "All CI types" }));
  for (const type of state.types) {
    select.append(el("option", { value: type.id, text: type.name }));
  }
  if (previous && [...select.options].some((option) => option.value === previous)) {
    select.value = previous;
  }
}

function inventoryAttributeLabel(key) {
  return INVENTORY_ATTRIBUTE_LABELS[key] ||
    key.split(/[_\s-]+/).filter(Boolean)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
      .join(" ") || key;
}

function inventoryAttributeColumnDefs() {
  const keys = new Set();
  for (const key of state.inventoryColumns) {
    if (key.startsWith("attr:")) {
      keys.add(key.slice(5));
    }
  }
  for (const ci of state.cis) {
    for (const key of Object.keys(ci.attributes || {})) {
      keys.add(key);
    }
  }
  return [...keys].sort().map((key) => ({
    key: `attr:${key}`,
    label: inventoryAttributeLabel(key),
    className: "inventory-attribute",
    value: (ci) => (ci.attributes && ci.attributes[key]) || "\u2014"
  }));
}

function inventoryColumnDefs() {
  return [...INVENTORY_COLUMN_DEFS, ...inventoryAttributeColumnDefs()];
}

function loadInventoryColumns() {
  let stored = null;
  try {
    stored = JSON.parse(window.localStorage.getItem(INVENTORY_COLUMNS_KEY) || "null");
  } catch (error) {
    stored = null;
  }
  const valid = new Set(
    INVENTORY_COLUMN_DEFS.filter((column) => !column.always).map((column) => column.key)
  );
  state.inventoryColumns = Array.isArray(stored)
    ? [...new Set(stored.filter((key) =>
      typeof key === "string" && (valid.has(key) || key.startsWith("attr:"))
    ))]
    : [...DEFAULT_INVENTORY_COLUMNS];
}

function saveInventoryColumns() {
  try {
    window.localStorage.setItem(
      INVENTORY_COLUMNS_KEY,
      JSON.stringify(state.inventoryColumns)
    );
  } catch (error) {
    /* The embedded webview may not expose localStorage. */
  }
}

function activeInventoryColumns() {
  const selected = new Set(state.inventoryColumns);
  return inventoryColumnDefs().filter(
    (column) => column.always || selected.has(column.key)
  );
}

function renderInventoryHead(columns) {
  const row = $("ci-table-head");
  clear(row);
  for (const column of columns) {
    row.append(el("th", { text: column.label }));
  }
  row.append(el("th", { class: "actions-col", text: "Actions" }));
}

function renderInventoryColumnOptions() {
  const container = $("inventory-column-options");
  clear(container);
  const selected = new Set(state.inventoryColumns);
  const addOption = (column) => {
    const input = el("input", {
      type: "checkbox",
      checked: column.always || selected.has(column.key),
      disabled: column.always,
      dataset: { columnKey: column.key }
    });
    container.append(el("label", { class: "column-option" }, [
      input,
      el("span", { text: column.always ? `${column.label} (always shown)` : column.label })
    ]));
  };
  for (const column of INVENTORY_COLUMN_DEFS) {
    addOption(column);
  }
  const attributes = inventoryAttributeColumnDefs();
  if (attributes.length > 0) {
    container.append(el("div", {
      class: "column-group-title",
      text: "CI attributes"
    }));
    for (const column of attributes) {
      addOption(column);
    }
  }
}

function openInventoryColumns() {
  renderInventoryColumnOptions();
  show($("inventory-columns-modal"));
}

function toggleInventoryColumn(key, visible) {
  if (!key || key === "name") {
    return;
  }
  const selected = new Set(state.inventoryColumns);
  if (visible) {
    selected.add(key);
  } else {
    selected.delete(key);
  }
  state.inventoryColumns = [...selected];
  saveInventoryColumns();
  renderInventory();
}

function resetInventoryColumns() {
  state.inventoryColumns = [...DEFAULT_INVENTORY_COLUMNS];
  saveInventoryColumns();
  renderInventoryColumnOptions();
  renderInventory();
}

function renderInventory() {
  const tbody = $("ci-table");
  clear(tbody);
  renderTypeFilter();
  const columns = activeInventoryColumns();
  renderInventoryHead(columns);

  for (const ci of state.cis) {
    const edit = el("button", {
      type: "button",
      class: "secondary small",
      text: "Edit",
      onclick: () => openCiModal(ci.id)
    });
    const remove = el("button", {
      type: "button",
      class: "danger small",
      text: "Delete",
      onclick: () => deleteCi(ci)
    });
    const cells = columns.map((column) => {
      const value = column.value(ci);
      return el("td", {
        text: value,
        class: column.className,
        title: column.className ? value : null
      });
    });
    cells.push(el("td", {}, el("div", { class: "table-actions" }, [edit, remove])));
    tbody.append(el("tr", {}, cells));
  }

  $("ci-empty").classList.toggle("hidden", state.cis.length !== 0);
  const summary = state.ciTotal === 1
    ? "1 configuration item"
    : `${state.ciTotal} configuration items`;
  $("inventory-summary").textContent = state.ciTotal > state.cis.length
    ? `${summary} (showing the first ${state.cis.length})`
    : summary;
}

function updateExportFormat() {
  const kind = $("export-format").value;
  const hibp = kind === "hibp_csv";
  const ipam = kind === "ipam_csv" || kind === "ipam_json";
  $("hibp-export-options").classList.toggle("hidden", !hibp);
  $("export-hint").textContent = hibp
    ? "Linux CIs are selected by type name or os_family. The CSV contains no passwords or private keys."
    : (ipam
      ? "Exports every subnet, address, range, port, and CI assignment as plaintext."
      : "Exports are plaintext files outside the encrypted database. CSV files are import-compatible.");
}

function openExportModal(kind = "") {
  if (kind) {
    $("export-format").value = kind;
  }
  $("export-error").textContent = "";
  updateExportFormat();
  show($("export-modal"));
}

async function runExport(event) {
  event.preventDefault();
  $("export-error").textContent = "";
  const kind = $("export-format").value;
  const payload = { kind };
  if (kind === "hibp_csv") {
    const username = $("hibp-username").value.trim();
    const port = Number($("hibp-port").value || 22);
    const authType = $("hibp-auth-type").value;
    const keyPath = $("hibp-key-path").value.trim();
    if (!username) {
      $("export-error").textContent = "A default SSH username is required.";
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      $("export-error").textContent = "The SSH port must be between 1 and 65535.";
      return;
    }
    if (authType === "key" && !keyPath) {
      $("export-error").textContent =
        "A default key path is required for SSH key authentication.";
      return;
    }
    payload.ssh_username = username;
    payload.ssh_port = port;
    payload.ssh_auth_type = authType;
    payload.ssh_key_path = keyPath;
  }
  try {
    const result = await api("export.save", payload);
    if (result && result.saved) {
      let message = `Exported to ${result.path}`;
      if (kind === "hibp_csv") {
        message += ` — ${result.exported} host${result.exported === 1 ? "" : "s"}`;
        if (result.skipped) {
          message += `, ${result.skipped} skipped`;
        }
      }
      toast(message, "success");
      hide($("export-modal"));
    }
  } catch (error) {
    $("export-error").textContent = formatError(error);
  }
}

async function deleteCi(ci) {
  const confirmed = await askConfirm(
    "Delete configuration item",
    `Delete "${ci.name}" and all of its relationships? This cannot be undone.`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("cis.delete", { id: ci.id });
    toast("Configuration item deleted.", "success");
    await loadAll();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function openCiModal(ciId = null) {
  state.editingCiId = ciId;
  state.ciAttrs = {};
  state.ciCustomFields = [];
  $("ci-form-error").textContent = "";
  $("ci-modal-title").textContent = ciId ? "Edit configuration item" : "Add configuration item";
  $("ci-form").reset();

  populateSelect($("ci-type"), state.types.map((type) => ({
    value: type.id,
    label: type.name
  })), "Select a CI type");

  if (state.types.length === 0) {
    setError($("ci-form-error"), "Create a CI type before adding configuration items.");
  }

  if (ciId) {
    try {
      const ci = await api("cis.get", { id: ciId });
      $("ci-id").value = ci.id;
      $("ci-id-display").value = ci.id;
      $("ci-id-wrap").classList.remove("hidden");
      $("ci-name").value = ci.name;
      $("ci-type").value = ci.type_id;
      $("ci-description").value = ci.description || "";
      $("ci-environment").value = ci.environment || "";
      $("ci-status").value = ci.status || "";
      $("ci-criticality").value = ci.criticality || "";
      $("ci-business-service").value = ci.business_service || "";
      $("ci-technical-owner").value = ci.technical_owner || "";
      $("ci-support-team").value = ci.support_team || "";
      $("ci-hosting-location").value = ci.hosting_location || "";
      $("ci-external-id").value = ci.external_id || "";
      state.ciAttrs = ci.attributes || {};
      await loadCiTypeFields(ci.type_id);
      await loadCiAssignedIps(ci.id);
    } catch (error) {
      setError($("ci-form-error"), formatError(error));
    }
  } else {
    $("ci-id").value = "";
    $("ci-id-display").value = "";
    $("ci-id-wrap").classList.add("hidden");
    hide($("ci-assigned-ips-wrap"));
    clear($("ci-assigned-ips"));
    if (state.types.length > 0) {
      $("ci-type").value = state.types[0].id;
      await loadCiTypeFields(state.types[0].id);
    } else {
      clear($("ci-custom-fields"));
    }
  }
  show($("ci-modal"));
  $("ci-name").focus();
}

async function loadCiAssignedIps(ciId) {
  const wrap = $("ci-assigned-ips-wrap");
  const container = $("ci-assigned-ips");
  const empty = $("ci-assigned-ips-empty");
  clear(container);
  empty.textContent = "No IP addresses are assigned to this CI.";
  show(wrap);
  try {
    const result = await api("ipam.addresses_for_ci", { ci_id: ciId });
    const items = result.items || [];
    if (!items.length) {
      show(empty);
      return;
    }
    hide(empty);
    const tbody = el("tbody");
    for (const address of items) {
      const assignment = ipamAssignmentInfo(address.assignment);
      const ports = ipamAddressPorts(address);
      tbody.append(el("tr", {}, [
        el("td", {}, [
          el("div", { text: address.subnet_name || "Subnet" }),
          el("div", { class: "small-text muted mono", text: address.subnet_cidr || "" })
        ]),
        el("td", {}, el("span", { class: "mono", text: ipamAddressText(address) })),
        el("td", {}, el("span", { class: `badge ${assignment.css}`, text: assignment.label })),
        el("td", {}, el("span", {
          class: ports.length ? "mono ports-cell" : "",
          text: ports.length ? ports.join(", ") : "\u2014"
        })),
        el("td", { text: address.hostname || "\u2014" }),
        el("td", {}, el("button", {
          type: "button",
          class: "secondary small",
          text: "View",
          onclick: () => {
            closeModal("ci-modal");
            state.ipamSelectedSubnetId = address.subnet_id;
            activateTab("ipam");
          }
        }))
      ]));
    }
    container.append(el("div", { class: "table-wrap compact" },
      el("table", {}, [
        el("thead", {}, el("tr", {}, [
          el("th", { text: "Subnet" }),
          el("th", { text: "Address / range" }),
          el("th", { text: "Assignment" }),
          el("th", { text: "Ports" }),
          el("th", { text: "Hostname" }),
          el("th", { class: "actions-col", text: "Actions" })
        ])),
        tbody
      ])
    ));
  } catch (error) {
    show(empty);
    empty.textContent = formatError(error);
  }
}

async function loadCiTypeFields(typeId) {
  if (!typeId) {
    state.ciCustomFields = [];
    renderCustomFields(state.ciAttrs);
    return;
  }
  try {
    const detail = await api("types.get", { id: typeId });
    state.ciCustomFields = detail.fields || [];
    renderCustomFields(state.ciAttrs);
  } catch (error) {
    setError($("ci-form-error"), formatError(error));
  }
}

function renderCustomFields(attrs) {
  const container = $("ci-custom-fields");
  clear(container);
  const declared = new Set();

  for (const field of state.ciCustomFields) {
    declared.add(field.key);
    const inputId = `custom-${field.key}`;
    let input;
    if (field.field_type === "boolean") {
      input = el("select", { id: inputId });
      input.append(el("option", { value: "", text: "" }));
      input.append(el("option", { value: "true", text: "true" }));
      input.append(el("option", { value: "false", text: "false" }));
    } else if (field.field_type === "select" &&
               Array.isArray(field.options) && field.options.length > 0) {
      input = el("select", { id: inputId });
      input.append(el("option", { value: "", text: "" }));
      for (const option of field.options) {
        input.append(el("option", { value: String(option), text: String(option) }));
      }
    } else {
      input = el("input", {
        id: inputId,
        type: field.field_type === "number" ? "number" : field.field_type === "url" ? "url" : "text",
        step: field.field_type === "number" ? "any" : null,
        placeholder: field.field_type === "date" ? "YYYY-MM-DDTHH:MM:SSZ" : ""
      });
    }
    input.dataset.fieldKey = field.key;
    if (field.required) {
      input.required = true;
    }
    input.value = attrs[field.key] || "";
    container.append(el("div", {}, [
      el("label", { for: inputId, text: field.label + (field.required ? " *" : "") }),
      input
    ]));
  }

  const extraKeys = Object.keys(attrs).filter((key) => !declared.has(key));
  renderExtraAttrs(extraKeys.map((key) => ({ key, value: attrs[key] })));
}

function renderExtraAttrs(rows) {
  const container = $("ci-extra-attrs");
  clear(container);
  for (const row of rows) {
    container.append(extraAttrRow(row.key, row.value));
  }
  $("ci-extra-attrs-wrap").classList.remove("hidden");
}

function extraAttrRow(key = "", value = "") {
  const row = el("div", { class: "extra-attr-row" });
  const keyInput = el("input", {
    type: "text",
    placeholder: "custom_key",
    maxlength: "63",
    value: key
  });
  const valueInput = el("input", {
    type: "text",
    placeholder: "Value",
    maxlength: "4095",
    value: value
  });
  const remove = el("button", {
    type: "button",
    class: "danger small",
    text: "Remove",
    onclick: () => row.remove()
  });
  keyInput.dataset.extraKey = "true";
  valueInput.dataset.extraValue = "true";
  row.append(keyInput, valueInput, remove);
  return row;
}

function collectCiAttributes() {
  const attributes = {};
  for (const input of document.querySelectorAll("#ci-custom-fields [data-field-key]")) {
    if (input.value !== "") {
      attributes[input.dataset.fieldKey] = input.value;
    }
  }
  for (const row of document.querySelectorAll("#ci-extra-attrs .extra-attr-row")) {
    const key = row.querySelector("[data-extra-key]").value.trim();
    const value = row.querySelector("[data-extra-value]").value;
    if (key !== "") {
      attributes[key] = value;
    }
  }
  return attributes;
}

async function saveCi(event) {
  event.preventDefault();
  setError($("ci-form-error"), "");
  const id = $("ci-id").value;
  const params = {
    name: $("ci-name").value.trim(),
    type_id: $("ci-type").value,
    description: $("ci-description").value,
    environment: $("ci-environment").value,
    status: $("ci-status").value,
    criticality: $("ci-criticality").value,
    business_service: $("ci-business-service").value,
    technical_owner: $("ci-technical-owner").value,
    support_team: $("ci-support-team").value,
    hosting_location: $("ci-hosting-location").value,
    external_id: $("ci-external-id").value,
    attributes: collectCiAttributes()
  };
  if (!params.name || !params.type_id) {
    setError($("ci-form-error"), "CI name and CI type are required.");
    return;
  }
  const save = $("ci-save");
  save.disabled = true;
  try {
    if (id) {
      await api("cis.update", { id, ...params });
      toast("Configuration item updated.", "success");
    } else {
      await api("cis.create", params);
      toast("Configuration item created.", "success");
    }
    hide($("ci-modal"));
    await loadAll();
  } catch (error) {
    setError($("ci-form-error"), formatError(error));
  } finally {
    save.disabled = false;
  }
}

async function renderTypeList() {
  const container = $("type-list");
  clear(container);
  const groups = new Map();
  for (const type of state.types) {
    const category = type.category || "Uncategorised";
    if (!groups.has(category)) {
      groups.set(category, []);
    }
    groups.get(category).push(type);
  }
  const categories = [...groups.keys()].sort((a, b) => {
    if (a === "Uncategorised") return 1;
    if (b === "Uncategorised") return -1;
    const first = state.categories.find((item) => item.name === a);
    const second = state.categories.find((item) => item.name === b);
    const firstOrder = first ? first.sort_order : 100000;
    const secondOrder = second ? second.sort_order : 100000;
    if (firstOrder !== secondOrder) {
      return firstOrder - secondOrder;
    }
    return a.localeCompare(b);
  });
  for (const category of categories) {
    container.append(el("div", { class: "type-category-heading", text: category }));
    for (const type of groups.get(category)) {
      const button = el("button", {
        type: "button",
        class: type.id === state.selectedTypeId ? "active" : "",
        onclick: () => selectType(type.id)
      }, [
        el("span", { text: type.name }),
        el("span", { class: "count", text: type.icon || "" })
      ]);
      container.append(button);
    }
  }
}

async function selectType(typeId) {
  state.selectedTypeId = typeId;
  await renderTypeList();
  try {
    const detail = await api("types.get", { id: typeId });
    state.selectedType = detail;
    $("type-detail-name").textContent = detail.name;
    $("type-detail-description").textContent =
      [detail.category, detail.description].filter(Boolean).join(" \u00b7 ");
    $("type-detail-empty").classList.add("hidden");
    $("type-detail").classList.remove("hidden");
    renderFields(detail.fields || []);
    resetFieldForm();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderFields(fields) {
  const tbody = $("field-table");
  clear(tbody);
  for (const field of fields) {
    const edit = el("button", {
      type: "button",
      class: "secondary small",
      text: "Edit",
      onclick: () => editField(field)
    });
    const remove = el("button", {
      type: "button",
      class: "danger small",
      text: "Delete",
      onclick: () => deleteField(field)
    });
    tbody.append(el("tr", {}, [
      el("td", { text: field.key }),
      el("td", { text: field.label }),
      el("td", { text: field.field_type }),
      el("td", { text: field.required ? "Yes" : "No" }),
      el("td", {}, el("div", { class: "table-actions" }, [edit, remove]))
    ]));
  }
  $("field-empty").classList.toggle("hidden", fields.length !== 0);
}

function editField(field) {
  state.editingFieldId = field.id;
  $("field-id").value = field.id;
  $("field-key").value = field.key;
  $("field-key").readOnly = true;
  $("field-label").value = field.label;
  $("field-type").value = field.field_type;
  $("field-required").checked = Boolean(field.required);
  $("field-options").value = (field.options || []).join(", ");
  $("field-save").textContent = "Update field";
  $("field-cancel").classList.remove("hidden");
}

function resetFieldForm() {
  state.editingFieldId = null;
  $("field-id").value = "";
  $("field-key").value = "";
  $("field-key").readOnly = false;
  $("field-label").value = "";
  $("field-type").value = "text";
  $("field-required").checked = false;
  $("field-options").value = "";
  $("field-save").textContent = "Add field";
  $("field-cancel").classList.add("hidden");
}

async function saveField(event) {
  event.preventDefault();
  if (!state.selectedTypeId) {
    return;
  }
  const options = $("field-options").value
    .split(",")
    .map((value) => value.trim())
    .filter((value) => value !== "");
  const params = {
    type_id: state.selectedTypeId,
    key: $("field-key").value.trim(),
    label: $("field-label").value.trim(),
    field_type: $("field-type").value,
    required: $("field-required").checked,
    options
  };
  try {
    if (state.editingFieldId) {
      await api("types.field_update", { id: state.editingFieldId, ...params });
      toast("Field updated.", "success");
    } else {
      await api("types.field_add", params);
      toast("Field added.", "success");
    }
    await selectType(state.selectedTypeId);
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function deleteField(field) {
  const confirmed = await askConfirm(
    "Delete field",
    `Delete the field "${field.label}"? Existing attribute values are not deleted.`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("types.field_delete", { id: field.id });
    toast("Field deleted.", "success");
    await selectType(state.selectedTypeId);
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function openTypeModal(typeId = null) {
  const type = typeId ? state.types.find((item) => item.id === typeId) : null;
  $("type-form").reset();
  $("type-form-error").textContent = "";
  $("type-id").value = type ? type.id : "";
  $("type-name").value = type ? type.name : "";
  $("type-description").value = type ? type.description : "";
  $("type-icon").value = type ? type.icon : "";
  $("type-color").value = type ? type.color : "";
  {
    const select = $("type-category");
    clear(select);
    select.append(el("option", { value: "", text: "Uncategorised" }));
    for (const category of state.categories) {
      select.append(el("option", {
        value: category.id,
        text: category.name
      }));
    }
    select.value = type && type.category_id ? type.category_id : "";
  }
  $("type-modal-title").textContent = type ? "Edit CI type" : "Add CI type";
  show($("type-modal"));
  $("type-name").focus();
}

async function saveType(event) {
  event.preventDefault();
  setError($("type-form-error"), "");
  const id = $("type-id").value;
  const params = {
    name: $("type-name").value.trim(),
    description: $("type-description").value,
    icon: $("type-icon").value,
    color: $("type-color").value,
    category_id: $("type-category").value
  };
  try {
    let newId = id;
    if (id) {
      await api("types.update", { id, ...params });
      toast("CI type updated.", "success");
    } else {
      const result = await api("types.create", params);
      newId = result.id;
      toast("CI type created.", "success");
    }
    hide($("type-modal"));
    const selected = id || newId;
    await loadAll();
    if (selected) {
      await selectType(selected);
    }
  } catch (error) {
    setError($("type-form-error"), formatError(error));
  }
}

function renderCategoryTable() {
  const tbody = $("category-table");
  clear(tbody);
  for (const category of state.categories) {
    const edit = el("button", {
      type: "button",
      class: "secondary small",
      text: "Edit",
      onclick: () => editCategory(category)
    });
    const remove = el("button", {
      type: "button",
      class: "danger small",
      text: "Delete",
      onclick: () => deleteCategory(category)
    });
    tbody.append(el("tr", {}, [
      el("td", { text: category.name }),
      el("td", { text: category.description || "\u2014" }),
      el("td", { text: category.color || "\u2014" }),
      el("td", { text: String(category.sort_order) }),
      el("td", {}, el("div", { class: "table-actions" }, [edit, remove]))
    ]));
  }
  $("category-empty").classList.toggle("hidden", state.categories.length !== 0);
}

function resetCategoryForm() {
  $("category-form").reset();
  $("category-id").value = "";
  $("category-sort").value = "0";
  $("category-error").textContent = "";
  $("category-save").textContent = "Add category";
  $("category-cancel").classList.add("hidden");
}

function openCategoryModal() {
  renderCategoryTable();
  resetCategoryForm();
  show($("category-modal"));
  $("category-name").focus();
}

function editCategory(category) {
  $("category-id").value = category.id;
  $("category-name").value = category.name;
  $("category-description").value = category.description || "";
  $("category-color").value = category.color || "";
  $("category-sort").value = String(category.sort_order);
  $("category-error").textContent = "";
  $("category-save").textContent = "Save category";
  $("category-cancel").classList.remove("hidden");
}

async function saveCategory(event) {
  event.preventDefault();
  const id = $("category-id").value;
  const params = {
    name: $("category-name").value.trim(),
    description: $("category-description").value,
    color: $("category-color").value.trim(),
    sort_order: Number.parseInt($("category-sort").value, 10) || 0
  };
  try {
    if (id) {
      await api("categories.update", { id, ...params });
      toast("Category updated.", "success");
    } else {
      await api("categories.create", params);
      toast("Category created.", "success");
    }
    await loadAll();
    renderCategoryTable();
    resetCategoryForm();
  } catch (error) {
    $("category-error").textContent = formatError(error);
  }
}

async function deleteCategory(category) {
  const confirmed = await askConfirm(
    "Delete category",
    `Delete "${category.name}"? CI types in this category become uncategorised.`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("categories.delete", { id: category.id });
    await loadAll();
    renderCategoryTable();
    resetCategoryForm();
    toast("Category deleted.", "success");
  } catch (error) {
    $("category-error").textContent = formatError(error);
  }
}

async function deleteType() {  if (!state.selectedTypeId) {
    return;
  }
  const confirmed = await askConfirm(
    "Delete CI type",
    "Delete this CI type? It must not be in use by any configuration item.",
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("types.delete", { id: state.selectedTypeId });
    state.selectedTypeId = null;
    state.selectedType = null;
    $("type-detail").classList.add("hidden");
    $("type-detail-empty").classList.remove("hidden");
    toast("CI type deleted.", "success");
    await loadAll();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function impactLabel(value) {
  const option = IMPACT_OPTIONS.find((item) => item.value === value);
  return option ? option.label : value;
}

function updateRelationshipImpactHint() {
  $("rel-impact-hint").textContent =
    IMPACT_HINTS[$("rel-impact").value] || "";
}

function updateRelationshipImpactDefault() {
  const type = state.relTypes.find((item) => item.id === $("rel-type").value);
  if (type && type.default_impact) {
    $("rel-impact").value = type.default_impact;
  }
  updateRelationshipImpactHint();
}

function renderRelationshipSelects() {
  populateSelect($("rel-source"), state.cis.map((ci) => ({
    value: ci.id,
    label: `${ci.name} (${ci.type_name})`
  })), "Select source CI");
  populateSelect($("rel-target"), state.cis.map((ci) => ({
    value: ci.id,
    label: `${ci.name} (${ci.type_name})`
  })), "Select target CI");
  populateSelect($("rel-type"), state.relTypes.map((type) => ({
    value: type.id,
    label: type.name.replaceAll("_", " ")
  })), "Select relationship");
}

function renderRelationships() {
  const tbody = $("relationship-table");
  clear(tbody);
  for (const rel of state.rels) {
    const remove = el("button", {
      type: "button",
      class: "danger small",
      text: "Delete",
      onclick: () => deleteRelationship(rel)
    });
    const impact = el("select", {
      class: "impact-select",
      "aria-label": `Impact for ${rel.source_name} to ${rel.target_name}`,
      onchange: (event) => setRelationshipImpact(rel, event.target.value)
    });
    for (const option of IMPACT_OPTIONS) {
      impact.append(el("option", { value: option.value, text: option.label }));
    }
    impact.value = rel.impact || "availability";
    tbody.append(el("tr", {}, [
      el("td", { text: rel.source_name }),
      el("td", { text: rel.type_name.replaceAll("_", " ") }),
      el("td", { text: rel.target_name }),
      el("td", {}, impact),
      el("td", { text: rel.description || "\u2014" }),
      el("td", {}, el("div", { class: "table-actions" }, [remove]))
    ]));
  }
  $("relationship-empty").classList.toggle("hidden", state.rels.length !== 0);
}

async function setRelationshipImpact(rel, impact) {
  try {
    await api("relationships.set_impact", { id: rel.id, impact });
    rel.impact = impact;
    toast(`Impact set to ${impactLabel(impact)}.`, "success");
  } catch (error) {
    toast(formatError(error), "error");
    await loadRelationships();
  }
}

async function saveRelationship(event) {
  event.preventDefault();
  try {
    await api("relationships.create", {
      source_id: $("rel-source").value,
      type_id: $("rel-type").value,
      target_id: $("rel-target").value,
      impact: $("rel-impact").value,
      description: $("rel-description").value
    });
    $("rel-description").value = "";
    toast("Relationship added.", "success");
    await loadRelationships();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function deleteRelationship(rel) {
  const confirmed = await askConfirm(
    "Delete relationship",
    `Delete "${rel.source_name} ${rel.type_name.replaceAll("_", " ")} ${rel.target_name}"?`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("relationships.delete", { id: rel.id });
    toast("Relationship deleted.", "success");
    await loadRelationships();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderMapRelTypes() {
  const container = $("map-rel-types");
  clear(container);
  if (!state.mapRelTypesInitialized) {
    for (const type of state.relTypes) {
      state.mapRelTypes.add(type.name);
    }
    state.mapRelTypesInitialized = true;
  }
  for (const type of state.relTypes) {
    const checkbox = el("input", {
      type: "checkbox",
      checked: state.mapRelTypes.has(type.name),
      onchange: (event) => {
        if (event.target.checked) {
          state.mapRelTypes.add(type.name);
        } else {
          state.mapRelTypes.delete(type.name);
        }
      }
    });
    container.append(el("label", { class: "check-row" }, [
      checkbox,
      el("span", { text: type.name.replaceAll("_", " ") })
    ]));
  }
}

function renderMapImpacts() {
  const container = $("map-impacts");
  clear(container);
  for (const option of IMPACT_OPTIONS) {
    const checkbox = el("input", {
      type: "checkbox",
      checked: state.mapImpacts.has(option.value),
      onchange: (event) => {
        if (event.target.checked) {
          state.mapImpacts.add(option.value);
        } else {
          state.mapImpacts.delete(option.value);
        }
      }
    });
    container.append(el("label", { class: "check-row" }, [
      checkbox,
      el("span", { text: option.label })
    ]));
  }
}

function renderMapCiList() {
  const container = $("map-ci-list");
  const filter = $("map-search").value.trim().toLowerCase();
  clear(container);
  for (const ci of state.cis) {
    if (filter && !`${ci.name} ${ci.type_name}`.toLowerCase().includes(filter)) {
      continue;
    }
    const checkbox = el("input", {
      type: "checkbox",
      checked: state.mapNodeIds.has(ci.id),
      onchange: (event) => {
        if (event.target.checked) {
          state.mapNodeIds.add(ci.id);
        } else {
          state.mapNodeIds.delete(ci.id);
        }
      }
    });
    container.append(el("label", { class: "check-row" }, [
      checkbox,
      el("span", { text: ci.name }),
      el("small", { text: ci.type_name })
    ]));
  }
  if (container.childElementCount === 0) {
    container.append(el("p", { class: "empty", text: "No matching CIs." }));
  }
}

function selectedRelationshipTypes() {
  const values = [...state.mapRelTypes];
  return values.length > 0 ? values : ["__none__"];
}

function selectedImpacts() {
  const values = [...state.mapImpacts];
  return values.length > 0 ? values : ["__none__"];
}

async function generateMap() {
  const ids = [...state.mapNodeIds];
  if (ids.length === 0) {
    toast("Select at least one CI.", "error");
    return;
  }
  const params = {
    ids,
    depth: Number($("map-depth").value),
    direction: $("map-direction").value,
    relationship_types: selectedRelationshipTypes(),
    impacts: selectedImpacts()
  };
  try {
    const graph = await api("graph.dependencies", params);
    state.mapGraph = graph;
    state.mapParams = params;
    renderMapGraph(graph);
    $("map-export").disabled = false;
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderMapGraph(graph) {
  const wrap = $("map-svg-wrap");
  clear(wrap);
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  if (nodes.length === 0) {
    $("map-empty").classList.remove("hidden");
    hide(wrap);
    return;
  }
  $("map-empty").classList.add("hidden");
  show(wrap);

  const byDepth = new Map();
  let maxDepth = 0;
  for (const node of nodes) {
    const list = byDepth.get(node.depth) || [];
    list.push(node);
    byDepth.set(node.depth, list);
    maxDepth = Math.max(maxDepth, node.depth);
  }

  const width = 90 + (maxDepth + 1) * 250;
  const height = Math.max(440, 110 + Math.max(...[...byDepth.values()].map((list) => list.length)) * 102);
  const positions = new Map();
  const svg = svgEl("svg", {
    class: "graph-svg",
    viewBox: `0 0 ${width} ${height}`,
    width: "100%",
    height: String(height),
    role: "img",
    "aria-label": "Dependency graph"
  });

  const defs = svgEl("defs");
  const marker = svgEl("marker", {
    id: "arrow-head",
    markerWidth: "10",
    markerHeight: "7",
    refX: "9",
    refY: "3.5",
    orient: "auto"
  });
  marker.append(svgEl("path", {
    d: "M 0 0 L 10 3.5 L 0 7 z",
    class: "arrow-head"
  }));
  defs.append(marker);
  svg.append(defs);

  for (const [depth, list] of [...byDepth.entries()].sort((a, b) => a[0] - b[0])) {
    list.forEach((node, index) => {
      positions.set(node.id, {
        x: 30 + depth * 250,
        y: 30 + index * 102,
        width: 190,
        height: 62
      });
    });
  }

  for (const edge of edges) {
    const source = positions.get(edge.source);
    const target = positions.get(edge.target);
    const impact = edge.impact || "availability";
    if (!source || !target) {
      continue;
    }
    let x1;
    let y1;
    let x2;
    let y2;
    if (source.x + source.width < target.x) {
      x1 = source.x + source.width;
      y1 = source.y + source.height / 2;
      x2 = target.x;
      y2 = target.y + target.height / 2;
    } else if (target.x + target.width < source.x) {
      x1 = source.x;
      y1 = source.y + source.height / 2;
      x2 = target.x + target.width;
      y2 = target.y + target.height / 2;
    } else {
      x1 = source.x + source.width / 2;
      y1 = source.y + source.height;
      x2 = target.x + target.width / 2;
      y2 = target.y;
    }
    const dx = Math.max(40, Math.abs(x2 - x1) / 2);
    const path = svgEl("path", {
      class: `graph-edge impact-${impact}`,
      d: `M ${x1} ${y1} C ${x1 + (x2 > x1 ? dx : -dx)} ${y1}, ${x2 - (x2 > x1 ? dx : -dx)} ${y2}, ${x2} ${y2}`,
      "marker-end": "url(#arrow-head)"
    });
    svg.append(path);
    const label = svgEl("text", {
      class: "edge-label",
      x: (x1 + x2) / 2,
      y: (y1 + y2) / 2 - 5,
      "text-anchor": "middle"
    });
    label.textContent = `${edge.type_name.replaceAll("_", " ")} · ${impact}`;
    svg.append(label);
  }

  for (const node of nodes) {
    const position = positions.get(node.id);
    if (!position) {
      continue;
    }
    const group = svgEl("g", {
      class: node.seed ? "graph-node seed" : "graph-node",
      tabindex: "0",
      role: "button"
    });
    const title = svgEl("title", {});
    title.textContent = `${node.name} — ${node.type_name}`;
    group.append(title);
    group.append(svgEl("rect", {
      x: position.x,
      y: position.y,
      width: position.width,
      height: position.height,
      rx: "9"
    }));
    const name = svgEl("text", {
      x: position.x + 12,
      y: position.y + 25
    });
    name.textContent = node.name;
    group.append(name);
    const type = svgEl("text", {
      x: position.x + 12,
      y: position.y + 44,
      class: "type"
    });
    type.textContent = node.type_name;
    group.append(type);
    group.addEventListener("click", () => openCiModal(node.id));
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openCiModal(node.id);
      }
    });
    svg.append(group);
  }

  wrap.append(svg);
  const warning = $("map-warning");
  if (graph.truncated) {
    warning.textContent = "The graph was truncated because it exceeded the safety limit.";
    warning.classList.remove("hidden");
  } else {
    warning.classList.add("hidden");
  }
}

async function exportDrawio() {
  if (!state.mapParams) {
    return;
  }
  try {
    const result = await api("graph.save_drawio", {
      ...state.mapParams,
      name: "Dependency map"
    });
    if (result && result.saved) {
      toast(`Saved ${result.path}`, "success");
    } else {
      toast("Export canceled.", "info");
    }
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function readFileText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(reader.error || new Error("Cannot read the selected file."));
    reader.readAsText(file, "utf-8");
  });
}

async function readImportFile() {
  const file = $("import-file").files[0];
  if (!file) {
    state.importContent = "";
    state.importName = "";
    $("import-file-name").textContent = "No file selected.";
    return;
  }
  if (file.size > 20 * 1024 * 1024) {
    state.importContent = "";
    state.importName = "";
    $("import-file-name").textContent = "File is larger than the 20 MiB import limit.";
    $("import-error").textContent = "Choose a file smaller than 20 MiB.";
    $("import-commit").disabled = true;
    return;
  }
  state.importName = file.name;
  try {
    state.importContent = await readFileText(file);
  } catch (error) {
    state.importContent = "";
    $("import-file-name").textContent = "Cannot read the selected file.";
    $("import-error").textContent = formatError(error);
    return;
  }
  $("import-file-name").textContent = `${file.name} (${file.size.toLocaleString()} bytes)`;

  const lower = file.name.toLowerCase();
  const current = $("import-format").value;
  if (lower.endsWith(".tsv") || lower.endsWith(".txt")) {
    $("import-format").value = current.startsWith("rel") ? "rel_tsv" : "ci_tsv";
  } else if (lower.endsWith(".csv")) {
    $("import-format").value = current.startsWith("rel") ? "rel_csv" : "ci_csv";
  }
  $("import-commit").disabled = true;
  $("import-report").replaceChildren(el("p", { class: "muted", text: "Preview the file to validate it." }));
  $("import-error").textContent = "";
}

function importParams() {
  return {
    format: $("import-format").value,
    content: state.importContent,
    create_missing_types: $("import-create-types").checked,
    duplicate_policy: $("import-duplicates").value
  };
}

function renderImportReport(report) {
  const container = $("import-report");
  clear(container);
  const summary = el("div", { class: "report-summary" });
  const stats = [
    ["Rows", report.rows],
    ["Create", report.created],
    ["Update", report.updated],
    ["Skip", report.skipped],
    ["Errors", report.error_count]
  ];
  for (const [label, value] of stats) {
    summary.append(el("div", { class: "report-stat" }, [
      el("span", { text: label }),
      el("strong", { text: String(value) })
    ]));
  }
  summary.append(el("div", { class: "report-stat" }, [
    el("span", { text: "New types" }),
    el("strong", { text: String(report.type_create) })
  ]));
  container.append(summary);

  if (report.committed) {
    container.append(el("p", { class: "success-text", text: "Import committed successfully." }));
  } else if (report.error_count === 0) {
    container.append(el("p", { class: "muted", text: "Validation passed. Review the counts, then commit." }));
  }

  if (report.errors && report.errors.length > 0) {
    const wrap = el("div", { class: "report-errors" });
    const table = el("table");
    table.append(el("thead", {}, el("tr", {}, [
      el("th", { text: "Line" }),
      el("th", { text: "Column" }),
      el("th", { text: "Message" })
    ])));
    const tbody = el("tbody");
    for (const entry of report.errors) {
      tbody.append(el("tr", {}, [
        el("td", { text: String(entry.line) }),
        el("td", { text: entry.column || "\u2014" }),
        el("td", { text: entry.message })
      ]));
    }
    table.append(tbody);
    wrap.append(table);
    container.append(wrap);
    if (report.errors_truncated) {
      container.append(el("p", { class: "hint", text: "Additional errors were omitted." }));
    }
  }
}

async function previewImport() {
  $("import-error").textContent = "";
  if (!state.importContent) {
    $("import-error").textContent = "Choose an import file first.";
    return;
  }
  try {
    const report = await api("import.preview", importParams());
    renderImportReport(report);
    $("import-commit").disabled = report.error_count !== 0;
    if (report.error_count !== 0) {
      toast("Validation found errors. Fix the file and preview again.", "error");
    }
  } catch (error) {
    $("import-commit").disabled = true;
    $("import-error").textContent = formatError(error);
  }
}

async function commitImport() {
  $("import-error").textContent = "";
  if (!state.importContent) {
    $("import-error").textContent = "Choose an import file first.";
    return;
  }
  const button = $("import-commit");
  button.disabled = true;
  let committed = false;
  try {
    const report = await api("import.commit", importParams());
    renderImportReport(report);
    committed = Boolean(report.committed);
    if (committed) {
      toast("Import committed.", "success");
      await loadAll();
    } else {
      toast("Import was not committed. Review the errors.", "error");
    }
  } catch (error) {
    $("import-error").textContent = formatError(error);
  } finally {
    button.disabled = committed;
  }
}

function renderAudit() {
  const tbody = $("audit-table");
  clear(tbody);
  for (const entry of state.auditEntries) {
    tbody.append(el("tr", {}, [
      el("td", { text: scanTimestamp(entry.ts) }),
      el("td", { text: entry.action }),
      el("td", { text: entry.entity_type }),
      el("td", {}, el("code", { text: entry.entity_id || "\u2014" })),
      el("td", {}, el("span", {
        class: "audit-detail",
        title: entry.detail || "",
        text: entry.detail || "\u2014"
      }))
    ]));
  }
  $("audit-empty").classList.toggle("hidden", state.auditEntries.length !== 0);
  const start = state.auditTotal === 0 ? 0 : state.auditOffset + 1;
  const end = Math.min(state.auditOffset + state.auditEntries.length,
                       state.auditTotal);
  $("audit-page").textContent =
    `${start}\u2013${end} of ${state.auditTotal}`;
  $("audit-prev").disabled = state.auditOffset <= 0;
  $("audit-next").disabled =
    state.auditOffset + state.auditEntries.length >= state.auditTotal;
}

async function loadAudit() {
  try {
    const result = await api("audit.list", {
      limit: state.auditLimit,
      offset: state.auditOffset
    });
    state.auditEntries = result.items || [];
    state.auditTotal = result.total || 0;
    state.auditOffset = result.offset || 0;
    renderAudit();
  } catch (error) {
    $("audit-status").textContent = formatError(error);
  }
}

async function verifyAudit() {
  $("audit-status").textContent = "Verifying chain...";
  try {
    const result = await api("audit.verify");
    $("audit-status").textContent = result.valid
      ? `Audit chain verified: ${result.count} entries.`
      : "Audit chain verification FAILED.";
    toast(result.valid ? "Audit chain verified." : "Audit chain is invalid.",
          result.valid ? "success" : "error");
  } catch (error) {
    $("audit-status").textContent = formatError(error);
  }
}

function renderScanTypes() {
  const select = $("scan-type");
  if (!select) {
    return;
  }
  const previous = select.value;
  clear(select);
  if (!state.types.length) {
    select.append(el("option", { value: "", text: "No CI types available" }));
    select.disabled = true;
    return;
  }
  select.disabled = false;
  for (const type of state.types) {
    select.append(el("option", {
      value: type.id,
      text: type.category ? `${type.category} / ${type.name}` : type.name
    }));
  }
  if (previous && [...select.options].some((option) => option.value === previous)) {
    select.value = previous;
  } else {
    select.value = state.types[0].id;
  }
}

function scanTimestamp(value) {
  if (!value) {
    return "\u2014";
  }
  return value.replace("T", " ").replace("Z", " UTC");
}

function renderScanJobSelect(preferredId = null) {
  const select = $("scan-job-select");
  const previous = preferredId || select.value;
  clear(select);
  if (!state.scanJobs.length) {
    select.append(el("option", { value: "", text: "No staged scans" }));
    select.disabled = true;
    return;
  }
  select.disabled = false;
  for (const job of state.scanJobs) {
    const pending = job.pending_count === 1
      ? "1 pending"
      : `${job.pending_count} pending`;
    select.append(el("option", {
      value: job.job_id,
      text: `${job.target} \u00b7 ${scanTimestamp(job.started_at)} \u00b7 ${pending}`
    }));
  }
  if (previous && [...select.options].some((option) => option.value === previous)) {
    select.value = previous;
  } else if (state.scanJobs.length) {
    select.value = state.scanJobs[0].job_id;
  }
}

async function loadScanJobs(preferredId = null) {
  try {
    const result = await api("scan.jobs");
    state.scanJobs = result.items || [];
    let selected = preferredId || state.scanJobId;
    if (!selected || !state.scanJobs.some((job) => job.job_id === selected)) {
      const pending = state.scanJobs.find((job) => job.pending_count > 0);
      selected = pending ? pending.job_id : (state.scanJobs[0] || {}).job_id;
    }
    renderScanJobSelect(selected || null);
    if (selected) {
      await loadScanJob(selected);
    } else {
      state.scanResult = null;
      state.scanJobId = null;
      state.scanSelected.clear();
      state.scanActions = {};
      renderScanResults();
    }
  } catch (error) {
    $("scan-error").textContent = formatError(error);
  }
}

async function loadScanJob(jobId) {
  try {
    const result = await api("scan.job", { job_id: jobId });
    if (state.scanJobId !== jobId) {
      state.scanActions = {};
    }
    state.scanResult = result;
    state.scanJobId = jobId;
    state.scanSelected = new Set(
      (result.hosts || [])
        .filter((host) => host.review_status === "pending" &&
                          (!host.matches || host.matches.length === 0))
        .map((host) => host.asset_id)
    );
    for (const host of result.hosts || []) {
      if (!state.scanActions[host.asset_id]) {
        state.scanActions[host.asset_id] =
          host.matches && host.matches.length ? "ignore" : "create";
      }
    }
    renderScanJobSelect(jobId);
    renderScanResults();
    if (result.status === "running" && !state.scanPoll) {
      setScanRunning(true);
      pollScan(jobId);
    }
  } catch (error) {
    $("scan-error").textContent = formatError(error);
  }
}

function renderScanMatch(host) {
  if (!host.matches || !host.matches.length) {
    return el("span", { class: "muted", text: "No match" });
  }
  const wrap = el("div", { class: "scan-matches" });
  for (const match of host.matches) {
    wrap.append(el("div", {
      text: `${match.ci_name} (${match.reasons})`
    }));
  }
  return wrap;
}

function renderScanResults() {
  const result = state.scanResult;
  if (!result) {
    hide($("scan-results"));
    show($("scan-empty"));
    $("scan-import-error").textContent = "";
    return;
  }
  show($("scan-results"));
  hide($("scan-empty"));

  const pending = (result.hosts || []).filter(
    (host) => host.review_status === "pending"
  );
  const summary = $("scan-summary");
  clear(summary);
  const heading = el("p");
  heading.append(el("strong", {
    text: `${result.host_count} discovered ${result.host_count === 1 ? "host" : "hosts"}`
  }));
  heading.append(document.createTextNode(` \u00b7 target `));
  heading.append(el("code", { text: result.target }));
  heading.append(document.createTextNode(
    ` \u00b7 ${result.status || "completed"} \u00b7 ${pending.length} pending review`
  ));
  summary.append(heading);
  const flags = [];
  if (result.service_detection) flags.push("service detection");
  if (result.os_detection) flags.push("OS detection");
  summary.append(el("p", {
    class: "muted",
    text: `Started ${scanTimestamp(result.started_at)} \u00b7 finished ${scanTimestamp(result.finished_at)}${flags.length ? ` \u00b7 ${flags.join(", ")}` : ""}`
  }));
  if (result.command) {
    summary.append(el("code", { class: "scan-command", text: result.command }));
  }
  if (result.error) {
    summary.append(el("p", { class: "error", text: result.error }));
  }
  if (result.truncated) {
    summary.append(el("p", {
      class: "warning",
      text: "The result set reached the host limit and was truncated."
    }));
  }

  const tbody = $("scan-table");
  clear(tbody);
  if (!pending.length) {
    tbody.append(el("tr", {}, el("td", {
      class: "scan-table-empty",
      colspan: "5",
      text: "All discovered hosts have been reviewed."
    })));
  }
  for (const host of pending) {
    const checked = state.scanSelected.has(host.asset_id);
    const action = state.scanActions[host.asset_id] || "create";
    const actionSelect = el("select", {
      class: "scan-action",
      "aria-label": `Action for ${host.ip_address}`,
      onchange: (event) => {
        state.scanActions[host.asset_id] = event.target.value;
      }
    });
    actionSelect.append(el("option", {
      value: "create",
      selected: action === "create",
      text: "Create new CI"
    }));
    for (const match of host.matches || []) {
      const value = `merge:${match.ci_id}`;
      actionSelect.append(el("option", {
        value,
        selected: action === value,
        text: `Merge \u2192 ${match.ci_name}`
      }));
    }
    actionSelect.append(el("option", {
      value: "ignore",
      selected: action === "ignore",
      text: "Ignore"
    }));
    actionSelect.value = action;
    const ports = Array.isArray(host.open_ports)
      ? host.open_ports.join(", ")
      : (host.open_ports || "");
    const services = host.services || "";
    tbody.append(el("tr", {}, [
      el("td", { class: "checkbox-col" }, el("input", {
        type: "checkbox",
        checked,
        "aria-label": `Select ${host.ip_address}`,
        onchange: (event) => toggleScanHost(host.asset_id, event.target.checked)
      })),
      el("td", {}, [
        el("div", { class: "scan-host-name", text: host.hostname || host.ip_address }),
        el("div", {
          class: "scan-host-sub",
          text: `${host.ip_address}${host.os_guess ? ` \u00b7 ${host.os_guess}` : ""}`
        })
      ]),
      el("td", {}, [
        el("div", { class: "scan-port-list", text: ports || "\u2014" }),
        services ? el("div", { class: "scan-service-list", text: services }) : null
      ]),
      el("td", {}, renderScanMatch(host)),
      el("td", { class: "scan-action-col" }, actionSelect)
    ]));
  }

  const total = pending.length;
  const selected = state.scanSelected.size;
  const selectAll = $("scan-select-all");
  selectAll.checked = total > 0 && selected === total;
  selectAll.indeterminate = selected > 0 && selected < total;
  $("scan-import").disabled = selected === 0 || state.types.length === 0;
}

function toggleScanHost(assetId, checked) {
  if (checked) {
    state.scanSelected.add(assetId);
  } else {
    state.scanSelected.delete(assetId);
  }
  renderScanResults();
}

function toggleAllScan(checked) {
  state.scanSelected.clear();
  if (checked && state.scanResult) {
    for (const host of state.scanResult.hosts || []) {
      if (host.review_status === "pending") {
        state.scanSelected.add(host.asset_id);
      }
    }
  }
  renderScanResults();
}

function setScanRunning(running) {
  $("scan-run").disabled = running;
  $("scan-cancel").classList.toggle("hidden", !running);
  if (!running) {
    $("scan-status").textContent = "";
  }
}

function pollScan(jobId) {
  window.clearTimeout(state.scanPoll);
  state.scanPoll = window.setTimeout(async () => {
    if (state.scanJobId !== jobId) {
      return;
    }
    try {
      const result = await api("scan.status", { job_id: jobId });
      if (result.status === "running") {
        $("scan-status").textContent = "Scan running...";
        pollScan(jobId);
        return;
      }
      setScanRunning(false);
      $("scan-status").textContent = "";
      await loadScanJobs(jobId);
      if (result.status === "completed") {
        toast(`Scan completed: ${result.host_count} host(s) staged.`, "success");
      } else if (result.status === "cancelled") {
        toast("Scan cancelled.", "info");
      } else {
        $("scan-error").textContent = result.error || "Scan failed.";
      }
    } catch (error) {
      setScanRunning(false);
      $("scan-error").textContent = formatError(error);
    }
  }, 1000);
}

async function runScan(event) {
  event.preventDefault();
  $("scan-error").textContent = "";
  $("scan-import-error").textContent = "";
  const target = $("scan-target").value.trim();
  const ports = $("scan-ports").value.trim();
  const authorized = $("scan-authorized").checked;
  const serviceDetection = $("scan-service-detection").checked;
  const osDetection = $("scan-os-detection").checked;
  const timeoutSeconds = Number.parseInt($("scan-timeout").value, 10);
  if (!target) {
    $("scan-error").textContent = "Enter an IPv4 address or CIDR.";
    return;
  }
  if (!ports) {
    $("scan-error").textContent = "Enter at least one TCP port.";
    return;
  }
  if (!authorized) {
    $("scan-error").textContent = "Confirm that you are authorised to scan the target.";
    return;
  }
  if (!Number.isFinite(timeoutSeconds)) {
    $("scan-error").textContent = "Enter a valid timeout in seconds.";
    return;
  }

  setScanRunning(true);
  $("scan-status").textContent = "Starting scan...";
  try {
    const result = await api("scan.start", {
      target,
      ports,
      timeout_seconds: timeoutSeconds,
      service_detection: serviceDetection,
      os_detection: osDetection,
      authorized: true
    });
    state.scanJobId = result.job_id;
    state.scanResult = null;
    state.scanSelected.clear();
    state.scanActions = {};
    renderScanResults();
    $("scan-authorized").checked = false;
    pollScan(result.job_id);
    await loadScanJobs(result.job_id);
  } catch (error) {
    setScanRunning(false);
    $("scan-error").textContent = formatError(error);
  }
}

async function cancelScan() {
  if (!state.scanJobId) {
    return;
  }
  try {
    await api("scan.cancel", { job_id: state.scanJobId });
    $("scan-status").textContent = "Cancelling scan...";
  } catch (error) {
    $("scan-error").textContent = formatError(error);
  }
}

async function discardScan() {
  if (!state.scanJobId) {
    return;
  }
  const confirmed = await askConfirm(
    "Discard staged scan",
    "Discard this staged scan and all unreviewed results? Imported CIs are not affected.",
    "Discard"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("scan.discard", { job_id: state.scanJobId });
    state.scanResult = null;
    state.scanJobId = null;
    state.scanSelected.clear();
    state.scanActions = {};
    await loadScanJobs();
    toast("Staged scan discarded.", "success");
  } catch (error) {
    $("scan-error").textContent = formatError(error);
  }
}

async function importScanResults() {
  $("scan-import-error").textContent = "";
  if (!state.scanResult || !state.scanJobId) {
    return;
  }
  const typeId = $("scan-type").value;
  const overwrite = $("scan-overwrite").checked;
  const hosts = (state.scanResult.hosts || []).filter(
    (host) => host.review_status === "pending" &&
              state.scanSelected.has(host.asset_id)
  );
  if (!hosts.length) {
    $("scan-import-error").textContent = "Select at least one discovered host.";
    return;
  }
  const decisions = [];
  let needsType = false;
  for (const host of hosts) {
    const action = state.scanActions[host.asset_id] || "create";
    if (action === "create") {
      needsType = true;
      decisions.push({ asset_id: host.asset_id, action: "create" });
    } else if (action === "ignore") {
      decisions.push({ asset_id: host.asset_id, action: "ignore" });
    } else if (action.startsWith("merge:")) {
      decisions.push({
        asset_id: host.asset_id,
        action: "merge",
        ci_id: action.slice("merge:".length),
        overwrite
      });
    }
  }
  if (needsType && !typeId) {
    $("scan-import-error").textContent = "Choose a CI type for new records.";
    return;
  }
  const button = $("scan-import");
  button.disabled = true;
  try {
    const outcome = await api("scan.import", {
      job_id: state.scanJobId,
      type_id: typeId || "",
      decisions
    });
    if (outcome.failed) {
      const failures = (outcome.items || [])
        .filter((item) => !item.ok)
        .slice(0, 5)
        .map((item) => `${item.ip_address || item.asset_id || "host"}: ${item.error || "failed"}`);
      $("scan-import-error").textContent =
        `${outcome.failed} action(s) failed. ${failures.join(" ")}`;
    }
    toast(
      `${outcome.created} created, ${outcome.merged} merged, ${outcome.ignored} ignored.`,
      outcome.failed ? "error" : "success"
    );
    await loadScanJobs(state.scanJobId);
    await loadCis();
    await loadRelationships();
  } catch (error) {
    $("scan-import-error").textContent = formatError(error);
  } finally {
    button.disabled = false;
    renderScanResults();
  }
}

function xmlEscape(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function serializeDiagram(diagram) {
  let cells = '<mxCell id="0"/><mxCell id="1" parent="0"/>';
  for (const node of diagram.nodes) {
    cells += `<mxCell id="ci-${xmlEscape(node.id)}" value="${xmlEscape(node.name)}" style="rounded=1;whiteSpace=wrap;html=1;" vertex="1" parent="1" cmdbTypeName="${xmlEscape(node.type_name || "")}"><mxGeometry x="${Math.round(node.x)}" y="${Math.round(node.y)}" width="180" height="64" as="geometry"/></mxCell>`;
  }
  for (const edge of diagram.edges) {
    cells += `<mxCell id="edge-${xmlEscape(edge.id)}" value="${xmlEscape(edge.type_name)}" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;" edge="1" parent="1" source="ci-${xmlEscape(edge.source)}" target="ci-${xmlEscape(edge.target)}" cmdbTypeId="${xmlEscape(edge.type_id)}"><mxGeometry relative="1" as="geometry"/></mxCell>`;
  }
  return `<mxfile host="cmdb-lite" type="device"><diagram id="${xmlEscape(diagram.id || "new")}" name="${xmlEscape(diagram.name)}"><mxGraphModel dx="1000" dy="700" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1000" pageHeight="700" math="0" shadow="0"><root>${cells}</root></mxGraphModel></diagram></mxfile>`;
}

function parseDiagram(xml) {
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  if (doc.getElementsByTagName("parsererror").length) {
    throw new Error("Cannot parse diagram XML");
  }
  const diagram = { id: "", name: "", nodes: [], edges: [] };
  const cells = [...doc.getElementsByTagName("mxCell")];
  for (const cell of cells) {
    if (cell.getAttribute("vertex") === "1") {
      const id = cell.getAttribute("id") || "";
      if (!id.startsWith("ci-")) {
        continue;
      }
      const geometry = cell.getElementsByTagName("mxGeometry")[0];
      const ciId = id.slice(3);
      const ci = state.cis.find((item) => item.id === ciId);
      diagram.nodes.push({
        id: ciId,
        name: cell.getAttribute("value") || (ci ? ci.name : ciId),
        type_name: cell.getAttribute("cmdbTypeName") || (ci ? ci.type_name : ""),
        x: geometry ? Number(geometry.getAttribute("x")) || 0 : 0,
        y: geometry ? Number(geometry.getAttribute("y")) || 0 : 0
      });
    } else if (cell.getAttribute("edge") === "1") {
      const id = cell.getAttribute("id") || "";
      const source = (cell.getAttribute("source") || "").replace(/^ci-/, "");
      const target = (cell.getAttribute("target") || "").replace(/^ci-/, "");
      if (!source || !target) {
        continue;
      }
      diagram.edges.push({
        id: id.replace(/^edge-/, ""),
        source,
        target,
        type_id: cell.getAttribute("cmdbTypeId") || "",
        type_name: cell.getAttribute("value") || ""
      });
    }
  }
  return diagram;
}

function renderDiagramSelects() {
  const select = $("diagram-select");
  const previous = select.value;
  clear(select);
  if (!state.diagrams.length) {
    select.append(el("option", { value: "", text: "No saved diagrams" }));
    select.disabled = true;
  } else {
    select.disabled = false;
    for (const diagram of state.diagrams) {
      select.append(el("option", { value: diagram.id, text: diagram.name }));
    }
    if (previous && [...select.options].some((option) => option.value === previous)) {
      select.value = previous;
    } else {
      select.value = state.diagrams[0].id;
    }
  }

  const ciSelect = $("diagram-ci-select");
  const previousCi = ciSelect.value;
  clear(ciSelect);
  for (const ci of state.cis) {
    ciSelect.append(el("option", {
      value: ci.id,
      text: `${ci.name} \u00b7 ${ci.type_name || ""}`
    }));
  }
  if (previousCi && [...ciSelect.options].some((option) => option.value === previousCi)) {
    ciSelect.value = previousCi;
  }

  const relSelect = $("diagram-rel-type");
  const previousRel = relSelect.value;
  clear(relSelect);
  for (const rel of state.relTypes) {
    relSelect.append(el("option", { value: rel.id, text: rel.name }));
  }
  if (previousRel && [...relSelect.options].some((option) => option.value === previousRel)) {
    relSelect.value = previousRel;
  }
}

async function loadDiagrams() {
  try {
    const result = await api("diagrams.list");
    state.diagrams = result.items || [];
    renderDiagramSelects();
    if (state.diagram && state.diagram.id &&
        state.diagrams.some((item) => item.id === state.diagram.id)) {
      return;
    }
    if (state.diagrams.length) {
      await loadDiagram(state.diagrams[0].id);
    } else {
      newDiagram();
    }
  } catch (error) {
    $("diagram-error").textContent = formatError(error);
  }
}

async function loadDiagram(id) {
  try {
    const result = await api("diagrams.get", { id });
    const diagram = parseDiagram(result.xml || "");
    diagram.id = result.id;
    diagram.name = result.name;
    state.diagram = diagram;
    state.diagramSelected.clear();
    state.diagramDirty = false;
    $("diagram-name").value = diagram.name;
    renderDiagramCanvas();
  } catch (error) {
    $("diagram-error").textContent = formatError(error);
  }
}

function newDiagram() {
  state.diagram = { id: "", name: "Untitled diagram", nodes: [], edges: [] };
  state.diagramSelected.clear();
  state.diagramDirty = true;
  $("diagram-name").value = state.diagram.name;
  renderDiagramCanvas();
}

function renderDiagramCanvas() {
  const diagram = state.diagram;
  const svg = $("diagram-canvas");
  if (!diagram) {
    hide($("diagram-canvas-wrap"));
    show($("diagram-empty"));
    return;
  }
  show($("diagram-canvas-wrap"));
  hide($("diagram-empty"));
  clear(svg);

  const defs = svgEl("defs");
  const marker = svgEl("marker", {
    id: "diagram-arrow",
    markerWidth: "10",
    markerHeight: "7",
    refX: "9",
    refY: "3.5",
    orient: "auto"
  });
  marker.append(svgEl("path", { d: "M 0 0 L 10 3.5 L 0 7 z", fill: "#54758a" }));
  defs.append(marker);
  svg.append(defs);

  const positions = new Map();
  for (const node of diagram.nodes) {
    positions.set(node.id, { x: node.x, y: node.y, w: 180, h: 64 });
  }
  for (const edge of diagram.edges) {
    const source = positions.get(edge.source);
    const target = positions.get(edge.target);
    if (!source || !target) {
      continue;
    }
    let x1;
    let y1;
    let x2;
    let y2;
    if (source.x + source.w < target.x) {
      x1 = source.x + source.w;
      y1 = source.y + source.h / 2;
      x2 = target.x;
      y2 = target.y + target.h / 2;
    } else if (target.x + target.w < source.x) {
      x1 = source.x;
      y1 = source.y + source.h / 2;
      x2 = target.x + target.w;
      y2 = target.y + target.h / 2;
    } else {
      x1 = source.x + source.w / 2;
      y1 = source.y + source.h;
      x2 = target.x + target.w / 2;
      y2 = target.y;
    }
    const dx = Math.max(40, Math.abs(x2 - x1) / 2);
    svg.append(svgEl("path", {
      class: "editor-edge",
      d: `M ${x1} ${y1} C ${x1 + (x2 > x1 ? dx : -dx)} ${y1}, ${x2 - (x2 > x1 ? dx : -dx)} ${y2}, ${x2} ${y2}`,
      "marker-end": "url(#diagram-arrow)"
    }));
    const label = svgEl("text", {
      class: "editor-edge-label",
      x: (x1 + x2) / 2,
      y: (y1 + y2) / 2 - 5,
      "text-anchor": "middle"
    });
    label.textContent = edge.type_name;
    svg.append(label);
  }
  for (const node of diagram.nodes) {
    const selected = state.diagramSelected.has(node.id);
    const group = svgEl("g", {
      class: `editor-node${selected ? " selected" : ""}`,
      transform: `translate(${node.x}, ${node.y})`
    });
    group.append(svgEl("rect", { width: "180", height: "64", rx: "9" }));
    const name = svgEl("text", { x: "12", y: "25" });
    name.textContent = node.name;
    group.append(name);
    const type = svgEl("text", { class: "sub", x: "12", y: "44" });
    type.textContent = node.type_name || "";
    group.append(type);
    group.addEventListener("pointerdown", (event) => {
      event.preventDefault();
      event.stopPropagation();
      const point = svgPoint(event);
      state.diagramDrag = {
        id: node.id,
        dx: point.x - node.x,
        dy: point.y - node.y,
        moved: false
      };
    });
    svg.append(group);
  }
}

function svgPoint(event) {
  const svg = $("diagram-canvas");
  const point = svg.createSVGPoint();
  point.x = event.clientX;
  point.y = event.clientY;
  const matrix = svg.getScreenCTM();
  if (!matrix) {
    return { x: 0, y: 0 };
  }
  const transformed = point.matrixTransform(matrix.inverse());
  return { x: transformed.x, y: transformed.y };
}

function diagramPointerMove(event) {
  const drag = state.diagramDrag;
  if (!drag || !state.diagram) {
    return;
  }
  const node = state.diagram.nodes.find((item) => item.id === drag.id);
  if (!node) {
    return;
  }
  const point = svgPoint(event);
  const nextX = Math.max(0, Math.min(820, point.x - drag.dx));
  const nextY = Math.max(0, Math.min(620, point.y - drag.dy));
  if (Math.abs(nextX - node.x) > 2 || Math.abs(nextY - node.y) > 2) {
    drag.moved = true;
  }
  node.x = nextX;
  node.y = nextY;
  state.diagramDirty = true;
  renderDiagramCanvas();
}

function diagramPointerUp() {
  const drag = state.diagramDrag;
  state.diagramDrag = null;
  if (!drag || !drag.moved) {
    if (drag) {
      if (state.diagramSelected.has(drag.id)) {
        state.diagramSelected.delete(drag.id);
      } else {
        if (state.diagramSelected.size >= 2) {
          state.diagramSelected.clear();
        }
        state.diagramSelected.add(drag.id);
      }
      renderDiagramCanvas();
    }
  }
}

function addDiagramCi() {
  if (!state.diagram) {
    return;
  }
  const ciId = $("diagram-ci-select").value;
  const ci = state.cis.find((item) => item.id === ciId);
  if (!ci) {
    $("diagram-error").textContent = "Choose a CI to add.";
    return;
  }
  if (state.diagram.nodes.some((node) => node.id === ciId)) {
    $("diagram-error").textContent = "That CI is already on the diagram.";
    return;
  }
  const index = state.diagram.nodes.length;
  state.diagram.nodes.push({
    id: ci.id,
    name: ci.name,
    type_name: ci.type_name || "",
    x: 50 + (index % 4) * 210,
    y: 50 + Math.floor(index / 4) * 105
  });
  state.diagramDirty = true;
  $("diagram-error").textContent = "";
  renderDiagramCanvas();
}

async function connectDiagramNodes() {
  if (!state.diagram) {
    return;
  }
  if (state.diagramSelected.size !== 2) {
    $("diagram-error").textContent = "Select exactly two CI nodes.";
    return;
  }
  const ids = [...state.diagramSelected];
  const typeId = $("diagram-rel-type").value;
  const relType = state.relTypes.find((item) => item.id === typeId);
  if (!typeId || !relType) {
    $("diagram-error").textContent = "Choose a relationship type.";
    return;
  }
  try {
    const result = await api("relationships.create", {
      source_id: ids[0],
      target_id: ids[1],
      type_id: typeId,
      description: ""
    });
    state.diagram.edges.push({
      id: result.id,
      source: ids[0],
      target: ids[1],
      type_id: typeId,
      type_name: relType.name
    });
    state.diagramDirty = true;
    state.diagramSelected.clear();
    $("diagram-error").textContent = "";
    renderDiagramCanvas();
    toast("Relationship created and added to the diagram.", "success");
    await loadRelationships();
    if (state.mapParams) {
      await generateMap();
    }
  } catch (error) {
    $("diagram-error").textContent = formatError(error);
  }
}

function removeDiagramNode() {
  if (!state.diagram || state.diagramSelected.size !== 1) {
    $("diagram-error").textContent = "Select one node to remove.";
    return;
  }
  const id = [...state.diagramSelected][0];
  state.diagram.nodes = state.diagram.nodes.filter((node) => node.id !== id);
  state.diagram.edges = state.diagram.edges.filter(
    (edge) => edge.source !== id && edge.target !== id
  );
  state.diagramSelected.clear();
  state.diagramDirty = true;
  $("diagram-error").textContent = "";
  renderDiagramCanvas();
}

async function saveDiagram() {
  if (!state.diagram) {
    return;
  }
  const name = $("diagram-name").value.trim();
  if (!name) {
    $("diagram-error").textContent = "Enter a diagram name.";
    return;
  }
  state.diagram.name = name;
  try {
    const result = await api("diagrams.save", {
      id: state.diagram.id || undefined,
      name,
      xml: serializeDiagram(state.diagram)
    });
    state.diagram.id = result.id;
    state.diagramDirty = false;
    toast("Diagram saved in the encrypted database.", "success");
    const list = await api("diagrams.list");
    state.diagrams = list.items || [];
    renderDiagramSelects();
    $("diagram-select").value = result.id;
  } catch (error) {
    $("diagram-error").textContent = formatError(error);
  }
}

async function deleteDiagram() {
  if (!state.diagram || !state.diagram.id) {
    $("diagram-error").textContent = "Save the diagram before deleting it.";
    return;
  }
  const confirmed = await askConfirm(
    "Delete diagram",
    `Delete "${state.diagram.name}"? CI relationships are not deleted.`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("diagrams.delete", { id: state.diagram.id });
    state.diagram = null;
    await loadDiagrams();
    toast("Diagram deleted.", "success");
  } catch (error) {
    $("diagram-error").textContent = formatError(error);
  }
}

function askConfirm(title, message, okLabel = "Delete") {
  const modal = $("confirm-modal");
  $("confirm-title").textContent = title;
  $("confirm-message").textContent = message;
  $("confirm-ok").textContent = okLabel;
  show(modal);
  return new Promise((resolve) => {
    const finish = (value) => {
      hide(modal);
      $("confirm-ok").onclick = null;
      $("confirm-cancel").onclick = null;
      resolve(value);
    };
    $("confirm-ok").onclick = () => finish(true);
    $("confirm-cancel").onclick = () => finish(false);
  });
}

function closeModal(id) {
  hide($(id));
}

function canManageAgents() {
  return Boolean(state.serverMode && state.authUser && state.authUser.is_admin);
}

function formatAgentDownloadSize(bytes) {
  const value = Number(bytes) || 0;
  if (value >= 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (value >= 1024) {
    return `${Math.round(value / 1024)} KB`;
  }
  return `${value} B`;
}

function renderAgentDownloads() {
  const card = $("agent-downloads-card");
  const list = $("agent-downloads-list");
  if (!card || !list) {
    return;
  }
  clear(list);
  const items = state.agentDownloads || [];
  if (!canManageAgents() || !items.length) {
    hide(card);
    return;
  }
  for (const item of items) {
    const hash = String(item.sha256 || "");
    const meta = [
      item.filename || "",
      formatAgentDownloadSize(item.size),
      state.agentDownloadVersion ? `v${state.agentDownloadVersion}` : ""
    ].filter(Boolean).join(" \u00b7 ");
    list.append(el("div", { class: "agent-download-row" }, [
      el("div", { class: "agent-download-info" }, [
        el("strong", { text: item.label || item.platform || "cmdb-agent" }),
        item.description ? el("div", { class: "muted small-text", text: item.description }) : null,
        el("div", { class: "mono small-text agent-download-meta", text: meta }),
        hash ? el("div", { class: "mono small-text muted agent-download-hash", text: `SHA-256 ${hash}`, title: hash }) : null
      ]),
      el("a", {
        class: "secondary small agent-download-button",
        href: item.url || `/api/v1/agent/download/${item.platform}`,
        download: item.filename || "",
        text: "Download"
      })
    ]));
  }
  show(card);
}

async function loadAgentDownloads() {
  const card = $("agent-downloads-card");
  if (!card) {
    return;
  }
  if (!canManageAgents()) {
    state.agentDownloads = [];
    state.agentDownloadVersion = "";
    hide(card);
    return;
  }
  try {
    const response = await fetch("/api/v1/agent/downloads", {
      credentials: "same-origin"
    });
    if (response.status === 401) {
      window.location.href = "/login";
      return;
    }
    if (!response.ok) {
      throw new Error("Agent downloads are unavailable.");
    }
    const payload = await response.json();
    const result = payload && payload.ok && payload.result ? payload.result : {};
    state.agentDownloads = Array.isArray(result.items) ? result.items : [];
    state.agentDownloadVersion = result.version || "";
    renderAgentDownloads();
  } catch (error) {
    state.agentDownloads = [];
    state.agentDownloadVersion = "";
    hide(card);
  }
}

function updateAgentUi() {
  const manage = canManageAgents();
  $("agent-enrollment").classList.toggle("hidden", !manage);
  const note = $("applications-local-note");
  if (!state.serverMode) {
    note.textContent = "Agent enrollment requires a cmdb-server connection. This view can still display agent data in the open database.";
    show(note);
  } else if (!manage) {
    note.textContent = "An administrator can create enrollment tokens. You can still inspect hosts and application history.";
    show(note);
  } else {
    hide(note);
  }
  if (!manage) {
    hide($("agent-enrollment-panel"));
    hide($("agent-downloads-card"));
  } else {
    renderAgentDownloads();
  }
}

function formatAgentTime(value) {
  if (!value) {
    return "\u2014";
  }
  return value.replace("T", " ").replace("Z", "");
}

function agentStatusInfo(agent) {
  if (agent.status === "revoked") {
    return { label: "Revoked", css: "revoked" };
  }
  if (!agent.last_report_at) {
    return { label: "Awaiting report", css: "waiting" };
  }
  const reported = Date.parse(agent.last_report_at);
  if (Number.isNaN(reported)) {
    return { label: "Unknown", css: "waiting" };
  }
  const hours = (Date.now() - reported) / 3600000;
  if (hours > 48) {
    return { label: "Stale", css: "stale" };
  }
  return { label: "Active", css: "active" };
}

function formatMemoryMB(value) {
  const gigabytes = Number(value) / 1024;
  if (!Number.isFinite(gigabytes) || gigabytes <= 0) {
    return "\u2014";
  }
  const text = gigabytes >= 100
    ? gigabytes.toFixed(0)
    : gigabytes.toFixed(1).replace(/\.0$/, "");
  return `${text} GB`;
}

function formatSize(kilobytes) {
  if (!kilobytes || kilobytes <= 0) {
    return "\u2014";
  }
  if (kilobytes >= 1024 * 1024) {
    return `${(kilobytes / (1024 * 1024)).toFixed(1)} GB`;
  }
  if (kilobytes >= 1024) {
    return `${(kilobytes / 1024).toFixed(1)} MB`;
  }
  return `${kilobytes} KB`;
}

function containerStateClass(value) {
  const state = String(value || "").toLowerCase();
  return ["running", "exited", "created", "paused", "restarting", "dead"].includes(state)
    ? `container-${state}`
    : "status-unknown";
}

function containerOwnerLabel(item) {
  if (item.owner_ci_id) {
    return item.owner_ci_name || item.owner_ci_id;
  }
  return item.ci_name ? `Same as host CI (${item.ci_name})` : "Unassigned";
}

function showContainerVulnerabilities(item) {
  const name = String(item && item.container_name ? item.container_name : "").trim();
  if (!name) {
    return;
  }
  const search = $("cve-search");
  if (search) {
    search.value = `docker:${name}`;
  }
  state.cveView = "ci";
  state.cveCiExpanded.add(item.ci_id || "__unlinked__");
  renderCveViewTabs();
  activateTab("vulnerabilities");
}

function renderContainers() {
  const tbody = $("container-table");
  clear(tbody);
  const items = state.containers || [];
  const hostCount = new Set(items.map((item) => item.agent_id)).size;
  const running = items.filter((item) => String(item.state).toLowerCase() === "running" && !item.removed_at).length;
  const compose = items.filter((item) => item.compose_project).length;
  const k8s = items.filter((item) => item.k8s_pod).length;
  const removed = items.filter((item) => item.removed_at).length;
  $("containers-summary").textContent = items.length === 0
    ? "No first-class container records reported yet."
    : `${items.length} container${items.length === 1 ? "" : "s"} on ${hostCount} host${hostCount === 1 ? "" : "s"} \u00b7 ${running} running \u00b7 ${compose} compose \u00b7 ${k8s} Kubernetes${removed ? ` \u00b7 ${removed} removed` : ""}${state.containerTotal > items.length ? ` (showing ${items.length} of ${state.containerTotal})` : ""}`;

  for (const item of items) {
    const stateName = String(item.state || "").toLowerCase();
    const containerCell = el("td", {}, [
      el("div", { class: "container-meta" }, [
        el("strong", { text: item.container_name || "\u2014" }),
        item.container_id ? el("span", { class: "mono muted", text: item.container_id.slice(0, 12), title: item.container_id }) : null,
        item.removed_at ? el("span", { class: "badge container-removed", text: "removed" }) : null
      ])
    ]);
    const imageBits = [];
    if (item.image_repo || item.image_tag) {
      imageBits.push(`${item.image_repo || "\u2014"}${item.image_tag ? `:${item.image_tag}` : ""}`);
    } else if (item.image_ref) {
      imageBits.push(item.image_ref);
    }
    const imageCell = el("td", {}, [
      el("div", { text: imageBits[0] || "\u2014" }),
      item.image_digest ? el("div", { class: "mono muted small-text", text: item.image_digest.slice(0, 22), title: item.image_digest }) :
        (item.image_ref && imageBits[0] !== item.image_ref ? el("div", { class: "muted small-text", text: item.image_ref }) : null)
    ]);
    const stateBadge = el("span", {
      class: `badge ${containerStateClass(stateName)}`,
      text: item.state || "unknown"
    });
    const stateCell = el("td", {}, [
      stateBadge,
      item.status ? el("div", { class: "muted small-text", text: item.status }) : null
    ]);
    const osBits = [item.os_name || item.os_id, item.os_version].filter(Boolean).join(" ");
    const osCell = el("td", {}, [
      el("div", { text: osBits || "\u2014" }),
      el("div", { class: "muted small-text", text: [item.codename, item.architecture].filter(Boolean).join(" \u00b7 ") })
    ]);
    const projectBits = [];
    if (item.compose_project) {
      projectBits.push(`compose ${item.compose_project}${item.compose_service ? ` / ${item.compose_service}` : ""}`);
    }
    if (item.k8s_pod) {
      projectBits.push(`pod ${item.k8s_namespace ? `${item.k8s_namespace}/` : ""}${item.k8s_pod}`);
    }
    const projectCell = el("td", {}, [
      el("div", { text: projectBits[0] || "\u2014" }),
      projectBits[1] ? el("div", { class: "muted small-text", text: projectBits[1] }) : null,
      item.k8s_uid ? el("div", { class: "mono muted small-text", text: item.k8s_uid.slice(0, 18), title: item.k8s_uid }) : null
    ]);
    const hostCell = el("td", {}, [
      el("div", { text: item.agent_display_name || item.hostname || item.agent_id || "\u2014" }),
      el("div", { class: "muted small-text", text: [item.hostname, item.ci_name].filter(Boolean).join(" \u00b7 ") })
    ]);
    const ownerSelect = el("select", {
      class: "container-owner-select",
      "aria-label": `Owner CI for container ${item.container_name}`,
      onchange: (event) => linkContainerCi(item.id, event.target)
    });
    ownerSelect.append(el("option", {
      value: "",
      text: item.ci_name ? "Same as host CI" : "Unassigned"
    }));
    for (const ci of state.cis || []) {
      ownerSelect.append(el("option", { value: ci.id, text: ci.name || ci.id }));
    }
    if (item.owner_ci_id && !(state.cis || []).some((ci) => ci.id === item.owner_ci_id)) {
      ownerSelect.append(el("option", {
        value: item.owner_ci_id,
        text: item.owner_ci_name || item.owner_ci_id
      }));
    }
    ownerSelect.value = item.owner_ci_id || "";
    const ownerCell = el("td", {}, [
      ownerSelect,
      el("div", { class: "muted small-text", text: containerOwnerLabel(item) })
    ]);
    const historyButton = el("button", {
      type: "button",
      class: "secondary small",
      text: state.containerExpandedId === item.id ? "Hide history" : "History",
      onclick: () => toggleContainerHistory(item)
    });
    const activeMatches = Number(item.match_count || 0);
    const actionableMatches = Number(item.actionable_match_count || 0);
    const vulnCell = el("td", {});
    if (activeMatches > 0) {
      const vulnLink = el("button", {
        type: "button",
        class: "link-button",
        text: `${activeMatches} active`,
        title: "Show matching vulnerabilities for this container"
      });
      vulnLink.addEventListener("click", () => showContainerVulnerabilities(item));
      vulnCell.append(
        vulnLink,
        el("div", {
          class: "muted small-text",
          text: actionableMatches > 0
            ? `${actionableMatches} actionable`
            : "All handled"
        })
      );
    } else {
      vulnCell.append(el("span", { class: "muted small-text", text: "None" }));
    }
    tbody.append(el("tr", {}, [
      containerCell,
      imageCell,
      stateCell,
      osCell,
      projectCell,
      hostCell,
      ownerCell,
      el("td", { text: String(item.app_count || 0) }),
      vulnCell,
      el("td", { text: formatAgentTime(item.last_seen_at) }),
      el("td", {}, el("div", { class: "table-actions" }, [historyButton]))
    ]));
    if (state.containerExpandedId === item.id) {
      const historyBody = el("div", { class: "table-wrap compact" });
      if (!state.containerEvents.length) {
        historyBody.append(el("p", { class: "muted small-text", text: "No container history recorded." }));
      } else {
        const table = el("table", { class: "container-history-table" });
        const head = el("tr", {}, [
          el("th", { text: "When" }),
          el("th", { text: "Event" }),
          el("th", { text: "Image / state" }),
          el("th", { text: "Detail" })
        ]);
        table.append(el("thead", {}, head));
        const body = el("tbody");
        for (const evt of state.containerEvents) {
          let detail = {};
          try { detail = JSON.parse(evt.detail || "{}"); } catch (error) { detail = {}; }
          const detailText = [detail.image, detail.digest, detail.state, detail.os_name, detail.k8s_pod, detail.compose_project].filter(Boolean).join(" \u00b7 ");
          body.append(el("tr", {}, [
            el("td", { text: formatAgentTime(evt.occurred_at) }),
            el("td", { text: evt.event_type || "\u2014" }),
            el("td", { class: "mono", text: detailText || "\u2014" }),
            el("td", { class: "mono small-text", text: evt.detail || "" })
          ]));
        }
        table.append(body);
        historyBody.append(table);
      }
      tbody.append(el("tr", { class: "container-history-row" },
        el("td", { colspan: "11" }, historyBody)));
    }
  }
  $("container-empty").classList.toggle("hidden", items.length !== 0);
  const wrap = tbody.closest(".table-wrap");
  if (wrap) {
    wrap.classList.toggle("hidden", items.length === 0);
  }
}

async function loadContainers() {
  try {
    const query = $("container-search") ? $("container-search").value.trim() : "";
    const stateFilter = $("container-state-filter") ? $("container-state-filter").value : "";
    const includeRemoved = $("container-show-removed") ? $("container-show-removed").checked : false;
    const result = await api("containers.list", {
      query,
      state: stateFilter,
      include_removed: includeRemoved,
      limit: 200,
      offset: 0
    });
    state.containers = result.items || [];
    state.containerTotal = Number(result.total) || state.containers.length;
    if (state.containerExpandedId && !state.containers.some((item) => item.id === state.containerExpandedId)) {
      state.containerExpandedId = null;
      state.containerEvents = [];
    }
    renderContainers();
  } catch (error) {
    if ($("containers-summary")) {
      $("containers-summary").textContent = formatError(error);
    }
    toast(formatError(error), "error");
  }
}

async function toggleContainerHistory(item) {
  if (state.containerExpandedId === item.id) {
    state.containerExpandedId = null;
    state.containerEvents = [];
    renderContainers();
    return;
  }
  try {
    const result = await api("containers.events", { id: item.id });
    state.containerExpandedId = item.id;
    state.containerEvents = result.items || [];
    renderContainers();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function linkContainerCi(id, select) {
  select.disabled = true;
  try {
    await api("containers.link_ci", { id, ci_id: select.value });
    toast("Container owner CI updated.", "success");
    await loadContainers();
  } catch (error) {
    toast(formatError(error), "error");
    select.disabled = false;
  }
}

function renderArtifacts() {
  const tbody = $("artifact-table");
  if (!tbody) {
    return;
  }
  clear(tbody);
  const items = state.artifacts || [];
  for (const item of items) {
    const checksum = item.content_checksum || "";
    const historyButton = el("button", {
      type: "button",
      class: "secondary small",
      text: state.artifactExpandedId === item.id ? "Hide history" : "History",
      onclick: () => toggleArtifactHistory(item)
    });
    tbody.append(el("tr", {}, [
      el("td", {}, [
        el("strong", { text: item.artifact_key || "\u2014" }),
        el("div", { class: "muted small-text", text: item.agent_display_name || item.agent_id || "" })
      ]),
      el("td", { text: item.ci_name || item.ci_id || "\u2014" }),
      el("td", { text: `${String(item.format || "\u2014").toUpperCase()}${item.spec_version ? ` ${item.spec_version}` : ""}` }),
      el("td", { text: `${Number(item.components || 0)}${Number(item.skipped || 0) ? ` (${item.skipped} skipped)` : ""}` }),
      el("td", { class: "mono", text: checksum ? checksum.slice(0, 16) : "\u2014", title: checksum }),
      el("td", { text: String(item.import_count || 0) }),
      el("td", { text: formatAgentTime(item.last_imported_at) }),
      el("td", {}, el("div", { class: "table-actions" }, [historyButton]))
    ]));
    if (state.artifactExpandedId === item.id) {
      const list = el("div", { class: "container-history-table" });
      if (!state.artifactEvents.length) {
        list.append(el("p", { class: "muted small-text", text: "No artifact import history recorded." }));
      } else {
        for (const evt of state.artifactEvents) {
          list.append(el("div", {
            class: "muted small-text",
            text: `${formatAgentTime(evt.occurred_at)} \u00b7 ${evt.event_type || "import"} \u00b7 ${evt.format || ""} ${evt.spec_version || ""} \u00b7 ${Number(evt.components || 0)} components \u00b7 ${evt.content_checksum || ""}`
          }));
        }
      }
      tbody.append(el("tr", { class: "container-history-row" },
        el("td", { colspan: "8" }, list)));
    }
  }
  $("artifact-empty").classList.toggle("hidden", items.length !== 0);
  const wrap = tbody.closest(".table-wrap");
  if (wrap) {
    wrap.classList.toggle("hidden", items.length === 0);
  }
}

async function loadArtifacts() {
  try {
    const result = await api("artifacts.list", { limit: 200, offset: 0 });
    state.artifacts = result.items || [];
    if (state.artifactExpandedId && !state.artifacts.some((item) => item.id === state.artifactExpandedId)) {
      state.artifactExpandedId = null;
      state.artifactEvents = [];
    }
    renderArtifacts();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function toggleArtifactHistory(item) {
  if (state.artifactExpandedId === item.id) {
    state.artifactExpandedId = null;
    state.artifactEvents = [];
    renderArtifacts();
    return;
  }
  try {
    const result = await api("artifacts.events", { id: item.id });
    state.artifactExpandedId = item.id;
    state.artifactEvents = result.items || [];
    renderArtifacts();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function loadAgents() {
  try {
    const result = await api("agents.list");
    state.agents = result.agents || [];
    renderAgents();
    if (state.selectedAgentId && !state.agents.some((agent) => agent.id === state.selectedAgentId)) {
      state.selectedAgentId = null;
      state.agentDetail = null;
      state.agentApps = [];
      state.agentHistory = null;
      hide($("agent-detail"));
    }
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderAgents() {
  const tbody = $("agent-table");
  clear(tbody);
  for (const agent of state.agents) {
    const status = agentStatusInfo(agent);
    const view = el("button", {
      type: "button",
      class: "secondary small",
      text: "View",
      onclick: () => selectAgent(agent.id)
    });
    const row = el("tr", {
      class: agent.id === state.selectedAgentId ? "selected-row" : "",
      onclick: (event) => {
        if (event.target.tagName !== "BUTTON") {
          selectAgent(agent.id);
        }
      }
    }, [
      el("td", {}, [
        el("strong", { text: agent.display_name || agent.hostname || agent.id }),
        el("div", {
          class: "muted small-text",
          text: agent.os_family === "sbom"
            ? "SBOM import"
            : (agent.hostname || "")
        })
      ]),
      el("td", {}, [
        el("div", { text: agent.os_name || "\u2014" }),
        el("div", { class: "muted small-text", text: agent.os_version || "" })
      ]),
      el("td", { text: String(agent.app_count || 0) }),
      el("td", { text: formatAgentTime(agent.last_report_at) }),
      el("td", {}, el("span", { class: `badge ${status.css}`, text: status.label })),
      el("td", {}, el("div", { class: "table-actions" }, [view]))
    ]);
    tbody.append(row);
  }
  $("agent-empty").classList.toggle("hidden", state.agents.length !== 0);
  $("applications-summary").textContent = state.agents.length === 1
    ? "1 managed host"
    : `${state.agents.length} managed hosts`;
}

async function searchFleetApps() {
  const query = $("fleet-app-search").value.trim();
  if (query.length < 2) {
    clearFleetAppSearch();
    $("fleet-app-meta").textContent = "Enter at least two characters to search the fleet.";
    return;
  }
  const button = $("fleet-app-search-button");
  button.disabled = true;
  try {
    const result = await api("agents.apps_search", {
      query,
      limit: 200,
      offset: 0
    });
    state.fleetAppResults = result.items || [];
    state.fleetAppTotal = Number(result.total) || 0;
    state.fleetAppQuery = query;
    renderFleetApps();
  } catch (error) {
    toast(formatError(error), "error");
  } finally {
    button.disabled = false;
  }
}

function renderFleetApps() {
  const tbody = $("fleet-app-table");
  clear(tbody);
  const results = state.fleetAppResults;
  for (const item of results) {
    const view = el("button", {
      type: "button",
      class: "secondary small",
      text: "View host",
      onclick: async () => {
        await selectAgent(item.agent_id);
        $("agent-detail").scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
    tbody.append(el("tr", {}, [
      el("td", {}, [
        el("strong", { text: item.display_name || item.hostname || item.agent_id }),
        el("div", { class: "muted small-text", text: item.hostname || "" })
      ]),
      el("td", {}, [
        el("div", { text: item.name || "\u2014" }),
        el("div", { class: "muted small-text", text: item.key || "" })
      ]),
      el("td", { text: item.version || "\u2014" }),
      el("td", { text: item.publisher || "\u2014" }),
      el("td", { text: item.source || "\u2014" }),
      el("td", { text: item.architecture || "\u2014" }),
      el("td", { text: formatAgentTime(item.last_seen_at) }),
      el("td", {}, el("div", { class: "table-actions" }, [view]))
    ]));
  }
  $("fleet-app-results").classList.toggle("hidden", results.length === 0);
  $("fleet-app-empty").classList.toggle(
    "hidden",
    !(state.fleetAppQuery && results.length === 0)
  );
  if (!state.fleetAppQuery) {
    $("fleet-app-meta").textContent = "Enter at least two characters to search the fleet.";
    return;
  }
  if (state.fleetAppTotal === 0) {
    $("fleet-app-meta").textContent = `No installations match "${state.fleetAppQuery}".`;
    return;
  }
  const suffix = state.fleetAppTotal > results.length
    ? ` (showing the first ${results.length})`
    : "";
  $("fleet-app-meta").textContent =
    `${state.fleetAppTotal} installation${state.fleetAppTotal === 1 ? "" : "s"} found${suffix}.`;
}

function clearFleetAppSearch() {
  state.fleetAppResults = [];
  state.fleetAppTotal = 0;
  state.fleetAppQuery = "";
  $("fleet-app-search").value = "";
  renderFleetApps();
}

async function selectAgent(id) {
  state.selectedAgentId = id;
  renderAgents();
  try {
    const [detail, history] = await Promise.all([
      api("agents.get", { id }),
      api("agents.history", { id, limit: 30, event_limit: 200 })
    ]);
    state.agentDetail = detail.agent || null;
    state.agentApps = detail.apps || [];
    state.agentHistory = history || { reports: [], events: [] };
    renderAgentDetail();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function summaryCard(label, value, detail) {
  return el("div", { class: "summary-card" }, [
    el("span", { class: "summary-label", text: label }),
    el("strong", { text: String(value) }),
    detail ? el("span", { class: "summary-detail", text: detail }) : null
  ]);
}

function renderAgentDetail() {
  const agent = state.agentDetail;
  if (!agent) {
    hide($("agent-detail"));
    return;
  }
  show($("agent-detail"));
  const isSbomAgent = agent.os_family === "sbom";
  $("agent-detail-name").textContent = agent.display_name || agent.hostname || agent.id;
  $("agent-detail-meta").textContent = [
    isSbomAgent ? "SBOM import" : agent.hostname,
    `${agent.os_name || ""} ${agent.os_version || ""}`.trim(),
    agent.architecture,
    isSbomAgent
      ? (agent.agent_version || "")
      : (agent.agent_version ? `agent ${agent.agent_version}` : ""),
    agent.ip_address ? `ip ${agent.ip_address}` : "",
    agent.cpu_cores ? `${agent.cpu_cores} cores` : "",
    agent.memory_mb ? formatMemoryMB(agent.memory_mb) : "",
    agent.kernel_version ? `kernel ${agent.kernel_version}` : "",
    agent.serial_number ? `serial ${agent.serial_number}` : "",
    agent.last_seen_ip ? `last seen ${agent.last_seen_ip}` : ""
  ].filter(Boolean).join(" \u00b7 ");

  const status = agentStatusInfo(agent);
  const latest = state.agentHistory && state.agentHistory.reports && state.agentHistory.reports.length
    ? state.agentHistory.reports[0]
    : null;
  const cards = $("agent-summary-cards");
  clear(cards);
  cards.append(
    summaryCard("Applications", agent.app_count || 0, "currently installed"),
    summaryCard("Added", latest ? latest.added_count : 0, "in the latest report"),
    summaryCard("Removed", latest ? latest.removed_count : 0, "in the latest report"),
    summaryCard("Updated", latest ? latest.updated_count : 0, "in the latest report"),
    summaryCard("Status", status.label, agent.last_report_at ? `last report ${formatAgentTime(agent.last_report_at)}` : "no report yet")
  );

  $("agent-revoke").classList.toggle("hidden",
    !(canManageAgents() && agent.status !== "revoked"));
  $("agent-delete").classList.toggle("hidden", !canManageAgents());
  $("agent-delete").textContent = isSbomAgent ? "Delete SBOM" : "Delete host";
  $("agent-fill-ci").disabled = !agent.ci_id;
  populateAgentCiSelect(agent);
  renderAgentApps();
  renderAgentHistory();
  setAgentView(state.agentView);
}

function populateAgentCiSelect(agent) {
  const select = $("agent-ci-link");
  clear(select);
  select.append(el("option", { value: "", text: "Not linked" }));
  const seen = new Set();
  const add = (id, name, prefix) => {
    if (!id || seen.has(id)) {
      return;
    }
    seen.add(id);
    select.append(el("option", {
      value: id,
      text: `${prefix || ""}${name || id}`
    }));
  };
  add(agent.ci_id, agent.ci_name, "Linked: ");
  add(agent.suggested_ci_id, agent.suggested_ci_name, "Suggested: ");
  for (const ci of state.cis) {
    add(ci.id, ci.name, "");
  }
  select.value = agent.ci_id || "";
}

function renderAgentApps() {
  const tbody = $("agent-app-table");
  clear(tbody);
  const query = $("agent-app-search").value.trim().toLowerCase();
  const matches = [];
  for (const app of state.agentApps) {
    const haystack = `${app.name} ${app.version} ${app.publisher} ${app.source} ${app.architecture} ${app.source_package || ""} ${app.source_version || ""} ${app.install_location || ""}`.toLowerCase();
    if (query && !haystack.includes(query)) {
      continue;
    }
    matches.push(app);
  }
  const limit = 500;
  const shown = matches.slice(0, limit);
  for (const app of shown) {
    const dockerMeta = dockerPackageAppMeta(app);
    const sbomPurl = String(app.install_location || "").startsWith("sbom:")
      ? app.install_location.slice(5)
      : "";
    const appCell = el("td", {}, [
      el("span", { text: app.name }),
      dockerMeta
        ? el("div", {
          class: "muted small-text",
          text: `container ${dockerMeta.container || "\u2014"} \u00b7 ${dockerMeta.image || "\u2014"}`
        })
        : null,
      sbomPurl
        ? el("div", { class: "muted small-text mono", text: sbomPurl })
        : null
    ]);
    tbody.append(el("tr", {}, [
      appCell,
      el("td", { text: app.version || "\u2014" }),
      el("td", { text: app.publisher || "\u2014" }),
      el("td", { text: app.source || "\u2014" }),
      el("td", { text: app.architecture || "\u2014" }),
      el("td", { text: app.install_date || "\u2014" }),
      el("td", { text: formatSize(app.size_kb) })
    ]));
  }
  const meta = matches.length === 1
    ? "1 application"
    : `${matches.length} applications`;
  $("agent-app-meta").textContent = matches.length > limit
    ? `${meta} (showing the first ${limit})`
    : meta;
  $("agent-app-empty").classList.toggle("hidden", shown.length !== 0);
}

function renderAgentHistory() {
  const eventBody = $("agent-event-table");
  const reportBody = $("agent-report-table");
  clear(eventBody);
  clear(reportBody);
  const history = state.agentHistory || { events: [], reports: [] };
  for (const event of history.events || []) {
    let version = "\u2014";
    if (event.event_type === "updated") {
      version = `${event.old_version || "\u2014"} \u2192 ${event.new_version || "\u2014"}`;
    } else if (event.event_type === "added") {
      version = event.new_version || "\u2014";
    } else if (event.event_type === "removed") {
      version = event.old_version || "\u2014";
    }
    eventBody.append(el("tr", {}, [
      el("td", { text: formatAgentTime(event.occurred_at) }),
      el("td", {}, el("span", { class: `event-badge ${event.event_type}`, text: event.event_type })),
      el("td", { text: event.name }),
      el("td", { text: version })
    ]));
  }
  for (const report of history.reports || []) {
    reportBody.append(el("tr", {}, [
      el("td", { text: formatAgentTime(report.received_at) }),
      el("td", { text: formatAgentTime(report.collected_at) }),
      el("td", {}, el("span", {
        class: `badge ${report.complete ? "active" : "stale"}`,
        text: report.complete ? "Complete" : "Partial"
      })),
      el("td", { text: String(report.app_count || 0) }),
      el("td", { text: String(report.added_count || 0) }),
      el("td", { text: String(report.removed_count || 0) }),
      el("td", { text: String(report.updated_count || 0) }),
      el("td", { text: report.collector_errors || "\u2014" })
    ]));
  }
  $("agent-event-empty").classList.toggle("hidden", (history.events || []).length !== 0);
}

function setAgentView(name) {
  state.agentView = name === "history" ? "history" : "software";
  $("agent-view-software").classList.toggle("active", state.agentView === "software");
  $("agent-view-history").classList.toggle("active", state.agentView === "history");
  $("agent-view-software").setAttribute("aria-selected", state.agentView === "software" ? "true" : "false");
  $("agent-view-history").setAttribute("aria-selected", state.agentView === "history" ? "true" : "false");
  $("agent-software-view").classList.toggle("hidden", state.agentView !== "software");
  $("agent-history-view").classList.toggle("hidden", state.agentView !== "history");
}

async function saveAgentLink() {
  if (!state.agentDetail) {
    return;
  }
  try {
    const result = await api("agents.link_ci", {
      id: state.agentDetail.id,
      ci_id: $("agent-ci-link").value
    });
    state.agentDetail = result.agent || state.agentDetail;
    toast("Agent CI link saved.", "success");
    await loadAgents();
    renderAgentDetail();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function fillAgentCi() {
  if (!state.agentDetail || !state.agentDetail.ci_id) {
    return;
  }
  const ciName = state.agentDetail.ci_name || state.agentDetail.ci_id;
  const confirmed = await askConfirm(
    "Fill CI from agent",
    `Copy the latest agent facts into "${ciName}"? Matching attributes such as hostname, IP, serial number, OS version, CPU, memory, and kernel are updated; other CI fields are preserved. This is a one-time update, not a sync.`,
    "Fill CI"
  );
  if (!confirmed) {
    return;
  }
  const button = $("agent-fill-ci");
  button.disabled = true;
  try {
    const result = await api("agents.fill_ci", { id: state.agentDetail.id });
    state.agentDetail = result.agent || state.agentDetail;
    const updated = Number(result.updated) || 0;
    if (updated === 1) {
      toast(`Updated 1 CI field on ${result.ci_name || ciName}.`, "success");
    } else if (updated > 1) {
      toast(`Updated ${updated} CI fields on ${result.ci_name || ciName}.`, "success");
    } else {
      toast("No matching CI fields were updated.", "info");
    }
    renderAgentDetail();
  } catch (error) {
    toast(formatError(error), "error");
    renderAgentDetail();
  }
}

async function revokeSelectedAgent() {
  if (!state.agentDetail) {
    return;
  }
  const confirmed = await askConfirm(
    "Revoke agent",
    `Revoke "${state.agentDetail.display_name || state.agentDetail.hostname}"? Its token stops working immediately; existing inventory and history remain.`,
    "Revoke"
  );
  if (!confirmed) {
    return;
  }
  try {
    const result = await api("agents.revoke", { id: state.agentDetail.id });
    state.agentDetail = result.agent || state.agentDetail;
    toast("Agent revoked.", "success");
    await loadAgents();
    renderAgentDetail();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function deleteSelectedAgent() {
  if (!state.agentDetail) {
    return;
  }
  const name = state.agentDetail.display_name || state.agentDetail.hostname || state.agentDetail.id;
  const confirmed = await askConfirm(
    "Delete host",
    `Delete "${name}" and its software inventory, reports, and history? Its token stops working immediately. Linked CIs, relationships, and audit entries are not deleted. This cannot be undone.`,
    "Delete host"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("agents.delete", { id: state.agentDetail.id });
    toast("Agent host deleted.", "success");
    state.selectedAgentId = null;
    state.agentDetail = null;
    state.agentApps = [];
    state.agentHistory = null;
    hide($("agent-detail"));
    await loadAgents();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function openEnrollmentPanel() {
  show($("agent-enrollment-panel"));
  $("agent-token-label").focus();
  loadAgentTokens();
}

function closeEnrollmentPanel() {
  hide($("agent-enrollment-panel"));
  hide($("agent-token-result"));
  state.agentTokenValue = "";
  $("agent-token-value").value = "";
  $("agent-token-command").textContent = "";
}

async function createEnrollmentToken() {
  const label = $("agent-token-label").value.trim();
  const button = $("agent-token-create");
  button.disabled = true;
  try {
    const result = await api("agents.token_create", {
      label,
      ttl_seconds: 3600
    });
    state.agentTokenValue = result.token || "";
    $("agent-token-value").value = state.agentTokenValue;
    const origin = window.location.origin;
    $("agent-token-command").textContent =
      "# Linux (after extracting the downloaded archive, as root)\n" +
      "sudo ./cmdb-lite-agent-linux-amd64/install.sh\n" +
      `sudo cmdb-agent enroll --server ${origin} --token ${state.agentTokenValue}\n\n` +
      "# Windows (after extracting the downloaded archive, elevated PowerShell)\n" +
      `cmdb-agent.exe enroll --server ${origin} --token ${state.agentTokenValue}`;
    show($("agent-token-result"));
    $("agent-token-label").value = "";
    await loadAgentTokens();
  } catch (error) {
    toast(formatError(error), "error");
  } finally {
    button.disabled = false;
  }
}

async function copyAgentToken() {
  if (!state.agentTokenValue) {
    return;
  }
  try {
    await navigator.clipboard.writeText(state.agentTokenValue);
    toast("Enrollment token copied.", "success");
  } catch (error) {
    const input = $("agent-token-value");
    input.select();
    try {
      document.execCommand("copy");
      toast("Enrollment token copied.", "success");
    } catch (fallbackError) {
      toast("Copy failed; select the token manually.", "error");
    }
  }
}

async function loadAgentTokens() {
  if (!canManageAgents()) {
    return;
  }
  try {
    const result = await api("agents.token_list");
    state.agentTokens = result.tokens || [];
    renderAgentTokens();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderAgentTokens() {
  const tbody = $("agent-token-table");
  clear(tbody);
  for (const token of state.agentTokens) {
    let status = "Active";
    let css = "active";
    if (token.revoked) {
      status = "Revoked";
      css = "revoked";
    } else if (token.used) {
      status = "Used";
      css = "waiting";
    } else if (token.expired) {
      status = "Expired";
      css = "stale";
    }
    const action = !token.used && !token.revoked && !token.expired
      ? el("button", {
        type: "button",
        class: "danger small",
        text: "Revoke",
        onclick: () => revokeEnrollmentToken(token)
      })
      : null;
    tbody.append(el("tr", {}, [
      el("td", { text: token.token_prefix }),
      el("td", { text: token.label || "\u2014" }),
      el("td", { text: formatAgentTime(token.created_at) }),
      el("td", { text: formatAgentTime(token.expires_at) }),
      el("td", {}, el("span", { class: `badge ${css}`, text: status })),
      el("td", {}, el("div", { class: "table-actions" }, action ? [action] : []))
    ]));
  }
  $("agent-token-empty").classList.toggle("hidden", state.agentTokens.length !== 0);
  $("agent-token-clear").disabled = !state.agentTokens.some(
    (token) => token.used || token.revoked || token.expired
  );
}

async function clearEnrollmentTokens() {
  const removable = state.agentTokens.filter(
    (token) => token.used || token.revoked || token.expired
  ).length;
  if (removable === 0) {
    toast("No used, expired, or revoked enrollment tokens to clear.", "success");
    return;
  }
  const confirmed = await askConfirm(
    "Clear enrollment token history",
    `Remove ${removable} used, expired, or revoked token${removable === 1 ? "" : "s"}? Active tokens are kept.`,
    "Clear history"
  );
  if (!confirmed) {
    return;
  }
  try {
    const result = await api("agents.token_clear");
    const deleted = Number(result.deleted) || 0;
    toast(deleted === 1
      ? "Cleared 1 enrollment token."
      : `Cleared ${deleted} enrollment tokens.`, "success");
    await loadAgentTokens();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

async function revokeEnrollmentToken(token) {
  const confirmed = await askConfirm(
    "Revoke enrollment token",
    `Revoke the token with prefix ${token.token_prefix}? It can no longer enroll a host.`,
    "Revoke"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("agents.token_revoke", { id: token.id });
    toast("Enrollment token revoked.", "success");
    await loadAgentTokens();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function ipamAssignmentInfo(value) {
  return IPAM_ASSIGNMENTS[value] || { label: value || "Unknown", css: "" };
}

async function loadIpamSubnets(preferredId = null) {
  try {
    const result = await api("ipam.subnets_list");
    state.ipamSubnets = result.items || [];
    const wanted = preferredId || state.ipamSelectedSubnetId;
    const selected = state.ipamSubnets.some((subnet) => subnet.id === wanted)
      ? wanted
      : (state.ipamSubnets[0] ? state.ipamSubnets[0].id : null);
    state.ipamSelectedSubnetId = selected;
    renderIpamSubnetList();
    if (!selected) {
      state.ipamAddresses = [];
      renderIpamDetail();
      return;
    }
    await loadIpamAddresses();
    renderIpamDetail();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderIpamSubnetList() {
  const list = $("ipam-subnet-list");
  clear(list);
  for (const subnet of state.ipamSubnets) {
    const counts = `${Number(subnet.address_count) || 0} entries`;
    const assigned = `${Number(subnet.assigned_count) || 0} assigned`;
    list.append(el("button", {
      type: "button",
      class: subnet.id === state.ipamSelectedSubnetId ? "active" : "",
      onclick: () => selectIpamSubnet(subnet.id)
    }, [
      el("span", { class: "ipam-subnet-name" }, [
        el("strong", { text: subnet.name }),
        el("span", { class: "ipam-subnet-cidr", text: subnet.cidr })
      ]),
      el("span", { class: "ipam-subnet-counts" }, [
        el("span", { text: counts }),
        el("span", { text: assigned })
      ])
    ]));
  }
  $("ipam-subnet-count").textContent = state.ipamSubnets.length === 1
    ? "1 subnet"
    : `${state.ipamSubnets.length} subnets`;
  $("ipam-subnet-empty").classList.toggle("hidden",
    state.ipamSubnets.length !== 0);
  $("ipam-summary").textContent = state.ipamSubnets.length === 0
    ? "Plan subnets and ranges, then assign addresses to applications or any other CI."
    : `${state.ipamSubnets.length} planned subnet${state.ipamSubnets.length === 1 ? "" : "s"} · ${state.ipamSubnets.reduce((sum, subnet) => sum + (Number(subnet.address_count) || 0), 0)} address entries`;
}

async function selectIpamSubnet(id) {
  if (!id || id === state.ipamSelectedSubnetId) {
    if (!id) {
      state.ipamSelectedSubnetId = null;
      renderIpamDetail();
    }
    return;
  }
  state.ipamSelectedSubnetId = id;
  resetIpamAddressForm();
  renderIpamSubnetList();
  await loadIpamAddresses();
  renderIpamDetail();
}

function selectedIpamSubnet() {
  return state.ipamSubnets.find(
    (subnet) => subnet.id === state.ipamSelectedSubnetId
  ) || null;
}

async function loadIpamAddresses() {
  if (!state.ipamSelectedSubnetId) {
    state.ipamAddresses = [];
    renderIpamAddresses();
    return;
  }
  try {
    const result = await api("ipam.addresses_list", {
      subnet_id: state.ipamSelectedSubnetId
    });
    state.ipamAddresses = result.items || [];
    renderIpamAddresses();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function renderIpamDetail() {
  const subnet = selectedIpamSubnet();
  const detail = $("ipam-detail");
  const empty = $("ipam-detail-empty");
  if (!subnet) {
    hide(detail);
    show(empty);
    return;
  }
  show(detail);
  hide(empty);
  $("ipam-detail-name").textContent = subnet.name;
  const parts = [subnet.cidr];
  if (subnet.gateway) parts.push(`gateway ${subnet.gateway}`);
  if (subnet.vlan) parts.push(`VLAN ${subnet.vlan}`);
  if (subnet.network_ci_name) parts.push(`network CI ${subnet.network_ci_name}`);
  if (subnet.description) parts.push(subnet.description);
  $("ipam-detail-meta").textContent = parts.join(" \u00b7 ");
  const cards = $("ipam-summary-cards");
  clear(cards);
  cards.append(
    summaryCard("Entries", String(Number(subnet.address_count) || 0),
      "planned addresses and ranges"),
    summaryCard("DHCP pool", String(Number(subnet.dhcp_count) || 0),
      "dynamic assignments"),
    summaryCard("Reservations", String(Number(subnet.reservation_count) || 0),
      "fixed by DHCP"),
    summaryCard("Static", String(Number(subnet.static_count) || 0),
      "hard-set addresses"),
    summaryCard("Assigned IPs", String(Number(subnet.assigned_count) || 0),
      "linked to CIs")
  );
  renderIpamCiSelect();
  renderIpamAddresses();
}

function renderIpamCiSelect(extraId = null, extraLabel = null) {
  const select = $("ipam-ci");
  const previous = select.value;
  populateSelect(select, state.cis.map((ci) => ({
    value: ci.id,
    label: `${ci.name} — ${ci.type_name || "CI"}`
  })), "Unassigned");
  if (extraId &&
      ![...select.options].some((option) => option.value === extraId)) {
    select.append(el("option", {
      value: extraId,
      text: extraLabel || "Linked CI"
    }));
  }
  if (extraId) {
    select.value = extraId;
  } else if (previous &&
             [...select.options].some((option) => option.value === previous)) {
    select.value = previous;
  }
}

function ipamAddressText(address) {
  return address.range_end
    ? `${address.address} \u2013 ${address.range_end}`
    : address.address;
}

function ipamAddressPorts(address) {
  if (Array.isArray(address.ports)) {
    return address.ports;
  }
  return address.port ? [address.port] : [];
}

function parseIpamPorts(text) {
  const raw = String(text || "").trim();
  if (!raw) {
    return [];
  }
  const tokens = raw.split(/[,\s]+/).filter(Boolean);
  if (tokens.length > 64) {
    throw new Error("At most 64 ports are allowed per IP address.");
  }
  const ports = [];
  const seen = new Set();
  for (const token of tokens) {
    if (!/^\d+$/.test(token)) {
      throw new Error("Ports must be numbers separated by commas or spaces.");
    }
    const port = Number(token);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Ports must be between 1 and 65535.");
    }
    if (seen.has(port)) {
      throw new Error("Each port may be listed only once.");
    }
    seen.add(port);
    ports.push(port);
  }
  return ports;
}

function renderIpamAddresses() {
  const tbody = $("ipam-address-table");
  clear(tbody);
  const query = state.ipamAddressQuery.trim().toLowerCase();
  const filter = state.ipamAssignmentFilter;
  const visible = state.ipamAddresses.filter((address) => {
    if (filter && address.assignment !== filter) {
      return false;
    }
    if (!query) {
      return true;
    }
    return [
      address.address,
      address.range_end,
      address.hostname,
      address.description,
      address.ci_name,
      address.ci_type_name
    ].some((value) => String(value || "").toLowerCase().includes(query));
  });
  for (const address of visible) {
    const assignment = ipamAssignmentInfo(address.assignment);
    const edit = el("button", {
      type: "button",
      class: "secondary small",
      text: "Edit",
      onclick: () => editIpamAddress(address)
    });
    const remove = el("button", {
      type: "button",
      class: "danger small",
      text: "Delete",
      onclick: () => deleteIpamAddress(address)
    });
    const clone = el("button", {
      type: "button",
      class: "secondary small",
      text: "Clone",
      onclick: () => cloneIpamAddress(address)
    });
    const ports = ipamAddressPorts(address);
    const ciCell = address.ci_name
      ? el("div", { title: `${address.ci_name}${address.ci_type_name ? ` (${address.ci_type_name})` : ""}` }, [
        el("span", { text: address.ci_name }),
        address.ci_type_name
          ? el("span", { class: "small-text muted", text: ` \u00b7 ${address.ci_type_name}` })
          : null
      ])
      : document.createTextNode("\u2014");
    tbody.append(el("tr", {}, [
      el("td", {}, el("span", { class: "mono", text: ipamAddressText(address) })),
      el("td", {}, el("span", { class: `badge ${assignment.css}`, text: assignment.label })),
      el("td", {}, ciCell),
      el("td", {}, el("span", {
        class: ports.length ? "mono ports-cell" : "",
        text: ports.length ? ports.join(", ") : "\u2014"
      })),
      el("td", { text: address.hostname || "\u2014" }),
      el("td", { text: address.description || "\u2014" }),
      el("td", {}, el("div", { class: "table-actions" }, [edit, clone, remove]))
    ]));
  }
  $("ipam-address-empty").classList.toggle("hidden", visible.length !== 0);
  $("ipam-address-meta").textContent = state.ipamAddresses.length === visible.length
    ? `${visible.length} entr${visible.length === 1 ? "y" : "ies"}`
    : `${visible.length} of ${state.ipamAddresses.length} entries shown`;
}

function resetIpamAddressForm() {
  state.ipamEditingAddressId = null;
  $("ipam-address-id").value = "";
  $("ipam-address").value = "";
  $("ipam-range-end").value = "";
  $("ipam-assignment").value = "dhcp";
  $("ipam-ports").value = "";
  $("ipam-hostname").value = "";
  $("ipam-description").value = "";
  $("ipam-address-error").textContent = "";
  $("ipam-address-form-title").textContent = "Add an IP address or range";
  $("ipam-address-save").textContent = "Add IP";
  renderIpamCiSelect();
  $("ipam-ci").value = "";
  hide($("ip-address-modal"));
}

function openIpamAddressModal(address = null) {
  if (!address) {
    resetIpamAddressForm();
    show($("ip-address-modal"));
    $("ipam-address").focus();
    return;
  }
  state.ipamEditingAddressId = address.id;
  $("ipam-address-id").value = address.id;
  $("ipam-address").value = address.address;
  $("ipam-range-end").value = address.range_end || "";
  $("ipam-assignment").value = address.assignment;
  $("ipam-ports").value = ipamAddressPorts(address).join(", ");
  $("ipam-hostname").value = address.hostname || "";
  $("ipam-description").value = address.description || "";
  $("ipam-address-error").textContent = "";
  $("ipam-address-form-title").textContent = "Edit IP address or range";
  $("ipam-address-save").textContent = "Save changes";
  renderIpamCiSelect(address.ci_id || null, address.ci_name || null);
  if (!address.ci_id) {
    $("ipam-ci").value = "";
  }
  show($("ip-address-modal"));
  $("ipam-address").focus();
}

function editIpamAddress(address) {
  openIpamAddressModal(address);
}

function cloneIpamAddress(address) {
  resetIpamAddressForm();
  $("ipam-assignment").value = address.assignment;
  $("ipam-ports").value = ipamAddressPorts(address).join(", ");
  $("ipam-hostname").value = address.hostname || "";
  $("ipam-description").value = address.description || "";
  $("ipam-address-form-title").textContent = "Clone IP address or range";
  $("ipam-address-save").textContent = "Create copy";
  renderIpamCiSelect(address.ci_id || null, address.ci_name || null);
  if (!address.ci_id) {
    $("ipam-ci").value = "";
  }
  show($("ip-address-modal"));
  $("ipam-address").focus();
}

async function saveIpamAddress(event) {
  event.preventDefault();
  const subnet = selectedIpamSubnet();
  if (!subnet) {
    return;
  }
  const address = $("ipam-address").value.trim();
  const rangeEnd = $("ipam-range-end").value.trim();
  let ports;
  try {
    ports = parseIpamPorts($("ipam-ports").value);
  } catch (error) {
    $("ipam-address-error").textContent = error.message;
    return;
  }
  if (!address) {
    $("ipam-address-error").textContent = "An IP address or range start is required.";
    return;
  }
  const params = {
    subnet_id: subnet.id,
    address,
    range_end: rangeEnd,
    assignment: $("ipam-assignment").value,
    ci_id: $("ipam-ci").value,
    ports,
    hostname: $("ipam-hostname").value.trim(),
    description: $("ipam-description").value.trim()
  };
  try {
    if (state.ipamEditingAddressId) {
      await api("ipam.address_update", {
        id: state.ipamEditingAddressId,
        ...params
      });
      toast("IP address updated.", "success");
    } else {
      await api("ipam.address_create", params);
      toast("IP address added.", "success");
    }
    resetIpamAddressForm();
    await loadIpamSubnets(subnet.id);
  } catch (error) {
    $("ipam-address-error").textContent = formatError(error);
  }
}

async function deleteIpamAddress(address) {
  const confirmed = await askConfirm(
    "Delete IP address",
    `Delete ${ipamAddressText(address)} from the plan? This cannot be undone.`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("ipam.address_delete", { id: address.id });
    toast("IP address deleted.", "success");
    if (state.ipamEditingAddressId === address.id) {
      resetIpamAddressForm();
    }
    await loadIpamSubnets(state.ipamSelectedSubnetId);
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function openSubnetModal(subnet = null) {
  state.ipamEditingSubnetId = subnet ? subnet.id : null;
  $("subnet-id").value = subnet ? subnet.id : "";
  $("subnet-name").value = subnet ? subnet.name : "";
  $("subnet-cidr").value = subnet ? subnet.cidr : "";
  $("subnet-gateway").value = subnet ? subnet.gateway : "";
  $("subnet-vlan").value = subnet ? subnet.vlan : "";
  $("subnet-description").value = subnet ? subnet.description : "";
  populateSelect($("subnet-network-ci"), state.cis.map((ci) => ({
    value: ci.id,
    label: `${ci.name} — ${ci.type_name || "CI"}`
  })), "No network CI");
  if (subnet && subnet.network_ci_id &&
      ![...$("subnet-network-ci").options].some(
        (option) => option.value === subnet.network_ci_id
      )) {
    $("subnet-network-ci").append(el("option", {
      value: subnet.network_ci_id,
      text: subnet.network_ci_name || "Linked network CI"
    }));
  }
  $("subnet-network-ci").value = subnet ? subnet.network_ci_id || "" : "";
  $("subnet-error").textContent = "";
  $("subnet-modal-title").textContent = subnet ? "Edit subnet" : "Add subnet";
  $("subnet-save").textContent = subnet ? "Save changes" : "Save subnet";
  show($("subnet-modal"));
  $("subnet-name").focus();
}

async function saveSubnet(event) {
  event.preventDefault();
  const params = {
    name: $("subnet-name").value.trim(),
    cidr: $("subnet-cidr").value.trim(),
    gateway: $("subnet-gateway").value.trim(),
    vlan: $("subnet-vlan").value.trim(),
    network_ci_id: $("subnet-network-ci").value,
    description: $("subnet-description").value.trim()
  };
  $("subnet-error").textContent = "";
  try {
    let subnetId = state.ipamEditingSubnetId;
    if (subnetId) {
      await api("ipam.subnet_update", { id: subnetId, ...params });
      toast("Subnet updated.", "success");
    } else {
      const result = await api("ipam.subnet_create", params);
      subnetId = result.id;
      toast("Subnet created.", "success");
    }
    hide($("subnet-modal"));
    state.ipamEditingSubnetId = null;
    await loadIpamSubnets(subnetId);
  } catch (error) {
    $("subnet-error").textContent = formatError(error);
  }
}

function editSelectedSubnet() {
  const subnet = selectedIpamSubnet();
  if (subnet) {
    openSubnetModal(subnet);
  }
}

async function deleteSelectedSubnet() {
  const subnet = selectedIpamSubnet();
  if (!subnet) {
    return;
  }
  const entries = Number(subnet.address_count) || 0;
  const confirmed = await askConfirm(
    "Delete subnet",
    `Delete "${subnet.name}" (${subnet.cidr}) and its ${entries} planned address entr${entries === 1 ? "y" : "ies"}? This cannot be undone.`,
    "Delete"
  );
  if (!confirmed) {
    return;
  }
  try {
    await api("ipam.subnet_delete", { id: subnet.id });
    toast("Subnet deleted.", "success");
    state.ipamSelectedSubnetId = null;
    resetIpamAddressForm();
    await loadIpamSubnets();
  } catch (error) {
    toast(formatError(error), "error");
  }
}

/*
 * Client-side IPv4/IPv6 calculator. Nothing here touches the database; BigInt
 * keeps 128-bit IPv6 arithmetic exact.
 */

const IPV6_FULL = (1n << 128n) - 1n;

function parseIpv4Address(text) {
  const parts = String(text || "").trim().split(".");
  if (parts.length !== 4) {
    return null;
  }
  const bytes = [];
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return null;
    }
    const value = Number(part);
    if (value > 255) {
      return null;
    }
    bytes.push(value);
  }
  return bytes;
}

function ipv4ToNumber(bytes) {
  return (((bytes[0] << 24) >>> 0) +
    (bytes[1] << 16) +
    (bytes[2] << 8) +
    bytes[3]) >>> 0;
}

function ipv4FromNumber(value) {
  const num = Number(value) >>> 0;
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255
  ];
}

function formatIpv4Number(value) {
  return ipv4FromNumber(value).join(".");
}

function ipv4MaskNumber(prefix) {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

function parseIpv4Mask(text) {
  const bytes = parseIpv4Address(String(text || "").trim());
  if (!bytes) {
    throw new Error("Enter a valid dotted subnet mask, for example 255.255.255.0.");
  }
  const mask = ipv4ToNumber(bytes);
  let prefix = 0;
  while (prefix < 32 && ((mask >>> (31 - prefix)) & 1) === 1) {
    prefix++;
  }
  if (ipv4MaskNumber(prefix) !== mask) {
    throw new Error("Subnet mask must have contiguous 1 bits followed by 0 bits.");
  }
  return prefix;
}

function ipv4Network(value, prefix) {
  return (value & ipv4MaskNumber(prefix)) >>> 0;
}

function parsePrefix(text, bits, label) {
  if (!/^[0-9]{1,3}$/.test(String(text || "").trim())) {
    throw new Error(`${label} must be a number between 0 and ${bits}.`);
  }
  const value = Number(text);
  if (!Number.isInteger(value) || value < 0 || value > bits) {
    throw new Error(`${label} must be a number between 0 and ${bits}.`);
  }
  return value;
}

function parseIpv4Network(text) {
  const input = String(text || "").trim();
  if (!input) {
    throw new Error("Enter an IPv4 address with a prefix or subnet mask.");
  }
  const slash = input.indexOf("/");
  if (slash >= 0 && input.indexOf("/", slash + 1) >= 0) {
    throw new Error("Use at most one /prefix or /subnet-mask separator.");
  }
  let addressText;
  let maskText = "";
  if (slash >= 0) {
    addressText = input.slice(0, slash).trim();
    maskText = input.slice(slash + 1).trim();
    if (!addressText || !maskText) {
      throw new Error("Enter an IPv4 address followed by a prefix or dotted subnet mask.");
    }
  } else {
    const spaced = input.match(/^(\S+)\s+(.+)$/);
    if (spaced) {
      addressText = spaced[1];
      maskText = spaced[2].trim();
    } else {
      addressText = input;
    }
  }
  let prefix = 32;
  if (maskText) {
    prefix = maskText.includes(".")
      ? parseIpv4Mask(maskText)
      : parsePrefix(maskText, 32, "IPv4 prefix");
  }
  const bytes = parseIpv4Address(addressText);
  if (!bytes) {
    throw new Error("Enter a valid IPv4 address, for example 192.168.1.0/24 or 192.168.1.0 255.255.255.0.");
  }
  const value = ipv4ToNumber(bytes);
  const mask = ipv4MaskNumber(prefix);
  const network = (value & mask) >>> 0;
  const broadcast = (network | ((~mask) >>> 0)) >>> 0;
  const total = 2 ** (32 - prefix);
  const usable = prefix >= 31 ? total : Math.max(0, total - 2);
  const first = prefix >= 31 ? network : (network + 1) >>> 0;
  const last = prefix >= 31 ? broadcast : (broadcast - 1) >>> 0;
  return {
    family: "IPv4",
    addressText,
    prefix,
    value,
    network,
    broadcast,
    first,
    last,
    total,
    usable,
    hostBits: 32 - prefix
  };
}

function parseIpv6Address(text) {
  let value = String(text || "").trim().toLowerCase();
  if (!value || value.includes("%")) {
    return null;
  }
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    if (lastColon < 0) {
      return null;
    }
    const v4 = parseIpv4Address(value.slice(lastColon + 1));
    if (!v4) {
      return null;
    }
    const high = ((v4[0] << 8) | v4[1]).toString(16);
    const low = ((v4[2] << 8) | v4[3]).toString(16);
    value = `${value.slice(0, lastColon + 1)}${high}:${low}`;
  }
  const firstDouble = value.indexOf("::");
  if (firstDouble >= 0 && value.indexOf("::", firstDouble + 1) >= 0) {
    return null;
  }
  const parseGroups = (part) => {
    if (part === "") {
      return [];
    }
    const pieces = part.split(":");
    if (pieces.some((piece) => piece === "")) {
      return null;
    }
    const groups = [];
    for (const piece of pieces) {
      if (!/^[0-9a-f]{1,4}$/.test(piece)) {
        return null;
      }
      groups.push(parseInt(piece, 16));
    }
    return groups;
  };
  let groups;
  if (firstDouble >= 0) {
    const left = parseGroups(value.slice(0, firstDouble));
    const right = parseGroups(value.slice(firstDouble + 2));
    if (!left || !right) {
      return null;
    }
    const zeros = 8 - left.length - right.length;
    if (zeros < 1) {
      return null;
    }
    groups = left.concat(new Array(zeros).fill(0), right);
  } else {
    groups = parseGroups(value);
    if (!groups || groups.length !== 8) {
      return null;
    }
  }
  return groups;
}

function ipv6ToBigInt(groups) {
  return groups.reduce((value, group) => (value << 16n) | BigInt(group), 0n);
}

function ipv6FromBigInt(value) {
  const groups = new Array(8);
  let current = value;
  for (let i = 7; i >= 0; i--) {
    groups[i] = Number(current & 0xffffn);
    current >>= 16n;
  }
  return groups;
}

function formatIpv6Groups(groups) {
  const hex = groups.map((group) => group.toString(16));
  let bestStart = -1;
  let bestLength = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let end = i;
    while (end < 8 && groups[end] === 0) {
      end++;
    }
    if (end - i > bestLength) {
      bestStart = i;
      bestLength = end - i;
    }
    i = end;
  }
  if (bestLength < 2) {
    return hex.join(":");
  }
  if (bestStart === 0 && bestLength === 8) {
    return "::";
  }
  if (bestStart === 0) {
    return `::${hex.slice(bestLength).join(":")}`;
  }
  if (bestStart + bestLength === 8) {
    return `${hex.slice(0, bestStart).join(":")}::`;
  }
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLength).join(":")}`;
}

function formatIpv6(value) {
  return formatIpv6Groups(ipv6FromBigInt(value));
}

function ipv6Mask(prefix) {
  return prefix === 0 ? 0n : (IPV6_FULL << BigInt(128 - prefix)) & IPV6_FULL;
}

function ipv6HostMask(prefix) {
  return prefix === 0 ? IPV6_FULL : ((1n << BigInt(128 - prefix)) - 1n);
}

function parseIpv6Cidr(text) {
  const input = String(text || "").trim();
  if (!input) {
    throw new Error("Enter an IPv6 address or CIDR.");
  }
  const slash = input.indexOf("/");
  if (slash >= 0 && input.indexOf("/", slash + 1) >= 0) {
    throw new Error("Use at most one /prefix.");
  }
  const addressText = slash >= 0 ? input.slice(0, slash) : input;
  const prefix = slash >= 0
    ? parsePrefix(input.slice(slash + 1), 128, "IPv6 prefix")
    : 128;
  const groups = parseIpv6Address(addressText);
  if (!groups) {
    throw new Error("Enter a valid IPv6 address, for example 2001:db8::/64.");
  }
  const value = ipv6ToBigInt(groups);
  const network = value & ipv6Mask(prefix);
  const hostMask = ipv6HostMask(prefix);
  const last = network | hostMask;
  const total = 1n << BigInt(128 - prefix);
  return {
    family: "IPv6",
    addressText,
    groups,
    value,
    prefix,
    network,
    last,
    total,
    usable: total,
    hostBits: 128 - prefix
  };
}

function formatBigInt(value) {
  return value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function ipv4Scope(value) {
  const inRange = (network, prefix) => {
    const base = ipv4ToNumber(parseIpv4Address(network));
    return ipv4Network(value, prefix) === ipv4Network(base, prefix);
  };
  if (inRange("10.0.0.0", 8) ||
      inRange("172.16.0.0", 12) ||
      inRange("192.168.0.0", 16)) {
    return "Private (RFC 1918)";
  }
  if (inRange("100.64.0.0", 10)) return "Carrier-grade NAT";
  if (inRange("127.0.0.0", 8)) return "Loopback";
  if (inRange("169.254.0.0", 16)) return "Link-local";
  if (inRange("192.0.2.0", 24) || inRange("198.51.100.0", 24) ||
      inRange("203.0.113.0", 24)) {
    return "Documentation (TEST-NET)";
  }
  if (inRange("224.0.0.0", 4)) return "Multicast";
  if (inRange("240.0.0.0", 4)) return "Reserved";
  return "Public";
}

function ipv4Class(value) {
  const first = (value >>> 24) & 255;
  if (first === 0) return "A (this network)";
  if (first < 128) return "A";
  if (first < 192) return "B";
  if (first < 224) return "C";
  if (first < 240) return "D (multicast)";
  return "E (reserved)";
}

function ipv4Binary(value) {
  return ipv4FromNumber(value)
    .map((byte) => byte.toString(2).padStart(8, "0"))
    .join(".");
}

function ipv4ReverseZone(value, prefix) {
  const keep = Math.ceil(prefix / 8);
  if (keep === 0) {
    return "in-addr.arpa";
  }
  return `${ipv4FromNumber(value).slice(0, keep).reverse().join(".")}.in-addr.arpa`;
}

function ipv6Scope(value) {
  if (value === 0n) return "Unspecified";
  if (value === 1n) return "Loopback";
  const inPrefix = (base, prefix) => {
    const baseValue = ipv6ToBigInt(parseIpv6Address(base));
    return (value & ipv6Mask(prefix)) === (baseValue & ipv6Mask(prefix));
  };
  if (inPrefix("::ffff:0:0", 96)) return "IPv4-mapped";
  if (inPrefix("fe80::", 10)) return "Link-local";
  if (inPrefix("fc00::", 7)) return "Unique local (private)";
  if (inPrefix("ff00::", 8)) return "Multicast";
  if (inPrefix("2001:db8::", 32)) return "Documentation";
  if (inPrefix("2000::", 3)) return "Global unicast";
  return "Reserved / special";
}

function ipv6ReverseZone(value, prefix) {
  const groups = ipv6FromBigInt(value)
    .map((group) => group.toString(16).padStart(4, "0"))
    .join("");
  const keep = Math.ceil(prefix / 4);
  if (keep === 0) {
    return "ip6.arpa";
  }
  return `${groups.slice(0, keep).split("").reverse().join(".")}.ip6.arpa`;
}

function buildIpv4Calculation(text, newPrefixText) {
  const parsed = parseIpv4Network(text);
  const splitPrefix = String(newPrefixText || "").trim() === ""
    ? null
    : parsePrefix(newPrefixText, 32, "Split prefix");
  if (splitPrefix !== null && splitPrefix < parsed.prefix) {
    throw new Error("The split prefix must be longer than the input prefix.");
  }
  const summary = [
    { label: "Network", value: formatIpv4Number(parsed.network),
      detail: `/${parsed.prefix}` },
    { label: "First usable", value: formatIpv4Number(parsed.first),
      detail: parsed.prefix >= 31 ? "point-to-point / host" : "network + 1" },
    { label: "Last usable", value: formatIpv4Number(parsed.last),
      detail: parsed.prefix >= 31 ? "point-to-point / host" : "broadcast - 1" },
    { label: "Usable hosts", value: formatBigInt(BigInt(parsed.usable)),
      detail: `${formatBigInt(BigInt(parsed.total))} total addresses` }
  ];
  const details = [
    { key: "CIDR", value: `${formatIpv4Number(parsed.network)}/${parsed.prefix}` },
    { key: "Netmask", value: formatIpv4Number(ipv4MaskNumber(parsed.prefix)) },
    { key: "Wildcard", value: formatIpv4Number((~ipv4MaskNumber(parsed.prefix)) >>> 0) },
    { key: "Broadcast", value: formatIpv4Number(parsed.broadcast) },
    { key: "Total addresses", value: formatBigInt(BigInt(parsed.total)) },
    { key: "Host bits", value: String(parsed.hostBits) },
    { key: "Address class", value: ipv4Class(parsed.value) },
    { key: "Scope", value: ipv4Scope(parsed.value) },
    { key: "Binary", value: ipv4Binary(parsed.value) },
    { key: "Reverse DNS zone", value: ipv4ReverseZone(parsed.network, parsed.prefix) }
  ];
  let split = null;
  if (splitPrefix !== null) {
    const size = 2 ** (32 - splitPrefix);
    const count = 2 ** (splitPrefix - parsed.prefix);
    const rows = [];
    const limit = Math.min(count, 64);
    for (let i = 0; i < limit; i++) {
      const network = (parsed.network + i * size) >>> 0;
      const broadcast = (network + size - 1) >>> 0;
      const first = splitPrefix >= 31 ? network : (network + 1) >>> 0;
      const last = splitPrefix >= 31 ? broadcast : (broadcast - 1) >>> 0;
      rows.push({
        index: i + 1,
        network: `${formatIpv4Number(network)}/${splitPrefix}`,
        first: formatIpv4Number(first),
        last: formatIpv4Number(last),
        broadcast: formatIpv4Number(broadcast),
        size: formatBigInt(BigInt(size))
      });
    }
    split = {
      prefix: splitPrefix,
      count,
      rows,
      truncated: count > limit,
      description: `${formatBigInt(BigInt(count))} subnet${count === 1 ? "" : "s"} of ${formatBigInt(BigInt(size))} addresses`
    };
  }
  return {
    family: "IPv4",
    summary,
    details,
    split,
    note: "IPv4 network and broadcast addresses are not normally assigned to hosts. A /31 can use both addresses on a point-to-point link; a /32 is a single host."
  };
}

function buildIpv6Calculation(text, newPrefixText) {
  const parsed = parseIpv6Cidr(text);
  const splitPrefix = String(newPrefixText || "").trim() === ""
    ? null
    : parsePrefix(newPrefixText, 128, "Split prefix");
  if (splitPrefix !== null && splitPrefix < parsed.prefix) {
    throw new Error("The split prefix must be longer than the input prefix.");
  }
  const summary = [
    { label: "Network", value: formatIpv6(parsed.network),
      detail: `/${parsed.prefix}` },
    { label: "First address", value: formatIpv6(parsed.network),
      detail: "subnet-router anycast" },
    { label: "Last address", value: formatIpv6(parsed.last),
      detail: "all host bits set" },
    { label: "Addresses", value: `2^${parsed.hostBits}`,
      detail: `${formatBigInt(parsed.total)} total` }
  ];
  const details = [
    { key: "CIDR", value: `${formatIpv6(parsed.network)}/${parsed.prefix}` },
    { key: "Expanded network", value: ipv6FromBigInt(parsed.network).map((group) => group.toString(16).padStart(4, "0")).join(":") },
    { key: "Host bits", value: String(parsed.hostBits) },
    { key: "Total addresses", value: formatBigInt(parsed.total) },
    { key: "Scope", value: ipv6Scope(parsed.value) },
    { key: "Reverse DNS zone", value: ipv6ReverseZone(parsed.network, parsed.prefix) }
  ];
  let split = null;
  if (splitPrefix !== null) {
    const count = 1n << BigInt(splitPrefix - parsed.prefix);
    const size = 1n << BigInt(128 - splitPrefix);
    const rows = [];
    const limit = count > 64n ? 64 : Number(count);
    for (let i = 0; i < limit; i++) {
      const network = parsed.network + BigInt(i) * size;
      const last = network + size - 1n;
      rows.push({
        index: i + 1,
        network: `${formatIpv6(network)}/${splitPrefix}`,
        first: formatIpv6(network),
        last: formatIpv6(last),
        broadcast: formatIpv6(last),
        size: `2^${128 - splitPrefix}`
      });
    }
    split = {
      prefix: splitPrefix,
      count,
      rows,
      truncated: count > 64n,
      description: `${formatBigInt(count)} subnet${count === 1n ? "" : "s"} of ${formatBigInt(size)} addresses`
    };
  }
  return {
    family: "IPv6",
    summary,
    details,
    split,
    note: "IPv6 has no broadcast address. All addresses in the prefix are usable; the all-zero interface identifier is the subnet-router anycast address in standard /64 subnetting."
  };
}

function renderIpCalc(result) {
  hide($("ipcalc-empty"));
  show($("ipcalc-results"));
  const summary = $("ipcalc-summary");
  clear(summary);
  for (const card of result.summary) {
    summary.append(summaryCard(card.label, card.value, card.detail));
  }
  const details = $("ipcalc-details");
  clear(details);
  for (const item of result.details) {
    details.append(el("div", { class: "ipcalc-detail" }, [
      el("div", { class: "ipcalc-key", text: item.key }),
      el("div", { class: "ipcalc-value", text: item.value })
    ]));
  }
  const splitWrap = $("ipcalc-split-wrap");
  const splitHead = $("ipcalc-split-head");
  const splitTable = $("ipcalc-split-table");
  clear(splitHead);
  clear(splitTable);
  if (result.split) {
    show(splitWrap);
    $("ipcalc-split-meta").textContent = result.split.truncated
      ? `${result.split.description}; showing the first ${result.split.rows.length}.`
      : result.split.description;
    const header = el("tr");
    const ipv6 = result.family === "IPv6";
    header.append(
      el("th", { text: "#", style: "width: 3rem" }),
      el("th", { text: "Network", style: ipv6 ? "width: 30%" : null })
    );
    if (ipv6) {
      header.append(el("th", { text: "First \u2013 last", style: "width: 46%" }));
    } else {
      header.append(
        el("th", { text: "First usable" }),
        el("th", { text: "Last usable" }),
        el("th", { text: "Broadcast / last" })
      );
    }
    header.append(el("th", { text: "Addresses" }));
    splitHead.append(header);
    for (const row of result.split.rows) {
      const cells = [
        el("td", { text: String(row.index) }),
        el("td", {}, el("span", { class: "mono", text: row.network }))
      ];
      if (ipv6) {
        cells.push(el("td", {}, el("span", {
          class: "mono",
          text: `${row.first} \u2013 ${row.last}`
        })));
      } else {
        cells.push(
          el("td", {}, el("span", { class: "mono", text: row.first })),
          el("td", {}, el("span", { class: "mono", text: row.last })),
          el("td", {}, el("span", { class: "mono", text: row.broadcast }))
        );
      }
      cells.push(el("td", { text: row.size }));
      splitTable.append(el("tr", {}, cells));
    }
  } else {
    hide(splitWrap);
  }
  $("ipcalc-note").textContent = result.note;
}

function calculateIp() {
  $("ipcalc-error").textContent = "";
  try {
    const input = $("ipcalc-input").value.trim();
    const newPrefix = $("ipcalc-new-prefix").value.trim();
    const result = state.ipCalcFamily === "ipv6"
      ? buildIpv6Calculation(input, newPrefix)
      : buildIpv4Calculation(input, newPrefix);
    renderIpCalc(result);
  } catch (error) {
    $("ipcalc-error").textContent = error.message || String(error);
    hide($("ipcalc-results"));
    show($("ipcalc-empty"));
  }
}

function setIpCalcFamily(family) {
  state.ipCalcFamily = family === "ipv6" ? "ipv6" : "ipv4";
  const ipv6 = state.ipCalcFamily === "ipv6";
  $("ipcalc-v4").classList.toggle("active", !ipv6);
  $("ipcalc-v6").classList.toggle("active", ipv6);
  $("ipcalc-v4").setAttribute("aria-selected", String(!ipv6));
  $("ipcalc-v6").setAttribute("aria-selected", String(ipv6));
  $("ipcalc-input-label").textContent = ipv6
    ? "IPv6 address or CIDR"
    : "IPv4 address, CIDR, or subnet mask";
  $("ipcalc-input").placeholder = ipv6
    ? "2001:db8:10::/64"
    : "192.168.10.0/24 or 192.168.10.0 255.255.255.0";
  $("ipcalc-hint").textContent = ipv6
    ? "Enter an IPv6 address with a prefix, for example 2001:db8::/64. A bare address is treated as a single host (/128)."
    : "Enter 10.0.0.0/24, 10.0.0.0/255.255.255.0, or 10.0.0.0 255.255.255.0. A bare address is treated as a single host (/32).";
  $("ipcalc-new-prefix").max = ipv6 ? "128" : "32";
  $("ipcalc-new-prefix").value = "";
  $("ipcalc-input").value = ipv6 ? "2001:db8:10::/64" : "10.20.30.0/24";
  $("ipcalc-error").textContent = "";
  hide($("ipcalc-results"));
  show($("ipcalc-empty"));
}

function ensureIpCalcInitialized() {
  if (state.ipCalcInitialized) {
    return;
  }
  state.ipCalcInitialized = true;
  setIpCalcFamily("ipv4");
  $("ipcalc-new-prefix").value = "26";
  calculateIp();
}

function resetIpCalc() {
  $("ipcalc-input").value = "";
  $("ipcalc-new-prefix").value = "";
  $("ipcalc-error").textContent = "";
  hide($("ipcalc-results"));
  show($("ipcalc-empty"));
  $("ipcalc-input").focus();
}

const CVE_STATUS_LABELS = {
  open: "Open",
  acknowledged: "Acknowledged",
  accepted_risk: "Accepted risk",
  vendor_wont_fix: "Vendor won't fix",
  false_positive: "False positive",
  ignored: "Ignored",
  resolved: "Resolved"
};

const CVE_STATUS_VALUES = Object.keys(CVE_STATUS_LABELS);
const CVE_ACTIONABLE_STATUSES = new Set(["open", "acknowledged"]);

const CVE_VENDOR_STATUS_LABELS = {
  fixed: "Fix available",
  no_fix_yet: "No fix yet",
  will_not_fix: "Will not fix",
  not_affected: "Not affected",
  under_investigation: "Under investigation",
  affected: "Affected",
  unknown: "Unknown"
};

const CVE_RISK_BAND_LABELS = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low"
};

const CVE_SEVERITY_LABELS = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  unknown: "Unknown"
};

const CVE_ASSESSMENT_LABELS = {
  affected: "Affected",
  handled: "Handled",
  no_matches: "No matches",
  unassessed: "Unassessed"
};

function severityKey(value) {
  const key = String(value || "unknown").toLowerCase();
  return CVE_SEVERITY_LABELS[key] ? key : "unknown";
}

function severityLabel(value) {
  return CVE_SEVERITY_LABELS[severityKey(value)];
}

function severityBadge(value) {
  const key = severityKey(value);
  return el("span", { class: `badge sev-${key}`, text: CVE_SEVERITY_LABELS[key] });
}

function matchStatusBadge(status) {
  const key = CVE_STATUS_LABELS[status] ? status : "open";
  return el("span", { class: `badge status-${key}`, text: CVE_STATUS_LABELS[key] });
}

function vendorStatusKey(value) {
  const key = String(value || "unknown").trim().toLowerCase();
  return CVE_VENDOR_STATUS_LABELS[key] ? key : "unknown";
}

function vendorStatusBadge(match) {
  if (!match || !match.vendor_status) {
    return document.createTextNode("\u2014");
  }
  const key = vendorStatusKey(match.vendor_status);
  const badge = el("span", {
    class: `badge vstatus-${key}`,
    text: CVE_VENDOR_STATUS_LABELS[key]
  });
  const details = [];
  if (match.vendor_status_source) {
    details.push(`Source: ${match.vendor_status_source}`);
  }
  if (match.vendor_status_note) {
    details.push(match.vendor_status_note);
  }
  if (details.length) {
    badge.title = details.join(" \u2014 ");
  }
  return badge;
}

function riskBandKey(match) {
  const band = String((match && match.risk_band) || "low").trim().toLowerCase();
  return CVE_RISK_BAND_LABELS[band] ? band : "low";
}

function riskBadge(match) {
  if (!match) {
    return document.createTextNode("\u2014");
  }
  const band = riskBandKey(match);
  const score = Number(match.risk_score);
  const label = Number.isFinite(score) && score > 0
    ? `${CVE_RISK_BAND_LABELS[band]} ${Math.round(score)}`
    : CVE_RISK_BAND_LABELS[band];
  const badge = el("span", { class: `badge risk-${band}`, text: label });
  const context = [
    match.criticality ? `criticality ${match.criticality}` : "",
    match.environment ? `environment ${match.environment}` : "",
    match.business_service ? `service ${match.business_service}` : "",
    match.exposure ? `exposure ${match.exposure}` : ""
  ].filter(Boolean);
  if (context.length) {
    badge.title = context.join(" \u00b7 ");
  }
  return badge;
}

function assessmentKey(value) {
  return CVE_ASSESSMENT_LABELS[value] ? value : "unassessed";
}

function assessmentBadge(value) {
  const key = assessmentKey(value);
  return el("span", { class: `badge assess-${key}`, text: CVE_ASSESSMENT_LABELS[key] });
}

function formatCvss(score) {
  const value = Number(score);
  return Number.isFinite(value) && value > 0 ? value.toFixed(1) : "\u2014";
}

function formatEpss(score) {
  const value = Number(score);
  return Number.isFinite(value) && value > 0
    ? `${(value * 100).toFixed(1)}%`
    : "\u2014";
}

function cveFixedVersionText(match) {
  if (match && match.fixed_version) {
    return match.fixed_version;
  }
  if (match && (match.source_id === "nvd-cpe" ||
      match.package_source === "cpe" || match.cpe)) {
    return "Not specified by NVD";
  }
  return "No fixed release listed";
}

function cveCollapseCaret(expanded) {
  return el("span", {
    class: "cve-collapse-caret",
    "aria-hidden": "true",
    text: expanded ? "\u25be" : "\u25b8"
  });
}

function wireCveCollapse(key, expandedSet, heading, caret, body, onExpand) {
  const setExpanded = (expanded) => {
    if (expanded) {
      expandedSet.add(key);
    } else {
      expandedSet.delete(key);
    }
    body.classList.toggle("hidden", !expanded);
    caret.textContent = expanded ? "\u25be" : "\u25b8";
    heading.setAttribute("aria-expanded", expanded ? "true" : "false");
    if (expanded && typeof onExpand === "function") {
      onExpand();
    }
  };
  const toggle = () => setExpanded(!expandedSet.has(key));
  heading.setAttribute("role", "button");
  heading.setAttribute("tabindex", "0");
  heading.setAttribute("aria-expanded", expandedSet.has(key) ? "true" : "false");
  heading.addEventListener("click", toggle);
  heading.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggle();
    }
  });
}

function sourceStatusBadge(status) {
  const key = status === "ok" || status === "error" ? status : "never";
  const label = key === "ok" ? "OK" : (key === "error" ? "Error" : (status || "Never"));
  return el("span", { class: `badge cve-source-${key}`, text: label });
}

function assessmentHaystack(item) {
  return [
    item.name,
    item.type_name,
    item.environment,
    item.status,
    item.assessment,
    CVE_ASSESSMENT_LABELS[assessmentKey(item.assessment)],
    item.reason,
    item.agent_display_name,
    item.hostname,
    item.os_name,
    item.os_version
  ].filter(Boolean).join(" ").toLowerCase();
}

function cveDockerContainer(match) {
  const key = String((match && match.app_key) || "");
  if (!key.startsWith("docker:")) {
    return "";
  }
  const end = key.indexOf(":", 7);
  return end > 7 ? key.slice(7, end) : "";
}

function dockerPackageAppMeta(app) {
  const location = String((app && app.install_location) || "");
  if (!location.startsWith("docker-pkg:")) {
    return null;
  }
  try {
    const meta = JSON.parse(location.slice("docker-pkg:".length));
    return meta && typeof meta === "object" ? meta : null;
  } catch (error) {
    return null;
  }
}

function matchHaystack(match) {
  return [
    match.cve_id,
    match.title,
    match.ci_name,
    match.ci_type_name,
    match.agent_display_name,
    match.hostname,
    match.package_name,
    match.package_version,
    match.package_source,
    match.source_package,
    match.vendor,
    match.cpe,
    Array.isArray(match.cwe) ? match.cwe.join(" ") : "",
    Array.isArray(match.aliases) ? match.aliases.join(" ") : "",
    match.euvd_id,
    match.fixed_version,
    match.evidence,
    match.source_name,
    match.app_key,
    cveDockerContainer(match),
    match.status,
    CVE_STATUS_LABELS[match.status] || "",
    match.severity,
    match.owner,
    match.justification,
    match.mitigation,
    match.expires_at,
    match.vendor_status,
    CVE_VENDOR_STATUS_LABELS[vendorStatusKey(match.vendor_status)] || "",
    match.vendor_status_source,
    match.vendor_status_note,
    match.risk_band,
    match.criticality,
    match.environment,
    match.business_service,
    match.exposure
  ].filter(Boolean).join(" ").toLowerCase();
}

function cveFilters() {
  return {
    query: $("cve-search").value.trim().toLowerCase(),
    severity: $("cve-severity-filter").value,
    status: $("cve-status-filter").value,
    assessment: state.cveView === "ci" ? $("cve-assessment-filter").value : ""
  };
}

function cveMatchFilterParams() {
  const filters = cveFilters();
  const params = {};
  if (filters.severity) {
    params.severity = filters.severity;
  }
  if (filters.status) {
    params.status = filters.status;
  }
  if (filters.query) {
    params.query = filters.query;
  }
  return params;
}

function cveFilterKey() {
  const filters = cveFilters();
  return `${filters.query}\u0000${filters.severity}\u0000${filters.status}`;
}

function cveApplySummary(summary) {
  state.cveSummary = summary || {};
  const map = new Map();
  for (const entry of (summary && summary.by_ci) || []) {
    map.set(entry.ci_id || "", Number(entry.match_count || 0));
  }
  state.cveFilteredByCi = map;
}

function renderCveSummary() {
  const cards = $("cve-summary-cards");
  clear(cards);
  const assessments = state.cveAssessments || [];
  const summary = state.cveSummary || {};
  const activeMatches = Number(summary.active_matches || 0);
  const highRisk = Number(summary.high_risk_matches || 0);
  const kev = Number(summary.kev_matches || 0);
  const unlinked = Number(summary.unlinked_matches || 0);
  const affected = assessments.filter((ci) => ci.assessment === "affected").length;
  const handled = assessments.filter((ci) => ci.assessment === "handled").length;
  const noMatches = assessments.filter((ci) => ci.assessment === "no_matches").length;
  const unassessed = assessments.filter((ci) => ci.assessment === "unassessed").length;

  cards.append(
    summaryCard("CIs", assessments.length, "in inventory"),
    summaryCard("Affected", affected, "with actionable matches"),
    summaryCard("Handled", handled, "no action needed"),
    summaryCard("No matches", noMatches, "assessed"),
    summaryCard("Unassessed", unassessed, "no inventory or source"),
    summaryCard("Active matches", activeMatches, "CI / CVE findings"),
    summaryCard("Critical / high risk", highRisk, "actionable matches"),
    summaryCard("CISA KEV", kev, "known exploited")
  );
  $("cve-summary").textContent = assessments.length === 0
    ? "No configuration items in inventory. Add inventory or receive an agent report to start vulnerability assessment."
    : `${affected} affected of ${assessments.length} configuration item${assessments.length === 1 ? "" : "s"} \u00b7 ${activeMatches} active match${activeMatches === 1 ? "" : "es"}`;
  const note = $("cve-unlinked-note");
  if (unlinked > 0) {
    note.textContent = `${unlinked} active match${unlinked === 1 ? "" : "es"} belong${unlinked === 1 ? "s" : ""} to agent${unlinked === 1 ? "" : "s"} not linked to a CI. Use By CVE to review them.`;
    show(note);
  } else {
    hide(note);
  }
}

function renderCveSyncUi() {
  const button = $("cve-sync-now");
  const note = $("cve-sync-note");
  const admin = Boolean(state.serverMode && state.authUser && state.authUser.is_admin);
  button.classList.toggle("hidden", !admin);
  const sync = state.cveSyncState;
  if (!state.serverMode) {
    button.classList.add("hidden");
    note.textContent = "Vulnerability feed sync runs in cmdb-server. This local database shows vulnerability data imported into it; exports are saved locally.";
    return;
  }
  const latest = state.cveSources
    .map((source) => source.last_sync_at)
    .filter(Boolean)
    .sort()
    .pop();
  const suffix = latest ? ` Latest source sync: ${formatAgentTime(latest)}.` : "";
  if (!sync) {
    note.textContent = `Feed sync status is unavailable.${suffix}`;
    button.disabled = true;
  } else if (!sync.enabled) {
    note.textContent = `Automatic vulnerability feed sync is disabled on the server (--cve-sync-interval=0).${suffix}`;
    button.disabled = true;
  } else if (sync.running) {
    note.textContent = `Feed sync is running now. cmdb-server pulls public vulnerability feeds over HTTPS; no inventory data is uploaded.${suffix}`;
    button.disabled = true;
  } else {
    note.textContent = `Automatic feed sync every ${sync.interval_hours}h by cmdb-server. Public feeds are pulled over HTTPS; no inventory data is uploaded.${suffix}`;
    button.disabled = false;
  }
  button.textContent = sync && sync.running ? "Syncing..." : "Sync now";
}

function renderCveSources() {
  const button = $("cve-sources-toggle");
  const tbody = $("cve-sources-table");
  const empty = $("cve-sources-empty");
  button.textContent = `Sources (${state.cveSources.length})`;
  button.setAttribute("aria-expanded", state.cveSourcesOpen ? "true" : "false");
  $("cve-sources-panel").classList.toggle("hidden", !state.cveSourcesOpen);
  clear(tbody);
  for (const source of state.cveSources) {
    const nameCell = el("td", {}, [
      el("strong", { text: source.name || source.id }),
      el("span", { class: "cve-source-url", text: source.id })
    ]);
    if (source.url) {
      nameCell.title = source.url;
    }
    const errorCell = el("td");
    if (source.last_error) {
      errorCell.append(el("span", { class: "cve-source-error", text: source.last_error }));
    } else {
      errorCell.append(document.createTextNode("\u2014"));
    }
    tbody.append(el("tr", {}, [
      nameCell,
      el("td", { text: source.kind || "\u2014" }),
      el("td", {}, sourceStatusBadge(source.status)),
      el("td", { text: source.last_sync_at ? formatAgentTime(source.last_sync_at) : "\u2014" }),
      el("td", { text: String(source.advisory_count || 0) }),
      el("td", { text: String(source.match_count || 0) }),
      errorCell
    ]));
  }
  const wrap = tbody.closest(".table-wrap");
  if (wrap) {
    wrap.classList.toggle("hidden", state.cveSources.length === 0);
  }
  empty.classList.toggle("hidden", state.cveSources.length !== 0);
}

function renderCveViewTabs() {
  const byCi = state.cveView !== "cve";
  $("cve-view-ci").classList.toggle("active", byCi);
  $("cve-view-ci").setAttribute("aria-selected", byCi ? "true" : "false");
  $("cve-view-cve").classList.toggle("active", !byCi);
  $("cve-view-cve").setAttribute("aria-selected", !byCi ? "true" : "false");
  $("cve-ci-view").classList.toggle("hidden", !byCi);
  $("cve-cve-view").classList.toggle("hidden", byCi);
  $("cve-assessment-filter").classList.toggle("hidden", !byCi);
}

function renderVulnerabilities() {
  renderCveSummary();
  renderCvePostureHistory();
  renderCveSyncUi();
  renderCveSources();
  renderArtifacts();
  renderCveViewTabs();
  renderCveList();
}

function renderCveList() {
  if (state.cveView === "cve") {
    renderCveByCve();
  } else {
    renderCveByCi();
  }
}

function setCveView(view) {
  state.cveView = view === "cve" ? "cve" : "ci";
  renderCveViewTabs();
  if (state.cveView === "cve") {
    renderCveByCve();
    loadCveGroups(true);
  } else {
    renderCveByCi();
  }
}

function buildCveMatchTable(matches, options = {}) {
  const showAgent = Boolean(options.showAgent);
  const showCi = Boolean(options.showCi);
  const headCells = [];
  if (showCi) {
    headCells.push(el("th", { text: "CI / server" }));
  }
  headCells.push(
    el("th", { text: "CVE" }),
    el("th", { text: "Severity" }),
    el("th", { text: "CVSS" }),
    el("th", { text: "KEV" }),
    el("th", { text: "EPSS" })
  );
  if (showAgent) {
    headCells.push(el("th", { text: "Agent / host" }));
  }
  headCells.push(
    el("th", { text: "Product / package" }),
    el("th", { text: "Installed / mapped" }),
    el("th", { text: "Fixed" }),
    el("th", { text: "Confidence" }),
    el("th", { text: "Risk" }),
    el("th", { text: "Status" }),
    el("th", { text: "Vendor status" })
  );
  const tbody = el("tbody");
  for (const match of matches) {
    const cveButton = el("button", {
      type: "button",
      class: "link-button",
      text: match.cve_id,
      title: match.title || match.cve_id,
      onclick: () => openCveModal(match.cve_id)
    });
    const cells = [];
    if (showCi) {
      const hostBits = [];
      if (match.agent_display_name) {
        hostBits.push(match.agent_display_name);
      }
      if (match.hostname && match.hostname !== match.agent_display_name) {
        hostBits.push(match.hostname);
      }
      cells.push(el("td", {}, [
        el("strong", { text: match.ci_name || "Unlinked agent" }),
        match.ci_type_name
          ? el("div", { class: "muted small-text", text: match.ci_type_name })
          : null,
        hostBits.length > 0
          ? el("div", { class: "muted small-text", text: hostBits.join(" \u00b7 ") })
          : null
      ]));
    }
    cells.push(
      el("td", {}, cveButton),
      el("td", {}, severityBadge(match.severity)),
      el("td", { text: formatCvss(match.cvss_score) }),
      el("td", {}, match.kev
        ? el("span", { class: "badge cve-kev", text: "KEV" })
        : document.createTextNode("\u2014")),
      el("td", { text: formatEpss(match.epss) })
    );
    if (showAgent) {
      cells.push(el("td", {}, [
        el("strong", { text: match.agent_display_name || match.hostname || "Unlinked agent" }),
        match.hostname && match.hostname !== match.agent_display_name
          ? el("div", { class: "muted small-text", text: match.hostname })
          : null
      ]));
    }
    const productMatch = match.package_source === "cpe" || Boolean(match.cpe);
    const nvdAppLabels = {
      windows: "Windows NVD CPE",
      docker: "Docker image NVD CPE",
      flatpak: "Flatpak NVD CPE",
      snap: "Snap NVD CPE"
    };
    const nvdApp = match.source_id === "nvd-cpe" && !productMatch
      ? (nvdAppLabels[match.package_source] || "")
      : "";
    const dockerContainer = match.container || cveDockerContainer(match);
    const packageNote = [
      productMatch && match.vendor ? match.vendor : "",
      productMatch ? "CPE product mapping" : (nvdApp || match.package_source),
      dockerContainer ? `container ${dockerContainer}` : "",
      !productMatch && match.source_package && match.source_package !== match.package_name
        ? `source ${match.source_package}`
        : ""
    ].filter(Boolean).join(" \u00b7 ");
    cells.push(
      el("td", {}, [
        el("strong", { text: match.package_name || "\u2014" }),
        packageNote ? el("div", { class: "muted small-text", text: packageNote }) : null,
        match.cpe
          ? el("div", {
            class: "muted small-text mono",
            text: match.cpe,
            title: match.cpe
          })
          : null
      ]),
      el("td", { class: "mono", text: match.package_version || "\u2014" }),
      el("td", { class: "mono", text: cveFixedVersionText(match) }),
      el("td", { text: match.confidence || "\u2014", title: match.evidence || "" }),
      el("td", {}, riskBadge(match)),
      el("td", {}, matchStatusBadge(match.status)),
      el("td", {}, vendorStatusBadge(match))
    );
    tbody.append(el("tr", {}, cells));
  }
  return el("div", { class: "table-wrap compact" },
    el("table", {}, [
      el("thead", {}, el("tr", {}, headCells)),
      tbody
    ]));
}

async function ensureCveCiMatches(kind, id, more = false) {
  const filterKey = cveFilterKey();
  const cacheKey = `${kind}:${id}`;
  let entry = state.cveCiMatches.get(cacheKey);
  if (!entry || entry.filterKey !== filterKey) {
    entry = {
      filterKey,
      items: [],
      total: 0,
      loading: false,
      loaded: false,
      error: ""
    };
    state.cveCiMatches.set(cacheKey, entry);
  }
  if (entry.loading || (!more && entry.loaded)) {
    return;
  }
  entry.loading = true;
  entry.error = "";
  const params = {
    ...cveMatchFilterParams(),
    limit: 200,
    offset: more ? entry.items.length : 0
  };
  if (kind === "ci") {
    params.ci_id = id;
  } else {
    params.unlinked = true;
  }
  try {
    const result = await api("cve.matches_list", params);
    if (state.cveCiMatches.get(cacheKey) !== entry ||
        entry.filterKey !== cveFilterKey()) {
      return;
    }
    const items = result.items || [];
    entry.items = more ? entry.items.concat(items) : items;
    entry.total = Number(result.total || entry.items.length);
    entry.loaded = true;
  } catch (error) {
    if (state.cveCiMatches.get(cacheKey) === entry) {
      entry.error = formatError(error);
    }
  } finally {
    entry.loading = false;
    if (state.cveCiMatches.get(cacheKey) === entry &&
        state.cveView === "ci") {
      renderCveByCi();
    }
  }
}

function cveCiMatchBodyContent(kind, id) {
  const cacheKey = `${kind}:${id}`;
  const filterKey = cveFilterKey();
  const entry = state.cveCiMatches.get(cacheKey);
  if (!entry || entry.filterKey !== filterKey) {
    ensureCveCiMatches(kind, id, false);
    return el("p", { class: "cve-ci-note", text: "Loading matches..." });
  }
  if (!entry.loaded && entry.loading) {
    return el("p", { class: "cve-ci-note", text: "Loading matches..." });
  }
  if (entry.error) {
    return el("p", { class: "cve-ci-note", text: entry.error });
  }
  if (!entry.items.length) {
    return el("p", {
      class: "cve-ci-note",
      text: "No active matches are visible for the current filters."
    });
  }
  const wrap = el("div", {});
  wrap.append(buildCveMatchTable(entry.items, {
    showCi: kind === "ci",
    showAgent: kind !== "ci"
  }));
  if (entry.total > entry.items.length) {
    const more = el("button", {
      type: "button",
      class: "secondary small",
      text: `Load more (${entry.items.length} of ${entry.total})`
    });
    more.addEventListener("click", () => {
      ensureCveCiMatches(kind, id, true);
    });
    wrap.append(el("div", { class: "cve-list-more" }, [
      el("span", {
        class: "muted small-text",
        text: `Showing ${entry.items.length} of ${entry.total} matching matches.`
      }),
      more
    ]));
  }
  return wrap;
}

function buildCveCiCard(ci, matchCount) {
  const assessment = assessmentKey(ci.assessment);
  const cardKey = ci.id || "unknown-ci";
  const expanded = state.cveCiExpanded.has(cardKey);
  const subBits = [ci.type_name, ci.environment, ci.status].filter(Boolean);
  if (ci.product_mapping) {
    subBits.push(`Product mapping: ${ci.product_mapping}`);
  }
  const agentBits = [];
  if (ci.agent_display_name) {
    agentBits.push(ci.agent_display_name);
  }
  if (ci.hostname && ci.hostname !== ci.agent_display_name) {
    agentBits.push(ci.hostname);
  }
  const osText = [ci.os_name, ci.os_version].filter(Boolean).join(" ");
  if (osText) {
    agentBits.push(osText);
  }
  if (ci.last_report_at) {
    agentBits.push(`last report ${formatAgentTime(ci.last_report_at)}`);
  }
  const caret = cveCollapseCaret(expanded);
  const heading = el("div", { class: "cve-ci-heading" }, [
    caret,
    el("div", {}, [
      el("h3", { text: ci.name || ci.id }),
      el("p", {
        class: "muted small-text",
        text: subBits.join(" \u00b7 ") || "Configuration item"
      })
    ])
  ]);
  const body = el("div", { class: `cve-ci-body${expanded ? "" : " hidden"}` });
  let filled = false;
  const fillBody = () => {
    if (filled) {
      return;
    }
    filled = true;
    if (assessment === "affected" || assessment === "handled") {
      if (assessment === "handled") {
        body.append(el("p", {
          class: "cve-ci-note",
          text: ci.reason || "All active matches handled"
        }));
      }
      if (matchCount > 0) {
        body.append(cveCiMatchBodyContent("ci", cardKey));
      } else {
        body.append(el("p", {
          class: "cve-ci-note",
          text: "No active matches are visible for the current filters."
        }));
      }
    } else {
      body.append(el("p", {
        class: "cve-ci-note",
        text: ci.reason || (assessment === "no_matches"
          ? "No matching CVEs in synced sources."
          : "No agent software inventory.")
      }));
    }
  };
  if (expanded || (assessment !== "affected" && assessment !== "handled")) {
    fillBody();
  }
  const card = el("article", { class: `cve-ci-card assess-${assessment}` }, [
    el("div", { class: "cve-ci-head" }, [
      heading,
      el("div", { class: "cve-ci-meta" }, [
        assessmentBadge(assessment),
        el("span", {
          class: "muted small-text",
          text: agentBits.join(" \u00b7 ") || ci.reason || "No agent software inventory"
        })
      ])
    ]),
    body
  ]);
  wireCveCollapse(cardKey, state.cveCiExpanded, heading, caret, body, fillBody);
  return card;
}

function renderCveByCi() {
  const list = $("cve-ci-list");
  clear(list);
  const filters = cveFilters();
  const counts = state.cveFilteredByCi || new Map();
  const hasFindingFilter = Boolean(filters.severity || filters.status);
  const hasAnyFilter = Boolean(filters.query || filters.severity || filters.status);
  let visibleCount = 0;
  for (const ci of state.cveAssessments || []) {
    if (filters.assessment && ci.assessment !== filters.assessment) {
      continue;
    }
    const selfQuery = !filters.query || assessmentHaystack(ci).includes(filters.query);
    let matchCount = counts.get(ci.id) || 0;
    if (!hasAnyFilter && !counts.has(ci.id)) {
      matchCount = Number(ci.match_count || 0);
    }
    if (hasFindingFilter && matchCount === 0) {
      continue;
    }
    if (filters.query && !selfQuery && matchCount === 0) {
      continue;
    }
    list.append(buildCveCiCard(ci, matchCount));
    visibleCount++;
  }
  const orphanCount = counts.get("") || 0;
  if (orphanCount > 0 && (!filters.assessment || filters.assessment === "affected")) {
    const cardKey = "__unlinked__";
    const expanded = state.cveCiExpanded.has(cardKey);
    const caret = cveCollapseCaret(expanded);
    const heading = el("div", { class: "cve-ci-heading" }, [
      caret,
      el("div", {}, [
        el("h3", { text: "Unlinked agent matches" }),
        el("p", {
          class: "muted small-text",
          text: "Matches from agents that are not linked to a configuration item."
        })
      ])
    ]);
    const body = el("div", { class: `cve-ci-body${expanded ? "" : " hidden"}` });
    let filled = false;
    const fillBody = () => {
      if (filled) {
        return;
      }
      filled = true;
      body.append(cveCiMatchBodyContent("unlinked", cardKey));
    };
    if (expanded) {
      fillBody();
    }
    const card = el("article", { class: "cve-ci-card assess-affected" }, [
      el("div", { class: "cve-ci-head" }, [
        heading,
        el("div", { class: "cve-ci-meta" }, [
          assessmentBadge("affected"),
          el("span", {
            class: "muted small-text",
            text: `${orphanCount} active match${orphanCount === 1 ? "" : "es"}`
          })
        ])
      ]),
      body
    ]);
    wireCveCollapse(cardKey, state.cveCiExpanded, heading, caret, body, fillBody);
    list.append(card);
    visibleCount++;
  }
  $("cve-ci-empty").classList.toggle("hidden", visibleCount !== 0);
}

function buildCveCveRow(group) {
  const hostCount = Number(group.host_count || 0);
  const hosts = Array.isArray(group.hosts) ? group.hosts.filter(Boolean) : [];
  const hostCell = el("td");
  hostCell.append(
    el("strong", {
      text: `${hostCount} target${hostCount === 1 ? "" : "s"}`
    }),
    hosts.length
      ? el("div", {
        class: "muted small-text",
        text: hosts.slice(0, 2).join(", ") +
          (hostCount > 2 ? ` +${hostCount - 2} more` : "")
      })
      : null
  );
  if (hosts.length > 0) {
    hostCell.title = hosts.join(", ") +
      (hostCount > hosts.length ? ` +${hostCount - hosts.length} more` : "");
  }
  const statusCounts = group.status_counts || {};
  const statusText = Object.keys(CVE_STATUS_LABELS)
    .filter((key) => Number(statusCounts[key] || 0) > 0)
    .map((key) => `${Number(statusCounts[key])} ${CVE_STATUS_LABELS[key].toLowerCase()}`)
    .join(" \u00b7 ");
  return el("tr", {}, [
    el("td", {}, el("button", {
      type: "button",
      class: "link-button",
      text: group.cve_id,
      onclick: () => openCveModal(group.cve_id)
    })),
    el("td", {}, severityBadge(group.severity)),
    el("td", { text: formatCvss(group.cvss_score) }),
    el("td", {}, group.kev
      ? el("span", { class: "badge cve-kev", text: "KEV" })
      : document.createTextNode("\u2014")),
    el("td", { text: formatEpss(group.epss) }),
    el("td", {
      class: "cve-title-cell",
      title: group.title || "",
      text: group.title || "\u2014"
    }),
    hostCell,
    el("td", {}, group.top_risk_match ? riskBadge(group.top_risk_match) : document.createTextNode("\u2014")),
    el("td", { class: "small-text", text: statusText || "\u2014" }),
    el("td", {}, el("button", {
      type: "button",
      class: "secondary small",
      text: "Details",
      onclick: () => openCveModal(group.cve_id)
    }))
  ]);
}

function cveCveMoreContainer() {
  let more = $("cve-cve-more");
  if (!more) {
    more = el("div", { id: "cve-cve-more", class: "cve-list-more" });
    $("cve-cve-view").append(more);
  }
  return more;
}

function renderCveByCve() {
  const tbody = $("cve-cve-table");
  clear(tbody);
  const groups = state.cveGroups || [];
  for (const group of groups) {
    tbody.append(buildCveCveRow(group));
  }
  $("cve-cve-empty").classList.toggle(
    "hidden",
    groups.length !== 0 || state.cveGroupsLoading
  );
  const more = cveCveMoreContainer();
  clear(more);
  if (state.cveGroupsLoading) {
    more.append(el("span", {
      class: "muted small-text",
      text: "Loading CVEs..."
    }));
  } else if (groups.length < Number(state.cveGroupsTotal || 0)) {
    const button = el("button", {
      type: "button",
      class: "secondary small",
      text: `Load more CVEs (${groups.length} of ${state.cveGroupsTotal})`
    });
    button.addEventListener("click", () => loadCveGroups(false));
    more.append(button);
  }
}

function renderCveHistory(container, events) {
  clear(container);
  if (!events.length) {
    container.append(el("p", {
      class: "muted small-text",
      text: "No status history recorded yet."
    }));
    return;
  }
  for (const event of [...events].reverse()) {
    container.append(el("div", { class: "cve-history-row" }, [
      el("span", { text: formatAgentTime(event.ts) }),
      el("span", { text: event.actor || "system" }),
      el("span", {
        text: `${event.event_type || "event"}: ${event.old_status || "\u2014"} \u2192 ${event.new_status || "\u2014"}`
      })
    ]));
    if (event.note) {
      container.append(el("div", { class: "cve-history-note", text: `Note: ${event.note}` }));
    }
  }
}

function svgNode(name, attrs = {}, children = []) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined) {
      continue;
    }
    if (key === "textContent") {
      node.textContent = String(value);
    } else {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of children) {
    if (child) {
      node.append(child);
    }
  }
  return node;
}

function renderCvePostureHistory() {
  const chart = $("cve-history-chart");
  const tbody = $("cve-history-table");
  const empty = $("cve-history-empty");
  if (!chart || !tbody || !empty) {
    return;
  }
  clear(chart);
  clear(tbody);
  const snapshots = Array.isArray(state.cveHistory) ? state.cveHistory : [];
  empty.classList.toggle("hidden", snapshots.length !== 0);
  if (snapshots.length === 0) {
    return;
  }
  const chronological = snapshots.slice(0, 24).reverse();
  chart.append(el("div", { class: "cve-trend-legend" }, [
    el("span", { class: "legend-actionable", text: "Actionable matches" }),
    el("span", { class: "legend-handled", text: "Handled matches" }),
    el("span", { class: "legend-affected", text: "Affected CIs" })
  ]));
  const width = Math.max(340, 24 + chronological.length * 68);
  const height = 148;
  const plotHeight = 86;
  const baseLine = 94;
  let maxValue = 1;
  for (const snapshot of chronological) {
    maxValue = Math.max(
      maxValue,
      Number(snapshot.actionable_matches || 0),
      Number(snapshot.handled_matches || 0),
      Number(snapshot.affected_cis || 0)
    );
  }
  const svg = svgNode("svg", {
    viewBox: `0 0 ${width} ${height}`,
    width,
    height,
    class: "cve-trend-svg",
    role: "img",
    "aria-label": "Vulnerability posture trend over recent snapshots"
  });
  svg.append(svgNode("line", {
    x1: 8, y1: baseLine, x2: width - 8, y2: baseLine, class: "cve-trend-axis"
  }));
  const bars = [
    { key: "actionable", field: "actionable_matches", offset: 0, label: "actionable" },
    { key: "handled", field: "handled_matches", offset: 15, label: "handled" },
    { key: "affected", field: "affected_cis", offset: 30, label: "affected CIs" }
  ];
  chronological.forEach((snapshot, index) => {
    const x = 14 + index * 68;
    const values = bars.map((bar) => Number(snapshot[bar.field] || 0));
    const fullTitle = `${formatAgentTime(snapshot.captured_at)} (${snapshot.trigger || "capture"}): ` +
      `${values[0]} actionable matches, ${values[1]} handled matches, ${values[2]} affected CIs, ` +
      `risk score ${Number(snapshot.risk_score || 0)}`;
    for (let b = 0; b < bars.length; b++) {
      const bar = bars[b];
      const value = Math.max(0, values[b]);
      const barHeight = value > 0
        ? Math.max(2, Math.round((value / maxValue) * plotHeight))
        : 0;
      const rect = svgNode("rect", {
        x: x + bar.offset,
        y: baseLine - barHeight,
        width: 11,
        height: barHeight,
        rx: 2,
        class: `cve-trend-rect ${bar.key}`
      }, [
        svgNode("title", { textContent: `${formatAgentTime(snapshot.captured_at)}: ${values[b]} ${bar.label}` })
      ]);
      svg.append(rect);
    }
    const dateLabel = String(snapshot.captured_at || "").slice(5, 10) || "\u2014";
    svg.append(svgNode("text", {
      x: x + 21,
      y: baseLine + 17,
      "text-anchor": "middle",
      class: "cve-trend-label"
    }, [document.createTextNode(dateLabel)]));
    const triggerLabel = String(snapshot.trigger || "").slice(0, 8);
    svg.append(svgNode("text", {
      x: x + 21,
      y: baseLine + 31,
      "text-anchor": "middle",
      class: "cve-trend-trigger"
    }, [document.createTextNode(triggerLabel)]));
    const groupTitle = svgNode("title", { textContent: fullTitle });
    svg.append(groupTitle);
  });
  chart.append(svg);

  for (const snapshot of snapshots) {
    tbody.append(el("tr", {}, [
      el("td", { text: formatAgentTime(snapshot.captured_at) }),
      el("td", { text: snapshot.trigger || "\u2014" }),
      el("td", { text: String(snapshot.affected_cis || 0) }),
      el("td", { text: String(snapshot.handled_cis || 0) }),
      el("td", { text: String(snapshot.actionable_matches || 0) }),
      el("td", { text: String(snapshot.handled_matches || 0) }),
      el("td", { text: String(snapshot.critical_risk_matches || 0) }),
      el("td", { text: String(snapshot.high_risk_matches || 0) }),
      el("td", { text: String(snapshot.kev_matches || 0) }),
      el("td", { text: String(snapshot.risk_score || 0) })
    ]));
  }
}

async function captureCveHistorySnapshot() {
  const button = $("cve-history-capture");
  if (button) {
    button.disabled = true;
  }
  try {
    await api("cve.history_capture", { trigger: "manual" });
    state.cveHistory = [];
    await loadVulnerabilities(false);
    toast("Vulnerability posture snapshot captured.", "success");
  } catch (error) {
    toast(formatError(error), "error");
  } finally {
    if (button) {
      button.disabled = false;
    }
  }
}

async function importCveVexFile(event) {
  const input = event.target;
  const file = input && input.files && input.files[0];
  if (!file) {
    return;
  }
  if (file.size > 8 * 1024 * 1024) {
    toast("VEX/CSAF files must be 8 MB or smaller.", "error");
    input.value = "";
    return;
  }
  try {
    const content = typeof file.text === "function"
      ? await file.text()
      : await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(reader.error || new Error("Cannot read file"));
        reader.readAsText(file);
      });
    const result = await api("cve.import_vex", {
      content,
      source_name: file.name || "import"
    });
    toast(
      `Imported ${Number(result.statements || 0)} VEX statement${Number(result.statements || 0) === 1 ? "" : "s"} ` +
        `and updated ${Number(result.matches_updated || 0)} match${Number(result.matches_updated || 0) === 1 ? "" : "es"}.`,
      "success"
    );
    await loadVulnerabilities(false);
  } catch (error) {
    toast(formatError(error), "error");
  } finally {
    input.value = "";
  }
}

function renderSbomImportPanel() {
  const panel = $("sbom-import-panel");
  const button = $("cve-import-sbom");
  if (!panel) {
    return;
  }
  panel.classList.toggle("hidden", !state.sbomImportOpen);
  if (button) {
    button.setAttribute("aria-expanded", state.sbomImportOpen ? "true" : "false");
    button.textContent = state.sbomImportOpen ? "Close SBOM import" : "Import SBOM";
  }
  if (!state.sbomImportOpen) {
    return;
  }
  const select = $("sbom-ci");
  const previous = select.value;
  clear(select);
  select.append(el("option", {
    value: "",
    text: state.cis.length ? "Select a CI..." : "No CIs available"
  }));
  for (const ci of state.cis) {
    select.append(el("option", {
      value: ci.id,
      text: `${ci.name || ci.id}${ci.type_name ? ` \u00b7 ${ci.type_name}` : ""}`
    }));
  }
  if (previous && state.cis.some((ci) => ci.id === previous)) {
    select.value = previous;
  }
  const fileButton = $("sbom-import-file-button");
  if (fileButton) {
    fileButton.disabled = state.cis.length === 0;
  }
}

async function toggleSbomImportPanel() {
  state.sbomImportOpen = !state.sbomImportOpen;
  $("sbom-import-error").textContent = "";
  if (state.sbomImportOpen && state.cis.length === 0) {
    await loadCis();
  }
  renderSbomImportPanel();
  if (state.sbomImportOpen) {
    $("sbom-ci").focus();
  }
}

async function importSbomFile(event) {
  const input = event.target;
  const file = input && input.files && input.files[0];
  if (!file) {
    return;
  }
  const errorBox = $("sbom-import-error");
  errorBox.textContent = "";
  const ciId = $("sbom-ci").value;
  if (!ciId) {
    errorBox.textContent = "Select a CI before importing an SBOM.";
    toast(errorBox.textContent, "error");
    input.value = "";
    return;
  }
  if (file.size > 32 * 1024 * 1024) {
    errorBox.textContent = "SBOM files must be 32 MB or smaller.";
    toast(errorBox.textContent, "error");
    input.value = "";
    return;
  }
  const fileButton = $("sbom-import-file-button");
  if (fileButton) {
    fileButton.disabled = true;
  }
  try {
    const content = typeof file.text === "function"
      ? await file.text()
      : await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(reader.error || new Error("Cannot read file"));
        reader.readAsText(file);
      });
    const artifact = $("sbom-artifact").value.trim();
    const params = { ci_id: ciId, content };
    if (artifact) {
      params.artifact = artifact;
    }
    const result = await api("sbom.import", params);
    const components = Number(result.components || 0);
    const added = Number(result.added || 0);
    const updated = Number(result.updated || 0);
    const removed = Number(result.removed || 0);
    const skipped = Number(result.skipped || 0);
    const ciItem = (state.cis || []).find((item) => item.id === ciId);
    const ciLabel = ciItem && ciItem.name ? ciItem.name : "selected CI";
    toast(
      `Imported ${components} component${components === 1 ? "" : "s"} ` +
      `(${String(result.format || "SBOM").toUpperCase()} ${result.artifact || artifact}) ` +
      `for ${ciLabel}: ${added} added, ${updated} updated, ${removed} removed` +
      `${skipped ? `, ${skipped} skipped` : ""}.`,
      "success"
    );
    state.sbomImportOpen = false;
    $("sbom-artifact").value = "";
    renderSbomImportPanel();
    await Promise.all([loadVulnerabilities(false), loadAgents()]);
  } catch (error) {
    errorBox.textContent = formatError(error);
    toast(formatError(error), "error");
  } finally {
    input.value = "";
    renderSbomImportPanel();
  }
}

function syncCveRiskFields(select, box) {
  const show = Boolean(select && box && select.value === "accepted_risk");
  if (box) {
    box.classList.toggle("hidden", !show);
  }
}

function readCveRiskFields(ownerInput, justificationInput, mitigationInput, expiresInput) {
  return {
    owner: ownerInput.value.trim(),
    justification: justificationInput.value.trim(),
    mitigation: mitigationInput.value.trim(),
    expires_at: expiresInput.value.trim()
  };
}

function validateAcceptedRisk(fields) {
  if (!fields.owner || !fields.justification || !fields.expires_at) {
    return "Accepted risk requires a risk owner, justification, and expiry date.";
  }
  return "";
}

function buildCveMatchCard(match) {
  const statusBadgeHost = el("span", {}, matchStatusBadge(match.status));
  const isProduct = match.package_source === "cpe" || Boolean(match.cpe);
  const subjectBits = isProduct
    ? [match.vendor, match.package_name].filter(Boolean).join("/")
    : (match.package_name || "\u2014");
  const cardKey = match.id || `${match.cve_id}:${match.agent_id}:${match.app_key}`;
  const expanded = state.cveMatchExpanded.has(cardKey);
  const caret = cveCollapseCaret(expanded);
  const headBadges = el("div", { class: "button-row" }, [
    riskBadge(match),
    statusBadgeHost,
    vendorStatusBadge(match)
  ]);
  const head = el("div", { class: "cve-match-head" }, [
    el("div", { class: "cve-match-heading" }, [
      caret,
      el("div", {}, [
        el("strong", { text: match.ci_name || match.agent_display_name || match.hostname || "Unlinked agent" }),
        el("div", {
          class: "muted small-text",
          text: [
            match.ci_type_name,
            match.hostname,
            match.agent_display_name && match.agent_display_name !== match.ci_name
              ? match.agent_display_name
              : ""
          ].filter(Boolean).join(" \u00b7 ") || "Unlinked agent"
        }),
        el("div", {
          class: "muted small-text",
          text: `${isProduct ? "Product" : "Package"}: ${subjectBits || "\u2014"} ${match.package_version || ""} \u00b7 Fixed: ${cveFixedVersionText(match)}`
        })
      ])
    ]),
    headBadges
  ]);
  const body = el("div", { class: `cve-match-body${expanded ? "" : " hidden"}` });
  const gridItems = [
    el("span", {}, [
      `${isProduct ? "Product" : "Package"}: `,
      el("strong", { text: subjectBits || "\u2014" }),
      ` ${match.package_version || ""}`
    ])
  ];
  if (isProduct && match.cpe) {
    gridItems.push(el("span", { class: "mono", text: `CPE: ${match.cpe}` }));
  }
  const dockerContainer = match.container || cveDockerContainer(match);
  if (dockerContainer) {
    gridItems.push(el("span", { text: `Container: ${dockerContainer}` }));
  }
  const riskContext = [
    match.criticality ? `criticality ${match.criticality}` : "",
    match.environment ? `environment ${match.environment}` : "",
    match.business_service ? `service ${match.business_service}` : "",
    match.exposure ? `exposure ${match.exposure}` : ""
  ].filter(Boolean).join(" \u00b7 ");
  gridItems.push(
    el("span", { text: `Fixed version: ${cveFixedVersionText(match)}` }),
    el("span", { text: `Confidence: ${match.confidence || "\u2014"}` }),
    el("span", { text: `Source: ${match.source_name || match.source_id || "\u2014"}` }),
    el("span", {
      text: `Risk: ${CVE_RISK_BAND_LABELS[riskBandKey(match)]} ${Number(match.risk_score || 0)}` +
        (riskContext ? ` (${riskContext})` : "")
    }),
    el("span", {
      text: `Vendor status: ${match.vendor_status
        ? CVE_VENDOR_STATUS_LABELS[vendorStatusKey(match.vendor_status)]
        : "\u2014"}` +
        (match.vendor_status_source ? ` via ${match.vendor_status_source}` : "")
    }),
    el("span", { text: `Detected: ${formatAgentTime(match.first_seen_at)}` }),
    el("span", { text: `Last seen: ${formatAgentTime(match.last_seen_at)}` })
  );
  if (match.vendor_status_note) {
    gridItems.push(el("span", { class: "small-text", text: `Vendor note: ${match.vendor_status_note}` }));
  }
  if (match.status === "accepted_risk" && match.owner) {
    gridItems.push(el("span", {
      class: "small-text",
      text: `Accepted by ${match.owner}` +
        (match.expires_at ? ` through ${match.expires_at}` : "") +
        (match.justification ? ` \u00b7 ${match.justification}` : "") +
        (match.mitigation ? ` \u00b7 Mitigation: ${match.mitigation}` : "")
    }));
  }
  const grid = el("div", { class: "cve-match-grid" }, gridItems);
  body.append(grid);
  if (match.evidence) {
    body.append(el("p", { class: "cve-match-evidence", text: match.evidence }));
  }
  const statusSelect = el("select", { "aria-label": `Status for ${subjectBits || "match"}` });
  for (const value of CVE_STATUS_VALUES) {
    statusSelect.append(el("option", { value, text: CVE_STATUS_LABELS[value] }));
  }
  statusSelect.value = match.status || "open";
  const noteInput = el("input", {
    type: "text",
    maxlength: "1023",
    value: match.note || "",
    placeholder: "Optional note"
  });
  const ownerInput = el("input", {
    type: "text",
    maxlength: "127",
    value: match.owner || "",
    placeholder: "Accountable owner"
  });
  const justificationInput = el("input", {
    type: "text",
    maxlength: "1023",
    value: match.justification || "",
    placeholder: "Why residual risk is acceptable"
  });
  const mitigationInput = el("input", {
    type: "text",
    maxlength: "1023",
    value: match.mitigation || "",
    placeholder: "Compensating controls"
  });
  const expiresInput = el("input", {
    type: "date",
    value: match.expires_at || ""
  });
  const riskBox = el("div", { class: "cve-risk-fields" }, [
    el("label", {}, ["Risk owner", ownerInput]),
    el("label", {}, ["Justification", justificationInput]),
    el("label", {}, ["Mitigation", mitigationInput]),
    el("label", {}, ["Expires", expiresInput])
  ]);
  syncCveRiskFields(statusSelect, riskBox);
  statusSelect.addEventListener("change", () => syncCveRiskFields(statusSelect, riskBox));
  const saveButton = el("button", { type: "button", class: "primary small", text: "Save status" });
  const historyButton = el("button", { type: "button", class: "secondary small", text: "History" });
  const historyBox = el("div", { class: "cve-history hidden" });
  saveButton.addEventListener("click", async () => {
    const status = statusSelect.value;
    const note = noteInput.value.trim();
    const riskFields = readCveRiskFields(ownerInput, justificationInput, mitigationInput, expiresInput);
    if (status === "accepted_risk") {
      const message = validateAcceptedRisk(riskFields);
      if (message) {
        toast(message, "error");
        return;
      }
    } else {
      riskFields.owner = "";
      riskFields.justification = "";
      riskFields.mitigation = "";
      riskFields.expires_at = "";
    }
    saveButton.disabled = true;
    try {
      await api("cve.match_set_status", {
        id: match.id,
        status,
        note,
        ...riskFields
      });
      match.status = status;
      match.note = note;
      Object.assign(match, riskFields);
      statusBadgeHost.replaceChildren(matchStatusBadge(match.status));
      toast("Match status updated.", "success");
      await loadVulnerabilities(false);
      try {
        await loadCveModalMatches(match.cve_id);
      } catch (modalError) {
        toast(formatError(modalError), "error");
      }
      renderCveModal();
      saveButton.disabled = false;
    } catch (error) {
      toast(formatError(error), "error");
      saveButton.disabled = false;
    }
  });
  historyButton.addEventListener("click", async () => {
    if (historyBox.dataset.loaded === "1") {
      historyBox.classList.toggle("hidden");
      return;
    }
    historyButton.disabled = true;
    try {
      const result = await api("cve.match_events", { id: match.id });
      renderCveHistory(historyBox, result.items || []);
      historyBox.dataset.loaded = "1";
      show(historyBox);
    } catch (error) {
      toast(formatError(error), "error");
    } finally {
      historyButton.disabled = false;
    }
  });
  body.append(el("div", { class: "cve-match-controls" }, [
    el("label", {}, ["Status", statusSelect]),
    el("label", {}, ["Note", noteInput]),
    saveButton,
    historyButton
  ]), riskBox, historyBox);
  const card = el("div", { class: "cve-match-card" }, [head, body]);
  wireCveCollapse(cardKey, state.cveMatchExpanded, head, caret, body);
  return card;
}

function renderCveModal() {
  const cveId = state.cveSelectedCve;
  if (!cveId) {
    return;
  }
  const advisory = state.cveAdvisory;
  const matches = state.cveModalMatches || [];
  const totalMatches = Number(state.cveModalMatchesTotal || matches.length);
  const loadingMatches = Boolean(state.cveModalLoading);
  const base = matches[0] || {};
  const title = advisory && advisory.title ? advisory.title : (base.title || "");
  const severity = advisory && advisory.severity ? advisory.severity : (base.severity || "unknown");
  const score = advisory ? advisory.cvss_score : base.cvss_score;
  const kev = advisory ? Boolean(advisory.kev) : Boolean(base.kev);
  const epss = advisory ? advisory.epss : base.epss;

  $("cve-modal-title").textContent = cveId;
  $("cve-modal-subtitle").textContent = title || "CVE advisory";
  const badges = $("cve-modal-badges");
  clear(badges);
  badges.append(severityBadge(severity));
  badges.append(el("span", { class: "badge", text: `CVSS ${formatCvss(score)}` }));
  if (kev) {
    badges.append(el("span", { class: "badge cve-kev", text: "CISA KEV" }));
  }
  badges.append(el("span", { class: "badge", text: `EPSS ${formatEpss(epss)}` }));
  if (advisory && advisory.published) {
    badges.append(el("span", { class: "badge", text: `Published ${String(advisory.published).slice(0, 10)}` }));
  }
  $("cve-modal-description").textContent = advisory
    ? (advisory.description || "No description available.")
    : "Loading advisory description...";
  $("cve-modal-vector").textContent =
    advisory && advisory.cvss_vector ? `Vector: ${advisory.cvss_vector}` : "";
  const enrichmentBox = $("cve-modal-enrichment");
  clear(enrichmentBox);
  if (advisory) {
    const enrichmentBadges = [];
    const cwe = Array.isArray(advisory.cwe) ? advisory.cwe.filter(Boolean) : [];
    for (const item of cwe.slice(0, 8)) {
      enrichmentBadges.push(el("span", { class: "badge", text: String(item) }));
    }
    if (cwe.length > 8) {
      enrichmentBadges.push(el("span", { class: "badge", text: `+${cwe.length - 8} CWE` }));
    }
    const ssvc = advisory.ssvc && typeof advisory.ssvc === "object" ? advisory.ssvc : {};
    const ssvcLabels = {
      exploitation: "Exploitation",
      automatable: "Automatable",
      technical_impact: "Technical Impact"
    };
    for (const key of Object.keys(ssvcLabels)) {
      if (ssvc[key]) {
        enrichmentBadges.push(el("span", {
          class: "badge",
          text: `SSVC ${ssvcLabels[key]}: ${ssvc[key]}`
        }));
      }
    }
    if (ssvc.version) {
      enrichmentBadges.push(el("span", { class: "badge", text: `SSVC ${ssvc.version}` }));
    }
    if (enrichmentBadges.length > 0) {
      enrichmentBox.append(el("div", { class: "badge-row" }, enrichmentBadges));
    }
    const aliases = Array.isArray(advisory.aliases)
      ? advisory.aliases.filter(Boolean)
      : [];
    if (aliases.length > 0) {
      const more = aliases.length > 8 ? ` +${aliases.length - 8} more` : "";
      enrichmentBox.append(el("div", {
        class: "hint",
        text: `Aliases: ${aliases.slice(0, 8).join(", ")}${more}`
      }));
    }
    if (advisory.euvd_id) {
      enrichmentBox.append(el("div", {
        class: "hint mono",
        text: `EUVD: ${advisory.euvd_id}`
      }));
    }
    const enrichment = advisory.enrichment && typeof advisory.enrichment === "object"
      ? advisory.enrichment
      : {};
    const sourceLabels = {
      "cve-list": "CVE List V5",
      "cisa-vulnrichment": "CISA Vulnrichment",
      "osv-dev": "OSV.dev",
      "github-advisory": "GitHub Advisory",
      euvd: "ENISA EUVD"
    };
    if (Array.isArray(enrichment.sources) && enrichment.sources.length > 0) {
      enrichmentBox.append(el("div", {
        class: "hint",
        text: `Enriched by: ${enrichment.sources
          .map((source) => sourceLabels[source] || source)
          .join(", ")}`
      }));
    }
    enrichmentBox.classList.toggle("hidden", enrichmentBox.childNodes.length === 0);
  } else {
    enrichmentBox.classList.add("hidden");
  }
  const refs = $("cve-modal-refs");
  clear(refs);
  if (advisory && Array.isArray(advisory.references)) {
    for (const ref of advisory.references) {
      const url = String(ref && ref.url ? ref.url : "");
      if (!/^https?:\/\//i.test(url)) {
        continue;
      }
      refs.append(el("a", {
        href: url,
        target: "_blank",
        rel: "noopener noreferrer",
        text: ref.type ? `${ref.type}: ${url}` : url
      }));
    }
  }
  const shownSuffix = totalMatches > matches.length
    ? ` (showing first ${matches.length})`
    : "";
  $("cve-modal-match-count").textContent = loadingMatches && totalMatches === 0
    ? "Loading matches..."
    : `${totalMatches} active match${totalMatches === 1 ? "" : "es"}${shownSuffix}`;
  const bulkCount = $("cve-bulk-count");
  if (bulkCount) {
    bulkCount.textContent = loadingMatches && totalMatches === 0
      ? "Loading active matches..."
      : (totalMatches > 0
        ? `${totalMatches} active host match${totalMatches === 1 ? "" : "es"} will be updated.`
        : "No active matches to update.");
  }
  const bulkApply = $("cve-bulk-apply");
  if (bulkApply) {
    bulkApply.disabled = totalMatches === 0 || loadingMatches;
    bulkApply.textContent = totalMatches > 0
      ? `Apply to all ${totalMatches} match${totalMatches === 1 ? "" : "es"}`
      : "Apply to all matches";
  }
  syncCveRiskFields($("cve-bulk-status"), $("cve-bulk-risk-fields"));
  const container = $("cve-modal-matches");
  clear(container);
  if (loadingMatches && matches.length === 0) {
    container.append(el("p", {
      class: "muted small-text",
      text: "Loading active matches..."
    }));
  } else {
    for (const match of matches) {
      container.append(buildCveMatchCard(match));
    }
    if (totalMatches > matches.length) {
      container.append(el("p", {
        class: "muted small-text",
        text: `Showing the first ${matches.length} of ${totalMatches} active matches. Use the By CI view to narrow a large CVE by host.`
      }));
    }
  }
  $("cve-modal-empty").classList.toggle(
    "hidden",
    loadingMatches || matches.length !== 0 || totalMatches !== 0
  );
}

async function loadCveModalMatches(cveId) {
  state.cveModalLoading = true;
  try {
    const result = await api("cve.matches_list", {
      cve_id: cveId,
      limit: 500,
      offset: 0
    });
    if (state.cveSelectedCve !== cveId) {
      return;
    }
    state.cveModalMatches = result.items || [];
    state.cveModalMatchesTotal = Number(result.total || state.cveModalMatches.length);
  } finally {
    if (state.cveSelectedCve === cveId) {
      state.cveModalLoading = false;
    }
  }
}

async function openCveModal(cveId) {
  state.cveSelectedCve = cveId;
  state.cveAdvisory = null;
  state.cveModalMatches = [];
  state.cveModalMatchesTotal = 0;
  state.cveModalLoading = true;
  renderCveModal();
  show($("cve-modal"));
  try {
    const advisory = await api("cve.advisory_get", { cve_id: cveId });
    if (state.cveSelectedCve !== cveId) {
      return;
    }
    state.cveAdvisory = advisory;
    renderCveModal();
  } catch (error) {
    if (state.cveSelectedCve === cveId) {
      toast(formatError(error), "error");
    }
  }
  try {
    await loadCveModalMatches(cveId);
    if (state.cveSelectedCve === cveId) {
      renderCveModal();
    }
  } catch (error) {
    if (state.cveSelectedCve === cveId) {
      renderCveModal();
      toast(formatError(error), "error");
    }
  }
}

async function loadCveGroups(reset = true) {
  const key = cveFilterKey();
  const seq = ++state.cveGroupsSeq;
  if (reset && state.cveGroupsFilterKey !== key) {
    state.cveGroups = [];
    state.cveGroupsTotal = 0;
    state.cveGroupsFilterKey = key;
  }
  state.cveGroupsLoading = true;
  if (state.cveView === "cve") {
    renderCveByCve();
  }
  const offset = reset ? 0 : (state.cveGroups || []).length;
  try {
    const result = await api("cve.match_groups", {
      ...cveMatchFilterParams(),
      limit: 200,
      offset
    });
    if (seq !== state.cveGroupsSeq || key !== cveFilterKey()) {
      return;
    }
    const items = result.items || [];
    state.cveGroups = reset ? items : (state.cveGroups || []).concat(items);
    state.cveGroupsTotal = Number(result.total || 0);
    state.cveGroupsFilterKey = key;
  } catch (error) {
    if (seq === state.cveGroupsSeq && key === cveFilterKey()) {
      if (reset) {
        state.cveGroups = [];
        state.cveGroupsTotal = 0;
      }
      toast(formatError(error), "error");
    }
  } finally {
    if (seq === state.cveGroupsSeq) {
      state.cveGroupsLoading = false;
      if (state.cveView === "cve") {
        renderCveByCve();
      }
    }
  }
}

async function refreshCveViewData() {
  const seq = ++state.cveReloadSeq;
  const params = cveMatchFilterParams();
  try {
    const summary = await api("cve.matches_summary", params);
    if (seq !== state.cveReloadSeq) {
      return;
    }
    cveApplySummary(summary);
    state.cveCiMatches.clear();
    if (state.cveView === "cve") {
      await loadCveGroups(true);
    } else {
      renderCveSummary();
      renderCveByCi();
    }
  } catch (error) {
    if (seq === state.cveReloadSeq) {
      toast(formatError(error), "error");
    }
  }
}

function scheduleCveFilterRefresh() {
  if (state.cveFilterTimer) {
    window.clearTimeout(state.cveFilterTimer);
  }
  state.cveFilterTimer = window.setTimeout(() => {
    state.cveFilterTimer = null;
    refreshCveViewData();
  }, 180);
}

async function loadVulnerabilities(showErrors = true) {
  try {
    const [assessments, summary, sources, history, artifacts] = await Promise.all([
      api("cve.assessments_list", {}),
      api("cve.matches_summary", cveMatchFilterParams()),
      api("cve.sources_list", {}),
      api("cve.history_list", { limit: 200 }),
      api("artifacts.list", { limit: 200, offset: 0 })
    ]);
    state.cveAssessments = assessments.items || [];
    cveApplySummary(summary);
    state.cveCiMatches.clear();
    state.cveGroupsFilterKey = "";
    state.cveSources = sources.items || [];
    state.cveHistory = (history && history.items) || [];
    state.artifacts = (artifacts && artifacts.items) || [];
    if (state.artifactExpandedId && !state.artifacts.some((item) => item.id === state.artifactExpandedId)) {
      state.artifactExpandedId = null;
      state.artifactEvents = [];
    }
    if (state.serverMode) {
      try {
        state.cveSyncState = await api("cve.sync_state", {});
      } catch (error) {
        state.cveSyncState = null;
      }
    } else {
      state.cveSyncState = null;
    }
    if (state.cveView === "cve") {
      state.cveGroups = [];
      state.cveGroupsTotal = 0;
      await loadCveGroups(true);
    }
    renderVulnerabilities();
    ensureCveSyncPolling();
  } catch (error) {
    if (showErrors) {
      toast(formatError(error), "error");
    }
    $("cve-summary").textContent = "Cannot load vulnerability data.";
  }
}

function ensureCveSyncPolling() {
  if (state.cveSyncPoll !== null) {
    window.clearInterval(state.cveSyncPoll);
    state.cveSyncPoll = null;
  }
  if (!state.serverMode || !state.cveSyncState || !state.cveSyncState.running) {
    return;
  }
  state.cveSyncPoll = window.setInterval(async () => {
    try {
      const wasRunning = Boolean(state.cveSyncState && state.cveSyncState.running);
      const sync = await api("cve.sync_state", {});
      state.cveSyncState = sync;
      if (wasRunning && !sync.running) {
        window.clearInterval(state.cveSyncPoll);
        state.cveSyncPoll = null;
        toast("Vulnerability feed sync finished.", "success");
        await loadVulnerabilities(false);
      } else {
        renderCveSyncUi();
      }
    } catch (error) {
      window.clearInterval(state.cveSyncPoll);
      state.cveSyncPoll = null;
    }
  }, 2500);
}

async function syncCveNow() {
  const button = $("cve-sync-now");
  button.disabled = true;
  try {
    const result = await api("cve.sync_now", {});
    state.cveSyncState = { ...(state.cveSyncState || {}), ...result };
    if (!result.enabled) {
      toast("Automatic vulnerability feed sync is disabled on the server.", "info");
    } else if (result.started) {
      toast("Vulnerability feed sync started.", "success");
    } else {
      toast("A vulnerability feed sync is already running.", "info");
    }
    renderCveSyncUi();
    ensureCveSyncPolling();
  } catch (error) {
    toast(formatError(error), "error");
    renderCveSyncUi();
  }
}

async function downloadCveReport(format) {
  if (!state.serverMode) {
    try {
      const result = await api("export.save", { kind: `cve_${format}` });
      if (result && result.saved) {
        toast(`Exported to ${result.path}`, "success");
      }
    } catch (error) {
      toast(formatError(error), "error");
    }
    return;
  }
  try {
    const response = await fetch(`/api/v1/cve/report?format=${encodeURIComponent(format)}`, {
      credentials: "same-origin"
    });
    if (response.status === 401) {
      window.location.href = "/login";
      return;
    }
    if (!response.ok) {
      let message = "Report download failed.";
      try {
        const body = await response.json();
        if (body && body.error && body.error.message) {
          message = body.error.message;
        }
      } catch (error) {
        /* Keep the generic message for non-JSON failures. */
      }
      throw new Error(message);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = el("a", {
      href: url,
      download: `cmdb-vulnerability-report.${format}`
    });
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast(`Downloaded ${format.toUpperCase()} report.`, "success");
  } catch (error) {
    toast(formatError(error), "error");
  }
}

function bindEvents() {
  $("mode-open").addEventListener("click", () => setUnlockMode("open"));
  $("mode-create").addEventListener("click", () => setUnlockMode("create"));
  $("mode-server").addEventListener("click", () => setUnlockMode("server"));
  $("server-form").addEventListener("submit", connectServer);
  $("browse-db").addEventListener("click", browseDatabase);
  $("restore-backup").addEventListener("click", restoreBackup);
  $("unlock-form").addEventListener("submit", submitUnlock);
  $("theme-app").addEventListener("change", changeTheme);
  $("theme-unlock").addEventListener("change", changeTheme);
  $("backup-db").addEventListener("click", backupDatabase);
  $("restore-db").addEventListener("click", () => $("restore-db-file").click());
  $("restore-db-file").addEventListener("change", restoreServerBackup);
  $("lock-button").addEventListener("click", lockApplication);

  $("fleet-app-search-button").addEventListener("click", searchFleetApps);
  $("fleet-app-search").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      searchFleetApps();
    }
  });
  $("fleet-app-clear").addEventListener("click", clearFleetAppSearch);
  $("agent-refresh").addEventListener("click", () => {
    loadAgents();
    if (state.selectedAgentId) {
      selectAgent(state.selectedAgentId);
    }
    if (canManageAgents()) {
      loadAgentTokens();
      loadAgentDownloads();
    }
  });
  $("agent-enrollment").addEventListener("click", openEnrollmentPanel);
  $("agent-token-close").addEventListener("click", closeEnrollmentPanel);
  $("agent-token-create").addEventListener("click", createEnrollmentToken);
  $("agent-token-clear").addEventListener("click", clearEnrollmentTokens);
  $("agent-token-copy").addEventListener("click", copyAgentToken);
  $("agent-view-software").addEventListener("click", () => setAgentView("software"));
  $("agent-view-history").addEventListener("click", () => setAgentView("history"));
  $("agent-app-search").addEventListener("input", renderAgentApps);
  $("agent-link-save").addEventListener("click", saveAgentLink);
  $("agent-fill-ci").addEventListener("click", fillAgentCi);
  $("agent-revoke").addEventListener("click", revokeSelectedAgent);
  $("agent-delete").addEventListener("click", deleteSelectedAgent);

  $("ipam-refresh").addEventListener("click", () =>
    loadIpamSubnets(state.ipamSelectedSubnetId));
  $("ipam-export").addEventListener("click", () => openExportModal("ipam_csv"));
  $("ipam-add-subnet").addEventListener("click", () => openSubnetModal());
  $("ipam-add-address").addEventListener("click", () => openIpamAddressModal());
  $("ipam-edit-subnet").addEventListener("click", editSelectedSubnet);
  $("ipam-delete-subnet").addEventListener("click", deleteSelectedSubnet);
  $("subnet-form").addEventListener("submit", saveSubnet);
  $("ipam-address-form").addEventListener("submit", saveIpamAddress);
  $("ipam-address-cancel").addEventListener("click", resetIpamAddressForm);
  $("ipam-address-search").addEventListener("input", (event) => {
    state.ipamAddressQuery = event.target.value;
    renderIpamAddresses();
  });
  $("ipam-assignment-filter").addEventListener("change", (event) => {
    state.ipamAssignmentFilter = event.target.value;
    renderIpamAddresses();
  });

  $("ipcalc-v4").addEventListener("click", () => setIpCalcFamily("ipv4"));
  $("ipcalc-v6").addEventListener("click", () => setIpCalcFamily("ipv6"));
  $("ipcalc-form").addEventListener("submit", (event) => {
    event.preventDefault();
    calculateIp();
  });
  $("ipcalc-reset").addEventListener("click", resetIpCalc);
  for (const example of document.querySelectorAll("[data-example]")) {
    example.addEventListener("click", () => {
      const value = example.dataset.example || "";
      setIpCalcFamily(value.includes(":") ? "ipv6" : "ipv4");
      $("ipcalc-input").value = value;
      $("ipcalc-new-prefix").value =
        value.includes(":") ? "68"
          : (value.endsWith("/24") || value.endsWith("255.255.255.0") ? "26" : "28");
      calculateIp();
    });
  }

  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => activateTab(tab.dataset.tab));
  }

  $("add-ci").addEventListener("click", () => openCiModal());
  $("inventory-columns").addEventListener("click", openInventoryColumns);
  $("inventory-column-options").addEventListener("change", (event) => {
    const input = event.target.closest("[data-column-key]");
    if (input) {
      toggleInventoryColumn(input.dataset.columnKey, input.checked);
    }
  });
  $("inventory-columns-reset").addEventListener("click", resetInventoryColumns);
  $("export-data").addEventListener("click", () => openExportModal());
  $("export-format").addEventListener("change", updateExportFormat);
  $("export-form").addEventListener("submit", runExport);
  $("cve-refresh").addEventListener("click", () => loadVulnerabilities());
  $("containers-refresh").addEventListener("click", loadContainers);
  $("container-search").addEventListener("input", () => {
    window.clearTimeout(state.containerSearchTimer);
    state.containerSearchTimer = window.setTimeout(loadContainers, 250);
  });
  $("container-state-filter").addEventListener("change", loadContainers);
  $("container-show-removed").addEventListener("change", loadContainers);
  $("artifacts-refresh").addEventListener("click", loadArtifacts);
  $("cve-sync-now").addEventListener("click", syncCveNow);
  $("cve-view-ci").addEventListener("click", () => setCveView("ci"));
  $("cve-view-cve").addEventListener("click", () => setCveView("cve"));
  $("cve-ci-expand-all").addEventListener("click", () => {
    for (const ci of state.cveAssessments || []) {
      if (ci.id) {
        state.cveCiExpanded.add(ci.id);
      }
    }
    const hasOrphanMatch = Number((state.cveFilteredByCi || new Map()).get("") || 0) > 0;
    if (hasOrphanMatch) {
      state.cveCiExpanded.add("__unlinked__");
    }
    renderCveByCi();
  });
  $("cve-ci-collapse-all").addEventListener("click", () => {
    state.cveCiExpanded.clear();
    renderCveByCi();
  });
  $("cve-modal-expand-all").addEventListener("click", () => {
    for (const match of state.cveModalMatches || []) {
      if (match.id) {
        state.cveMatchExpanded.add(match.id);
      }
    }
    renderCveModal();
  });
  $("cve-modal-collapse-all").addEventListener("click", () => {
    for (const match of state.cveModalMatches || []) {
      if (match.id) {
        state.cveMatchExpanded.delete(match.id);
      }
    }
    renderCveModal();
  });
  $("cve-sources-toggle").addEventListener("click", () => {
    state.cveSourcesOpen = !state.cveSourcesOpen;
    renderCveSources();
  });
  $("cve-export-pdf").addEventListener("click", () => downloadCveReport("pdf"));
  $("cve-export-csv").addEventListener("click", () => downloadCveReport("csv"));
  $("cve-export-json").addEventListener("click", () => downloadCveReport("json"));
  $("cve-import-vex").addEventListener("click", () => $("cve-vex-file").click());
  $("cve-vex-file").addEventListener("change", importCveVexFile);
  $("cve-import-sbom").addEventListener("click", toggleSbomImportPanel);
  $("sbom-import-cancel").addEventListener("click", () => {
    state.sbomImportOpen = false;
    $("sbom-import-error").textContent = "";
    renderSbomImportPanel();
  });
  $("sbom-import-file-button").addEventListener("click", () => $("sbom-file").click());
  $("sbom-file").addEventListener("change", importSbomFile);
  $("cve-history-capture").addEventListener("click", captureCveHistorySnapshot);
  $("cve-search").addEventListener("input", scheduleCveFilterRefresh);
  $("cve-severity-filter").addEventListener("change", scheduleCveFilterRefresh);
  $("cve-status-filter").addEventListener("change", scheduleCveFilterRefresh);
  $("cve-assessment-filter").addEventListener("change", renderCveList);
  $("security-button").addEventListener("click", () => {
    window.location.href = "/security";
  });
  $("users-button").addEventListener("click", () => {
    window.location.href = "/users";
  });
  $("ci-search").addEventListener("input", () => {
    window.clearTimeout(state.searchTimer);
    state.searchTimer = window.setTimeout(loadCis, 250);
  });
  $("ci-type-filter").addEventListener("change", loadCis);
  $("ci-form").addEventListener("submit", saveCi);
  $("ci-type").addEventListener("change", () => loadCiTypeFields($("ci-type").value));
  $("add-extra-attr").addEventListener("click", () => {
    $("ci-extra-attrs").append(extraAttrRow());
  });

  $("add-type").addEventListener("click", () => openTypeModal());
  $("manage-categories").addEventListener("click", openCategoryModal);
  $("edit-type").addEventListener("click", () => openTypeModal(state.selectedTypeId));
  $("delete-type").addEventListener("click", deleteType);
  $("type-form").addEventListener("submit", saveType);
  $("category-form").addEventListener("submit", saveCategory);
  $("category-cancel").addEventListener("click", resetCategoryForm);
  $("field-form").addEventListener("submit", saveField);
  $("field-cancel").addEventListener("click", resetFieldForm);

  $("relationship-form").addEventListener("submit", saveRelationship);
  $("rel-type").addEventListener("change", updateRelationshipImpactDefault);
  $("rel-impact").addEventListener("change", updateRelationshipImpactHint);

  $("import-file").addEventListener("change", readImportFile);
  $("import-preview").addEventListener("click", previewImport);
  $("import-commit").addEventListener("click", commitImport);

  $("audit-refresh").addEventListener("click", loadAudit);
  $("audit-verify").addEventListener("click", verifyAudit);
  $("audit-prev").addEventListener("click", () => {
    state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
    loadAudit();
  });
  $("audit-next").addEventListener("click", () => {
    state.auditOffset += state.auditLimit;
    loadAudit();
  });

  $("scan-form").addEventListener("submit", runScan);
  $("scan-select-all").addEventListener("change", (event) => {
    toggleAllScan(event.target.checked);
  });
  $("scan-cancel").addEventListener("click", cancelScan);
  $("scan-discard").addEventListener("click", discardScan);
  $("scan-job-select").addEventListener("change", (event) => {
    if (event.target.value) {
      loadScanJob(event.target.value);
    }
  });
  $("scan-import").addEventListener("click", importScanResults);

  $("diagram-select").addEventListener("change", (event) => {
    if (event.target.value) {
      loadDiagram(event.target.value);
    }
  });
  $("diagram-new").addEventListener("click", newDiagram);
  $("diagram-delete").addEventListener("click", deleteDiagram);
  $("diagram-save").addEventListener("click", saveDiagram);
  $("diagram-add-ci").addEventListener("click", addDiagramCi);
  $("diagram-connect").addEventListener("click", connectDiagramNodes);
  $("diagram-remove-node").addEventListener("click", removeDiagramNode);
  window.addEventListener("pointermove", diagramPointerMove);
  window.addEventListener("pointerup", diagramPointerUp);

  $("map-search").addEventListener("input", renderMapCiList);
  $("map-generate").addEventListener("click", generateMap);
  $("map-export").addEventListener("click", exportDrawio);

  for (const button of document.querySelectorAll("[data-close]")) {
    button.addEventListener("click", () => closeModal(button.dataset.close));
  }
  for (const backdrop of document.querySelectorAll(".modal-backdrop")) {
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop && backdrop.id !== "confirm-modal") {
        hide(backdrop);
      }
    });
  }
}

function activateTab(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.classList.toggle("active", tab.dataset.tab === name);
  }
  for (const panel of document.querySelectorAll(".panel")) {
    panel.classList.toggle("active", panel.id === `panel-${name}`);
  }
  if (name === "map") {
    renderMapCiList();
  }
  if (name === "discovery") {
    renderScanTypes();
    loadScanJobs(state.scanJobId);
  }
  if (name === "audit") {
    loadAudit();
  }
  if (name === "containers") {
    loadContainers();
  }
  if (name === "diagrams") {
    renderDiagramSelects();
    if (state.diagram) {
      renderDiagramCanvas();
    } else {
      loadDiagrams();
    }
  }
  if (name === "applications") {
    updateAgentUi();
    loadAgents();
    if (canManageAgents() && !$("agent-enrollment-panel").classList.contains("hidden")) {
      loadAgentTokens();
    }
  }
  if (name === "vulnerabilities") {
    loadVulnerabilities();
  }
  if (name === "ipam") {
    loadIpamSubnets(state.ipamSelectedSubnetId);
  }
  if (name === "iptools") {
    ensureIpCalcInitialized();
  }
}

async function serverInit() {
  try {
    const response = await fetch("/api/v1/auth/session", {
      credentials: "same-origin"
    });
    if (!response.ok) {
      window.location.href = "/login";
      return;
    }
    const session = await response.json();
    state.serverMode = true;
    state.csrfToken = session.csrf || "";
    state.authUser = session.user || null;
    renderBuildInfo(session.server);
    if (
      state.authUser &&
      (state.authUser.must_change_password ||
        !state.authUser.totp_enabled ||
        !state.authUser.recovery_codes_remaining)
    ) {
      window.location.href = "/security";
      return;
    }
    await enterApplication();
  } catch (error) {
    window.location.href = "/login";
  }
}

function setupCveBulkTriage() {
  const select = $("cve-bulk-status");
  if (!select) {
    return;
  }
  if (select.options.length === 0) {
    for (const value of CVE_STATUS_VALUES) {
      select.append(el("option", { value, text: CVE_STATUS_LABELS[value] }));
    }
    select.value = "vendor_wont_fix";
  }
  const applyButton = $("cve-bulk-apply");
  if (!applyButton) {
    return;
  }
  const riskBox = $("cve-bulk-risk-fields");
  select.addEventListener("change", () => syncCveRiskFields(select, riskBox));
  syncCveRiskFields(select, riskBox);
  applyButton.addEventListener("click", async () => {
    const cveId = state.cveSelectedCve;
    if (!cveId) {
      return;
    }
    const status = select.value;
    const note = $("cve-bulk-note").value.trim();
    const riskFields = readCveRiskFields(
      $("cve-bulk-owner"),
      $("cve-bulk-justification"),
      $("cve-bulk-mitigation"),
      $("cve-bulk-expires")
    );
    if (status === "accepted_risk") {
      const message = validateAcceptedRisk(riskFields);
      if (message) {
        toast(message, "error");
        return;
      }
    } else {
      riskFields.owner = "";
      riskFields.justification = "";
      riskFields.mitigation = "";
      riskFields.expires_at = "";
    }
    applyButton.disabled = true;
    try {
      const result = await api("cve.set_cve_status", {
        cve_id: cveId,
        status,
        note,
        ...riskFields
      });
      const updated = Number(result.updated || 0);
      $("cve-bulk-note").value = "";
      if (status === "accepted_risk") {
        $("cve-bulk-owner").value = "";
        $("cve-bulk-justification").value = "";
        $("cve-bulk-mitigation").value = "";
        $("cve-bulk-expires").value = "";
      }
      toast(
        `Updated ${updated} match${updated === 1 ? "" : "es"} for ${cveId} to ${CVE_STATUS_LABELS[status] || status}.`,
        "success"
      );
      await loadVulnerabilities(false);
      try {
        await loadCveModalMatches(cveId);
      } catch (modalError) {
        toast(formatError(modalError), "error");
      }
      renderCveModal();
    } catch (error) {
      toast(formatError(error), "error");
    } finally {
      applyButton.disabled = false;
    }
  });
}

async function init() {
  setupCveBulkTriage();
  applyTheme(storedTheme() || window.__APP_THEME__ || "dark", false);
  loadInventoryColumns();
  bindEvents();
  try {
    const savedServer = window.localStorage.getItem("cmdb.serverUrl");
    if (savedServer) {
      $("server-url").value = savedServer;
    }
  } catch (error) {
    /* The webview may not expose localStorage. */
  }
  if (typeof window.__cmdb_bridge !== "function") {
    await serverInit();
    window.__CMDB_READY__ = true;
    return;
  }
  setUnlockMode("open");
  await loadSettings();
  try {
    const info = await api("app.info");
    renderBuildInfo(info);
    if (info.database_open) {
      state.dbPath = info.database_path;
      await enterApplication();
    }
  } catch (error) {
    setError($("unlock-error"), formatError(error));
  } finally {
    window.__CMDB_READY__ = true;
  }
}

init();
