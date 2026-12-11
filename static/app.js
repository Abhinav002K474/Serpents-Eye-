/* Serpent's Eye — Frontend Controller */

const state = {
  pendingCaseDraft: null,
  cases: [],
};

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(message) {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.add("hidden"), 3000);
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

function riskBadgeClass(level) {
  const lvl = String(level || "INFO").toUpperCase();
  if (lvl === "CRITICAL" || lvl === "HIGH") return "badge-danger";
  if (lvl === "MEDIUM") return "badge-warn";
  if (lvl === "LOW") return "badge-ok";
  return "badge-info";
}

function getIntegrations() {
  return {
    phoneinfoga_url: localStorage.getItem("se_phoneinfoga_url") || "",
    numverify_key: localStorage.getItem("se_numverify_key") || "",
  };
}

// Tab switching
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tab = btn.dataset.tab;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${tab}`).classList.add("active");
    if (tab === "cases") {
      loadCases();
    }
  });
});

// Quick sample chips
document.querySelectorAll("[data-fill-phone]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("phoneInput").value = btn.dataset.fillPhone;
  });
});
document.querySelectorAll("[data-fill-network]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("networkInput").value = btn.dataset.fillNetwork;
  });
});
document.querySelectorAll("[data-fill-identity]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("identityInput").value = btn.dataset.fillIdentity;
  });
});

// Render Dorks Helper
function renderDorksCard(dorks) {
  if (!dorks || !dorks.length) return "";
  return `
    <div class="result-card">
      <h3>OSINT Footprinting Dorks</h3>
      <div class="dork-grid">
        ${dorks
          .map(
            (d) => `
          <a class="dork-link" href="${esc(d.url)}" target="_blank" rel="noopener noreferrer">
            <span class="dork-cat">${esc(d.category)}</span>
            <span class="dork-title">${esc(d.label)} ↗</span>
          </a>`
          )
          .join("")}
      </div>
    </div>
  `;
}

// Phone OSINT Submit
document.getElementById("phoneForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const number = document.getElementById("phoneInput").value.trim();
  const default_region = document.getElementById("phoneRegion").value.trim();
  const container = document.getElementById("phoneResults");
  const { phoneinfoga_url, numverify_key } = getIntegrations();

  container.classList.remove("hidden");
  container.innerHTML = `<div class="result-card">Scanning phone intelligence...</div>`;

  try {
    const { result } = await apiFetch("/api/scan/phone", {
      method: "POST",
      body: JSON.stringify({ number, default_region, phoneinfoga_url, numverify_key }),
    });

    const externalHtml = Object.keys(result.external || {}).length
      ? `<div class="result-card">
           <h3>External Scanner Integrations</h3>
           <pre class="json-preview mt-12">${esc(JSON.stringify(result.external, null, 2))}</pre>
         </div>`
      : "";

    container.innerHTML = `
      <div class="result-card">
        <div class="result-topbar">
          <div>
            <div class="target-title">${esc(result.formats.e164)}</div>
            <div style="margin-top:6px; display:flex; gap:8px; flex-wrap:wrap;">
              <span class="badge ${result.valid ? "badge-ok" : "badge-danger"}">${
                result.valid ? "VALID NUMBER" : "INVALID NUMBER"
              }</span>
              <span class="badge ${riskBadgeClass(result.risk_level)}">RISK: ${esc(result.risk_level)}</span>
              <span class="badge badge-info">${esc(result.line_type)}</span>
            </div>
          </div>
          <button class="btn-primary" id="savePhoneCaseBtn">Save to Case Vault</button>
        </div>

        <div class="kv-grid">
          <div class="kv-box"><div class="kv-label">Country / Region</div><div class="kv-value">${esc(result.country_code)} (${esc(result.region_code)})</div></div>
          <div class="kv-box"><div class="kv-label">Location</div><div class="kv-value">${esc(result.location)}</div></div>
          <div class="kv-box"><div class="kv-label">Carrier</div><div class="kv-value">${esc(result.carrier)}</div></div>
          <div class="kv-box"><div class="kv-label">Timezones</div><div class="kv-value">${esc((result.timezones || []).join(", ") || "Unknown")}</div></div>
          <div class="kv-box"><div class="kv-label">International</div><div class="kv-value">${esc(result.formats.international)}</div></div>
          <div class="kv-box"><div class="kv-label">National</div><div class="kv-value">${esc(result.formats.national)}</div></div>
        </div>

        <div class="mt-16">
          <div class="kv-label">Risk &amp; Anomaly Signals</div>
          <ul style="margin-top:6px; padding-left:18px; color:var(--text-secondary); font-size:0.9rem;">
            ${result.risk_signals.map((s) => `<li>${esc(s)}</li>`).join("")}
          </ul>
        </div>
      </div>
      ${renderDorksCard(result.dorks)}
      ${externalHtml}
    `;

    document.getElementById("savePhoneCaseBtn").addEventListener("click", () => {
      openSaveModal({
        title: `Phone Investigation — ${result.formats.e164}`,
        target: result.formats.e164,
        target_type: "phone",
        risk_level: result.risk_level,
        findings: result,
      });
    });
  } catch (err) {
    container.innerHTML = `<div class="result-card" style="border-color:var(--danger-red);">Error: ${esc(err.message)}</div>`;
  }
});

// Batch Phone Submit
document.getElementById("batchForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const numbers = document.getElementById("batchInput").value;
  const default_region = document.getElementById("batchRegion").value.trim();
  const container = document.getElementById("batchResults");

  container.classList.remove("hidden");
  container.innerHTML = `<div class="result-card">Running batch triage...</div>`;

  try {
    const { result } = await apiFetch("/api/scan/phone/batch", {
      method: "POST",
      body: JSON.stringify({ numbers, default_region }),
    });

    const rows = result.results
      .map((item) => {
        if (item.status === "error") {
          return `<tr><td>${esc(item.input)}</td><td><span class="badge badge-danger">ERROR</span></td><td colspan="4">${esc(item.error)}</td></tr>`;
        }
        const d = item.data;
        return `<tr>
          <td style="font-family:monospace;color:var(--green-neon);">${esc(d.formats.e164)}</td>
          <td><span class="badge ${d.valid ? "badge-ok" : "badge-danger"}">${d.valid ? "VALID" : "INVALID"}</span></td>
          <td>${esc(d.region_code)} / ${esc(d.location)}</td>
          <td>${esc(d.carrier)}</td>
          <td>${esc(d.line_type)}</td>
          <td><span class="badge ${riskBadgeClass(d.risk_level)}">${esc(d.risk_level)}</span></td>
        </tr>`;
      })
      .join("");

    container.innerHTML = `
      <div class="result-card">
        <div class="result-topbar">
          <div>
            <h3>Batch Summary: ${result.total} Total · ${result.valid_count} Valid · ${result.voip_count} VoIP</h3>
          </div>
          <button class="btn-primary" id="saveBatchBtn">Save Batch to Vault</button>
        </div>
        <table class="data-table">
          <thead>
            <tr><th>Number</th><th>Status</th><th>Region / Location</th><th>Carrier</th><th>Line Type</th><th>Risk</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;

    document.getElementById("saveBatchBtn").addEventListener("click", () => {
      openSaveModal({
        title: `Batch Phone Triage (${result.total} targets)`,
        target: `${result.total} numbers`,
        target_type: "batch_phone",
        risk_level: result.voip_count > 0 ? "MEDIUM" : "LOW",
        findings: result,
      });
    });
  } catch (err) {
    container.innerHTML = `<div class="result-card" style="border-color:var(--danger-red);">Error: ${esc(err.message)}</div>`;
  }
});

// Network Recon Submit
document.getElementById("networkForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const target = document.getElementById("networkInput").value.trim();
  const container = document.getElementById("networkResults");
  container.classList.remove("hidden");
  container.innerHTML = `<div class="result-card">Probing DNS, TLS, GeoIP, and HTTP headers...</div>`;

  try {
    const { result } = await apiFetch("/api/scan/network", {
      method: "POST",
      body: JSON.stringify({ target }),
    });

    const geo = result.geo_info || {};
    const tls = result.tls_info || {};
    const http = result.http_info || {};
    const rdap = result.rdap_info || {};
    const subs = result.subdomains || [];

    const rdapCard = `
      <div class="result-card">
        <h3>RDAP Registration Telemetry</h3>
        <div class="kv-grid">
          <div class="kv-box"><div class="kv-label">Registry / Name</div><div class="kv-value">${esc(rdap.name || rdap.error || "Unavailable")}</div></div>
          <div class="kv-box"><div class="kv-label">Registrar / Handle</div><div class="kv-value">${esc(rdap.registrar || rdap.handle || "N/A")}</div></div>
          <div class="kv-box"><div class="kv-label">Registered</div><div class="kv-value">${esc(rdap.registered || "N/A")}</div></div>
          <div class="kv-box"><div class="kv-label">Expires</div><div class="kv-value">${esc(rdap.expires || "N/A")}</div></div>
        </div>
      </div>
    `;

    const subsCard = subs.length
      ? `
      <div class="result-card">
        <h3>Passive Subdomains (crt.sh · ${subs.length} found)</h3>
        <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:12px;">
          ${subs.map((s) => `<span class="chip">${esc(s)}</span>`).join("")}
        </div>
      </div>`
      : "";

    container.innerHTML = `
      <div class="result-card">
        <div class="result-topbar">
          <div>
            <div class="target-title">${esc(result.target)}</div>
            <span class="badge badge-info mt-12">${esc(result.kind)}</span>
          </div>
          <button class="btn-primary" id="saveNetworkBtn">Save to Case Vault</button>
        </div>

        <div class="kv-grid">
          <div class="kv-box"><div class="kv-label">DNS / Resolved IPs</div><div class="kv-value">${esc((result.dns_records || []).join(", "))}</div></div>
          <div class="kv-box"><div class="kv-label">Reverse DNS</div><div class="kv-value">${esc(result.reverse_dns || "None")}</div></div>
          <div class="kv-box"><div class="kv-label">GeoIP Location</div><div class="kv-value">${esc(geo.country ? `${geo.city || ""}, ${geo.country}` : geo.error || "Unavailable")}</div></div>
          <div class="kv-box"><div class="kv-label">ISP / ASN</div><div class="kv-value">${esc(geo.as || geo.isp || "Unavailable")}</div></div>
          <div class="kv-box"><div class="kv-label">TLS Issuer</div><div class="kv-value">${esc(tls.issuer || tls.error || "N/A")}</div></div>
          <div class="kv-box"><div class="kv-label">TLS Expiry</div><div class="kv-value">${esc(tls.days_remaining != null ? `${tls.days_remaining} days left` : "N/A")}</div></div>
          <div class="kv-box"><div class="kv-label">HTTP Server</div><div class="kv-value">${esc(http.server || http.error || "N/A")}</div></div>
          <div class="kv-box"><div class="kv-label">Security Headers</div><div class="kv-value">HSTS: ${http.strict_transport_security ? "Yes" : "No"} | CSP: ${http.content_security_policy ? "Yes" : "No"}</div></div>
        </div>
      </div>
      ${rdapCard}
      ${subsCard}
      ${renderDorksCard(result.dorks)}
    `;

    document.getElementById("saveNetworkBtn").addEventListener("click", () => {
      openSaveModal({
        title: `Network Recon — ${result.target}`,
        target: result.target,
        target_type: "network",
        risk_level: "INFO",
        findings: result,
      });
    });
  } catch (err) {
    container.innerHTML = `<div class="result-card" style="border-color:var(--danger-red);">Error: ${esc(err.message)}</div>`;
  }
});

// Identity Submit
document.getElementById("identityForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const target = document.getElementById("identityInput").value.trim();
  const container = document.getElementById("identityResults");
  container.classList.remove("hidden");
  container.innerHTML = `<div class="result-card">Tracing identity footprints...</div>`;

  try {
    const { result } = await apiFetch("/api/scan/identity", {
      method: "POST",
      body: JSON.stringify({ target }),
    });

    const mailSec = result.mail_security || {};
    const details =
      result.kind === "EMAIL"
        ? `
          <div class="kv-box"><div class="kv-label">Domain</div><div class="kv-value">${esc(result.domain)}</div></div>
          <div class="kv-box"><div class="kv-label">Disposable Domain</div><div class="kv-value">${result.is_disposable ? "YES (High Risk)" : "No"}</div></div>
          <div class="kv-box"><div class="kv-label">Accepts Mail (MX)</div><div class="kv-value">${mailSec.accepts_mail ? esc((mailSec.mx_records || []).join(", ")) : "No MX records"}</div></div>
          <div class="kv-box"><div class="kv-label">Email Auth (SPF / DMARC)</div><div class="kv-value">SPF: ${mailSec.has_spf ? "Yes" : "No"} | DMARC: ${mailSec.has_dmarc ? "Yes" : "No"}</div></div>
          <div class="kv-box"><div class="kv-label">Gravatar MD5</div><div class="kv-value">${esc(result.gravatar_md5)}</div></div>
          <div class="kv-box"><div class="kv-label">Gravatar Profile</div><div class="kv-value">${result.gravatar?.found ? esc(result.gravatar.display_name || "Found") : "Not found"}</div></div>
        `
        : `
          <div class="kv-box"><div class="kv-label">GitHub Account</div><div class="kv-value">${result.github?.found ? esc(result.github.name || result.target) : "Not found"}</div></div>
          <div class="kv-box"><div class="kv-label">GitHub Repos / Followers</div><div class="kv-value">${result.github?.found ? `${result.github.public_repos} repos · ${result.github.followers} followers` : "N/A"}</div></div>
        `;

    const platformChecks = result.platform_checks || [];
    const platformCard = platformChecks.length
      ? `
      <div class="result-card">
        <h3>Live Platform Presence (${platformChecks.filter((p) => p.status === "FOUND").length} FOUND)</h3>
        <div class="dork-grid">
          ${platformChecks
            .map((p) => {
              const cls =
                p.status === "FOUND"
                  ? "badge-ok"
                  : p.status === "NOT_FOUND"
                  ? "badge-danger"
                  : "badge-info";
              return `
                <a class="dork-link" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">
                  <div style="display:flex; justify-content:space-between; align-items:center;">
                    <span class="dork-title">${esc(p.platform)}</span>
                    <span class="badge ${cls}">${esc(p.status)}</span>
                  </div>
                </a>`;
            })
            .join("")}
        </div>
      </div>`
      : "";

    container.innerHTML = `
      <div class="result-card">
        <div class="result-topbar">
          <div>
            <div class="target-title">${esc(result.target)}</div>
            <span class="badge ${riskBadgeClass(result.risk_level)} mt-12">${esc(result.kind)} · ${esc(result.risk_level)}</span>
          </div>
          <button class="btn-primary" id="saveIdentityBtn">Save to Case Vault</button>
        </div>
        <div class="kv-grid">${details}</div>
      </div>
      ${platformCard}
      ${renderDorksCard(result.dorks)}
    `;

    document.getElementById("saveIdentityBtn").addEventListener("click", () => {
      openSaveModal({
        title: `Identity Trace — ${result.target}`,
        target: result.target,
        target_type: "identity",
        risk_level: result.risk_level || "INFO",
        findings: result,
      });
    });
  } catch (err) {
    container.innerHTML = `<div class="result-card" style="border-color:var(--danger-red);">Error: ${esc(err.message)}</div>`;
  }
});

// File & Hash Submit
document.getElementById("fileForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileEl = document.getElementById("fileInput");
  const file = fileEl.files && fileEl.files[0];
  if (!file) return;
  const container = document.getElementById("fileResults");
  container.classList.remove("hidden");
  container.innerHTML = `<div class="result-card">Hashing &amp; inspecting metadata...</div>`;

  try {
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    const content_b64 = btoa(binary);

    const { result } = await apiFetch("/api/scan/file", {
      method: "POST",
      body: JSON.stringify({ filename: file.name, content_b64 }),
    });

    const metaEntries = Object.entries(result.metadata || {});
    const metaHtml = metaEntries.length
      ? `<div class="result-card">
           <h3>Extracted Metadata / EXIF</h3>
           <div class="kv-grid">
             ${metaEntries
               .map(
                 ([k, v]) =>
                   `<div class="kv-box"><div class="kv-label">${esc(k)}</div><div class="kv-value">${esc(v)}</div></div>`
               )
               .join("")}
           </div>
         </div>`
      : `<div class="result-card"><h3>Extracted Metadata / EXIF</h3><p class="hint mt-12">No embedded PNG/EXIF metadata tags found.</p></div>`;

    container.innerHTML = `
      <div class="result-card">
        <div class="result-topbar">
          <div>
            <div class="target-title">${esc(result.target)}</div>
            <span class="badge badge-info mt-12">${esc(result.magic_type)} · ${result.size_bytes.toLocaleString()} bytes</span>
          </div>
          <button class="btn-primary" id="saveFileCaseBtn">Save to Case Vault</button>
        </div>
        <div class="kv-grid">
          <div class="kv-box"><div class="kv-label">MD5</div><div class="kv-value">${esc(result.hashes.md5)}</div></div>
          <div class="kv-box"><div class="kv-label">SHA-1</div><div class="kv-value">${esc(result.hashes.sha1)}</div></div>
          <div class="kv-box" style="grid-column: 1 / -1;"><div class="kv-label">SHA-256</div><div class="kv-value">${esc(result.hashes.sha256)}</div></div>
        </div>
      </div>
      ${metaHtml}
      ${renderDorksCard(result.dorks)}
    `;

    document.getElementById("saveFileCaseBtn").addEventListener("click", () => {
      openSaveModal({
        title: `File Analysis — ${result.target}`,
        target: result.target,
        target_type: "file",
        risk_level: "INFO",
        findings: result,
      });
    });
  } catch (err) {
    container.innerHTML = `<div class="result-card" style="border-color:var(--danger-red);">Error: ${esc(err.message)}</div>`;
  }
});

// Case Vault Modal & Persistence
const modal = document.getElementById("caseModal");

function openSaveModal(draft) {
  state.pendingCaseDraft = draft;
  document.getElementById("caseTitle").value = draft.title || "";
  document.getElementById("caseRisk").value = draft.risk_level || "INFO";
  document.getElementById("caseTags").value = draft.target_type || "";
  document.getElementById("caseNotes").value = "";
  modal.classList.remove("hidden");
}

function closeSaveModal() {
  modal.classList.add("hidden");
  state.pendingCaseDraft = null;
}

document.getElementById("closeModalBtn").addEventListener("click", closeSaveModal);
document.getElementById("cancelModalBtn").addEventListener("click", closeSaveModal);

document.getElementById("saveCaseForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.pendingCaseDraft) return;
  const payload = {
    title: document.getElementById("caseTitle").value.trim(),
    target: state.pendingCaseDraft.target,
    target_type: state.pendingCaseDraft.target_type,
    risk_level: document.getElementById("caseRisk").value,
    tags: document
      .getElementById("caseTags")
      .value.split(",")
      .map((t) => t.trim())
      .filter(Boolean),
    notes: document.getElementById("caseNotes").value,
    findings: state.pendingCaseDraft.findings,
  };

  try {
    await apiFetch("/api/cases", { method: "POST", body: JSON.stringify(payload) });
    closeSaveModal();
    showToast("Saved to Case Vault");
    loadCases();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

async function loadCases(query = "") {
  try {
    const url = query ? `/api/cases?q=${encodeURIComponent(query)}` : "/api/cases";
    const { cases } = await apiFetch(url);
    state.cases = cases;
    document.getElementById("caseCountBadge").textContent = cases.length;
    renderCases(cases);
  } catch (err) {
    showToast(`Failed to load cases: ${err.message}`);
  }
}

function renderCases(cases) {
  const container = document.getElementById("casesList");
  if (!cases.length) {
    container.innerHTML = `<div class="result-card">No saved cases yet. Run a scan and click <strong>Save to Case Vault</strong>.</div>`;
    return;
  }

  container.innerHTML = cases
    .map(
      (c) => `
      <div class="case-card" data-case-id="${esc(c.id)}">
        <div class="result-topbar">
          <div>
            <div style="font-weight:700; font-size:1.02rem;">${esc(c.title)}</div>
            <div class="hint" style="font-family:monospace;">${esc(c.target)} · ${esc(c.target_type.toUpperCase())}</div>
          </div>
          <span class="badge ${riskBadgeClass(c.risk_level)}">${esc(c.risk_level)}</span>
        </div>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          ${(c.tags || []).map((t) => `<span class="chip">${esc(t)}</span>`).join("")}
        </div>
        <div style="font-size:0.86rem; color:var(--text-secondary);">
          ${esc(c.notes || "No analyst notes.")}
        </div>
        <details>
          <summary style="cursor:pointer; color:var(--green-emerald); font-size:0.82rem;">Inspect Raw Findings</summary>
          <pre class="json-preview mt-12">${esc(JSON.stringify(c.findings, null, 2))}</pre>
        </details>
        <div class="case-actions">
          <a class="btn-ghost" href="/api/cases/${esc(c.id)}/export" style="text-decoration:none;">Export .md</a>
          <button type="button" class="btn-danger" data-delete-case="${esc(c.id)}">Delete</button>
        </div>
      </div>
    `
    )
    .join("");

  container.querySelectorAll("[data-delete-case]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.deleteCase;
      await apiFetch(`/api/cases/${id}`, { method: "DELETE" });
      showToast("Case deleted");
      loadCases(document.getElementById("caseSearchInput").value);
    });
  });
}

document.getElementById("caseSearchInput").addEventListener("input", (e) => {
  loadCases(e.target.value);
});

// Settings
document.getElementById("phoneinfogaUrl").value = localStorage.getItem("se_phoneinfoga_url") || "";
document.getElementById("numverifyKey").value = localStorage.getItem("se_numverify_key") || "";

document.getElementById("settingsForm").addEventListener("submit", (e) => {
  e.preventDefault();
  localStorage.setItem("se_phoneinfoga_url", document.getElementById("phoneinfogaUrl").value.trim());
  localStorage.setItem("se_numverify_key", document.getElementById("numverifyKey").value.trim());
  showToast("Integration settings saved");
});

document.getElementById("clearSettingsBtn").addEventListener("click", () => {
  localStorage.removeItem("se_phoneinfoga_url");
  localStorage.removeItem("se_numverify_key");
  document.getElementById("phoneinfogaUrl").value = "";
  document.getElementById("numverifyKey").value = "";
  showToast("Integration settings cleared");
});

// Initial load
loadCases();
