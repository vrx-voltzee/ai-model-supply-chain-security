/**
 * AI Model Supply Chain Security Tool — Frontend JS
 * Student: VISHUNU RAJAGOPAL AN (1DS23AI063)
 * Real-time HuggingFace API integration + full dashboard rendering
 */

let currentData = null;
let currentSbomTab = 'spdx';
let localHistory = [];

/* ===================== SERVER STATUS ===================== */
async function checkServerStatus() {
    try {
        const resp = await fetch('/api/status', { method: 'GET' });
        if (resp.ok) {
            const data = await resp.json();
            document.getElementById('statusDot').className = 'status-dot online';
            document.getElementById('statusLabel').textContent = `API online · ${data.total_scans} scans`;
        }
    } catch {
        document.getElementById('statusDot').className = 'status-dot offline';
        document.getElementById('statusLabel').textContent = 'Server Offline';
    }
}

/* ===================== TAB SWITCHING ===================== */
function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    if (btn) btn.classList.add('active');
    const panel = document.getElementById('tab-' + tabId);
    if (panel) panel.classList.add('active');
}

function switchSbomTab(type) {
    currentSbomTab = type;
    document.querySelectorAll('.sbom-tab').forEach(b => b.classList.remove('active'));
    document.getElementById(type === 'spdx' ? 'spdxTabBtn' : 'cdxTabBtn').classList.add('active');
    if (currentData) {
        const sbomElem = document.getElementById('spdxJson');
        const sbom = type === 'spdx' ? currentData.spdx_sbom : currentData.cyclonedx_sbom;
        sbomElem.textContent = JSON.stringify(sbom, null, 2);
    }
}

/* ===================== PRESET LOADER ===================== */
function loadPreset(modelId) {
    const input = document.getElementById('modelInput');
    if (input) { input.value = modelId; input.focus(); }
}

/* ===================== SCAN TRIGGER ===================== */
async function triggerScan() {
    const modelId = (document.getElementById('modelInput').value || '').trim();
    if (!modelId) {
        showError('Select a model from Quick Load or enter a Hugging Face model ID, then click Scan Model.');
        document.getElementById('modelInput').focus();
        return;
    }

    const scanBtn = document.getElementById('scanBtn');
    const scanBtnText = document.getElementById('scanBtnText');
    const scanBtnIcon = document.getElementById('scanBtnIcon');

    scanBtn.disabled = true;
    scanBtnIcon.textContent = '⏳';
    scanBtnText.textContent = 'Scanning…';

    // Show progress bar
    showScanProgress();

    try {
        const resp = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ model_id: modelId })
        });

        if (!resp.ok) {
            const errData = await resp.json().catch(() => ({ message: 'Unknown error' }));
            throw new Error(errData.message || `HTTP ${resp.status}`);
        }

        currentData = await resp.json();
        finishScanProgress();
        renderDashboard(currentData);
        updateHistory();
        await checkServerStatus();

    } catch (err) {
        hideScanProgress();
        console.error('Scan error:', err);
        showError(`Scan failed: ${err.message}. Ensure the server is running on port 8080.`);
    } finally {
        scanBtn.disabled = false;
        scanBtnIcon.textContent = '⚡';
        scanBtnText.textContent = 'Scan Model';
    }
}

/* ===================== PROGRESS ANIMATION ===================== */
const STEPS = ['step1', 'step2', 'step3', 'step4', 'step5'];
let progressInterval = null;
let progressStep = 0;

function showScanProgress() {
    const wrapper = document.getElementById('scanProgressWrapper');
    wrapper.classList.add('visible');
    const bar = document.getElementById('scanProgressBar');
    bar.style.width = '0%';
    STEPS.forEach(id => {
        const el = document.getElementById(id);
        if (el) { el.className = 'step'; }
    });
    progressStep = 0;
    progressInterval = setInterval(() => {
        if (progressStep < STEPS.length) {
            if (progressStep > 0) {
                document.getElementById(STEPS[progressStep - 1]).className = 'step done';
            }
            document.getElementById(STEPS[progressStep]).className = 'step active';
            bar.style.width = ((progressStep + 1) / (STEPS.length + 1) * 92) + '%';
            progressStep++;
        }
    }, 380);
}

function finishScanProgress() {
    clearInterval(progressInterval);
    const bar = document.getElementById('scanProgressBar');
    bar.style.width = '100%';
    STEPS.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.className = 'step done';
    });
    setTimeout(() => hideScanProgress(), 600);
}

function hideScanProgress() {
    clearInterval(progressInterval);
    document.getElementById('scanProgressWrapper').classList.remove('visible');
    document.getElementById('scanProgressBar').style.width = '0%';
    STEPS.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.className = 'step';
    });
}

/* ===================== ERROR DISPLAY ===================== */
function showError(msg) {
    const fc = document.getElementById('findingsContainer');
    if (fc) {
        fc.innerHTML = `<div class="finding CRITICAL">
            <div class="finding-icon">❌</div>
            <div>
                <div class="finding-title">Scan Error</div>
                <div class="finding-detail">${msg}</div>
            </div>
        </div>`;
    }
}

/* ===================== RENDER DASHBOARD ===================== */
function renderDashboard(data) {
    if (!data || !data.provenance) return;

    const prov = data.provenance;
    const risk = data.risk_assessment;
    const weights = data.weight_audits || [];
    const cve = data.cve_audit;
    const findings = data.findings || [];

    // ---- Stat Cards ----
    setStatCard('statPublisherVal', prov.publisher, prov.verified_publisher ? 'var(--emerald)' : 'var(--amber)');
    setStatCard('statLicenseVal', prov.license || '—');
    setStatCard('statFilesVal', prov.files ? prov.files.length : '—',
        prov.has_pickle_hazard ? 'var(--rose)' : 'var(--emerald)');
    setStatCard('statCvesVal', cve.high_critical_cves,
        cve.high_critical_cves > 0 ? 'var(--rose)' : 'var(--emerald)');
    setStatCard('statScanTimeVal', data.scan_time_seconds ? `${data.scan_time_seconds}s` : '—');
    setStatCard('statDataSrcVal',
        data.data_source === 'live_hf_api' ? '🟢 Live HF API' : '🟡 Heuristic',
        data.data_source === 'live_hf_api' ? 'var(--emerald)' : 'var(--amber)');

    // ---- Lineage Graph ----
    setText('lgPubName', prov.publisher);
    setText('lgRepoName', (prov.model_id || '').split('/')[1] || prov.model_id);

    setLineageBadge('lgPubBadge', prov.verified_publisher ? 'Verified ✓' : 'Unverified ⚠', prov.verified_publisher);
    setLineageBadge('lgRepoBadge', data.data_source === 'live_hf_api' ? 'Live API' : 'Offline', data.data_source === 'live_hf_api');
    setLineageBadge('lgWeightsBadge', prov.has_pickle_hazard ? 'Pickle ⚠' : 'SafeTensors ✓', !prov.has_pickle_hazard);
    setLineageBadge('lgRuntimeBadge', prov.trust_remote_code ? 'Remote Code ⚠' : 'Standard ✓', !prov.trust_remote_code);
    setText('lgWeightsName', prov.has_pickle_hazard ? 'Pickle .bin/.pkl' : 'SafeTensors');

    // ---- SVG Gauge ----
    const pct = parseFloat(risk.risk_percentage);
    const circumference = 502.65; // 2π × 80
    const offset = circumference - (pct / 100) * circumference;
    const gaugeFill = document.getElementById('gaugeFill');
    const gaugePct = document.getElementById('gaugePercent');
    gaugeFill.style.strokeDashoffset = offset;
    gaugeFill.style.stroke = risk.color_code;
    gaugePct.textContent = pct + '%';
    gaugePct.style.color = risk.color_code;

    const riskBadge = document.getElementById('riskBadge');
    riskBadge.textContent = risk.risk_category;
    riskBadge.style.color = risk.color_code;
    riskBadge.style.borderColor = risk.color_code;
    const recommendation = document.getElementById('deploymentRecommendation');
    if (recommendation) {
        recommendation.style.display = 'block';
        recommendation.innerHTML = `<strong>Deployment recommendation:</strong> ${risk.deployment_recommendation || 'CONTINUE REVIEW'}<br><small>Pickle execution performed: NO · Opcode severity: ${(risk.format_evidence || {}).highest_opcode_severity || 'N/A'}</small>`;
    }

    // ---- Sub-score bars ----
    setMetricBar('provScore', 'provBar', risk.sub_scores.r_provenance, risk.color_code);
    setMetricBar('fmtScore', 'fmtBar', risk.sub_scores.r_format, getBarColor(risk.sub_scores.r_format));
    setMetricBar('vulnScore', 'vulnBar', risk.sub_scores.r_vuln, getBarColor(risk.sub_scores.r_vuln));
    setMetricBar('licScore', 'licBar', risk.sub_scores.r_license, getBarColor(risk.sub_scores.r_license));

    // ---- Composite Formula Display ----
    const cfElem = document.getElementById('compositeFormula');
    const cfText = document.getElementById('cfText');
    const cfResult = document.getElementById('cfResult');
    cfElem.style.display = 'block';
    const s = risk.sub_scores;
    const w = risk.weights;
    cfText.innerHTML =
        `S = (${w.w1_provenance} × ${s.r_provenance}) + (${w.w2_format} × ${s.r_format})\n` +
        `  + (${w.w3_vuln} × ${s.r_vuln}) + (${w.w4_license} × ${s.r_license})`;
    cfResult.textContent = `= ${risk.composite_score.toFixed(4)} → ${risk.risk_percentage}%`;
    cfResult.style.color = risk.color_code;

    // ---- Findings ----
    renderFindings(findings);

    // ---- Formula Breakdown ----
    const fb = document.getElementById('formulaBreakdown');
    fb.innerHTML = `
        <div style="line-height:2;color:var(--text-muted)">
            <div>R<sub>prov</sub> = <strong style="color:var(--text)">${s.r_provenance}</strong>
                &nbsp;(Publisher ${prov.verified_publisher ? '<span style="color:var(--emerald)">verified ✓</span>' : '<span style="color:var(--rose)">unverified ✗</span>'}, signed ratio: ${(prov.signed_file_ratio * 100).toFixed(0)}%)</div>
            <div>R<sub>format</sub> = <strong style="color:var(--text)">${s.r_format}</strong>
                &nbsp;(${prov.trust_remote_code ? '<span style="color:var(--rose)">trust_remote_code=True 🚨</span>' : prov.has_pickle_hazard ? '<span style="color:var(--rose)">Pickle hazard 🚨</span>' : '<span style="color:var(--emerald)">SafeTensors ✓</span>'})</div>
            <div>R<sub>vuln</sub> = <strong style="color:var(--text)">${s.r_vuln}</strong>
                &nbsp;(${cve.high_critical_cves} HIGH CVEs, ${cve.typosquat_hazards} typosquats)</div>
            <div>R<sub>license</sub> = <strong style="color:var(--text)">${s.r_license}</strong>
                &nbsp;(${prov.license})</div>
            <div style="border-top:1px solid var(--border);padding-top:0.75rem;margin-top:0.5rem;font-family:'JetBrains Mono',monospace">
                S = ${w.w1_provenance}(${s.r_provenance}) + ${w.w2_format}(${s.r_format}) + ${w.w3_vuln}(${s.r_vuln}) + ${w.w4_license}(${s.r_license})
                = <span style="color:${risk.color_code};font-weight:800">${risk.composite_score} → ${risk.risk_percentage}%</span>
            </div>
        </div>
    `;

    // ---- Weight Audit Table ----
    const wTable = document.getElementById('weightTableBody');
    if (wTable) {
        wTable.innerHTML = '';
        if (weights.length === 0) {
            wTable.innerHTML = '<tr><td colspan="5" class="table-placeholder">No weight files found</td></tr>';
        } else {
            weights.forEach(w => {
                const cls = w.is_safe ? 'badge-low' : 'badge-high';
                wTable.innerHTML += `<tr>
                        <td><code>${w.filename}</code></td>
                        <td>${w.format}</td>
                        <td>${w.is_safe
                            ? '<span style="color:var(--emerald)">✅ Safe</span>'
                            : '<span style="color:var(--rose)">🚨 Unsafe Pickle</span>'}</td>
                        <td><code>${w.sha256 ? w.sha256.slice(0, 16) + '…' : 'not supplied'}</code><br><small>${formatBytes(w.size_bytes)}</small></td>
                        <td><span class="badge ${cls}">${w.hazard_level}</span></td>
                    <td style="font-size:0.78rem;color:var(--muted)">${w.details}<br><small>Opcode analysis: ${(w.opcode_analysis || {}).analysis_status || 'not_applicable'} · Suspicious callables: ${((w.opcode_analysis || {}).suspicious_callables || []).join(', ') || 'none'} · Executed: NO</small></td>
                </tr>`;
            });
        }
    }

    // ---- Dependency Table ----
    const depTable = document.getElementById('depTableBody');
    const depSummary = document.getElementById('depSummary');
    if (depTable) {
        depTable.innerHTML = '';
        if (depSummary) {
            depSummary.style.display = 'flex';
            setText('depTotal', cve.total_dependencies);
            setText('depHighCve', cve.high_critical_cves);
            setText('depTypo', cve.typosquat_hazards);
        }
        cve.dependencies.forEach(d => {
            const sevCls = d.severity === 'LOW' ? 'badge-low' : d.severity === 'MEDIUM' ? 'badge-med' : 'badge-high';
            const trustIcon = d.typosquat_flag
                ? `<span style="color:var(--rose)">⚠️ ${d.trusted_source}</span>`
                : `<span style="color:var(--emerald)">✅ ${d.trusted_source}</span>`;
            depTable.innerHTML += `<tr>
                <td><code>${d.package}</code></td>
                <td><code>${d.version}</code></td>
                <td>${d.license}</td>
                <td style="font-size:0.78rem;color:${d.cve_status === 'Clean (0 CVEs)' ? 'var(--muted)' : 'var(--rose)'}">${d.cve_status}</td>
                <td><span class="badge ${sevCls}">${d.severity}</span></td>
                <td style="font-size:0.8rem">${trustIcon}</td>
            </tr>`;
        });
    }

    // ---- SBOM ----
    const sbomElem = document.getElementById('spdxJson');
    if (sbomElem) {
        const sbom = currentSbomTab === 'spdx' ? data.spdx_sbom : data.cyclonedx_sbom;
        sbomElem.textContent = JSON.stringify(sbom, null, 2);
    }
}

/* ===================== FINDINGS RENDERER ===================== */
function renderFindings(findings) {
    const fc = document.getElementById('findingsContainer');
    if (!fc) return;
    if (!findings || findings.length === 0) {
        fc.innerHTML = '<div class="findings-placeholder"><div>✅ No security issues found.</div></div>';
        return;
    }
    fc.innerHTML = findings.map(f => {
        const levelColor = f.level === 'CRITICAL' ? 'var(--rose)'
            : f.level === 'HIGH' ? 'var(--amber)'
            : f.level === 'MEDIUM' ? '#f97316'
            : 'var(--emerald)';
        return `<div class="finding ${f.level}">
            <div class="finding-icon">${f.icon}</div>
            <div style="flex:1">
                <div style="display:flex;align-items:center;gap:0.6rem;margin-bottom:0.3rem">
                    <div class="finding-title">${f.title}</div>
                    <span class="finding-level" style="color:${levelColor};border-color:${levelColor}">${f.level}</span>
                </div>
                <div class="finding-detail">${f.detail}</div>
            </div>
        </div>`;
    }).join('');
}

/* ===================== HELPERS ===================== */
function setStatCard(id, val, color) {
    const el = document.getElementById(id);
    if (el) {
        el.textContent = val;
        if (color) el.style.color = color;
    }
}

function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val !== undefined ? val : '—';
}

function setLineageBadge(id, text, isGood) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = text;
    el.style.color = isGood ? 'var(--emerald)' : 'var(--rose)';
}

function setMetricBar(scoreId, barId, rawVal, color) {
    const pct = Math.round(rawVal * 100);
    const scoreEl = document.getElementById(scoreId);
    const barEl = document.getElementById(barId);
    if (scoreEl) {
        scoreEl.textContent = pct + '%';
        scoreEl.style.color = getBarColor(rawVal);
    }
    if (barEl) {
        barEl.style.width = pct + '%';
        barEl.style.background = getBarColor(rawVal);
    }
}

function getBarColor(val) {
    if (val < 0.25) return 'var(--emerald)';
    if (val < 0.6) return 'var(--amber)';
    return 'var(--rose)';
}

/* ===================== SBOM DOWNLOAD ===================== */
function downloadSBOM(type) {
    if (!currentData) return;
    const sbomObj = type === 'spdx' ? currentData.spdx_sbom : currentData.cyclonedx_sbom;
    const jsonStr = JSON.stringify(sbomObj, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sbom-${(currentData.model_id || 'model').replace('/', '-')}-${type}.json`;
    a.click();
    URL.revokeObjectURL(url);
}

function downloadReport() {
    if (!currentData) return;
    downloadJson(currentData, `risk-report-${safeFilename(currentData.model_id)}.json`);
}

function downloadJson(value, filename) {
    const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

function safeFilename(value) {
    return String(value || 'model').replace(/[^a-z0-9_.-]+/gi, '-');
}

function formatBytes(value) {
    if (!Number.isFinite(value)) return 'size unavailable';
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    if (value < 1024 * 1024 * 1024) return `${(value / 1024 / 1024).toFixed(1)} MB`;
    return `${(value / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

/* ===================== HISTORY ===================== */
function updateHistory() {
    if (!currentData) return;
    const risk = currentData.risk_assessment;
    const entry = {
        model_id: currentData.model_id,
        risk_percentage: risk.risk_percentage,
        risk_category: risk.risk_category,
        color_code: risk.color_code,
        data_source: currentData.data_source,
        scanned_at: new Date().toLocaleTimeString()
    };
    localHistory.unshift(entry);
    if (localHistory.length > 20) localHistory.pop();
    renderHistory();
}

function renderHistory() {
    const tbody = document.getElementById('historyTableBody');
    const countEl = document.getElementById('historyCount');
    if (!tbody) return;
    if (countEl) countEl.textContent = localHistory.length;
    if (localHistory.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="table-placeholder">No scans yet in this session</td></tr>';
        return;
    }
    tbody.innerHTML = localHistory.map((h, i) => `<tr>
        <td style="color:var(--muted)">${i + 1}</td>
        <td><code>${h.model_id}</code></td>
        <td style="color:${h.color_code};font-family:'JetBrains Mono',monospace;font-weight:700">${h.risk_percentage}%</td>
        <td><span class="badge" style="color:${h.color_code};background:${h.color_code}22;border:1px solid ${h.color_code}44">${h.risk_category}</span></td>
        <td>${h.data_source === 'live_hf_api' ? '🟢 Live HF API' : '🟡 Heuristic'}</td>
        <td style="color:var(--muted);font-family:'JetBrains Mono',monospace;font-size:0.78rem">${h.scanned_at}</td>
        <td><button class="btn-dl" onclick="loadPreset('${h.model_id.replace(/'/g, "\\'")}');triggerScan()">↻ Rescan</button></td>
    </tr>`).join('');
}

function clearHistory() {
    localHistory = [];
    renderHistory();
}

async function loadHistory() {
    try {
        const resp = await fetch('/api/history');
        if (!resp.ok) return;
        const data = await resp.json();
        localHistory = (data.history || []).slice().reverse();
        renderHistory();
    } catch { /* status indicator already explains offline mode */ }
}

/* ===================== INIT ===================== */
window.addEventListener('DOMContentLoaded', () => {
    checkServerStatus();
    loadHistory();
    setInterval(checkServerStatus, 15000);
});
