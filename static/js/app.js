/* ═══════════════════════════════════════════════════════════
   SS PII Data Protection Platform — Application Logic
   ═══════════════════════════════════════════════════════════ */

// ─── State ───
let activeCategories = [];
let allCategories = [];
let currentScanData = null;
let currentScanFile = null;
let currentProtectedForm = null;

// ─── Initialization ───
document.addEventListener('DOMContentLoaded', () => {
  loadCategories();
  loadDashboard();
  setupDropzone('scanDropzone', 'scanFileInput');

  // Show custom mask char input when CUSTOM mode selected
  const maskSelect = document.getElementById('scanMaskStyle');
  if (maskSelect) {
    maskSelect.addEventListener('change', () => {
      const group = document.getElementById('customMaskGroup');
      if (group) group.style.display = maskSelect.value === 'CUSTOM' ? 'block' : 'none';
    });
  }
});

// ═══════════════════ NAVIGATION ═══════════════════
function navigateTo(page, event) {
  if (event) event.preventDefault();

  // Update pages
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  const target = document.getElementById('page-' + page);
  if (target) target.classList.add('active');

  // Update nav
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  const navItem = document.querySelector(`.nav-item[data-page="${page}"]`);
  if (navItem) navItem.classList.add('active');

  // Update title
  const titles = {
    dashboard: 'Dashboard',
    scan: 'Scan & Redact',
    secureform: 'Secure Form',
    webform: 'Web Form Protection',
    history: 'Scan History',
    reports: 'Security Reports',
    settings: 'Settings',
    about: 'About'
  };
  document.getElementById('pageTitle').textContent = titles[page] || page;

  // Load data for specific pages
  if (page === 'dashboard') loadDashboard();
  if (page === 'history') refreshHistory();
  if (page === 'about') renderAboutCategories();
  if (page === 'settings') renderSettingsCategories();

  // Close sidebar on mobile
  closeSidebar();
}

function toggleSidebar() {
  const sidebar = document.getElementById('sidebar');
  const overlay = document.getElementById('sidebarOverlay');
  const isOpen = sidebar.classList.toggle('open');
  if (overlay) overlay.classList.toggle('active', isOpen);
  document.body.classList.toggle('sidebar-open', isOpen);
}

function closeSidebar() {
  const sidebar = document.getElementById('sidebar');
  const overlay = document.getElementById('sidebarOverlay');
  sidebar.classList.remove('open');
  if (overlay) overlay.classList.remove('active');
  document.body.classList.remove('sidebar-open');
}

// ═══════════════════ CATEGORIES ═══════════════════
async function loadCategories() {
  try {
    const res = await fetch('/api/config/categories');
    const data = await res.json();
    allCategories = data.categories || [];
    activeCategories = allCategories.map(c => c.id);
    renderScanCategories();
  } catch (err) {
    console.error('Failed to load categories:', err);
  }
}

function renderScanCategories() {
  const container = document.getElementById('scanCategories');
  if (!container) return;
  container.innerHTML = '';
  allCategories.forEach(cat => {
    const toggle = document.createElement('div');
    toggle.className = 'cat-toggle active';
    toggle.dataset.catId = cat.id;
    toggle.innerHTML = `<span class="cat-dot" style="background:${esc(cat.color)}"></span>${esc(cat.label)}`;
    toggle.onclick = () => {
      toggle.classList.toggle('active');
      if (toggle.classList.contains('active')) {
        if (!activeCategories.includes(cat.id)) activeCategories.push(cat.id);
      } else {
        activeCategories = activeCategories.filter(c => c !== cat.id);
      }
    };
    container.appendChild(toggle);
  });
}

function renderSettingsCategories() {
  const container = document.getElementById('settingsCategories');
  if (!container) return;
  container.innerHTML = '';
  allCategories.forEach(cat => {
    const toggle = document.createElement('div');
    toggle.className = 'cat-toggle active';
    toggle.innerHTML = `<span class="cat-dot" style="background:${esc(cat.color)}"></span>${esc(cat.label)}`;
    container.appendChild(toggle);
  });
}

function renderAboutCategories() {
  const container = document.getElementById('aboutCategories');
  if (!container) return;
  container.innerHTML = '';
  allCategories.forEach(cat => {
    const el = document.createElement('div');
    el.className = 'about-cat';
    el.innerHTML = `<span class="cat-dot" style="background:${esc(cat.color)}"></span>${esc(cat.label)}`;
    container.appendChild(el);
  });
}

// ═══════════════════ DASHBOARD ═══════════════════
async function loadDashboard() {
  try {
    const res = await fetch('/api/dashboard/stats');
    const stats = await res.json();

    setText('dashTotalScans', formatNum(stats.totalScans || 0));
    setText('dashPIIDetected', formatNum(stats.totalPIIDetected || 0));
    setText('dashPIIRedacted', formatNum(stats.totalPIIRedacted || 0));
    setText('dashFormsProtected', formatNum(stats.formsProtected || 0));

    // Render category chart
    renderCategoryChart(stats.categoryTotals || {});

    // Load recent activity
    loadRecentActivity();
  } catch (err) {
    console.error('Dashboard load error:', err);
  }
}

function renderCategoryChart(totals) {
  const container = document.getElementById('categoryChart');
  if (!container) return;

  const entries = Object.entries(totals);
  if (entries.length === 0) {
    container.innerHTML = `<div class="empty-state">
      <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" opacity="0.3"><path d="M21.21 15.89A10 10 0 1 1 8 2.83"/><path d="M22 12A10 10 0 0 0 12 2v10z"/></svg>
      <p>No data available yet.</p></div>`;
    return;
  }

  const total = entries.reduce((sum, [, v]) => sum + v, 0);
  let html = '';
  entries.sort((a, b) => b[1] - a[1]);
  entries.forEach(([cat, count]) => {
    const pct = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
    const catMeta = allCategories.find(c => c.id === cat);
    const color = catMeta ? catMeta.color : '#6366f1';
    html += `<div style="margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;font-size:0.8rem;margin-bottom:4px">
        <span style="font-weight:600;color:var(--text-primary)">${esc(cat)}</span>
        <span style="color:var(--text-muted)">${Number(count)} (${pct}%)</span>
      </div>
      <div class="risk-bar"><div class="risk-fill" style="width:${pct}%;background:${esc(color)}"></div></div>
    </div>`;
  });
  container.innerHTML = html;
}

async function loadRecentActivity() {
  try {
    const res = await fetch('/api/scan/history');
    const data = await res.json();
    const records = (data.history || []).slice(0, 5);
    const container = document.getElementById('recentActivity');
    if (!container) return;

    if (records.length === 0) {
      container.innerHTML = `<div class="empty-state">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" opacity="0.3"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
        <p>No scans performed yet.</p></div>`;
      return;
    }

    let html = '';
    records.forEach(r => {
      const time = new Date(r.timestamp).toLocaleString();
      const statusClass = r.status === 'PROTECTED' ? 'badge-green' :
                          r.status === 'CLEAN' ? 'badge-blue' : 'badge-orange';
      html += `<div class="field-result">
        <span class="field-name">${esc(r.scanId)}</span>
        <span class="field-value">${esc(r.scanType)} • ${Number(r.piiDetected)} PII found • ${esc(time)}</span>
        <span class="badge ${statusClass} field-badge">${esc(r.status)}</span>
      </div>`;
    });
    container.innerHTML = html;
  } catch (err) {
    console.error('Recent activity error:', err);
  }
}

// ═══════════════════ SCAN & REDACT ═══════════════════
function switchScanMode(mode, btn) {
  document.querySelectorAll('#page-scan .tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('scanTextSection').style.display = mode === 'text' ? 'block' : 'none';
  document.getElementById('scanFileSection').style.display = mode === 'file' ? 'block' : 'none';
}

function setupDropzone(dropId, inputId) {
  const dz = document.getElementById(dropId);
  if (!dz) return;
  ['dragenter', 'dragover'].forEach(n => dz.addEventListener(n, e => { e.preventDefault(); dz.style.borderColor = 'var(--accent-blue)'; }));
  ['dragleave', 'drop'].forEach(n => dz.addEventListener(n, e => { e.preventDefault(); dz.style.borderColor = ''; }));
  dz.addEventListener('drop', e => {
    if (e.dataTransfer.files.length > 0) { currentScanFile = e.dataTransfer.files[0]; showScanFile(); }
  });
}

function handleScanFile(e) {
  if (e.target.files.length > 0) { currentScanFile = e.target.files[0]; showScanFile(); }
}

function showScanFile() {
  const el = document.getElementById('scanFileName');
  if (el && currentScanFile) el.textContent = `📄 ${currentScanFile.name} (${(currentScanFile.size / 1024).toFixed(1)} KB)`;
}

function clearScan() {
  document.getElementById('scanText').value = '';
  currentScanFile = null;
  const fn = document.getElementById('scanFileName');
  if (fn) fn.textContent = '';
  document.getElementById('scanResults').style.display = 'none';
  currentScanData = null;
}

function getScanConfig() {
  const maskStyle = document.getElementById('scanMaskStyle').value;
  const kw = document.getElementById('scanKeywords').value.split(',').map(s => s.trim()).filter(Boolean);
  const regex = document.getElementById('scanRegex').value.trim();
  const wl = document.getElementById('scanWhitelist').value.split(',').map(s => s.trim()).filter(Boolean);
  return {
    categories: activeCategories,
    maskStyle: maskStyle,
    customKeywords: kw,
    customRegexPatterns: regex ? [regex] : [],
    whitelistTerms: wl,
    customMaskChar: document.getElementById('scanCustomChar')?.value || '*'
  };
}

async function runScanRedact() {
  const isText = document.getElementById('scanTextSection').style.display !== 'none';
  const config = getScanConfig();

  try {
    let response;
    if (isText) {
      const text = document.getElementById('scanText').value;
      if (!text.trim()) { alert('Please enter text to scan.'); return; }
      response = await fetch('/api/redact/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, config })
      });
    } else {
      if (!currentScanFile) { alert('Please select a file.'); return; }
      const fd = new FormData();
      fd.append('file', currentScanFile);
      fd.append('config', JSON.stringify(config));
      response = await fetch('/api/redact/file', { method: 'POST', body: fd });
    }

    const data = await response.json();
    if (data.success && data.data) {
      currentScanData = data.data;
      currentScanData._config = config;
      currentScanData._risk = data.risk;
      renderScanResults(currentScanData);
    } else {
      alert(data.error || 'Scan failed.');
    }
  } catch (err) {
    console.error('Scan error:', err);
    alert('Error connecting to server.');
  }
}

function protectScanData() {
  if (!currentScanData) {
    runScanRedact();
    return;
  }
  // Data already scanned and redacted — show confirmation
  alert('✅ Data is already protected. The redacted output is displayed below.');
}

function renderScanResults(data) {
  document.getElementById('scanResults').style.display = 'block';

  const entities = data.detectedEntities || [];
  const stats = data.stats || {};
  const risk = data._risk || {};

  // Stats row
  const statsRow = document.getElementById('scanStatsRow');
  statsRow.innerHTML = `
    <div class="result-stat"><div class="rs-val" style="color:var(--accent-blue)">${stats.totalDetected || 0}</div><div class="rs-label">PII Detected</div></div>
    <div class="result-stat"><div class="rs-val" style="color:var(--accent-green)">${stats.totalRedacted || 0}</div><div class="rs-label">PII Redacted</div></div>
    <div class="result-stat"><div class="rs-val" style="color:var(--accent-purple)">${stats.processingTimeMs || 0} ms</div><div class="rs-label">Processing Time</div></div>
    <div class="result-stat"><div class="rs-val" style="color:${getRiskColor(risk.overallRisk)}">${risk.overallRisk || 'NONE'}</div><div class="rs-label">Risk Level</div></div>
  `;

  // Risk Analysis
  if (risk && risk.overallRisk && risk.overallRisk !== 'NONE') {
    document.getElementById('scanRiskCard').style.display = 'block';
    let riskHtml = `<div class="report-section">
      <div class="risk-level ${esc((risk.overallRisk || '').toLowerCase())}">${esc(risk.overallRisk)} RISK</div>
      <p style="font-size:0.85rem;color:var(--text-secondary);margin-top:6px">${esc(risk.message || '')}</p>
    </div>`;

    if (risk.recommendations && risk.recommendations.length > 0) {
      riskHtml += '<div class="report-section"><h4>Recommendations</h4><ul style="padding-left:18px">';
      risk.recommendations.forEach(r => { riskHtml += `<li style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:4px">${esc(r)}</li>`; });
      riskHtml += '</ul></div>';
    }
    document.getElementById('scanRiskBody').innerHTML = riskHtml;
  } else {
    document.getElementById('scanRiskCard').style.display = 'none';
  }

  // Table
  const tbody = document.getElementById('scanTableBody');
  if (entities.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">✅ No PII detected</td></tr>';
  } else {
    tbody.innerHTML = entities.map(e => {
      const conf = confidenceLabel(e.confidence);
      const riskLvl = getCategoryRisk(e.category);
      return `<tr>
        <td><span class="badge" style="background:${esc(getCategoryColor(e.category))}20;color:${esc(getCategoryColor(e.category))}">${esc(e.category)}</span></td>
        <td style="font-family:monospace;font-size:0.82rem">${esc(e.text)}</td>
        <td><span class="badge ${conf.class}">${conf.label}</span></td>
        <td><span class="risk-level ${riskLvl.toLowerCase()}">${riskLvl}</span></td>
        <td><span class="badge badge-green">Redacted</span></td>
      </tr>`;
    }).join('');
  }

  // Side-by-side
  document.getElementById('scanOriginal').textContent = data.originalText || '';
  document.getElementById('scanProtected').textContent = data.redactedText || '';

  // Refresh dashboard
  loadDashboard();
}

function copyScanResult() {
  if (!currentScanData || !currentScanData.redactedText) { alert('No data to copy.'); return; }
  navigator.clipboard.writeText(currentScanData.redactedText).then(() => alert('✅ Copied!'));
}

async function exportResult(format) {
  if (!currentScanData || !currentScanData.redactedText) { alert('No data to export.'); return; }
  try {
    const res = await fetch('/api/redact/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ redactedText: currentScanData.redactedText, targetFormat: format })
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      alert(errData.error || 'Export failed.');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `redacted_document.${format}`;
    document.body.appendChild(a); a.click();
    URL.revokeObjectURL(url); a.remove();
  } catch (err) {
    alert('Export failed.');
  }
}

// ═══════════════════ SECURE FORM ═══════════════════
function loadFormDemo() {
  document.getElementById('formFullName').value = 'Arun Kumar';
  document.getElementById('formDOB').value = '1995-08-15';
  document.getElementById('formGender').value = 'Male';
  document.getElementById('formPhone').value = '9876543210';
  document.getElementById('formAltPhone').value = '9123456780';
  document.getElementById('formEmail').value = 'arun@example.com';
  document.getElementById('formAddress').value = '123 Demo Street, Bengaluru';
  document.getElementById('formCity').value = 'Bengaluru';
  document.getElementById('formState').value = 'Karnataka';
  document.getElementById('formPincode').value = '560001';
  document.getElementById('formAadhaar').value = '123456789012';
  document.getElementById('formPAN').value = 'ABCPE1234F';
  document.getElementById('formBankAcc').value = '12345678901234';
  document.getElementById('formIFSC').value = 'SBIN0001234';
  document.getElementById('formEmergency').value = '9988776655';
  document.getElementById('formResume').value = 'Experienced software engineer with 5 years at TechCorp. Email: arun.dev@company.com. Contact: +91-9876543210';
}

function clearForm() {
  const ids = ['formFullName','formDOB','formGender','formPhone','formAltPhone','formEmail',
               'formAddress','formCity','formState','formPincode','formAadhaar','formPAN',
               'formBankAcc','formIFSC','formEmergency','formResume'];
  ids.forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
  document.getElementById('formResults').style.display = 'none';
  document.getElementById('formStatusBar').innerHTML = `<div class="status-indicator waiting">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
    <span>Enter data and click "Scan & Protect" to begin PII detection</span></div>`;
  document.querySelectorAll('.pii-indicator').forEach(i => { i.className = 'pii-indicator'; i.textContent = ''; });
  currentProtectedForm = null;
}

async function scanAndProtectForm() {
  const maskStyle = document.getElementById('formMaskStyle').value;
  const formData = {
    fullName: document.getElementById('formFullName').value,
    dateOfBirth: document.getElementById('formDOB').value,
    gender: document.getElementById('formGender').value,
    phone: document.getElementById('formPhone').value,
    alternatePhone: document.getElementById('formAltPhone').value,
    email: document.getElementById('formEmail').value,
    address: document.getElementById('formAddress').value,
    city: document.getElementById('formCity').value,
    state: document.getElementById('formState').value,
    pincode: document.getElementById('formPincode').value,
    aadhaarNumber: document.getElementById('formAadhaar').value,
    panNumber: document.getElementById('formPAN').value,
    bankAccountNumber: document.getElementById('formBankAcc').value,
    ifscCode: document.getElementById('formIFSC').value,
    emergencyContact: document.getElementById('formEmergency').value,
    resumeText: document.getElementById('formResume').value,
    config: { maskStyle: maskStyle, categories: activeCategories }
  };

  try {
    const res = await fetch('/api/form/protect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(formData)
    });
    const data = await res.json();

    if (data.success && data.data) {
      currentProtectedForm = data.data;
      renderFormResults(data.data);
    } else {
      alert('Form protection failed.');
    }
  } catch (err) {
    console.error('Form protect error:', err);
    alert('Error connecting to server.');
  }
}

function renderFormResults(data) {
  document.getElementById('formResults').style.display = 'block';

  // Update status bar
  const statusBar = document.getElementById('formStatusBar');
  if (data.totalPIIDetected > 0) {
    statusBar.innerHTML = `<div class="status-indicator protected">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
      <span>🛡️ ${data.totalPIIDetected} PII items detected and protected — ${data.protectionStatus}</span></div>`;
  } else {
    statusBar.innerHTML = `<div class="status-indicator protected">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
      <span>✅ No PII detected — Data is safe</span></div>`;
  }

  // Update PII indicators on form fields
  const fieldMap = {
    'Full Name': 'formFullName', 'Phone Number': 'formPhone', 'Alternate Phone': 'formAltPhone',
    'Email': 'formEmail', 'Address': 'formAddress', 'Pincode': 'formPincode',
    'Aadhaar Number': 'formAadhaar', 'PAN Number': 'formPAN',
    'Bank Account Number': 'formBankAcc', 'IFSC Code': 'formIFSC',
    'Emergency Contact': 'formEmergency', 'Date of Birth': 'formDOB'
  };

  const details = data.fieldDetails || [];
  details.forEach(d => {
    const inputId = fieldMap[d.fieldName];
    if (!inputId) return;
    const indicator = document.querySelector(`.pii-indicator[data-field="${inputId}"]`);
    if (indicator) {
      if (d.containsPII) {
        indicator.className = 'pii-indicator detected';
        indicator.textContent = '⚠ ' + d.detectedCategory;
      } else {
        indicator.className = 'pii-indicator';
        indicator.textContent = '';
      }
    }
  });

  // Result badge
  const badge = document.getElementById('formResultBadge');
  badge.className = 'badge ' + (data.protectionStatus === 'SAFE_TO_SUBMIT' ? 'badge-green' : 'badge-orange');
  badge.textContent = data.protectionStatus === 'SAFE_TO_SUBMIT' ? 'SAFE TO SUBMIT' : 'PII DETECTED';

  // Report body
  let reportHtml = `<div class="report-section">
    <div class="report-row"><span class="rr-label">Scan ID</span><span class="rr-value">${esc(data.scanId)}</span></div>
    <div class="report-row"><span class="rr-label">PII Detected</span><span class="rr-value">${Number(data.totalPIIDetected)}</span></div>
    <div class="report-row"><span class="rr-label">PII Redacted</span><span class="rr-value">${Number(data.totalPIIRedacted)}</span></div>
    <div class="report-row"><span class="rr-label">Risk Level</span><span class="rr-value risk-level ${esc((data.overallRiskLevel||'').toLowerCase())}">${esc(data.overallRiskLevel)}</span></div>
    <div class="report-row"><span class="rr-label">Original PII Stored</span><span class="rr-value">❌ NO</span></div>
    <div class="report-row"><span class="rr-label">Submission Mode</span><span class="rr-value">PROTECTED DATA ONLY</span></div>
  </div>`;

  // Per-field details
  reportHtml += '<h4 style="font-size:0.9rem;font-weight:600;margin:16px 0 10px">Field-by-Field Analysis</h4>';
  details.forEach(d => {
    const badgeClass = d.containsPII ? 'badge-orange' : 'badge-green';
    const badgeText = d.containsPII ? d.detectedCategory : 'SAFE';
    reportHtml += `<div class="field-result">
      <span class="field-name">${esc(d.fieldName)}</span>
      <span class="field-value" style="font-family:monospace">${esc(d.redactedValue)}</span>
      <span class="badge ${badgeClass} field-badge">${esc(badgeText)}</span>
    </div>`;
  });

  document.getElementById('formResultBody').innerHTML = reportHtml;

  // Protected fields card
  if (data.totalPIIDetected > 0) {
    document.getElementById('formProtectedCard').style.display = 'block';
    let fieldsHtml = '';
    for (const [key, val] of Object.entries(data.protectedFields || {})) {
      fieldsHtml += `<div class="field-result">
        <span class="field-name">${esc(key)}</span>
        <span class="field-value" style="font-family:monospace">${esc(val)}</span>
      </div>`;
    }
    document.getElementById('formProtectedFields').innerHTML = fieldsHtml;
  }

  // Hide submission result from previous runs
  document.getElementById('formSubmissionResult').style.display = 'none';

  loadDashboard();
}

async function submitProtectedForm() {
  if (!currentProtectedForm) { alert('No protected form data.'); return; }

  try {
    const res = await fetch('/api/form/submit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ protectedFields: currentProtectedForm.protectedFields })
    });
    const data = await res.json();

    document.getElementById('formSubmissionResult').style.display = 'block';
    let html = `<div class="report-section">
      <div class="report-row"><span class="rr-label">Status</span><span class="rr-value" style="color:var(--accent-green)">✅ ${data.message || 'Submitted'}</span></div>
      <div class="report-row"><span class="rr-label">Original PII Stored</span><span class="rr-value">❌ NO — ${data.originalPIIStored === false ? 'Confirmed' : 'Unknown'}</span></div>
      <div class="report-row"><span class="rr-label">Submission Mode</span><span class="rr-value">${data.submissionMode || 'PROTECTED_DATA_ONLY'}</span></div>
    </div>`;

    html += '<h4 style="font-size:0.9rem;font-weight:600;margin:16px 0 10px">Data Actually Submitted</h4>';
    const submitted = data.submittedFields || {};
    for (const [key, val] of Object.entries(submitted)) {
      html += `<div class="field-result">
        <span class="field-name">${esc(key)}</span>
        <span class="field-value" style="font-family:monospace">${esc(val)}</span>
        <span class="badge badge-green field-badge">SAFE</span>
      </div>`;
    }

    document.getElementById('formSubmissionBody').innerHTML = html;

    // Update indicators to green
    document.querySelectorAll('.pii-indicator.detected').forEach(i => {
      i.className = 'pii-indicator protected';
      i.textContent = '✓ Protected';
    });

  } catch (err) {
    alert('Submission failed.');
  }
}

// ═══════════════════ WEB FORM PROTECTION ═══════════════════
function loadWebFormDemo() {
  document.getElementById('webName').value = 'Priya Sharma';
  document.getElementById('webEmail').value = 'priya.s@example.com';
  document.getElementById('webPhone').value = '8765432109';
  document.getElementById('webDOB').value = '1992-03-20';
  document.getElementById('webAddress').value = '45 MG Road, Mumbai, MH 400001';
  document.getElementById('webAadhaar').value = '234567890123';
  document.getElementById('webPAN').value = 'BRCPS5678K';
  document.getElementById('webBio').value = 'Experienced analyst. Previous employer: DataCorp. SSN: 123-45-6789.';
}

function clearWebForm() {
  ['webName','webEmail','webPhone','webDOB','webAddress','webAadhaar','webPAN','webBio'].forEach(id => {
    const el = document.getElementById(id); if (el) el.value = '';
  });
  document.getElementById('webFormResultCard').style.display = 'none';
}

async function protectWebForm() {
  const fields = {
    name: document.getElementById('webName').value,
    email: document.getElementById('webEmail').value,
    phone: document.getElementById('webPhone').value,
    dob: document.getElementById('webDOB').value,
    address: document.getElementById('webAddress').value,
    aadhaar: document.getElementById('webAadhaar').value,
    pan: document.getElementById('webPAN').value,
    bio: document.getElementById('webBio').value
  };

  try {
    const res = await fetch('/api/webform/protect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fields: fields,
        config: { maskStyle: 'FULL_MASK', categories: activeCategories }
      })
    });
    const data = await res.json();

    if (data.success && data.data) {
      renderWebFormResult(data.data);
    } else {
      alert(data.error || 'Web form protection failed.');
    }
  } catch (err) {
    alert('Error connecting to server.');
  }
}

function renderWebFormResult(data) {
  document.getElementById('webFormResultCard').style.display = 'block';

  const badge = document.getElementById('webFormBadge');
  badge.className = 'badge ' + (data.protectionStatus === 'SAFE_TO_SUBMIT' ? 'badge-green' : 'badge-orange');
  badge.textContent = data.protectionStatus === 'SAFE_TO_SUBMIT' ? 'SAFE' : 'PII DETECTED';

  let html = `<div class="report-section">
    <div class="report-row"><span class="rr-label">Scan ID</span><span class="rr-value">${esc(data.scanId)}</span></div>
    <div class="report-row"><span class="rr-label">PII Detected</span><span class="rr-value">${Number(data.totalPIIDetected)}</span></div>
    <div class="report-row"><span class="rr-label">PII Redacted</span><span class="rr-value">${Number(data.totalPIIRedacted)}</span></div>
    <div class="report-row"><span class="rr-label">Risk Level</span><span class="rr-value risk-level ${esc((data.overallRiskLevel||'').toLowerCase())}">${esc(data.overallRiskLevel)}</span></div>
  </div>`;

  html += '<h4 style="font-size:0.9rem;font-weight:600;margin:16px 0 10px">Protected Data (Submitted)</h4>';
  for (const [key, val] of Object.entries(data.protectedFields || {})) {
    html += `<div class="field-result">
      <span class="field-name">${esc(key)}</span>
      <span class="field-value" style="font-family:monospace">${esc(val)}</span>
    </div>`;
  }

  html += `<div class="report-section" style="margin-top:16px">
    <div class="report-row"><span class="rr-label">Original PII Stored</span><span class="rr-value">❌ NO</span></div>
    <div class="report-row"><span class="rr-label">Submission Mode</span><span class="rr-value">PROTECTED DATA ONLY</span></div>
  </div>`;

  document.getElementById('webFormResultBody').innerHTML = html;
  loadDashboard();
}

// ═══════════════════ SCAN HISTORY ═══════════════════
async function refreshHistory() {
  try {
    const res = await fetch('/api/scan/history');
    const data = await res.json();
    const records = data.history || [];
    const tbody = document.getElementById('historyTableBody');

    if (records.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No scan history available</td></tr>';
      return;
    }

    tbody.innerHTML = records.map(r => {
      const statusClass = r.status === 'PROTECTED' ? 'badge-green' :
                          r.status === 'CLEAN' ? 'badge-blue' : 'badge-orange';
      const riskClass = r.riskLevel === 'HIGH' ? 'badge-red' :
                        r.riskLevel === 'MEDIUM' ? 'badge-orange' : 'badge-green';
      return `<tr>
        <td style="font-weight:600">${esc(r.scanId)}</td>
        <td>${esc(r.scanType)}</td>
        <td>${Number(r.piiDetected)}</td>
        <td>${Number(r.piiRedacted)}</td>
        <td><span class="badge ${riskClass}">${esc(r.riskLevel)}</span></td>
        <td><span class="badge ${statusClass}">${esc(r.status)}</span></td>
        <td>${Number(r.processingTimeMs)}ms</td>
      </tr>`;
    }).join('');
  } catch (err) {
    console.error('History error:', err);
  }
}

// ═══════════════════ SECURITY REPORTS ═══════════════════
function loadReportDemo() {
  document.getElementById('reportText').value = `Name: Arun Kumar
Email: arun@example.com
Phone: 9876543210
Aadhaar: 1234 5678 9012
PAN: ABCPE1234F
Address: 123 Demo Street, Bengaluru, KA 560001
DOB: 1995-08-15
Bank Account No: 12345678901234
IFSC: SBIN0001234
IP: 192.168.1.100
Credit Card: 4539 1488 0343 6467
Passport: AB1234567`;
}

async function generateReport() {
  const text = document.getElementById('reportText').value;
  if (!text.trim()) { alert('Please enter text to analyze.'); return; }

  try {
    const res = await fetch('/api/report/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, config: { categories: activeCategories, maskStyle: 'FULL_MASK' } })
    });
    const report = await res.json();
    if (!res.ok) {
      alert(report.error || 'Report generation failed.');
      return;
    }

    document.getElementById('reportResultCard').style.display = 'block';

    let html = `<div class="report-section">
      <h4>PII SECURITY REPORT</h4>
      <div class="report-row"><span class="rr-label">Scan ID</span><span class="rr-value">${esc(report.scanId)}</span></div>
      <div class="report-row"><span class="rr-label">Status</span><span class="rr-value"><span class="badge ${report.status === 'PROTECTED' ? 'badge-green' : report.status === 'CLEAN' ? 'badge-blue' : 'badge-orange'}">${esc(report.status)}</span></span></div>
      <div class="report-row"><span class="rr-label">Overall Risk</span><span class="rr-value risk-level ${esc((report.overallRisk||'').toLowerCase())}">${esc(report.overallRisk)}</span></div>
      <div class="report-row"><span class="rr-label">Processing Time</span><span class="rr-value">${Number(report.processingTimeMs)}ms</span></div>
    </div>`;

    html += '<div class="report-section"><h4>Detected PII Categories</h4>';
    const breakdown = report.categoryBreakdown || {};
    if (Object.keys(breakdown).length > 0) {
      for (const [cat, count] of Object.entries(breakdown)) {
        html += `<div class="report-row"><span class="rr-label">${esc(cat)}</span><span class="rr-value">${Number(count)} item(s)</span></div>`;
      }
    } else {
      html += '<p style="font-size:0.85rem;color:var(--text-muted)">No PII detected.</p>';
    }
    html += '</div>';

    html += `<div class="report-section"><h4>Protection Summary</h4>
      <div class="report-row"><span class="rr-label">Total Detected</span><span class="rr-value">${Number(report.totalDetected)}</span></div>
      <div class="report-row"><span class="rr-label">Total Redacted</span><span class="rr-value">${Number(report.totalRedacted)}</span></div>
      <div class="report-row"><span class="rr-label">Protection Rate</span><span class="rr-value">${report.totalDetected > 0 ? Math.round((report.totalRedacted / report.totalDetected) * 100) : 100}%</span></div>
      <div class="report-row"><span class="rr-label">Original PII Stored</span><span class="rr-value">❌ NOT STORED</span></div>
      <div class="report-row"><span class="rr-label">Submission Mode</span><span class="rr-value">${esc(report.submissionMode)}</span></div>
    </div>`;

    document.getElementById('reportResultBody').innerHTML = html;
    loadDashboard();
  } catch (err) {
    alert('Report generation failed.');
  }
}

// ═══════════════════ UTILITY FUNCTIONS ═══════════════════
function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function setText(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

function formatNum(n) {
  return n.toLocaleString();
}

function confidenceLabel(score) {
  if (score >= 0.85) return { label: 'HIGH', class: 'badge-green' };
  if (score >= 0.65) return { label: 'MEDIUM', class: 'badge-orange' };
  return { label: 'LOW', class: 'badge-red' };
}

function getCategoryRisk(category) {
  const critical = ['AADHAR', 'PAN', 'SSN', 'CREDIT_CARD', 'BANK_ACCOUNT', 'PASSPORT'];
  const high = ['NAME', 'PHONE', 'EMAIL', 'DOB', 'DRIVING_LICENCE', 'EMERGENCY_CONTACT', 'GOVT_ID'];
  if (critical.includes(category)) return 'CRITICAL';
  if (high.includes(category)) return 'HIGH';
  return 'MEDIUM';
}

function getCategoryColor(category) {
  const cat = allCategories.find(c => c.id === category);
  return cat ? cat.color : '#6366f1';
}

function getRiskColor(risk) {
  const colors = { CRITICAL: '#dc2626', HIGH: '#d97706', MEDIUM: '#d97706', LOW: '#059669', NONE: '#059669' };
  return colors[risk] || '#6366f1';
}
