let activeCategories = [
  'NAME', 'PHONE', 'AADHAR', 'EMAIL', 'ADDRESS', 'SSN',
  'BANK_ACCOUNT', 'CREDIT_CARD', 'DOB', 'IP_ADDRESS', 'GOVT_ID', 'CUSTOM'
];

let currentData = null;
let currentFile = null;

// Initialize on page load
document.addEventListener('DOMContentLoaded', () => {
  loadCategories();
  setupDropzone();
});

// Fetch PII Categories metadata
async function loadCategories() {
  try {
    const res = await fetch('/api/config/categories');
    const data = await res.json();
    renderCategorySwitches(data.categories || []);
  } catch (err) {
    console.error('Failed to load PII categories:', err);
  }
}

function renderCategorySwitches(categories) {
  const container = document.getElementById('categoryContainer');
  if (!container) return;
  container.innerHTML = '';

  categories.forEach(cat => {
    const item = document.createElement('div');
    item.className = 'category-item';
    item.innerHTML = `
      <div class="category-info">
        <div class="category-dot" style="background-color: ${cat.color};"></div>
        <div>
          <div class="category-name">${cat.label}</div>
          <div style="font-size: 0.7rem; color: var(--text-muted);">${cat.description}</div>
        </div>
      </div>
      <label class="switch">
        <input type="checkbox" checked onchange="toggleCategory('${cat.id}', this.checked)">
        <span class="slider"></span>
      </label>
    `;
    container.appendChild(item);
  });
}

function toggleCategory(catId, isChecked) {
  if (isChecked) {
    if (!activeCategories.includes(catId)) activeCategories.push(catId);
  } else {
    activeCategories = activeCategories.filter(c => c !== catId);
  }
}

// Input Mode Switching
function switchInputMode(mode) {
  document.getElementById('tabText').classList.toggle('active', mode === 'text');
  document.getElementById('tabFile').classList.toggle('active', mode === 'file');
  document.getElementById('textInputSection').style.display = mode === 'text' ? 'block' : 'none';
  document.getElementById('fileUploadSection').style.display = mode === 'file' ? 'block' : 'none';
}

function setupDropzone() {
  const dropzone = document.getElementById('dropzone');
  if (!dropzone) return;

  ['dragenter', 'dragover'].forEach(name => {
    dropzone.addEventListener(name, (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach(name => {
    dropzone.addEventListener(name, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
    });
  });
  dropzone.addEventListener('drop', (e) => {
    const files = e.dataTransfer.files;
    if (files.length > 0) {
      handleFile(files[0]);
    }
  });
}

function handleFileSelect(e) {
  if (e.target.files.length > 0) {
    handleFile(e.target.files[0]);
  }
}

function handleFile(file) {
  currentFile = file;
  document.getElementById('fileNameDisplay').textContent = `📄 Selected File: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
}

function clearInput() {
  document.getElementById('rawText').value = '';
  currentFile = null;
  document.getElementById('fileNameDisplay').textContent = '';
  document.getElementById('resultsPanel').style.display = 'none';
}

// Execute Redaction Request
async function runRedaction() {
  const isTextMode = document.getElementById('tabText').classList.contains('active');
  const maskStyle = document.getElementById('maskStyle').value;
  const customKw = document.getElementById('customKeywords').value.split(',').map(s => s.trim()).filter(Boolean);
  const customRegexStr = document.getElementById('customRegex').value.trim();
  const whitelistStr = document.getElementById('whitelistTerms').value.split(',').map(s => s.trim()).filter(Boolean);

  const config = {
    categories: activeCategories,
    maskStyle: maskStyle,
    customKeywords: customKw,
    customRegexPatterns: customRegexStr ? [customRegexStr] : [],
    whitelistTerms: whitelistStr,
  };

  try {
    let response;
    if (isTextMode) {
      const text = document.getElementById('rawText').value;
      if (!text.trim()) {
        alert('Please enter text to redact.');
        return;
      }
      response = await fetch('/api/redact/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, config }),
      });
    } else {
      if (!currentFile) {
        alert('Please select or drop a document file.');
        return;
      }
      const formData = new FormData();
      formData.append('file', currentFile);
      formData.append('config', JSON.stringify(config));
      response = await fetch('/api/redact/file', {
        method: 'POST',
        body: formData,
      });
    }

    const resData = await response.json();
    if (resData.success && resData.data) {
      currentData = resData.data;
      if (!currentData.config) currentData.config = config;
      renderResults(currentData);
    } else {
      alert(resData.error || 'Failed to process redaction.');
    }
  } catch (err) {
    console.error('Redaction API error:', err);
    alert('Error connecting to PII Redaction server.');
  }
}

// Render Results Panel
function renderResults(data) {
  document.getElementById('resultsPanel').style.display = 'block';
  recalculateRedactedText(data);
}

function recalculateRedactedText(data) {
  const text = data.originalText || '';
  const entities = data.detectedEntities || [];
  const maskStyle = (data.config && data.config.maskStyle) ? data.config.maskStyle : document.getElementById('maskStyle').value;

  const activeEntities = entities.filter(e => !e.ignored).sort((a, b) => a.start - b.start);

  let redacted = '';
  let lastIdx = 0;

  activeEntities.forEach(e => {
    redacted += text.substring(lastIdx, e.start);
    redacted += getMaskReplacement(e, maskStyle);
    lastIdx = e.end;
  });
  redacted += text.substring(lastIdx);

  data.redactedText = redacted;
  if (!data.stats) data.stats = {};
  data.stats.totalRedacted = activeEntities.length;

  document.getElementById('statTotal').textContent = data.stats.totalDetected || entities.length;
  document.getElementById('statRedacted').textContent = activeEntities.length;
  document.getElementById('statTime').textContent = `${data.stats.processingTimeMs || 0} ms`;

  renderInteractiveHighlight(data);
  renderDiffView(data);
  renderOutputView(data);
}

function getMaskReplacement(entity, maskStyle) {
  const text = entity.text;
  if (maskStyle === 'STARS' || maskStyle === 'STAR' || !maskStyle) {
    if (['PHONE', 'AADHAR', 'SSN', 'CREDIT_CARD', 'BANK_ACCOUNT', 'GOVT_ID'].includes(entity.category)) {
      return getNumberStarMask(text);
    }
    return text.replace(/[A-Za-z0-9]/g, '*');
  } else if (maskStyle === 'CATEGORY') {
    return `[${entity.category}]`;
  } else if (maskStyle === 'BLACKOUT') {
    return '█'.repeat(Math.max(4, text.length));
  } else if (maskStyle === 'PARTIAL') {
    if (entity.category === 'EMAIL' && text.includes('@')) {
      const parts = text.split('@');
      return parts[0].charAt(0) + '***@' + parts[1].charAt(0) + '***.' + (parts[1].split('.').pop() || 'com');
    }
    return getNumberStarMask(text);
  }
  return '[REDACTED]';
}

function getNumberStarMask(text) {
  if (!text) return '****';
  const digitsOnly = text.replace(/\D/g, '');
  if (digitsOnly.length <= 4) {
    return text.replace(/[0-9]/g, '*');
  }

  const visibleLength = 4;
  let digitsToMask = digitsOnly.length - visibleLength;
  let maskedCount = 0;

  let result = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text.charAt(i);
    if (/[0-9]/.test(ch)) {
      if (maskedCount < digitsToMask) {
        result += '*';
        maskedCount++;
      } else {
        result += ch;
      }
    } else {
      result += ch;
    }
  }
  return result;
}

function renderInteractiveHighlight(data) {
  const container = document.getElementById('highlightView');
  const text = data.originalText;
  const entities = data.detectedEntities || [];
  const maskStyle = (data.config && data.config.maskStyle) ? data.config.maskStyle : document.getElementById('maskStyle').value;

  if (entities.length === 0) {
    container.innerHTML = `<div style="color: #64748b; text-align: center; padding: 1.5rem 0;">✨ No PII entities detected based on active category filters</div>`;
    return;
  }

  let html = '';
  let lastIdx = 0;

  entities.forEach((entity, idx) => {
    html += escapeHtml(text.substring(lastIdx, entity.start));

    const pillClass = `pii-pill pii-${entity.category} ${entity.ignored ? 'ignored' : ''}`;
    const statusText = entity.ignored ? 'Status: IGNORED (Click to redact)' : 'Status: REDACTED (Click to keep)';
    const title = `Original: "${entity.text}" (${entity.category})\n${entity.explanation}\n${statusText}`;

    // Display masked star text inside the pill when not ignored!
    const pillText = entity.ignored ? entity.text : getMaskReplacement(entity, maskStyle);

    html += `<span class="${pillClass}" title="${title}" onclick="toggleEntityIgnore(${idx})">${escapeHtml(pillText)} <span class="pii-tag">[${entity.category}]</span></span>`;

    lastIdx = entity.end;
  });

  html += escapeHtml(text.substring(lastIdx));
  container.innerHTML = html;
}

function toggleEntityIgnore(idx) {
  if (currentData && currentData.detectedEntities[idx]) {
    currentData.detectedEntities[idx].ignored = !currentData.detectedEntities[idx].ignored;
    recalculateRedactedText(currentData);
  }
}

function renderDiffView(data) {
  const container = document.getElementById('diffView');
  container.innerHTML = `
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
      <div style="background: rgba(15, 23, 42, 0.6); padding: 1rem; border-radius: 8px; border: 1px solid rgba(255,255,255,0.05);">
        <div style="font-weight: 600; color: #93c5fd; margin-bottom: 0.5rem; display: flex; align-items: center; gap: 0.5rem;">📄 Original Input</div>
        <div style="color: #cbd5e1; white-space: pre-wrap; font-family: monospace; font-size: 0.875rem;">${escapeHtml(data.originalText)}</div>
      </div>
      <div style="background: rgba(15, 23, 42, 0.6); padding: 1rem; border-radius: 8px; border: 1px solid rgba(52, 211, 153, 0.2);">
        <div style="font-weight: 600; color: #34d399; margin-bottom: 0.5rem; display: flex; align-items: center; gap: 0.5rem;">🛡️ Redacted Output</div>
        <div style="color: #ffffff; white-space: pre-wrap; font-family: monospace; font-size: 0.875rem;">${escapeHtml(data.redactedText)}</div>
      </div>
    </div>
  `;
}

function renderOutputView(data) {
  const container = document.getElementById('outputView');
  container.textContent = data.redactedText;
}

function switchResultView(viewMode) {
  document.getElementById('viewHighlightBtn').classList.toggle('active', viewMode === 'highlight');
  document.getElementById('viewDiffBtn').classList.toggle('active', viewMode === 'diff');
  document.getElementById('viewOutputBtn').classList.toggle('active', viewMode === 'output');

  document.getElementById('highlightView').style.display = viewMode === 'highlight' ? 'block' : 'none';
  document.getElementById('diffView').style.display = viewMode === 'diff' ? 'block' : 'none';
  document.getElementById('outputView').style.display = viewMode === 'output' ? 'block' : 'none';
}

function copyRedactedText() {
  if (!currentData || !currentData.redactedText) {
    alert('No redacted text to copy.');
    return;
  }
  navigator.clipboard.writeText(currentData.redactedText).then(() => {
    const btn = document.getElementById('copyBtn');
    if (btn) {
      const origText = btn.innerHTML;
      btn.innerHTML = '✅ Copied!';
      setTimeout(() => btn.innerHTML = origText, 2000);
    }
  }).catch(err => {
    console.error('Copy failed:', err);
  });
}

// Download Export File
async function exportRedacted(format) {
  if (!currentData || !currentData.redactedText) {
    alert('No redacted content available to download.');
    return;
  }

  try {
    const response = await fetch('/api/redact/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        redactedText: currentData.redactedText,
        targetFormat: format,
      }),
    });

    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `redacted_document.${format}`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    a.remove();
  } catch (err) {
    console.error('Export error:', err);
    alert('Failed to download exported file.');
  }
}

function escapeHtml(str) {
  if (!str) return '';
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
