/* Email Threat Detector — frontend logic */

const CHART_COLORS = {
  safe: '#2cff6e',
  phishing: '#ffd60a',
  threatening: '#ff4d6d',
  blackmail: '#ff6400',
  harassment: '#b400ff'
};

const CHART_DEFAULTS = {
  backgroundColor: 'transparent',
  color: '#e0e6f0',
  borderColor: 'rgba(0, 212, 255, 0.2)'
};

/* ------------------------------------------------------------ 1. charts */
function initDashboardCharts(trendData, categoryData) {
  if (typeof Chart === 'undefined') return;
  Chart.defaults.color = CHART_DEFAULTS.color;
  Chart.defaults.font.family = "'Inter', sans-serif";

  // line chart: threat trend (last 7 days)
  const trendCanvas = document.getElementById('trendChart');
  if (trendCanvas) {
    new Chart(trendCanvas, {
      type: 'line',
      data: {
        labels: trendData.labels,
        datasets: [{
          label: 'Threats detected',
          data: trendData.counts,
          borderColor: '#00d4ff',
          backgroundColor: 'rgba(0, 212, 255, 0.12)',
          fill: true,
          tension: 0.35,
          pointBackgroundColor: '#00d4ff',
          pointRadius: 4,
          pointHoverRadius: 6,
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#8892a4' } },
          y: {
            beginAtZero: true,
            grid: { color: 'rgba(255,255,255,0.06)' },
            ticks: { color: '#8892a4', precision: 0 }
          }
        }
      }
    });
  }

  // doughnut chart: category distribution
  const catCanvas = document.getElementById('categoryChart');
  if (catCanvas) {
    const rawKeys = Object.keys(categoryData);
    const labels = rawKeys.map(l => l.charAt(0).toUpperCase() + l.slice(1));
    const values = rawKeys.map(l => categoryData[l]);
    const colors = rawKeys.map(l => CHART_COLORS[l] || '#00d4ff');
    new Chart(catCanvas, {
      type: 'doughnut',
      data: {
        labels: labels,
        datasets: [{
          data: values,
          backgroundColor: colors,
          borderColor: colors,
          borderWidth: 2,
          hoverOffset: 8
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '65%',
        plugins: {
          legend: {
            position: 'right',
            labels: { color: '#e0e6f0', usePointStyle: true, padding: 14 }
          }
        }
      }
    });
  }
}

/* ------------------------------------------- 2. analysis form submission */
let currentAnalysisId = null;

const analyzeForm = document.getElementById('analyzeForm');
if (analyzeForm) {
  // drag & drop wiring
  const dropZone = document.getElementById('dropZone');
  const fileInput = document.getElementById('emlFile');
  const dropText = document.getElementById('dropZoneText');

  dropZone.addEventListener('click', () => fileInput.click());
  dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
  dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      dropText.textContent = '📎 ' + e.dataTransfer.files[0].name;
    }
  });
  fileInput.addEventListener('change', () => {
    if (fileInput.files.length) dropText.textContent = '📎 ' + fileInput.files[0].name;
  });

  analyzeForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    const btn = document.getElementById('analyzeBtn');
    const original = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Analyzing... \u23F3';

    try {
      const formData = new FormData();
      const activeUpload = document.querySelector('#uploadTab').classList.contains('active');
      if (activeUpload && fileInput.files.length) {
        formData.append('eml_file', fileInput.files[0]);
      } else {
        formData.append('email_text', document.getElementById('emailText').value);
      }

      const resp = await fetch('/analyze', { method: 'POST', body: formData });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Analysis failed');

      currentAnalysisId = data.analysis_id;
      populateResults(data);
      document.getElementById('resultsSection').classList.remove('d-none');
      document.getElementById('pdfResult').innerHTML = '';
      document.getElementById('resultsSection').scrollIntoView({ behavior: 'smooth' });
    } catch (err) {
      alert('Error: ' + err.message);
    } finally {
      btn.disabled = false;
      btn.innerHTML = original;
    }
  });
}

/* --------------------------------------------------- 3. populate results */
function setBadge(el, text, classPrefix, value) {
  el.textContent = text;
  el.className = el.className.split(' ').filter(c => !c.startsWith(classPrefix)).join(' ');
  el.classList.add(classPrefix + value);
}

function populateResults(data) {
  const c = data.classification, t = data.threat, ex = data.explanation;
  const sp = data.spoofing, ev = data.evidence, h = data.headers;

  // classification
  setBadge(document.getElementById('resCategory'), c.category.charAt(0).toUpperCase() + c.category.slice(1), 'badge-', c.category);
  document.getElementById('resConfidence').textContent = c.confidence.toFixed(1) + '%';

  // threat score
  document.getElementById('resScore').textContent = t.score;
  document.getElementById('resScoreBar').style.width = t.score + '%';
  setBadge(document.getElementById('resLevel'), t.level, 'badge-', t.level.toLowerCase());

  // explanation
  const kwBox = document.getElementById('resKeywords');
  kwBox.innerHTML = '';
  if (ex.suspicious_keywords.length) {
    ex.suspicious_keywords.forEach(kw => {
      const span = document.createElement('span');
      span.className = 'badge badge-keyword';
      span.textContent = kw;
      kwBox.appendChild(span);
    });
  } else {
    kwBox.innerHTML = '<span class="text-muted">None detected</span>';
  }
  document.getElementById('resReason').textContent = ex.reason;
  const sentList = document.getElementById('resSentences');
  sentList.innerHTML = '';
  if (ex.dangerous_sentences.length) {
    ex.dangerous_sentences.forEach(s => {
      const li = document.createElement('li');
      li.textContent = s;
      sentList.appendChild(li);
    });
  } else {
    sentList.innerHTML = '<li class="text-muted">None flagged</li>';
  }

  // highlighted email (server-side sanitized HTML)
  document.getElementById('resHighlighted').innerHTML = ex.highlighted_html;

  // headers
  document.querySelectorAll('#resHeaderTable td[data-header]').forEach(td => {
    const val = h[td.dataset.header];
    td.textContent = val || '—';
  });

  // spoofing
  const statusBadge = (el, status) => {
    el.textContent = status;
    el.className = 'badge ' + (status === 'fail' ? 'badge-high' : status === 'pass' ? 'badge-low' : 'badge-medium');
  };
  statusBadge(document.getElementById('resSpf'), sp.spf_status);
  statusBadge(document.getElementById('resDkim'), sp.dkim_status);
  const mm = document.getElementById('resMismatch');
  mm.textContent = sp.sender_mismatch ? 'Yes' : 'No';
  mm.className = 'badge ' + (sp.sender_mismatch ? 'badge-high' : 'badge-low');

  const riskEl = document.getElementById('resSpoofRisk');
  riskEl.textContent = sp.risk_level;
  riskEl.className = 'badge badge-lg badge-' + (sp.risk_color === 'danger' ? 'high' : sp.risk_color === 'warning' ? 'medium' : 'low');

  const flagList = document.getElementById('resSpoofFlags');
  flagList.innerHTML = '';
  sp.flags.forEach(f => {
    const li = document.createElement('li');
    li.textContent = f;
    flagList.appendChild(li);
  });

  // evidence
  document.getElementById('resSha256').textContent = ev.sha256;
  document.getElementById('resMd5').textContent = ev.md5;
  document.getElementById('resTimestamp').textContent = ev.timestamp;
  document.getElementById('resByteSize').textContent = ev.byte_size;
}

/* -------------------------------------------------------- 4. generate PDF */
const pdfBtn = document.getElementById('generatePdfBtn');
if (pdfBtn) {
  pdfBtn.addEventListener('click', async function () {
    if (!currentAnalysisId) return alert('Run an analysis first.');
    pdfBtn.disabled = true;
    pdfBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Generating...';
    try {
      const resp = await fetch('/generate_report/' + currentAnalysisId, { method: 'POST' });
      const data = await resp.json();
      if (!resp.ok || !data.success) throw new Error(data.error || 'PDF generation failed');
      document.getElementById('pdfResult').innerHTML =
        '<a class="btn btn-outline-neon" href="' + data.download_url + '">⬇ Download Forensic Report (PDF)</a>';
    } catch (err) {
      alert('Error: ' + err.message);
    } finally {
      pdfBtn.disabled = false;
      pdfBtn.innerHTML = 'Generate PDF Report';
    }
  });
}

/* ------------------------------------------------------ 5. history filters */
function filterHistory() {
  const cat = document.getElementById('filterCategory').value;
  const level = document.getElementById('filterLevel').value;
  const from = document.getElementById('filterFrom').value;
  const to = document.getElementById('filterTo').value;

  document.querySelectorAll('#historyTable tbody tr[data-category]').forEach(tr => {
    let show = true;
    if (cat && tr.dataset.category !== cat) show = false;
    if (level && tr.dataset.level !== level) show = false;
    if (from && tr.dataset.date < from) show = false;
    if (to && tr.dataset.date > to) show = false;
    tr.style.display = show ? '' : 'none';
  });
}

function resetFilters() {
  ['filterCategory', 'filterLevel', 'filterFrom', 'filterTo'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  filterHistory();
}

/* ------------------------------------------------------ history detail modal */
async function viewDetails(id) {
  const modal = new bootstrap.Modal(document.getElementById('detailModal'));
  const body = document.getElementById('detailModalBody');
  document.getElementById('detailModalTitle').textContent = 'Analysis #' + id;
  body.innerHTML = '<div class="text-center py-4"><div class="spinner-border" style="color: var(--neon-blue);"></div></div>';
  modal.show();

  try {
    const resp = await fetch('/history/' + id);
    const d = await resp.json();
    if (!resp.ok) throw new Error(d.error || 'Failed to load');

    const esc = s => { const div = document.createElement('div'); div.textContent = s || '—'; return div.innerHTML; };
    const headers = d.header_data || {};
    body.innerHTML = `
      <table class="dark-table mb-3">
        <tr><th style="width:160px;">Timestamp</th><td>${esc(d.timestamp)}</td></tr>
        <tr><th>From</th><td>${esc(d.email_sender)}</td></tr>
        <tr><th>Subject</th><td>${esc(d.email_subject)}</td></tr>
        <tr><th>Category</th><td><span class="badge badge-${d.category}">${esc(d.category.charAt(0).toUpperCase() + d.category.slice(1))}</span></td></tr>
        <tr><th>Confidence</th><td>${d.confidence}%</td></tr>
        <tr><th>Threat Score</th><td>${d.threat_score} / 100 — <span class="badge badge-${(d.threat_level || '').toLowerCase()}">${esc(d.threat_level)}</span></td></tr>
        <tr><th>Spoofing Risk</th><td>${esc(d.spoofing_risk)}</td></tr>
        <tr><th>Keywords</th><td>${esc(d.suspicious_keywords || 'None')}</td></tr>
        <tr><th>Reply-To</th><td>${esc(headers['Reply-To'])}</td></tr>
        <tr><th>Message-ID</th><td>${esc(headers['Message-ID'])}</td></tr>
        <tr><th>SHA-256</th><td><span class="hash-text">${esc(d.sha256_hash)}</span></td></tr>
        <tr><th>MD5</th><td><span class="hash-text">${esc(d.md5_hash)}</span></td></tr>
      </table>
      <div class="text-muted small mb-1">Email body</div>
      <div class="email-highlight-box">${esc(d.email_body)}</div>`;
  } catch (err) {
    body.innerHTML = '<div class="text-danger">' + err.message + '</div>';
  }
}

async function generatePdfFromHistory(id, btn) {
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
  try {
    const resp = await fetch('/generate_report/' + id, { method: 'POST' });
    const data = await resp.json();
    if (!resp.ok || !data.success) throw new Error(data.error || 'Failed');
    window.location.href = data.download_url;
  } catch (err) {
    alert('Error: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = original;
  }
}

/* ----------------------------------------------------------------- 6. clock */
function updateClock() {
  const el = document.getElementById('clock');
  if (el) el.textContent = new Date().toLocaleString();
}
updateClock();
setInterval(updateClock, 1000);

/* ----------------------------------------------------------------- 7. theme toggle */
const themeToggle = document.getElementById('themeToggle');
const themeIcon = document.getElementById('themeIcon');
const htmlEl = document.documentElement;

const savedTheme = localStorage.getItem('theme') || 'dark';
htmlEl.setAttribute('data-theme', savedTheme);
updateThemeIcon(savedTheme);

if (themeToggle) {
  themeToggle.addEventListener('click', () => {
    const currentTheme = htmlEl.getAttribute('data-theme');
    const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
    htmlEl.setAttribute('data-theme', newTheme);
    localStorage.setItem('theme', newTheme);
    updateThemeIcon(newTheme);
    
    // Update chart colors if they are loaded
    if (typeof Chart !== 'undefined' && Chart.instances) {
      Chart.defaults.color = newTheme === 'light' ? '#1e293b' : '#e0e6f0';
      Chart.defaults.borderColor = newTheme === 'light' ? 'rgba(0, 102, 204, 0.2)' : 'rgba(0, 212, 255, 0.2)';
      Object.values(Chart.instances).forEach(chart => {
        chart.update();
      });
    }
  });
}

function updateThemeIcon(theme) {
  if (themeIcon) {
    themeIcon.textContent = theme === 'dark' ? '☀️' : '🌙';
  }
}
