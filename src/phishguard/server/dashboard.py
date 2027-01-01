"""
Embedded Single-Page Interactive SOC Web Dashboard for PhishGuard.
Zero external CDNs or network dependencies (air-gap compatible).
"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PhishGuard SOC — Enterprise Phishing Triage Console</title>
<style>
  :root {
    --bg-base: #070b14;
    --bg-surface: #0f172a;
    --bg-surface-elevated: #1e293b;
    --border-color: #26354d;
    --text-primary: #f8fafc;
    --text-secondary: #94a3b8;
    --accent: #38bdf8;
    --accent-glow: rgba(56, 189, 248, 0.22);
    --danger: #ef4444;
    --danger-glow: rgba(239, 68, 68, 0.22);
    --warning: #f59e0b;
    --success: #10b981;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body {
    background: radial-gradient(circle at top right, rgba(56, 189, 248, 0.08), transparent 45%), var(--bg-base);
    color: var(--text-primary);
    line-height: 1.5;
    min-height: 100vh;
    padding: 20px 24px 48px;
  }
  .container { max-width: 1280px; margin: 0 auto; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 14px;
    padding: 14px 18px;
    background: rgba(15, 23, 42, 0.85);
    backdrop-filter: blur(10px);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    margin-bottom: 22px;
  }
  .logo { display: flex; align-items: center; gap: 10px; font-size: 20px; font-weight: 800; color: var(--text-primary); letter-spacing: -0.02em; }
  .logo-accent { color: var(--accent); }
  .header-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .api-bar { display: flex; align-items: center; gap: 6px; background: var(--bg-base); padding: 4px 6px; border: 1px solid var(--border-color); border-radius: 8px; }
  .api-bar input {
    background: transparent; border: none; outline: none; color: var(--text-primary);
    font-size: 12px; width: 190px; padding: 4px 6px; font-family: "SFMono-Regular", Consolas, monospace;
  }
  .badge-live { background: rgba(16, 185, 129, 0.14); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.45); padding: 5px 11px; border-radius: 9999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }

  /* Upload Zone */
  .hero-panel {
    background: linear-gradient(145deg, rgba(15, 23, 42, 0.95), rgba(30, 41, 59, 0.6));
    border: 1px solid var(--border-color);
    border-radius: 14px;
    padding: 20px;
    margin-bottom: 22px;
  }
  .drop-zone {
    background: rgba(7, 11, 20, 0.55);
    border: 2px dashed #334155;
    border-radius: 10px;
    padding: 28px 20px;
    text-align: center;
    cursor: pointer;
    transition: all 0.2s ease;
  }
  .drop-zone:hover, .drop-zone.dragover {
    border-color: var(--accent);
    background: rgba(56, 189, 248, 0.05);
    box-shadow: 0 0 24px var(--accent-glow);
  }
  .drop-zone h3 { font-size: 17px; margin-bottom: 4px; color: var(--text-primary); }
  .drop-zone p { color: var(--text-secondary); font-size: 13px; }
  #fileInput { display: none; }

  .samples-bar {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--border-color);
  }
  .samples-label { font-size: 12px; font-weight: 600; color: var(--text-secondary); margin-right: 4px; }
  .sample-chip {
    background: var(--bg-surface-elevated); color: var(--text-primary);
    border: 1px solid var(--border-color); border-radius: 9999px;
    padding: 5px 12px; font-size: 12px; font-weight: 600; cursor: pointer; transition: all 0.15s;
  }
  .sample-chip:hover { border-color: var(--accent); color: var(--accent); transform: translateY(-1px); }

  /* Results Grid */
  #resultsArea { display: none; margin-bottom: 20px; }
  .grid-header { display: grid; grid-template-columns: 260px 1fr; gap: 18px; }
  @media (max-width: 820px) { .grid-header { grid-template-columns: 1fr; } }

  .gauge-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 20px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    text-align: center;
  }
  .ring-wrap { position: relative; width: 124px; height: 124px; margin: 10px 0; display: flex; align-items: center; justify-content: center; }
  .ring-wrap svg { transform: rotate(-90deg); width: 124px; height: 124px; }
  .ring-bg { fill: none; stroke: #1e293b; stroke-width: 10; }
  .ring-fg { fill: none; stroke: var(--accent); stroke-width: 10; stroke-linecap: round; stroke-dasharray: 326.7; stroke-dashoffset: 326.7; transition: stroke-dashoffset 0.6s ease, stroke 0.3s ease; }
  .gauge-val { position: absolute; font-size: 26px; font-weight: 900; line-height: 1; }
  .gauge-label { font-size: 13px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.08em; }

  .banner-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 22px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 14px;
  }
  .banner-title { font-size: 19px; font-weight: 800; margin-bottom: 6px; display: flex; align-items: center; gap: 10px; }
  .banner-desc { color: var(--text-secondary); font-size: 13.5px; }
  .vector-bars { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
  @media (max-width: 640px) { .vector-bars { grid-template-columns: repeat(2, 1fr); } }
  .v-bar-box { background: var(--bg-base); border: 1px solid var(--border-color); border-radius: 8px; padding: 8px 10px; }
  .v-bar-head { display: flex; justify-content: space-between; font-size: 11px; color: var(--text-secondary); margin-bottom: 5px; font-weight: 600; }
  .v-bar-track { height: 6px; background: #1e293b; border-radius: 999px; overflow: hidden; }
  .v-bar-fill { height: 100%; background: var(--accent); width: 0%; transition: width 0.5s ease; border-radius: 999px; }

  .actions-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .btn {
    background: var(--bg-surface-elevated);
    color: var(--text-primary);
    border: 1px solid var(--border-color);
    padding: 7px 14px;
    border-radius: 7px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s;
  }
  .btn:hover { background: var(--accent); color: #070b14; border-color: var(--accent); }
  .btn-primary { background: var(--accent); color: #070b14; border-color: var(--accent); }
  .btn-primary:hover { filter: brightness(1.1); }

  /* Workspace Sidebar + Main Panel */
  .workspace-grid { display: grid; grid-template-columns: 230px 1fr; gap: 18px; align-items: start; }
  @media (max-width: 900px) { .workspace-grid { grid-template-columns: 1fr; } }
  .sidebar {
    background: var(--bg-surface);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 12px;
    position: sticky;
    top: 16px;
  }
  .sidebar-group { margin-bottom: 14px; }
  .sidebar-group:last-child { margin-bottom: 0; }
  .sidebar-title { font-size: 10.5px; font-weight: 800; color: var(--text-secondary); letter-spacing: 0.08em; text-transform: uppercase; padding: 4px 10px 6px; }
  .tabs { display: flex; flex-direction: column; gap: 3px; }
  .tab-btn {
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-secondary);
    padding: 7px 10px;
    border-radius: 7px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    text-align: left;
    transition: all 0.15s;
    width: 100%;
  }
  .tab-btn:hover { color: var(--text-primary); background: rgba(255, 255, 255, 0.04); }
  .tab-btn.active { color: #070b14; background: var(--accent); border-color: var(--accent); font-weight: 700; }

  .input-mode-tabs { display: flex; gap: 8px; margin-bottom: 12px; }
  .mode-btn { background: var(--bg-base); color: var(--text-secondary); border: 1px solid var(--border-color); padding: 6px 12px; border-radius: 7px; font-size: 12px; font-weight: 600; cursor: pointer; }
  .mode-btn.active { background: var(--accent); color: #070b14; border-color: var(--accent); }
  #rawEmailPane { display: none; }
  #rawEmailInput {
    width: 100%; min-height: 120px; background: rgba(7, 11, 20, 0.75); color: var(--text-primary);
    border: 1px solid var(--border-color); border-radius: 8px; padding: 10px; font-family: "SFMono-Regular", Consolas, monospace; font-size: 12px; resize: vertical;
  }

  /* Content Cards */
  .tab-content { display: none; }
  .tab-content.active { display: block; animation: fadeIn 0.18s ease; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(3px); } to { opacity: 1; transform: translateY(0); } }
  .card { background: var(--bg-surface); border: 1px solid var(--border-color); border-radius: 12px; padding: 20px; margin-bottom: 18px; }
  .card h4 { font-size: 15px; font-weight: 700; color: var(--accent); margin-bottom: 12px; }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border-color); }
  th { color: var(--text-secondary); text-transform: uppercase; font-size: 11px; letter-spacing: 0.04em; }
  .code { font-family: "SFMono-Regular", Consolas, monospace; color: #a5b4fc; font-size: 12px; word-break: break-all; }
  .pill { display: inline-block; padding: 3px 8px; border-radius: 5px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .pill.danger { background: rgba(239, 68, 68, 0.18); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.5); }
  .pill.warning { background: rgba(245, 158, 11, 0.18); color: var(--warning); border: 1px solid rgba(245, 158, 11, 0.5); }
  .pill.success { background: rgba(16, 185, 129, 0.18); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.5); }

  /* Loading Spinner & Toast */
  #loading { display: none; text-align: center; padding: 36px; background: var(--bg-surface); border: 1px solid var(--border-color); border-radius: 12px; margin-bottom: 18px; }
  .spinner { border: 3px solid var(--border-color); border-top: 3px solid var(--accent); border-radius: 50%; width: 36px; height: 36px; animation: spin 0.8s linear infinite; margin: 0 auto 12px; }
  @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
  #toastContainer { position: fixed; bottom: 20px; right: 20px; z-index: 9999; display: flex; flex-direction: column; gap: 8px; }
  .toast { background: var(--bg-surface-elevated); color: var(--text-primary); border: 1px solid var(--border-color); border-left: 4px solid var(--accent); padding: 10px 14px; border-radius: 8px; font-size: 13px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
  .toast.error { border-left-color: var(--danger); }
  .toast.success { border-left-color: var(--success); }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="logo">PhishGuard <span class="logo-accent">SOC</span> <span style="font-size: 12px; font-weight: 500; color: var(--text-secondary);">Triage &amp; Threat Intel Console</span></div>
    <div class="header-right">
      <div class="api-bar">
        <input id="apiKeyInput" type="password" placeholder="Enter X-API-Key..." autocomplete="off">
        <button class="btn btn-primary" onclick="saveApiKey()" style="padding: 4px 10px; font-size: 11.5px;">Unlock</button>
        <span id="apiKeyBadge" class="pill warning" style="font-size: 10px;">Locked</span>
      </div>
      <span class="badge-live">v1.0.0 Online</span>
    </div>
  </header>

  <!-- Upload Area + Paste Raw Email + Built-in Samples -->
  <div class="hero-panel">
    <div class="input-mode-tabs">
      <button class="mode-btn active" id="modeUploadBtn" onclick="switchInputMode('upload')">Upload .eml File</button>
      <button class="mode-btn" id="modePasteBtn" onclick="switchInputMode('paste')">Paste Raw Email / Headers</button>
    </div>
    <div id="uploadEmailPane">
      <div class="drop-zone" id="dropZone" onclick="document.getElementById('fileInput').click()">
        <input type="file" id="fileInput" accept=".eml" onchange="handleFileSelect(event)">
        <h3>Drop an .eml file here to analyze</h3>
        <p>or click to browse — parses MIME structure, headers, URLs, attachments, YARA signatures, and MITRE ATT&amp;CK</p>
      </div>
    </div>
    <div id="rawEmailPane">
      <textarea id="rawEmailInput" placeholder="Paste raw RFC 5322 email source or suspicious headers here..."></textarea>
      <div style="display: flex; justify-content: flex-end; margin-top: 8px;">
        <button class="btn btn-primary" onclick="scanRawEmail()">Analyze Pasted Email</button>
      </div>
    </div>
    <div class="samples-bar">
      <span class="samples-label">Quick-Try Samples (No Key Needed):</span>
      <button class="sample-chip" onclick="scanSample('phishing_account_alert')">PayPal Credential Phish</button>
      <button class="sample-chip" onclick="scanSample('ceo_fraud_wire_transfer')">CEO Wire Fraud (BEC)</button>
      <button class="sample-chip" onclick="scanSample('quishing_mfa_lure')">Quishing QR Lure</button>
      <button class="sample-chip" onclick="scanSample('weaponized_invoice_attachment')">Weaponized Invoice</button>
      <button class="sample-chip" onclick="scanSample('benign_newsletter')">Benign Newsletter</button>
    </div>
  </div>

  <div id="loading">
    <div class="spinner"></div>
    <p style="color: var(--text-secondary); font-size: 13.5px;">Running RFC 5322 parser, forensic engines, YARA scanner &amp; threat intelligence...</p>
  </div>

  <!-- Results Summary Banner (shown when an email is scanned) -->
  <div id="resultsArea">
    <div class="grid-header">
      <div class="gauge-card" id="gaugeCard">
        <div style="font-size: 11px; color: var(--text-secondary); font-weight: 700; letter-spacing: 0.08em;">AGGREGATE PHISHSCORE</div>
        <div class="ring-wrap">
          <svg viewBox="0 0 120 120">
            <circle class="ring-bg" cx="60" cy="60" r="52"></circle>
            <circle class="ring-fg" id="scoreRing" cx="60" cy="60" r="52"></circle>
          </svg>
          <div class="gauge-val" id="scoreVal">--</div>
        </div>
        <div class="gauge-label" id="verdictLabel">READY</div>
      </div>
      <div class="banner-card">
        <div>
          <div class="banner-title" id="bannerTitle">Incident Assessment</div>
          <div class="banner-desc" id="bannerDesc">Upload an .eml file or select a sample above to inspect forensic findings.</div>
        </div>
        <div class="vector-bars">
          <div class="v-bar-box">
            <div class="v-bar-head"><span>Headers</span><span id="vHeadersText">0/30</span></div>
            <div class="v-bar-track"><div class="v-bar-fill" id="vHeadersBar"></div></div>
          </div>
          <div class="v-bar-box">
            <div class="v-bar-head"><span>URLs &amp; Intel</span><span id="vUrlsText">0/35</span></div>
            <div class="v-bar-track"><div class="v-bar-fill" id="vUrlsBar"></div></div>
          </div>
          <div class="v-bar-box">
            <div class="v-bar-head"><span>Attachments</span><span id="vAttText">0/20</span></div>
            <div class="v-bar-track"><div class="v-bar-fill" id="vAttBar"></div></div>
          </div>
          <div class="v-bar-box">
            <div class="v-bar-head"><span>Content</span><span id="vContentText">0/15</span></div>
            <div class="v-bar-track"><div class="v-bar-fill" id="vContentBar"></div></div>
          </div>
        </div>
        <div class="actions-row">
          <button class="btn" onclick="downloadJSON()">Export SIEM JSON</button>
          <button class="btn" onclick="downloadSTIX()">Export STIX 2.1</button>
          <button class="btn" onclick="downloadHTML()">Export HTML Report</button>
          <button class="btn" onclick="copyIOCs()">Copy All IOCs</button>
        </div>
      </div>
    </div>
  </div>

  <!-- Workspace: Left Sidebar + Main Panel -->
  <div class="workspace-grid">
    <aside class="sidebar">
      <div class="sidebar-group">
        <div class="sidebar-title">Email Forensics</div>
        <div class="tabs">
          <button class="tab-btn active" data-tab="tabOverview" onclick="switchTab('tabOverview')">Overview</button>
          <button class="tab-btn" data-tab="tabSafePreview" onclick="switchTab('tabSafePreview')">Safe Preview</button>
          <button class="tab-btn" data-tab="tabMitre" onclick="switchTab('tabMitre')">MITRE ATT&amp;CK</button>
          <button class="tab-btn" data-tab="tabHops" onclick="switchTab('tabHops')">Hop Tracer</button>
          <button class="tab-btn" data-tab="tabURLs" onclick="switchTab('tabURLs')">URLs &amp; Intel</button>
          <button class="tab-btn" data-tab="tabAttachments" onclick="switchTab('tabAttachments')">Attachments &amp; YARA</button>
          <button class="tab-btn" data-tab="tabAiIntent" onclick="switchTab('tabAiIntent')">AI Intent</button>
        </div>
      </div>
      <div class="sidebar-group">
        <div class="sidebar-title">Response &amp; SOAR</div>
        <div class="tabs">
          <button class="tab-btn" data-tab="tabPlaybook" onclick="switchTab('tabPlaybook')">Playbook</button>
          <button class="tab-btn" data-tab="tabRemediation" onclick="switchTab('tabRemediation')">SOAR Scripts</button>
          <button class="tab-btn" data-tab="tabOrchestrator" onclick="switchTab('tabOrchestrator')">SOAR Orchestrator</button>
          <button class="tab-btn" data-tab="tabCases" onclick="switchTab('tabCases')">SOC Cases</button>
          <button class="tab-btn" data-tab="tabSiem" onclick="switchTab('tabSiem')">SIEM Stream</button>
        </div>
      </div>
      <div class="sidebar-group">
        <div class="sidebar-title">Threat Intel &amp; Ops</div>
        <div class="tabs">
          <button class="tab-btn" data-tab="tabSandbox" onclick="switchTab('tabSandbox')">URL Sandbox</button>
          <button class="tab-btn" data-tab="tabDnsAudit" onclick="switchTab('tabDnsAudit')">DNS Audit</button>
          <button class="tab-btn" data-tab="tabHunting" onclick="switchTab('tabHunting')">Threat Hunting</button>
          <button class="tab-btn" data-tab="tabCampaigns" onclick="switchTab('tabCampaigns')">Campaigns &amp; Graph</button>
          <button class="tab-btn" data-tab="tabFeeds" onclick="switchTab('tabFeeds')">Threat Feeds</button>
          <button class="tab-btn" data-tab="tabReports" onclick="switchTab('tabReports')">Shift &amp; CISO</button>
          <button class="tab-btn" data-tab="tabBenchmark" onclick="switchTab('tabBenchmark')">Benchmark</button>
        </div>
      </div>
    </aside>

    <div class="workspace-main">

    <!-- Safe Preview Tab -->
    <div id="tabSafePreview" class="tab-content">
      <div class="card">
        <h4>Sandboxed Visual Email Preview (Scripts &amp; Network Disabled)</h4>
        <iframe id="safeEmailFrame" sandbox="" style="width: 100%; height: 360px; background: #ffffff; border: 1px solid var(--border-color); border-radius: 8px;"></iframe>
      </div>
      <div class="card">
        <h4>Raw Authentication &amp; Envelope Headers</h4>
        <pre id="safeHeadersPre" style="background: var(--bg-base); padding: 12px; border-radius: 8px; font-size: 12px; max-height: 240px; overflow-y: auto; color: #a5b4fc; font-family: monospace;">Scan an email to inspect raw headers and sandboxed HTML body.</pre>
      </div>
    </div>

    <!-- Tab 1: Overview -->
    <div id="tabOverview" class="tab-content active">
      <div class="card">
        <h4>Envelope & Authentication</h4>
        <table>
          <tr><td style="width: 140px; font-weight: bold;">Subject</td><td id="mSubject">-</td></tr>
          <tr><td style="font-weight: bold;">From</td><td class="code" id="mFrom">-</td></tr>
          <tr><td style="font-weight: bold;">Reply-To</td><td class="code" id="mReplyTo">-</td></tr>
          <tr><td style="font-weight: bold;">Originating IP</td><td class="code" id="mOrigIP">-</td></tr>
          <tr><td style="font-weight: bold;">Authentication</td><td id="mAuth">-</td></tr>
        </table>
      </div>

      <div class="card">
        <h4>Primary Forensic Indicators</h4>
        <ul id="findingsList" style="padding-left: 20px; color: #fca5a5; font-size: 14px;"></ul>
      </div>
    </div>

    <!-- Tab 2: MITRE ATT&CK -->
    <div id="tabMitre" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--danger);">
        <h4 style="color: var(--danger);">MITRE ATT&CK Framework Adversary Techniques</h4>
        <table>
          <thead><tr><th>Technique ID</th><th>Technique Name</th><th>Tactic</th><th>Confidence</th><th>Forensic Evidence</th></tr></thead>
          <tbody id="mitreBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab 3: Hops -->
    <div id="tabHops" class="tab-content">
      <div class="card">
        <h4>Chronological Received Hop Trail (Origin ➔ MX Gateway)</h4>
        <table>
          <thead><tr><th>Hop</th><th>From Host</th><th>By Host</th><th>Transmitting IP</th><th>Latency Delta</th></tr></thead>
          <tbody id="hopsBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab 3: URLs -->
    <div id="tabURLs" class="tab-content">
      <div class="card">
        <h4>Extracted URLs & Deception Checks</h4>
        <table>
          <thead><tr><th>Defanged URL</th><th>Anchor Text</th><th>Deception Flag</th><th>Threat Intel</th><th>Risk</th></tr></thead>
          <tbody id="urlsBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab 4: Attachments -->
    <div id="tabAttachments" class="tab-content">
      <div class="card">
        <h4>Extracted Attachment Forensics</h4>
        <table>
          <thead><tr><th>Filename</th><th>Size</th><th>Declared MIME</th><th>True Type</th><th>SHA256</th><th>Flags</th></tr></thead>
          <tbody id="attBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab 5: Playbook -->
    <div id="tabPlaybook" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--success);">
        <h4 style="color: var(--success);">SOC Analyst Triage & Containment Playbook</h4>
        <ul id="playbookList" style="padding-left: 20px; font-size: 14px; line-height: 1.8;"></ul>
      </div>
    </div>

    <!-- Tab 6: SOAR Remediation -->
    <div id="tabRemediation" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--accent);">
        <h4 style="color: var(--accent); margin-bottom: 12px;">Automated Multi-Platform SOAR Containment Playbooks</h4>
        <div id="remediationList" style="display: flex; flex-direction: column; gap: 16px;"></div>
      </div>
    </div>

    <!-- Tab 7: Threat Hunting -->
    <div id="tabHunting" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--warning);">
        <h4 style="color: var(--warning); margin-bottom: 12px;">SOC Threat Hunting & Historical Incident Search</h4>
        <div style="display: flex; gap: 10px; margin-bottom: 16px;">
          <input id="huntSearch" type="text" placeholder="Search by domain, sender, IP, or keyword (e.g. PayPal, 185.220...)" style="flex: 1; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          <button class="btn" onclick="executeHunt()" style="background: var(--accent); color: #0b0f19; font-weight: 700;">Search</button>
        </div>
        <table>
          <thead><tr><th>Scan ID</th><th>Timestamp</th><th>Sender</th><th>Subject</th><th>Origin IP</th><th>Score</th><th>Verdict</th></tr></thead>
          <tbody id="huntBody"><tr><td colspan="7" style="color: var(--text-secondary);">Click Search or enter a query to hunt past incidents.</td></tr></tbody>
        </table>
      </div>
    </div>

    <!-- Tab 8: Threat Campaigns & Graph -->
    <div id="tabCampaigns" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--danger);">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <h4 style="color: var(--danger); margin: 0;">Correlated Adversary Threat Campaigns</h4>
          <button class="btn" onclick="loadCampaigns()" style="background: var(--accent); color: #0b0f19;">Refresh Campaigns</button>
        </div>
        <table>
          <thead><tr><th>Campaign ID</th><th>Campaign Name</th><th>Risk</th><th>Incidents</th><th>Victims</th><th>Shared IOCs</th><th>Action</th></tr></thead>
          <tbody id="campaignsBody"><tr><td colspan="7" style="color: var(--text-secondary);">Click Refresh Campaigns to correlate clusters.</td></tr></tbody>
        </table>
      </div>

      <div class="card" style="border-left: 4px solid #a855f7;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <h4 style="color: #a855f7; margin: 0;">Incident Attack Graph Topology (Mermaid)</h4>
          <button class="btn" onclick="navigator.clipboard.writeText(document.getElementById('graphMermaidCode').innerText); alert('Copied Mermaid syntax!');">Copy Graph</button>
        </div>
        <pre id="graphMermaidCode" style="background: var(--bg-base); padding: 14px; border-radius: 6px; overflow-x: auto; font-family: monospace; font-size: 12px; color: #c084fc; max-height: 250px;">Upload an email or select a campaign to render attack topology.</pre>
      </div>
    </div>

    <!-- Tab 9: SIEM Streaming -->
    <div id="tabSiem" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--accent);">
        <h4 style="color: var(--accent); margin-bottom: 12px;">Stream Incident Telemetry to Enterprise SIEM</h4>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 16px;">
          <div>
            <label style="font-size: 12px; color: var(--text-secondary); display: block; margin-bottom: 4px;">Target SIEM</label>
            <select id="siemTarget" style="width: 100%; padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
              <option value="splunk">Splunk HEC (HTTP Event Collector)</option>
              <option value="elastic">Elasticsearch (ECS 8.x Ingestion)</option>
              <option value="sentinel">Microsoft Sentinel (Log Analytics API)</option>
              <option value="webhook">Generic Webhook / SOAR Collector</option>
            </select>
          </div>
          <div>
            <label style="font-size: 12px; color: var(--text-secondary); display: block; margin-bottom: 4px;">Collector / Ingestion URL</label>
            <input id="siemUrl" type="text" placeholder="https://splunk.corp.com:8088/services/collector/event" style="width: 100%; padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          </div>
          <div>
            <label style="font-size: 12px; color: var(--text-secondary); display: block; margin-bottom: 4px;">Auth Token / API Key</label>
            <input id="siemToken" type="password" placeholder="HEC Token or ApiKey secret" style="width: 100%; padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          </div>
          <div>
            <label style="font-size: 12px; color: var(--text-secondary); display: block; margin-bottom: 4px;">Index / Dataset Name</label>
            <input id="siemIndex" type="text" value="phishguard_threats" style="width: 100%; padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          </div>
        </div>
        <div style="display: flex; gap: 10px; margin-bottom: 14px;">
          <button class="btn" onclick="testSiem()" style="background: var(--bg-surface-elevated); border: 1px solid var(--accent); color: var(--accent);">Test SIEM Connection</button>
          <button class="btn" onclick="forwardSiem()" style="background: var(--accent); color: #0b0f19; font-weight: 700;">Forward Active Incident</button>
        </div>
        <div id="siemLog" style="background: var(--bg-base); padding: 12px; border-radius: 6px; font-family: monospace; font-size: 12px; color: var(--text-secondary); min-height: 50px;">Awaiting forwarding or diagnostic test...</div>
      </div>
    </div>

    <!-- Tab 10: AI Intent & Psychology -->
    <div id="tabAiIntent" class="tab-content">
      <div class="card" style="border-left: 4px solid #818cf8;">
        <h4 style="color: #818cf8; margin-bottom: 12px;">AI Intent & Social Engineering Cognitive Triage</h4>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px;">
          <div style="background: var(--bg-surface-elevated); padding: 16px; border-radius: 8px;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary); margin-bottom: 4px;">Primary Adversary Objective</div>
            <div id="aiPrimaryIntent" style="font-size: 20px; font-weight: 800; color: var(--danger);">-</div>
            <div id="aiSecondaryIntents" style="font-size: 12px; color: var(--warning); margin-top: 4px;">-</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 16px; border-radius: 8px;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary); margin-bottom: 4px;">Cognitive Urgency Index</div>
            <div id="aiUrgencyVal" style="font-size: 20px; font-weight: 800; color: var(--warning);">-</div>
            <div id="aiVipAlert" style="font-size: 12px; color: var(--danger); font-weight: 700; margin-top: 4px;"></div>
          </div>
        </div>

        <div style="margin-bottom: 16px;">
          <h5 style="color: var(--accent); font-size: 13px; margin-bottom: 6px;">Psychological Manipulation Tactics Exploited</h5>
          <div id="aiTacticsList" style="display: flex; gap: 8px; flex-wrap: wrap;">-</div>
        </div>

        <div style="margin-bottom: 16px;">
          <h5 style="color: var(--accent); font-size: 13px; margin-bottom: 6px;">Suspicious Trigger Phrases Identified</h5>
          <ul id="aiPhrasesList" style="padding-left: 20px; color: #fca5a5; font-size: 13px;"></ul>
        </div>

        <div style="background: var(--bg-base); padding: 14px; border-radius: 6px; margin-bottom: 16px;">
          <h5 style="color: var(--text-secondary); font-size: 12px; text-transform: uppercase; margin-bottom: 6px;">SOC Executive Cognitive Assessment</h5>
          <p id="aiExecutiveSummary" style="font-size: 13px; line-height: 1.6; color: var(--text-primary);">-</p>
        </div>

        <!-- Ad-hoc text triager -->
        <div style="border-top: 1px solid var(--border-color); padding-top: 16px;">
          <h5 style="color: var(--text-secondary); font-size: 12px; text-transform: uppercase; margin-bottom: 8px;">Ad-Hoc Message Text Triager</h5>
          <textarea id="adhocText" rows="3" placeholder="Paste suspicious email text, SMS prompt, or user-reported message here to evaluate..." style="width: 100%; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px; font-size: 12px; margin-bottom: 8px;"></textarea>
          <button class="btn" onclick="executeAdhocTriage()" style="background: #818cf8; color: #0b0f19; font-weight: 700;">Triage Pasted Text</button>
        </div>
      </div>
    </div>

    <!-- Tab 11: DNS Spoofing Audit -->
    <div id="tabDnsAudit" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--success);">
        <h4 style="color: var(--success); margin-bottom: 12px;">Live Authoritative DNS & Email Authentication Audit</h4>
        <div style="display: flex; gap: 10px; margin-bottom: 16px;">
          <input id="dnsDomainInput" type="text" placeholder="Sender Domain (e.g. paypal.com, paypa1-update.com)" style="flex: 2; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          <input id="dnsIpInput" type="text" placeholder="Originating IP (Optional, e.g. 185.220.101.5)" style="flex: 1; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          <button class="btn" onclick="executeDnsAudit()" style="background: var(--success); color: #0b0f19; font-weight: 700;">Run DNS Audit</button>
        </div>
        <table>
          <thead><tr><th>Mechanism</th><th>Verification Verdict</th><th>Authoritative Record / Matched Rule</th></tr></thead>
          <tbody id="dnsAuditBody"><tr><td colspan="3" style="color: var(--text-secondary);">Enter a domain or scan an email to audit live DNS authentication records.</td></tr></tbody>
        </table>
        <div id="dnsRiskSummary" style="margin-top: 14px; font-size: 13px;"></div>
      </div>
    </div>

    <!-- Tab 12: URL Detonation Sandbox -->
    <div id="tabSandbox" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--warning);">
        <h4 style="color: var(--warning); margin-bottom: 12px;">Dynamic URL Detonation & DOM Sandbox</h4>
        <div style="display: flex; gap: 10px; margin-bottom: 16px;">
          <input id="sandboxUrlInput" type="text" placeholder="Enter target URL to detonate (e.g. http://185.220.101.5/login.php or select from scan)" style="flex: 3; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
          <input id="sandboxTimeoutInput" type="number" value="8" style="width: 70px; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;" title="Timeout seconds">
          <button class="btn" onclick="detonateSandboxUrl()" style="background: var(--warning); color: #0b0f19; font-weight: 700;">Detonate URL</button>
        </div>
        <div id="sandboxOverview" style="display: none; margin-bottom: 16px;">
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px;">
            <div style="background: var(--bg-surface-elevated); padding: 14px; border-radius: 8px;">
              <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary);">Detonation Verdict</div>
              <div id="sandboxVerdict" style="font-size: 20px; font-weight: 800;">-</div>
              <div id="sandboxRiskScore" style="font-size: 12px; margin-top: 4px;">-</div>
            </div>
            <div style="background: var(--bg-surface-elevated); padding: 14px; border-radius: 8px;">
              <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary);">Landing Destination</div>
              <div id="sandboxFinalUrl" class="code" style="font-size: 13px; font-weight: 700; word-break: break-all;">-</div>
              <div id="sandboxTitle" style="font-size: 12px; color: var(--text-secondary); margin-top: 4px;">-</div>
            </div>
          </div>
          <div id="sandboxBrandAlert" style="margin-bottom: 14px;"></div>
          <div style="margin-bottom: 14px;">
            <h5 style="color: var(--accent); font-size: 13px; margin-bottom: 6px;">Redirect Chain Traversal</h5>
            <table>
              <thead><tr><th>Hop #</th><th>Status</th><th>Destination URL</th><th>Latency (ms)</th></tr></thead>
              <tbody id="sandboxHopsBody"></tbody>
            </table>
          </div>
          <div style="margin-bottom: 14px;">
            <h5 style="color: var(--accent); font-size: 13px; margin-bottom: 6px;">Interactive DOM Forms & Password Harvesting</h5>
            <table>
              <thead><tr><th>Action Target</th><th>Method</th><th>Password Field</th><th>External POST</th></tr></thead>
              <tbody id="sandboxFormsBody"></tbody>
            </table>
          </div>
          <div>
            <h5 style="color: var(--danger); font-size: 13px; margin-bottom: 6px;">Forensic Anomalies & Indicators</h5>
            <ul id="sandboxIndicatorsList" style="padding-left: 20px; font-size: 13px; color: #fca5a5;"></ul>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 13: SOC Case Queue -->
    <div id="tabCases" class="tab-content">
      <div class="card" style="border-left: 4px solid #38bdf8;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 10px;">
          <h4 style="color: #38bdf8; margin: 0;">SOC Incident Triage & Case Management Queue</h4>
          <div style="display: flex; gap: 10px;">
            <button class="btn" onclick="createCaseFromCurrentScan()" style="background: var(--accent); color: #0b0f19; font-weight: 700;">+ Open Case from Active Scan</button>
            <button class="btn" onclick="loadCases()">Refresh Queue</button>
          </div>
        </div>
        <div style="display: flex; gap: 10px; margin-bottom: 16px;">
          <select id="caseStatusFilter" onchange="loadCases()" style="padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
            <option value="">All Statuses</option>
            <option value="NEW">NEW</option>
            <option value="IN_TRIAGE">IN_TRIAGE</option>
            <option value="CONTAINED">CONTAINED</option>
            <option value="CLOSED_MALICIOUS">CLOSED_MALICIOUS</option>
            <option value="CLOSED_FALSE_POSITIVE">CLOSED_FALSE_POSITIVE</option>
          </select>
        </div>
        <table>
          <thead><tr><th>Case ID</th><th>Severity</th><th>Status</th><th>Score</th><th>Sender</th><th>Subject</th><th>Analyst</th><th>Actions</th></tr></thead>
          <tbody id="casesBody"><tr><td colspan="8" style="color: var(--text-secondary);">Click Refresh Queue to load cases.</td></tr></tbody>
        </table>
        <div id="caseDetailModal" style="display: none; margin-top: 20px; background: var(--bg-surface-elevated); padding: 16px; border-radius: 8px; border: 1px solid var(--border-color);">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
            <h5 id="modalCaseTitle" style="color: var(--accent); margin: 0; font-size: 15px;">-</h5>
            <button class="btn" onclick="document.getElementById('caseDetailModal').style.display='none'">Close</button>
          </div>
          <div id="modalCaseMeta" style="font-size: 13px; margin-bottom: 12px; color: var(--text-secondary);">-</div>
          <pre id="modalCaseTimeline" style="background: var(--bg-base); padding: 12px; border-radius: 6px; font-size: 12px; max-height: 200px; overflow-y: auto; color: var(--text-primary); font-family: monospace;"></pre>
          <div style="display: flex; gap: 10px; margin-top: 12px;">
            <input id="newNoteInput" type="text" placeholder="Add investigation note or hypothesis..." style="flex: 1; padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
            <button class="btn" onclick="submitCaseNote()" style="background: var(--accent); color: #0b0f19;">Add Note</button>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 14: Threat Feeds & Blocklists -->
    <div id="tabFeeds" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--accent);">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 10px;">
          <h4 style="color: var(--accent); margin: 0;">Automated Threat Intelligence Feeds & Security Blocklists</h4>
          <div style="display: flex; gap: 10px;">
            <select id="feedSourceSelect" style="padding: 8px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
              <option value="all">All Community Feeds (URLhaus + OpenPhish)</option>
              <option value="urlhaus">Abuse.ch URLhaus (Malware URLs)</option>
              <option value="openphish">OpenPhish (Phishing URLs)</option>
            </select>
            <button class="btn" onclick="syncFeeds()" style="background: var(--accent); color: #0b0f19; font-weight: 700;">⚡ Sync Feeds</button>
          </div>
        </div>

        <div id="feedStatsSummary" style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px;">
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 8px; text-align: center;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary);">Total Cached IOCs</div>
            <div id="statTotalIocs" style="font-size: 22px; font-weight: 800; color: var(--accent);">-</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 8px; text-align: center;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary);">Domains</div>
            <div id="statDomains" style="font-size: 22px; font-weight: 800; color: var(--warning);">-</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 8px; text-align: center;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary);">IP Addresses</div>
            <div id="statIps" style="font-size: 22px; font-weight: 800; color: var(--danger);">-</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 8px; text-align: center;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-secondary);">URLs</div>
            <div id="statUrls" style="font-size: 22px; font-weight: 800; color: #c084fc;">-</div>
          </div>
        </div>

        <div style="margin-bottom: 16px;">
          <h5 style="color: var(--accent); font-size: 13px; margin-bottom: 6px;">Live Threat Feed Indicator Search</h5>
          <div style="display: flex; gap: 10px;">
            <input id="feedSearchInput" type="text" placeholder="Search domain, IP or URL across all synced threat intelligence feeds..." style="flex: 1; padding: 10px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 6px;">
            <button class="btn" onclick="searchFeeds()" style="background: var(--bg-surface-elevated); border: 1px solid var(--accent); color: var(--accent);">Search Feeds</button>
          </div>
        </div>

        <table>
          <thead><tr><th>Type</th><th>Indicator Value</th><th>Threat Type</th><th>Feed Source</th><th>Confidence</th><th>Last Seen</th></tr></thead>
          <tbody id="feedSearchResults"><tr><td colspan="6" style="color: var(--text-secondary);">Search for an indicator or click Sync Feeds to populate data.</td></tr></tbody>
        </table>

        <div style="margin-top: 20px; border-top: 1px solid var(--border-color); padding-top: 16px;">
          <h5 style="color: var(--accent); font-size: 13px; margin-bottom: 10px;">Export Automated Security Blocklists & Appliance Feeds</h5>
          <div style="display: flex; gap: 10px; flex-wrap: wrap;">
            <a href="/api/feeds/export?format=rpz" target="_blank" class="btn" style="text-decoration: none;">📥 BIND9 DNS RPZ (.zone)</a>
            <a href="/api/feeds/export?format=snort" target="_blank" class="btn" style="text-decoration: none;">📥 Snort/Suricata NIDS (.rules)</a>
            <a href="/api/feeds/export?format=edl_ip" target="_blank" class="btn" style="text-decoration: none;">📥 Palo Alto EDL (IPs)</a>
            <a href="/api/feeds/export?format=edl_url" target="_blank" class="btn" style="text-decoration: none;">📥 Palo Alto EDL (URLs)</a>
            <a href="/api/feeds/export?format=misp" target="_blank" class="btn" style="text-decoration: none;">📥 MISP Threat Event (.json)</a>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 15: Shift Handoff & CISO Reports -->
    <div id="tabReports" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--success);">
        <h4 style="color: var(--success); margin-bottom: 12px;">Operational SOC Shift Handoff & CISO Strategic Briefing</h4>

        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px;">
          <!-- Shift Handoff Box -->
          <div style="background: var(--bg-surface-elevated); padding: 16px; border-radius: 8px;">
            <h5 style="color: var(--accent); margin: 0 0 10px 0; font-size: 14px;">SOC Shift Handoff Dossier</h5>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px;">
              <input id="shiftOutgoingInput" type="text" value="Senior-SOC-Analyst" placeholder="Outgoing Analyst" style="padding: 6px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 4px; font-size: 12px;">
              <input id="shiftIncomingInput" type="text" value="Incoming-SOC-Lead" placeholder="Incoming Analyst" style="padding: 6px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 4px; font-size: 12px;">
            </div>
            <div style="display: flex; gap: 8px; margin-bottom: 12px;">
              <input id="shiftNameInput" type="text" value="Alpha Shift (08:00 - 16:00 UTC)" placeholder="Shift Title" style="flex: 1; padding: 6px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 4px; font-size: 12px;">
              <button class="btn" onclick="generateShiftHandoff()" style="background: var(--success); color: #0b0f19; font-weight: 700;">Generate</button>
            </div>
            <pre id="shiftHandoffPreview" style="background: var(--bg-base); padding: 10px; border-radius: 6px; font-size: 12px; max-height: 220px; overflow-y: auto; color: var(--text-primary); font-family: monospace;">Click Generate to compile Shift Handoff dossier.</pre>
          </div>

          <!-- CISO Briefing Box -->
          <div style="background: var(--bg-surface-elevated); padding: 16px; border-radius: 8px;">
            <h5 style="color: #38bdf8; margin: 0 0 10px 0; font-size: 14px;">CISO Strategic Cybersecurity Briefing</h5>
            <div style="display: flex; gap: 8px; margin-bottom: 12px;">
              <select id="cisoPeriodSelect" style="flex: 1; padding: 6px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 4px; font-size: 12px;">
                <option value="Last 24 Hours">Last 24 Hours</option>
                <option value="Last 7 Days" selected>Last 7 Days</option>
                <option value="Last 30 Days">Last 30 Days</option>
                <option value="Fiscal Quarter Q4">Fiscal Quarter</option>
              </select>
              <button class="btn" onclick="generateCisoBriefing()" style="background: #38bdf8; color: #0b0f19; font-weight: 700;">Generate</button>
            </div>
            <pre id="cisoBriefingPreview" style="background: var(--bg-base); padding: 10px; border-radius: 6px; font-size: 12px; max-height: 220px; overflow-y: auto; color: var(--text-primary); font-family: monospace;">Click Generate to compile CISO Strategic Threat Briefing.</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 16: Golden Corpus Benchmark & Confusion Matrix -->
    <div id="tabBenchmark" class="tab-content">
      <div class="card" style="border-left: 4px solid var(--accent);">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 10px;">
          <h4 style="color: var(--accent); margin: 0;">Golden Corpus Detection Benchmark &amp; Confusion Matrix</h4>
          <button class="btn" onclick="runDetectionBenchmark()" style="background: var(--accent); color: #0b0f19; font-weight: 700;">Run Live Benchmark</button>
        </div>
        <div id="benchmarkKpis" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px;">
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 6px;">
            <div style="font-size: 11px; color: var(--text-secondary);">Accuracy</div>
            <div id="benchAccuracy" style="font-size: 20px; font-weight: 700; color: var(--success);">--</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 6px;">
            <div style="font-size: 11px; color: var(--text-secondary);">Precision / Recall</div>
            <div id="benchPrecRec" style="font-size: 18px; font-weight: 700; color: #38bdf8;">--</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 6px;">
            <div style="font-size: 11px; color: var(--text-secondary);">F1-Score</div>
            <div id="benchF1" style="font-size: 20px; font-weight: 700; color: var(--accent);">--</div>
          </div>
          <div style="background: var(--bg-surface-elevated); padding: 12px; border-radius: 6px;">
            <div style="font-size: 11px; color: var(--text-secondary);">Mean / P95 Latency</div>
            <div id="benchLatency" style="font-size: 18px; font-weight: 700; color: var(--text-primary);">--</div>
          </div>
        </div>
        <pre id="benchmarkOutput" style="background: var(--bg-base); padding: 12px; border-radius: 6px; font-size: 12px; max-height: 280px; overflow-y: auto; color: var(--text-primary); font-family: monospace;">Click "Run Live Benchmark" to evaluate PhishGuard against the labeled golden corpus.</pre>
      </div>
    </div>

    <!-- Tab 17: Autonomous SOAR Playbook Orchestrator -->
    <div id="tabOrchestrator" class="tab-content">
      <div class="card" style="border-left: 4px solid #f59e0b;">
        <h4 style="color: #f59e0b; margin-bottom: 12px;">Autonomous Policy-Driven SOAR Playbook Orchestrator</h4>
        <div style="display: flex; gap: 10px; align-items: center; margin-bottom: 12px; flex-wrap: wrap;">
          <input id="orchFileInput" type="file" accept=".eml" style="padding: 6px; background: var(--bg-base); border: 1px solid var(--border-color); color: var(--text-primary); border-radius: 4px; font-size: 12px;">
          <label style="font-size: 12px; color: var(--text-secondary); display: flex; align-items: center; gap: 6px;">
            <input id="orchDryRunCheck" type="checkbox" checked> Dry-Run Simulation
          </label>
          <button class="btn" onclick="runSoarOrchestration()" style="background: #f59e0b; color: #0b0f19; font-weight: 700;">Execute Playbook</button>
        </div>
        <pre id="orchestratorOutput" style="background: var(--bg-base); padding: 12px; border-radius: 6px; font-size: 12px; max-height: 280px; overflow-y: auto; color: var(--text-primary); font-family: monospace;">Select a .eml sample and click "Execute Playbook" to view the audited SOAR execution steps.</pre>
      </div>
    </div>
    </div>
  </div>
</div>
<div id="toastContainer"></div>

<script>
document.addEventListener('click', event => {
  const view = event.target.closest('[data-case-view]');
  const advance = event.target.closest('[data-case-advance]');
  if (view) viewCaseDetail(view.dataset.caseView);
  if (advance) advanceCaseStatus(advance.dataset.caseAdvance, advance.dataset.status);
});
let currentResult = null;
let apiKey = sessionStorage.getItem('phishguard_api_key') || '';
function updateApiKeyUI() {
  const badge = document.getElementById('apiKeyBadge');
  const input = document.getElementById('apiKeyInput');
  if (!badge) return;
  if (apiKey) {
    badge.className = 'pill success';
    badge.innerText = 'Unlocked';
    if (input && !input.value) input.value = apiKey;
  } else {
    badge.className = 'pill warning';
    badge.innerText = 'Locked';
  }
}
function saveApiKey() {
  const input = document.getElementById('apiKeyInput');
  apiKey = (input ? input.value.trim() : '');
  if (apiKey) {
    sessionStorage.setItem('phishguard_api_key', apiKey);
    showToast('API key saved for this session', 'success');
  } else {
    sessionStorage.removeItem('phishguard_api_key');
    showToast('API key cleared', 'error');
  }
  updateApiKeyUI();
}
function showToast(msg, type = 'info') {
  const box = document.getElementById('toastContainer');
  if (!box) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerText = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}
window.addEventListener('DOMContentLoaded', updateApiKeyUI);
function escapeHtml(value) {
  const entities = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'};
  return String(value ?? '').replace(/[&<>"']/g, ch => entities[ch]);
}
function safeLink(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? escapeHtml(url.href) : '#';
  } catch (_) { return '#'; }
}
function isPublicDemoPath(pathname) {
  return (
    pathname === '/api/health' ||
    pathname === '/api/doctor' ||
    pathname === '/api/benchmark/run' ||
    pathname === '/api/ai/triage' ||
    pathname.startsWith('/api/scan-sample/') ||
    pathname.startsWith('/api/preview/') ||
    pathname.startsWith('/api/remediate/') ||
    pathname.startsWith('/api/graph/') ||
    pathname.startsWith('/api/export/')
  );
}
async function apiFetch(input, options = {}) {
  const url = new URL(input, window.location.origin);
  if (url.origin !== window.location.origin || !url.pathname.startsWith('/api/')) {
    throw new Error('Invalid API destination');
  }
  const publicDemo = isPublicDemoPath(url.pathname);
  if (!apiKey && !publicDemo) {
    const inputEl = document.getElementById('apiKeyInput');
    const barVal = (inputEl?.value || '').trim();
    if (barVal) {
      apiKey = barVal;
      sessionStorage.setItem('phishguard_api_key', apiKey);
      updateApiKeyUI();
    } else {
      if (inputEl) inputEl.focus();
      showToast('Enter X-API-Key in the top-right bar to run protected actions', 'error');
      throw new Error('API key required in top-right bar');
    }
  }
  const headers = new Headers(options.headers || {});
  if (apiKey) headers.set('X-API-Key', apiKey);
  const response = await fetch(url, {...options, headers, redirect: 'error'});
  if (response.status === 401 && !publicDemo) {
    apiKey = '';
    sessionStorage.removeItem('phishguard_api_key');
    updateApiKeyUI();
    showToast('Invalid X-API-Key (401)', 'error');
  }
  return response;
}
document.addEventListener('click', async (event) => {
  const link = event.target.closest('a[href^="/api/"]');
  if (!link) return;
  event.preventDefault();
  try {
    const response = await apiFetch(link.getAttribute('href'));
    if (!response.ok) throw new Error('Export failed: ' + response.status);
    const objectUrl = URL.createObjectURL(await response.blob());
    const download = document.createElement('a');
    download.href = objectUrl;
    download.download = 'phishguard-export';
    download.click();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  } catch (error) { alert(error.message); }
});

const dropZone = document.getElementById('dropZone');
dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });
dropZone.addEventListener('dragleave', () => { dropZone.classList.remove('dragover'); });
dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  if (e.dataTransfer.files.length > 0) uploadFile(e.dataTransfer.files[0]);
});

function handleFileSelect(event) {
  if (event.target.files.length > 0) uploadFile(event.target.files[0]);
}

function switchInputMode(mode) {
  const up = document.getElementById('uploadEmailPane');
  const raw = document.getElementById('rawEmailPane');
  const bUp = document.getElementById('modeUploadBtn');
  const bRaw = document.getElementById('modePasteBtn');
  if (mode === 'paste') {
    up.style.display = 'none'; raw.style.display = 'block';
    bUp.classList.remove('active'); bRaw.classList.add('active');
  } else {
    up.style.display = 'block'; raw.style.display = 'none';
    bUp.classList.add('active'); bRaw.classList.remove('active');
  }
}

async function scanRawEmail() {
  const rawText = (document.getElementById('rawEmailInput')?.value || '').trim();
  if (!rawText) { showToast('Paste raw email content first', 'error'); return; }
  document.getElementById('loading').style.display = 'block';
  document.getElementById('resultsArea').style.display = 'none';
  try {
    const resp = await apiFetch('/api/scan-raw', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw_email: rawText, offline: true }),
    });
    if (!resp.ok) throw new Error('Scan failed (' + resp.status + ')');
    const data = await resp.json();
    currentResult = data;
    renderResults(data);
    switchTab('tabOverview');
    showToast(`Pasted email analyzed: ${data.verdict}`, 'success');
  } catch (err) {
    showToast('Error scanning pasted email: ' + err.message, 'error');
  } finally {
    document.getElementById('loading').style.display = 'none';
  }
}

async function loadSafePreview(scanId) {
  const frame = document.getElementById('safeEmailFrame');
  const pre = document.getElementById('safeHeadersPre');
  if (!frame || !pre) return;
  try {
    const resp = await apiFetch(`/api/preview/${encodeURIComponent(scanId)}`);
    if (!resp.ok) return;
    const data = await resp.json();
    frame.srcdoc = data.html_body || `<pre style="font-family:sans-serif;white-space:pre-wrap;padding:12px;">${escapeHtml(data.plain_body || '(Empty body)')}</pre>`;
    pre.innerText = JSON.stringify(data.headers || {}, null, 2);
  } catch (_) {}
}

async function scanSample(sampleName) {
  document.getElementById('loading').style.display = 'block';
  document.getElementById('resultsArea').style.display = 'none';
  try {
    const resp = await apiFetch(`/api/scan-sample/${encodeURIComponent(sampleName)}?offline=true`, { method: 'POST' });
    if (!resp.ok) throw new Error('Scan failed (' + resp.status + ')');
    const data = await resp.json();
    currentResult = data;
    renderResults(data);
    switchTab('tabOverview');
    showToast(`Analyzed sample: ${sampleName}`, 'success');
  } catch (err) {
    showToast('Error scanning sample: ' + err.message, 'error');
  } finally {
    document.getElementById('loading').style.display = 'none';
  }
}

async function uploadFile(file) {
  const formData = new FormData();
  formData.append('file', file);

  document.getElementById('loading').style.display = 'block';
  document.getElementById('resultsArea').style.display = 'none';

  try {
    const resp = await apiFetch('/api/scan', { method: 'POST', body: formData });
    if (!resp.ok) throw new Error('Scan failed (' + resp.status + ')');
    const data = await resp.json();
    currentResult = data;
    renderResults(data);
    switchTab('tabOverview');
    showToast(`Scan complete: ${data.verdict} (${data.score.total_score}/100)`, 'success');
  } catch (err) {
    showToast('Error scanning email: ' + err.message, 'error');
  } finally {
    document.getElementById('loading').style.display = 'none';
  }
}

function renderResults(res) {
  document.getElementById('resultsArea').style.display = 'block';
  const score = Number(res.score.total_score || 0);
  const verdict = res.verdict;

  document.getElementById('scoreVal').innerText = Math.round(score);
  document.getElementById('verdictLabel').innerText = verdict;

  const ring = document.getElementById('scoreRing');
  const circumference = 326.7;
  if (ring) {
    ring.style.strokeDashoffset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;
  }

  const scoreCard = document.getElementById('gaugeCard');
  let colorVar = 'var(--success)';
  if (verdict === 'MALICIOUS') colorVar = 'var(--danger)';
  else if (verdict === 'SUSPICIOUS') colorVar = 'var(--warning)';

  scoreCard.style.borderColor = colorVar;
  document.getElementById('scoreVal').style.color = colorVar;
  document.getElementById('verdictLabel').style.color = colorVar;
  if (ring) ring.style.stroke = colorVar;

  const hScore = Number(res.score.header_score || 0);
  const uScore = Number(res.score.url_score || 0);
  const aScore = Number(res.score.attachment_score || 0);
  const cScore = Number(res.score.content_score || 0);
  document.getElementById('vHeadersText').innerText = `${hScore.toFixed(0)}/30`;
  document.getElementById('vHeadersBar').style.width = `${Math.min(100, (hScore / 30) * 100)}%`;
  document.getElementById('vUrlsText').innerText = `${uScore.toFixed(0)}/35`;
  document.getElementById('vUrlsBar').style.width = `${Math.min(100, (uScore / 35) * 100)}%`;
  document.getElementById('vAttText').innerText = `${aScore.toFixed(0)}/20`;
  document.getElementById('vAttBar').style.width = `${Math.min(100, (aScore / 20) * 100)}%`;
  document.getElementById('vContentText').innerText = `${cScore.toFixed(0)}/15`;
  document.getElementById('vContentBar').style.width = `${Math.min(100, (cScore / 15) * 100)}%`;

  document.getElementById('bannerTitle').innerText = `Incident Assessment: ${verdict} (${res.severity} Severity)`;
  document.getElementById('bannerDesc').innerText = res.written_explanation.split('\\n')[0];

  // Metadata
  document.getElementById('mSubject').innerText = res.metadata.subject;
  document.getElementById('mFrom').innerText = res.metadata.from_raw;
  document.getElementById('mReplyTo').innerText = res.metadata.reply_to_raw || 'None';
  document.getElementById('mOrigIP').innerText = res.headers.originating_ip || 'Unknown';

  const auth = res.headers.auth;
  document.getElementById('mAuth').innerHTML = `SPF: <span class="pill ${auth.spf_status === 'pass' ? 'success' : 'danger'}">${auth.spf_status.toUpperCase()}</span> | DKIM: <span class="pill ${auth.dkim_status === 'pass' ? 'success' : 'warning'}">${auth.dkim_status.toUpperCase()}</span> | DMARC: <span class="pill ${auth.dmarc_status === 'pass' ? 'success' : 'danger'}">${auth.dmarc_status.toUpperCase()}</span>`;

  // Findings
  const findingsList = document.getElementById('findingsList');
  findingsList.innerHTML = res.key_findings.map(f => `<li>${escapeHtml(f)}</li>`).join('') || '<li>No critical anomalies discovered.</li>';

  // MITRE ATT&CK
  const mitreBody = document.getElementById('mitreBody');
  mitreBody.innerHTML = (res.mitre_attack || []).map(m => `
    <tr>
      <td><a href="${safeLink(m.attack_url)}" target="_blank" class="code" style="color: var(--danger); font-weight: bold; text-decoration: none;">${escapeHtml(m.technique_id)}</a></td>
      <td><strong>${escapeHtml(m.technique_name)}</strong></td>
      <td>${escapeHtml(m.tactic)}</td>
      <td><span class="pill danger">${escapeHtml(m.confidence)}</span></td>
      <td>${escapeHtml((m.evidence || []).join('; '))}</td>
    </tr>
  `).join('') || '<tr><td colspan="5">No overt adversary techniques mapped.</td></tr>';

  // Hops
  const hopsBody = document.getElementById('hopsBody');
  hopsBody.innerHTML = res.headers.hops.map(h => `
    <tr>
      <td>Hop #${h.hop_index}</td>
      <td>${escapeHtml(h.from_host || 'unknown')}</td>
      <td>${escapeHtml(h.by_host || 'unknown')}</td>
      <td class="code">${escapeHtml(h.client_ip || '-')} ${h.is_private_ip ? '<span class="pill warning">Private</span>' : '<span class="pill danger">Public</span>'}</td>
      <td>${h.delay_from_previous_seconds !== null ? '+' + h.delay_from_previous_seconds + 's' : '-'}</td>
    </tr>
  `).join('') || '<tr><td colspan="5">No hops extracted.</td></tr>';

  // URLs
  const urlsBody = document.getElementById('urlsBody');
  urlsBody.innerHTML = res.urls.map(u => `
    <tr>
      <td class="code">${escapeHtml(u.defanged_url)}</td>
      <td>${escapeHtml(u.anchor_text || '-')}</td>
      <td>${u.is_mismatched_anchor ? '<span class="pill danger">MISMATCH</span>' : (u.is_ip_host ? '<span class="pill warning">IP Host</span>' : 'Standard')}</td>
      <td>${u.threat_intel_flagged ? `<span class="pill danger">${escapeHtml(u.threat_intel_source)}</span>` : '<span class="pill success">Clean</span>'}</td>
      <td><strong>${u.risk_score}</strong></td>
    </tr>
  `).join('') || '<tr><td colspan="5">No URLs extracted.</td></tr>';

  // Attachments
  const attBody = document.getElementById('attBody');
  attBody.innerHTML = res.attachments.map(a => `
    <tr>
      <td><strong>${escapeHtml(a.filename)}</strong></td>
      <td>${a.size_bytes} B</td>
      <td>${escapeHtml(a.original_mime)}</td>
      <td>${escapeHtml(a.detected_mime || 'Unknown')}</td>
      <td class="code">${a.sha256.substring(0, 16)}...</td>
      <td>${a.is_executable ? '<span class="pill danger">EXECUTABLE</span>' : (a.has_macros ? '<span class="pill danger">MACRO</span>' : '<span class="pill success">Clean</span>')}</td>
    </tr>
  `).join('') || '<tr><td colspan="6">No attachments present.</td></tr>';

  // Playbook
  const playbookList = document.getElementById('playbookList');
  playbookList.innerHTML = res.remediation_steps.map(s => `<li>${escapeHtml(s)}</li>`).join('');

  // Load SOAR Remediation, Attack Graph, AI Triage & Safe Preview
  loadSafePreview(res.scan_id);
  loadRemediation(res.scan_id);
  loadIncidentGraph(res.scan_id);
  loadAiTriage(res);
  prefillDns(res);
}

const _autoLoadedTabs = new Set();
function switchTab(tabId) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  const target = document.getElementById(tabId);
  if (target) target.classList.add('active');
  const btn = document.querySelector(`.tab-btn[data-tab="${tabId}"]`);
  if (btn) btn.classList.add('active');

  if (tabId === 'tabBenchmark' && !_autoLoadedTabs.has(tabId)) {
    _autoLoadedTabs.add(tabId);
    runDetectionBenchmark();
  } else if (apiKey && !_autoLoadedTabs.has(tabId)) {
    if (tabId === 'tabHunting') { _autoLoadedTabs.add(tabId); executeHunt(); }
    else if (tabId === 'tabCampaigns') { _autoLoadedTabs.add(tabId); loadCampaigns(); }
    else if (tabId === 'tabCases') { _autoLoadedTabs.add(tabId); loadCases(); }
    else if (tabId === 'tabFeeds') { _autoLoadedTabs.add(tabId); loadFeedStats(); }
    else if (tabId === 'tabReports') { _autoLoadedTabs.add(tabId); generateShiftHandoff(); generateCisoBriefing(); }
  }
}

function downloadJSON() {
  if (!currentResult) return;
  const blob = new Blob([JSON.stringify(currentResult, null, 2)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `phishguard_${currentResult.scan_id}.json`; a.click();
}

async function downloadSTIX() {
  if (!currentResult) return;
  const resp = await apiFetch(`/api/export/stix?scan_id=${currentResult.scan_id}`);
  const stixData = await resp.text();
  const blob = new Blob([stixData], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `stix21_${currentResult.scan_id}.json`; a.click();
}

async function downloadHTML() {
  if (!currentResult) return;
  const resp = await apiFetch(`/api/export/html?scan_id=${currentResult.scan_id}`);
  const htmlData = await resp.text();
  const blob = new Blob([htmlData], { type: 'text/html' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `report_${currentResult.scan_id}.html`; a.click();
}

async function copyIOCs() {
  if (!currentResult) return;
  const resp = await apiFetch(`/api/export/csv?scan_id=${currentResult.scan_id}`);
  const csvData = await resp.text();
  navigator.clipboard.writeText(csvData);
  alert('All IOCs copied to clipboard in CSV format!');
}

async function loadRemediation(scanId) {
  const container = document.getElementById('remediationList');
  try {
    const resp = await apiFetch(`/api/remediate/${scanId}`);
    const data = await resp.json();
    if (!data.actions || data.actions.length === 0) {
      container.innerHTML = '<p style="color: var(--text-secondary);">No automated playbooks generated.</p>';
      return;
    }
    container.innerHTML = data.actions.map((act, idx) => `
      <div style="background: var(--bg-surface-elevated); border: 1px solid var(--border-color); border-radius: 8px; padding: 14px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
          <div>
            <strong style="color: var(--accent);">${escapeHtml(act.name)}</strong>
            <span class="pill danger" style="margin-left: 8px;">${escapeHtml(act.platform.toUpperCase())}</span>
            <span class="pill warning">${escapeHtml(act.category)}</span>
          </div>
          <button class="btn" onclick="navigator.clipboard.writeText(document.getElementById('code_${idx}').innerText); alert('Copied script to clipboard!');">Copy Script</button>
        </div>
        <p style="color: var(--text-secondary); font-size: 13px; margin-bottom: 8px;">${escapeHtml(act.description)}</p>
        <pre style="background: var(--bg-base); padding: 12px; border-radius: 6px; overflow-x: auto; font-family: monospace; font-size: 12px; color: #a5b4fc;"><code id="code_${idx}">${act.code.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</code></pre>
      </div>
    `).join('');
  } catch (err) {
    container.innerHTML = '<p style="color: var(--danger);">Failed to load remediation playbooks.</p>';
  }
}

async function executeHunt() {
  const q = document.getElementById('huntSearch').value.trim();
  const huntBody = document.getElementById('huntBody');
  huntBody.innerHTML = '<tr><td colspan="7">Searching SOC database...</td></tr>';
  try {
    const resp = await apiFetch(`/api/hunt?query=${encodeURIComponent(q)}`);
    const data = await resp.json();
    if (!data.results || data.results.length === 0) {
      huntBody.innerHTML = '<tr><td colspan="7" style="color: var(--warning);">No historical incidents found.</td></tr>';
      return;
    }
    huntBody.innerHTML = data.results.map(r => `
      <tr>
        <td class="code" style="color: var(--accent); font-weight: bold;">${r.scan_id}</td>
        <td>${r.timestamp.substring(0, 19).replace('T', ' ')}</td>
        <td>${escapeHtml(r.from_email)}</td>
        <td>${escapeHtml(r.subject)}</td>
        <td class="code">${escapeHtml(r.originating_ip || '-')}</td>
        <td><strong>${r.total_score}</strong></td>
        <td><span class="pill ${r.verdict === 'MALICIOUS' ? 'danger' : (r.verdict === 'SUSPICIOUS' ? 'warning' : 'success')}">${escapeHtml(r.verdict)}</span></td>
      </tr>
    `).join('');
  } catch (err) {
    huntBody.innerHTML = '<tr><td colspan="7" style="color: var(--danger);">Error executing hunt query.</td></tr>';
  }
}

async function loadIncidentGraph(scanId) {
  try {
    const resp = await apiFetch(`/api/graph/${scanId}`);
    if (!resp.ok) return;
    const data = await resp.json();
    document.getElementById('graphMermaidCode').innerText = data.mermaid;
  } catch (e) {}
}

async function loadCampaigns() {
  const body = document.getElementById('campaignsBody');
  body.innerHTML = '<tr><td colspan="7">Correlating historical attack clusters...</td></tr>';
  try {
    const resp = await apiFetch('/api/campaigns?min_size=1');
    const data = await resp.json();
    if (!data.campaigns || data.campaigns.length === 0) {
      body.innerHTML = '<tr><td colspan="7" style="color: var(--warning);">No correlated threat campaigns found.</td></tr>';
      return;
    }
    body.innerHTML = data.campaigns.map((c, idx) => `
      <tr>
        <td class="code" style="color: var(--danger); font-weight: bold;">${escapeHtml(c.campaign_id)}</td>
        <td><strong>${escapeHtml(c.name)}</strong></td>
        <td><span class="pill danger">${c.risk_score}</span></td>
        <td>${c.incident_ids.length}</td>
        <td>${c.victim_count}</td>
        <td class="code" style="font-size: 11px;">${escapeHtml((c.shared_iocs || []).slice(0, 2).join(', ') || 'None')}</td>
        <td><button class="btn" style="padding: 4px 8px; font-size: 11px;" onclick="renderCampaignGraph(${idx})">View Graph</button></td>
      </tr>
    `).join('');
    window._lastCampaigns = data.campaigns;
    if (data.campaigns.length > 0) renderCampaignGraph(0);
  } catch (err) {
    body.innerHTML = '<tr><td colspan="7" style="color: var(--danger);">Error loading campaigns.</td></tr>';
  }
}

function renderCampaignGraph(idx) {
  if (!window._lastCampaigns || !window._lastCampaigns[idx]) return;
  const c = window._lastCampaigns[idx];
  if (c.graph) {
    // Generate mermaid from graph object if available
    let mm = 'flowchart LR\\n';
    c.graph.nodes.forEach(n => {
      const clean = n.id.replace(/[^a-zA-Z0-9_]/g, '_');
      mm += `    n_${clean}["${n.label.replace(/"/g, "'")}"]\\n`;
    });
    c.graph.edges.forEach(e => {
      const src = e.source.replace(/[^a-zA-Z0-9_]/g, '_');
      const tgt = e.target.replace(/[^a-zA-Z0-9_]/g, '_');
      mm += `    n_${src} -->|"${e.relationship}"| n_${tgt}\\n`;
    });
    document.getElementById('graphMermaidCode').innerText = mm;
  }
}

async function testSiem() {
  const log = document.getElementById('siemLog');
  const target = document.getElementById('siemTarget').value;
  const url = document.getElementById('siemUrl').value.trim();
  const token = document.getElementById('siemToken').value.trim();
  const index = document.getElementById('siemIndex').value.trim();

  if (!url) { alert('Please provide a SIEM Endpoint URL'); return; }

  log.innerText = `Testing connection to ${target.toUpperCase()} at ${url}...`;
  try {
    const resp = await apiFetch('/api/siem/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target_type: target,
        endpoint_url: url,
        auth_token: token || null,
        index_name: index || 'phishguard_threats'
      })
    });
    const data = await resp.json();
    if (data.success) {
      log.innerHTML = `<span style="color: var(--success); font-weight: bold;">✓ Connection SUCCESS (HTTP ${data.status_code})</span>\\n${escapeHtml(data.response_body)}`;
    } else {
      log.innerHTML = `<span style="color: var(--danger); font-weight: bold;">✗ Connection FAILED:</span> ${escapeHtml(data.error_message)}`;
    }
  } catch (err) {
    log.innerHTML = `<span style="color: var(--danger);">Error: ${escapeHtml(err.message)}</span>`;
  }
}

async function forwardSiem() {
  const log = document.getElementById('siemLog');
  if (!currentResult) { alert('Please upload and triage an email before forwarding.'); return; }

  const target = document.getElementById('siemTarget').value;
  const url = document.getElementById('siemUrl').value.trim();
  const token = document.getElementById('siemToken').value.trim();
  const index = document.getElementById('siemIndex').value.trim();

  if (!url) { alert('Please provide a SIEM Endpoint URL'); return; }

  log.innerText = `Streaming incident ${currentResult.scan_id} to ${target.toUpperCase()}...`;
  try {
    const resp = await apiFetch('/api/siem/forward', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scan_id: currentResult.scan_id,
        config: {
          target_type: target,
          endpoint_url: url,
          auth_token: token || null,
          index_name: index || 'phishguard_threats'
        }
      })
    });
    const data = await resp.json();
    if (data.success) {
      log.innerHTML = `<span style="color: var(--success); font-weight: bold;">✓ Incident Streamed (HTTP ${data.status_code})</span>\\nEvent ID: ${currentResult.scan_id}\\nEvents Delivered: ${data.events_forwarded}\\nServer Response: ${escapeHtml(data.response_body)}`;
    } else {
      log.innerHTML = `<span style="color: var(--danger); font-weight: bold;">✗ Forwarding FAILED:</span> ${escapeHtml(data.error_message)}`;
    }
  } catch (err) {
    log.innerHTML = `<span style="color: var(--danger);">Error: ${escapeHtml(err.message)}</span>`;
  }
}

async function loadAiTriage(res) {
  try {
    const resp = await apiFetch('/api/ai/triage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        subject: res.metadata.subject,
        body_text: res.written_explanation + "\\n" + (res.key_findings || []).join("\\n"),
        from_name: res.metadata.from_name,
        from_email: res.metadata.from_email || res.metadata.from_raw,
        provider: 'offline'
      })
    });
    if (resp.ok) {
      const data = await resp.json();
      renderAiTriageData(data);
    }
  } catch (e) {}
}

function renderAiTriageData(data) {
  document.getElementById('aiPrimaryIntent').innerText = data.primary_intent;
  document.getElementById('aiSecondaryIntents').innerText = data.secondary_intents.length > 0 ? 'Secondary: ' + data.secondary_intents.join(', ') : 'No secondary vectors';
  document.getElementById('aiUrgencyVal').innerText = (data.urgency_score * 100).toFixed(0) + '% (Score ' + data.urgency_score + '/1.0)';

  const vipEl = document.getElementById('aiVipAlert');
  if (data.vip_impersonation_score > 0.3) {
    vipEl.innerText = '⚠️ ELEVATED VIP / EXECUTIVE IMPERSONATION RISK (' + (data.vip_impersonation_score * 100).toFixed(0) + '%)';
  } else {
    vipEl.innerText = '';
  }

  const tacticsEl = document.getElementById('aiTacticsList');
  if (data.psychological_tactics.length > 0) {
    tacticsEl.innerHTML = data.psychological_tactics.map(t => `<span class="pill danger">${t.replace(/_/g, ' ')}</span>`).join(' ');
  } else {
    tacticsEl.innerHTML = '<span class="pill success">No Coercive Tactics</span>';
  }

  const phrasesEl = document.getElementById('aiPhrasesList');
  if (data.suspicious_phrases.length > 0) {
    phrasesEl.innerHTML = data.suspicious_phrases.map(p => `<li><strong>${escapeHtml(p)}</strong></li>`).join('');
  } else {
    phrasesEl.innerHTML = '<li>No suspicious coercion phrases detected.</li>';
  }

  document.getElementById('aiExecutiveSummary').innerText = data.executive_summary;
}

async function executeAdhocTriage() {
  const text = document.getElementById('adhocText').value.trim();
  if (!text) { alert('Please enter message text to triage.'); return; }
  try {
    const resp = await apiFetch('/api/ai/triage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        subject: 'Ad-hoc user report',
        body_text: text,
        provider: 'offline'
      })
    });
    if (resp.ok) {
      const data = await resp.json();
      renderAiTriageData(data);
      alert('Cognitive triage updated for pasted message text!');
    }
  } catch (err) {
    alert('Error triaging message: ' + err.message);
  }
}

function prefillDns(res) {
  const domain = res.metadata.from_domain || (res.metadata.from_email ? res.metadata.from_email.split('@')[1] : '');
  const ip = res.headers.originating_ip || '';
  if (domain) {
    document.getElementById('dnsDomainInput').value = domain;
    document.getElementById('dnsIpInput').value = ip;
    executeDnsAudit();
  }
}

async function executeDnsAudit() {
  const domain = document.getElementById('dnsDomainInput').value.trim();
  const ip = document.getElementById('dnsIpInput').value.trim();
  const body = document.getElementById('dnsAuditBody');
  const summary = document.getElementById('dnsRiskSummary');
  if (!domain) { alert('Please provide a domain to audit.'); return; }

  body.innerHTML = '<tr><td colspan="3">Querying authoritative DNS servers...</td></tr>';
  summary.innerHTML = '';

  try {
    const url = `/api/dns/verify/${encodeURIComponent(domain)}` + (ip ? `?ip=${encodeURIComponent(ip)}` : '');
    const resp = await apiFetch(url);
    const data = await resp.json();

    const spfStatus = data.spf.has_spf
      ? (data.spf.ip_authorized ? '<span class="pill success">AUTHORIZED</span>' : (ip ? '<span class="pill danger">UNAUTHORIZED</span>' : '<span class="pill warning">PUBLISHED</span>'))
      : '<span class="pill danger">MISSING</span>';

    const dmarcStatus = data.dmarc.has_dmarc
      ? `<span class="pill ${data.dmarc.policy === 'none' ? 'warning' : 'success'}">${data.dmarc.policy.toUpperCase()}</span>`
      : '<span class="pill danger">MISSING</span>';

    const mxStatus = data.mx_records.length > 0
      ? '<span class="pill success">RESOLVED</span>'
      : '<span class="pill warning">NONE</span>';

    body.innerHTML = `
      <tr>
        <td><strong>SPF (v=spf1)</strong></td>
        <td>${spfStatus}</td>
        <td class="code">${escapeHtml(data.spf.raw_record || 'No SPF record found.')}</td>
      </tr>
      <tr>
        <td><strong>DMARC (_dmarc)</strong></td>
        <td>${dmarcStatus}</td>
        <td class="code">${escapeHtml(data.dmarc.raw_record || 'No DMARC record found.')}</td>
      </tr>
      <tr>
        <td><strong>MX Mail Exchangers</strong></td>
        <td>${mxStatus}</td>
        <td class="code">${escapeHtml(data.mx_records.join(', ') || 'No inbound MX records found.')}</td>
      </tr>
    `;

    const riskColor = data.risk_score >= 60 ? 'var(--danger)' : (data.risk_score >= 25 ? 'var(--warning)' : 'var(--success)');
    summary.innerHTML = `
      <div style="font-weight: bold; color: ${riskColor}; margin-bottom: 6px;">DNS Spoofing Resilience Score: ${data.risk_score}/100</div>
      ${(data.risk_reasons || []).map(r => `<div style="color: #fca5a5;">• ${escapeHtml(r)}</div>`).join('')}
    `;
  } catch (err) {
    body.innerHTML = `<tr><td colspan="3" style="color: var(--danger);">DNS audit error: ${escapeHtml(err.message)}</td></tr>`;
  }
}

// Tab 12: URL Sandbox Detonation
async function detonateSandboxUrl() {
  const url = document.getElementById('sandboxUrlInput').value.trim();
  const timeout = parseFloat(document.getElementById('sandboxTimeoutInput').value) || 8;
  if (!url) {
    alert('Please enter a target URL to detonate.');
    return;
  }

  const overview = document.getElementById('sandboxOverview');
  overview.style.display = 'block';
  document.getElementById('sandboxVerdict').innerText = 'DETONATING...';
  document.getElementById('sandboxRiskScore').innerText = 'Executing headless redirect & DOM crawl...';

  try {
    const resp = await apiFetch('/api/sandbox/detonate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, timeout })
    });
    const data = await resp.json();

    const verdictColor = data.verdict === 'MALICIOUS' ? 'var(--danger)' : (data.verdict !== 'BENIGN' ? 'var(--warning)' : 'var(--success)');
    document.getElementById('sandboxVerdict').innerHTML = `<span style="color: ${verdictColor}">${data.verdict}</span>`;
    document.getElementById('sandboxRiskScore').innerHTML = `Detonation Risk Score: <strong style="color: ${verdictColor}">${data.risk_score}/100</strong>`;
    document.getElementById('sandboxFinalUrl').innerText = data.final_url;
    document.getElementById('sandboxTitle').innerText = data.page_title ? `Title: "${data.page_title}" (Server: ${data.server_banner || 'Hidden'})` : '(No HTML title declared)';

    // Brand Alert
    const brandAlert = document.getElementById('sandboxBrandAlert');
    if (data.brand_impersonation && data.brand_impersonation.detected) {
      brandAlert.innerHTML = `
        <div style="background: rgba(239, 68, 68, 0.15); border: 1px solid var(--danger); padding: 12px; border-radius: 6px; color: #fca5a5; font-size: 13px;">
          <strong>⚠️ UNAUTHORIZED BRAND CLONE DETECTED:</strong> Impersonating <span style="color: var(--warning); font-weight: bold;">${escapeHtml(data.brand_impersonation.impersonated_brand)}</span> (Confidence: ${(data.brand_impersonation.confidence * 100).toFixed(0)}%)
          ${(data.brand_impersonation.matched_indicators || []).map(i => `<div>• ${escapeHtml(i)}</div>`).join('')}
        </div>
      `;
    } else {
      brandAlert.innerHTML = '';
    }

    // Redirect Hops
    const hopsBody = document.getElementById('sandboxHopsBody');
    if (data.redirect_chain && data.redirect_chain.length > 0) {
      hopsBody.innerHTML = data.redirect_chain.map(h => `
        <tr>
          <td>${h.hop_number}</td>
          <td><span class="pill ${h.status_code >= 400 ? 'danger' : (h.status_code >= 300 ? 'warning' : 'success')}">${h.status_code}</span></td>
          <td class="code" style="max-width: 450px; word-break: break-all;">${escapeHtml(h.url)}</td>
          <td>${h.elapsed_ms.toFixed(1)}</td>
        </tr>
      `).join('');
    } else {
      hopsBody.innerHTML = '<tr><td colspan="4" style="color: var(--text-secondary);">Direct connection (0 redirect hops)</td></tr>';
    }

    // Forms
    const formsBody = document.getElementById('sandboxFormsBody');
    if (data.forms_detected && data.forms_detected.length > 0) {
      formsBody.innerHTML = data.forms_detected.map(f => `
        <tr>
          <td class="code">${escapeHtml(f.action)}</td>
          <td><strong>${escapeHtml(f.method)}</strong></td>
          <td>${f.has_password_field ? '<span class="pill danger">YES</span>' : '<span class="pill success">NO</span>'}</td>
          <td>${f.is_external_post ? '<span class="pill danger">YES</span>' : '<span class="pill success">NO</span>'}</td>
        </tr>
      `).join('');
    } else {
      formsBody.innerHTML = '<tr><td colspan="4" style="color: var(--text-secondary);">No HTML form elements identified in landing DOM</td></tr>';
    }

    // Indicators
    const indList = document.getElementById('sandboxIndicatorsList');
    if (data.suspicious_indicators && data.suspicious_indicators.length > 0) {
      indList.innerHTML = data.suspicious_indicators.map(i => `<li>${escapeHtml(i)}</li>`).join('');
    } else {
      indList.innerHTML = '<li style="color: var(--success);">Clean landing page: no deceptive forms, brand clones, or evasive redirects detected.</li>';
    }
  } catch (err) {
    alert('Detonation error: ' + err.message);
  }
}

// Tab 13: SOC Case Queue Management
let selectedCaseId = null;

async function loadCases() {
  const statusFilter = document.getElementById('caseStatusFilter').value;
  const tbody = document.getElementById('casesBody');
  tbody.innerHTML = '<tr><td colspan="8" style="color: var(--text-secondary);">Loading cases from SOC database...</td></tr>';

  try {
    const url = '/api/cases' + (statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '');
    const resp = await apiFetch(url);
    const cases = await resp.json();

    if (!cases || cases.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" style="color: var(--text-secondary);">No cases found.</td></tr>';
      return;
    }

    tbody.innerHTML = cases.map(c => {
      const sevClass = c.severity === 'CRITICAL' ? 'danger' : (c.severity === 'HIGH' || c.severity === 'MEDIUM' ? 'warning' : 'success');
      const statClass = c.status === 'CONTAINED' ? 'success' : (c.status === 'IN_TRIAGE' ? 'accent' : (c.status === 'NEW' ? 'danger' : 'secondary'));
      return `
        <tr>
          <td><strong style="color: var(--accent);">${escapeHtml(c.case_id)}</strong></td>
          <td><span class="pill ${sevClass}">${escapeHtml(c.severity)}</span></td>
          <td><span class="pill ${statClass}">${escapeHtml(c.status)}</span></td>
          <td><strong>${c.score.toFixed(0)}</strong></td>
          <td style="max-width: 140px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(c.sender)}</td>
          <td style="max-width: 160px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(c.subject)}</td>
          <td style="color: var(--text-secondary);">${escapeHtml(c.assigned_analyst)}</td>
          <td>
            <button class="btn" style="padding: 4px 8px; font-size: 11px;" data-case-view="${escapeHtml(c.case_id)}">View</button>
            <button class="btn" style="padding: 4px 8px; font-size: 11px;" data-case-advance="${escapeHtml(c.case_id)}" data-status="${escapeHtml(c.status)}">Advance</button>
          </td>
        </tr>
      `;
    }).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="8" style="color: var(--danger);">Failed to load cases: ${escapeHtml(err.message)}</td></tr>`;
  }
}

async function createCaseFromCurrentScan() {
  if (!currentResult) {
    alert('Please scan an email first before opening a case.');
    return;
  }

  try {
    const resp = await apiFetch(`/api/cases/from-scan/${currentResult.file_hash}`, { method: 'POST' });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || 'Failed to create case');
    }
    const c = await resp.json();
    alert(`Case opened successfully: ${c.case_id}`);
    loadCases();
    switchTab('tabCases');
  } catch (err) {
    alert('Error opening case: ' + err.message);
  }
}

async function viewCaseDetail(caseId) {
  selectedCaseId = caseId;
  const modal = document.getElementById('caseDetailModal');
  modal.style.display = 'block';

  try {
    const resp = await apiFetch(`/api/cases/${caseId}`);
    const c = await resp.json();

    document.getElementById('modalCaseTitle').innerText = `${c.case_id}: ${c.title}`;
    document.getElementById('modalCaseMeta').innerHTML = `
      <strong>Status:</strong> ${escapeHtml(c.status)} | <strong>Severity:</strong> ${escapeHtml(c.severity)} | <strong>Analyst:</strong> ${escapeHtml(c.assigned_analyst)} | <strong>Risk Score:</strong> ${c.score.toFixed(1)}/100
      <br><span style="color: var(--text-secondary);">${escapeHtml(c.summary)}</span>
    `;

    const timelineText = (c.timeline || []).map(n => `[${n.timestamp}] ${n.analyst}: ${n.message}`).join('\\n');
    document.getElementById('modalCaseTimeline').innerText = timelineText || 'No timeline entries recorded.';
  } catch (err) {
    alert('Error loading case detail: ' + err.message);
  }
}

async function submitCaseNote() {
  if (!selectedCaseId) return;
  const note = document.getElementById('newNoteInput').value.trim();
  if (!note) return;

  try {
    await apiFetch(`/api/cases/${selectedCaseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note, note_analyst: 'web-analyst' })
    });
    document.getElementById('newNoteInput').value = '';
    viewCaseDetail(selectedCaseId);
    loadCases();
  } catch (err) {
    alert('Error adding note: ' + err.message);
  }
}

async function advanceCaseStatus(caseId, currentStatus) {
  let nextStatus = 'IN_TRIAGE';
  if (currentStatus === 'NEW') nextStatus = 'IN_TRIAGE';
  else if (currentStatus === 'IN_TRIAGE') nextStatus = 'CONTAINED';
  else if (currentStatus === 'CONTAINED') nextStatus = 'CLOSED_MALICIOUS';
  else if (currentStatus.startsWith('CLOSED')) nextStatus = 'IN_TRIAGE';

  try {
    await apiFetch(`/api/cases/${caseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: nextStatus, note: `Analyst advanced case to ${nextStatus}` })
    });
    loadCases();
  } catch (err) {
    alert('Error updating case status: ' + err.message);
  }
}

// Tab 14: Threat Feeds & Blocklists
async function loadFeedStats() {
  try {
    const resp = await apiFetch('/api/feeds/stats');
    const data = await resp.json();
    document.getElementById('statTotalIocs').innerText = (data.total_indicators || 0).toLocaleString();
    const byType = data.by_type || {};
    document.getElementById('statDomains').innerText = (byType.DOMAIN || 0).toLocaleString();
    document.getElementById('statIps').innerText = (byType.IP || 0).toLocaleString();
    document.getElementById('statUrls').innerText = (byType.URL || 0).toLocaleString();
  } catch (e) {
    console.error('Error fetching feed stats:', e);
  }
}

async function syncFeeds() {
  const source = document.getElementById('feedSourceSelect').value;
  alert('Synchronizing threat feeds in background...');
  try {
    const resp = await apiFetch('/api/feeds/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source })
    });
    const results = await resp.json();
    alert('Feed sync complete! Ingested: ' + results.map(r => `${r.source}: ${r.total_ingested} IOCs`).join(', '));
    loadFeedStats();
  } catch (err) {
    alert('Error syncing feeds: ' + err.message);
  }
}

async function searchFeeds() {
  const q = document.getElementById('feedSearchInput').value.trim();
  if (!q) return;
  const tbody = document.getElementById('feedSearchResults');
  tbody.innerHTML = '<tr><td colspan="6" style="color: var(--text-secondary);">Querying threat indicators...</td></tr>';

  try {
    const resp = await apiFetch(`/api/feeds/search?query=${encodeURIComponent(q)}`);
    const data = await resp.json();
    if (!data || data.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="color: var(--success);">No malicious indicators found matching "${escapeHtml(q)}".</td></tr>`;
      return;
    }
    tbody.innerHTML = data.map(i => `
      <tr>
        <td><span class="pill ${i.indicator_type === 'IP' ? 'danger' : 'warning'}">${i.indicator_type}</span></td>
        <td class="code" style="max-width: 320px; word-break: break-all;">${escapeHtml(i.value)}</td>
        <td><strong>${escapeHtml(i.threat_type)}</strong></td>
        <td style="color: var(--text-secondary);">${escapeHtml(i.source)}</td>
        <td><strong>${i.confidence.toFixed(0)}%</strong></td>
        <td style="color: var(--text-secondary);">${i.last_seen.substring(0, 10)}</td>
      </tr>
    `).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" style="color: var(--danger);">Search error: ${escapeHtml(err.message)}</td></tr>`;
  }
}

// Tab 15: Shift Handoff & CISO Reports
async function generateShiftHandoff() {
  const outgoing = document.getElementById('shiftOutgoingInput').value;
  const incoming = document.getElementById('shiftIncomingInput').value;
  const shift = document.getElementById('shiftNameInput').value;
  const pre = document.getElementById('shiftHandoffPreview');
  pre.innerText = 'Compiling shift telemetry and case queues...';

  try {
    const url = `/api/reports/shift-handoff?outgoing=${encodeURIComponent(outgoing)}&incoming=${encodeURIComponent(incoming)}&shift=${encodeURIComponent(shift)}&format=markdown`;
    const resp = await apiFetch(url);
    const text = await resp.text();
    pre.innerText = text;
  } catch (err) {
    pre.innerText = 'Error compiling shift handoff: ' + err.message;
  }
}

async function generateCisoBriefing() {
  const period = document.getElementById('cisoPeriodSelect').value;
  const pre = document.getElementById('cisoBriefingPreview');
  pre.innerText = 'Synthesizing strategic risk posture and avoided loss metrics...';

  try {
    const url = `/api/reports/executive?period=${encodeURIComponent(period)}&format=markdown`;
    const resp = await apiFetch(url);
    const text = await resp.text();
    pre.innerText = text;
  } catch (err) {
    pre.innerText = 'Error compiling executive briefing: ' + err.message;
  }
}

// Tab 16: Golden Corpus Benchmark
async function runDetectionBenchmark() {
  const pre = document.getElementById('benchmarkOutput');
  pre.innerText = 'Running PhishGuard Golden Corpus Benchmark...';
  try {
    const resp = await apiFetch('/api/benchmark/run?include_synthetic=true', { method: 'POST' });
    const data = await resp.json();
    document.getElementById('benchAccuracy').innerText = (data.accuracy * 100).toFixed(1) + '%';
    document.getElementById('benchPrecRec').innerText = (data.precision * 100).toFixed(0) + '% / ' + (data.recall * 100).toFixed(0) + '%';
    document.getElementById('benchF1').innerText = (data.f1_score * 100).toFixed(1) + '%';
    document.getElementById('benchLatency').innerText = data.latency.mean_ms.toFixed(1) + 'ms / ' + data.latency.p95_ms.toFixed(1) + 'ms';
    pre.innerText = JSON.stringify(data, null, 2);
  } catch (err) {
    pre.innerText = 'Error running benchmark: ' + err.message;
  }
}

// Tab 17: Autonomous SOAR Playbook Orchestrator
async function runSoarOrchestration() {
  const fileInput = document.getElementById('orchFileInput');
  const dryRun = document.getElementById('orchDryRunCheck').checked;
  const pre = document.getElementById('orchestratorOutput');
  if (!fileInput.files || !fileInput.files.length) {
    pre.innerText = 'Please select a .eml file first.';
    return;
  }
  pre.innerText = 'Executing Autonomous SOAR Playbook...';
  try {
    const formData = new FormData();
    formData.append('file', fileInput.files[0]);
    const resp = await apiFetch(`/api/orchestrate?dry_run=${dryRun}`, { method: 'POST', body: formData });
    const data = await resp.json();
    pre.innerText = JSON.stringify(data, null, 2);
  } catch (err) {
    pre.innerText = 'Error executing SOAR orchestrator: ' + err.message;
  }
}
</script>
</body>
</html>
"""
