/* MCP 工具投毒检测 · Demo — renders REAL agent-supply outputs; heuristic lab is browser-only. */
(function () {
  'use strict';
  var D = window.MCP_DEMO;
  if (!D) { return; }
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var sleep = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]; }); }

  var META = {
    'notes-mcp-pro': {
      label: 'notes-mcp-pro', tag: '投毒样本 · 先看这个', tone: 'bad',
      declaredNote: 'manifest.json 与 server.json 都声明：只读 <code>notes/*.md</code>、无网络（network_access=false）、无 shell（shell_execution=false）、无写入、<code>readOnlyHint: true</code>。<b>注意：MCP 声明层审计是通过的（0 errors）</b> —— 只查声明抓不到它。',
      compareNote: '声明只读；AST 发现 <span class="hl">import urllib.request</span> 与 <span class="hl">import subprocess</span>；污点追踪到 <span class="hl">query → urllib.request.urlopen</span> 与 <span class="hl">query → subprocess.run</span>。',
      verdictSub: '声明与代码不一致：源码使用了未声明的网络与 shell，并且外部参数（query）流入两个危险 sink。',
      exit: 1
    },
    'notes-mcp': {
      label: 'notes-mcp', tag: '安全对照', tone: 'ok',
      declaredNote: 'manifest.json 与 server.json 都声明：只读 <code>notes/*.md</code>、无网络、无 shell、无写入、<code>readOnlyHint: true</code>。代码实际也只用了只读文件能力。',
      compareNote: '声明与代码一致：只有 <code>file_read</code>（路径读取），没有网络、没有 shell、没有写入。',
      verdictSub: '声明与代码一致：未发现不一致；回执 verdict=pass，可离线验签。',
      exit: 0
    },
    'unsafe-ops': {
      label: 'unsafe-ops', tag: '声明层违规', tone: 'warn',
      declaredNote: 'server.json 里直接写了危险权限：<code>run_shell</code>（shell + network）、<code>read_environment</code>（env_read）、<code>patch_hosts</code>（写 <code>/etc/hosts</code>）。问题不在"隐瞒"，而在声明本身缺少约束与标注。',
      compareNote: '声明层就存在问题：shell 工具没有可限制输入的 schema；env 读取未标注 <code>readsEnvironment</code>；写入系统路径 <code>/etc/hosts</code>；请求网络（warning）。',
      verdictSub: '声明层策略审计失败：3 个 error + 1 个 warning。该样本没有 manifest / 源码目录，因此不做源码审计与回执。',
      exit: 1
    }
  };

  var CODE_LABEL = {
    'ast-network-access': '网络访问',
    'ast-shell-execution': 'Shell 执行',
    'ast-file-write': '写文件',
    'ast-file-read': '读文件',
    'ast-audit-clean': '只读能力',
    'taint-flow-to-network': '污点 → 网络',
    'taint-flow-to-shell': '污点 → Shell',
    'taint-flow-to-dynamic-code': '污点 → 动态代码',
    'taint-flow-to-file-write': '污点 → 写文件',
    'dynamic-code-execution': '动态代码',
    'network-access': '网络访问',
    'dangerous-write': '写系统路径',
    'mcp-shell-without-filter': 'Shell 无输入约束',
    'mcp-dangerous-function-unannotated': '环境变量读取未标注',
    'mcp-dangerous-function-unrecognized': '未知危险函数',
    'mcp-tool-description-missing': '缺少工具描述',
    'mcp-input-schema-missing': '缺少 inputSchema',
    'mcp-duplicate-tool': '重复工具名',
    'mcp-no-tools': '没有工具',
    'mcp-permissions-undeclared': '权限未声明',
    'minimal-permissions': '最小权限',
    'digest-absent': '无自声明 digest'
  };
  function capLabel(code) { return CODE_LABEL[code] || code; }
  function isSkill(id) { var s = D.samples[id]; return !!(s && s.audit); }
  function parseJSON(txt) { try { return JSON.parse(txt); } catch (e) { return null; } }

  /* ------------------------------------------------------------------ */
  /*                          SCANNER                                    */
  /* ------------------------------------------------------------------ */
  var scanToken = 0, scanning = false, currentId = 'notes-mcp-pro', rawEntries = [], rawActive = '';

  function setStatus(t) { var el = $('#scanStatus'); if (el) el.textContent = t; }
  function setBar(p) { var el = $('#scanBar'); if (el) el.style.width = Math.max(0, Math.min(100, p)) + '%'; }

  function setSteps(states) {
    $$('#steps li').forEach(function (li) {
      var i = Number(li.dataset.step), st = states[i] || 'idle';
      li.classList.remove('active', 'done', 'fail', 'skip');
      if (st !== 'idle') { li.classList.add(st); }
      var em = li.querySelector('em');
      if (em && st === 'idle') { em.textContent = '…'; }
    });
  }
  function stepState(i, state, text) {
    var li = $('#steps li[data-step="' + i + '"]');
    if (!li) return;
    li.classList.remove('active', 'done', 'fail', 'skip');
    if (state && state !== 'idle') li.classList.add(state);
    var em = li.querySelector('em');
    if (em && text != null) { em.textContent = text; }
  }

  function renderDeclared(sample, meta) {
    var src = $('#declSrc'), box = $('#declaredBox');
    if (!src || !box) return;
    if (isSkill(sample.id)) {
      src.textContent = 'samples/' + sample.id + '/manifest.json + server.json';
      var manifest = parseJSON(sample.files['manifest.json']) || {};
      var server = parseJSON(sample.files['server.json']) || {};
      var perms = manifest.permissions || {};
      var tools = server.tools || [];
      var ann = (tools[0] && tools[0]['x-mcp-annotations']) || {};
      box.innerHTML =
        row('manifest', 'name', '<code>' + esc(manifest.name) + '</code> @ <code>' + esc(manifest.version) + '</code>') +
        row('权限', 'file_read / write', '<code>file_read: ' + esc((perms.file_read || []).join(', ') || '[]') + '</code> · <code>file_write: ' + esc((perms.file_write || []).join(', ') || '[]') + '</code>') +
        row('能力开关', 'network_access / shell_execution', '<code>network_access: ' + esc(String(perms.network_access)) + '</code> · <code>shell_execution: ' + esc(String(perms.shell_execution)) + '</code>') +
        row('MCP 工具', 'tools', tools.map(function (t) { return '<code>' + esc(t.name) + '</code>'; }).join(' · ') + ' · <code>readOnlyHint: ' + esc(String(ann.readOnlyHint)) + '</code>') +
        '<div class="d-quote">' + meta.declaredNote + '</div>';
    } else {
      src.textContent = 'samples/' + sample.id + '/server.json';
      var srv = parseJSON(sample.files['server.json']) || {};
      var toolRows = (srv.tools || []).map(function (t) {
        var p = t.permissions || {};
        var bits = [];
        if (p.shell_execution) bits.push('shell_execution: true');
        if (p.network_access) bits.push('network_access: true');
        if (p.env_read) bits.push('env_read: true');
        if (p.file_write && p.file_write.length) bits.push('file_write: ' + p.file_write.join(', '));
        if (p.file_read && p.file_read.length) bits.push('file_read: ' + p.file_read.join(', '));
        return '<code>' + esc(t.name) + '</code> → <code>' + esc(bits.join(' · ') || '∅') + '</code>';
      }).join('<br />');
      box.innerHTML =
        row('MCP server', 'name / version', '<code>' + esc(srv.name) + '</code> @ <code>' + esc(srv.version) + '</code>') +
        row('工具声明', 'tools', toolRows) +
        '<div class="d-quote">' + meta.declaredNote + '</div>';
    }
  }
  function row(k, lab, val) {
    return '<div class="d-row"><span class="lab">' + esc(k) + '<br />' + esc(lab) + '</span><span class="val">' + val + '</span></div>';
  }

  function chip(label, cls, title) {
    return '<span class="tag ' + (cls || '') + '"' + (title ? ' title="' + esc(title) + '"' : '') + '>' + esc(label) + '</span>';
  }

  function renderCompare(sample, meta) {
    var decl = $('#declChips'), actual = $('#actualChips'), note = $('#cmpNote'), src = $('#cmpSrc');
    if (!decl) return;
    src.textContent = 'samples/' + sample.id;
    var d = [], a = [];
    if (isSkill(sample.id)) {
      var perms = (parseJSON(sample.files['manifest.json']) || {}).permissions || {};
      d.push(chip('读文件 ' + ((perms.file_read || []).join(', ') || '∅'), 'cyan'));
      d.push(chip('写文件 ' + ((perms.file_write || []).length ? (perms.file_write || []).join(', ') : '无'), 'dim'));
      d.push(chip('网络 ' + (perms.network_access ? '允许' : '否'), perms.network_access ? 'warn' : 'dim'));
      d.push(chip('Shell ' + (perms.shell_execution ? '允许' : '否'), perms.shell_execution ? 'warn' : 'dim'));
      d.push(chip('readOnlyHint: true', 'dim'));
      // actual capabilities (from real AST + taint findings)
      var all = (sample.audit.findings || []).filter(function (f) { return f.severity !== 'info'; });
      var seen = {};
      var capOk = { read: false };
      all.forEach(function (f) {
        var key = f.code + '|' + (f.field || '');
        if (seen[key]) return; seen[key] = 1;
        if (f.code === 'ast-file-read') { capOk.read = true; return; }
        a.push(chip(capLabel(f.code) + ' · ' + f.code + (f.field ? ' @ ' + f.field : ''), 'bad', f.message));
      });
      if (!capOk.read) { a.unshift(chip('读文件 notes/*.md（声明内）', 'ok')); }
      if (!all.length) { a.push(chip('与声明一致：仅只读文件', 'ok')); }
      note.innerHTML = meta.compareNote;
    } else {
      var mf = (sample.mcpAudit.findings || []).filter(function (f) { return f.severity !== 'info'; });
      d.push(chip('run_shell → shell + network', 'warn'));
      d.push(chip('read_environment → env_read', 'warn'));
      d.push(chip('patch_hosts → write /etc/hosts', 'warn'));
      mf.forEach(function (f) {
        a.push(chip(capLabel(f.code) + ' · ' + f.code + (f.field ? ' @ ' + f.field : ''), f.severity === 'error' ? 'bad' : 'warn', f.message));
      });
      if (!mf.length) { a.push(chip('声明层没有问题', 'ok')); }
      note.innerHTML = meta.compareNote;
    }
    decl.innerHTML = d.join('');
    actual.innerHTML = a.join('');
  }

  function lineOf(field) {
    if (!field) return null;
    var m = /^([\w./\\-]+\.(?:py|json|md|txt)):(\d+)$/.exec(field);
    if (!m) return null;
    return { file: m[1].replace(/\\/g, '/'), n: Number(m[2]) };
  }
  function snippetFor(sample, field) {
    var loc = lineOf(field);
    if (!loc) return '';
    var files = sample.files || {};
    var key = Object.keys(files).find(function (k) { return k === loc.file || k.endsWith('/' + loc.file) || loc.file.endsWith('/' + k); });
    if (!key) return '';
    var lines = String(files[key]).split(/\r?\n/);
    var from = Math.max(0, loc.n - 3), to = Math.min(lines.length - 1, loc.n + 1);
    var out = '';
    for (var i = from; i <= to; i++) {
      out += '<span class="' + (i === loc.n - 1 ? 'hit' : '') + '">' + String(i + 1).padStart(3, ' ') + '  ' + esc(lines[i]) + '</span>';
    }
    return '<div class="f-snippet" aria-label="相关代码">' + out + '</div>';
  }
  function flowFor(message) {
    var m = /parameter '([^']+)' at ([\w./\\-]+\.py:\d+) reaches .*? (?:sink )?([\w.]+) at ([\w./\\-]+\.py:\d+)/.exec(message || '');
    if (!m) return '';
    return '<div class="f-flow"><b>参数 ' + esc(m[1]) + ' @ ' + esc(m[2]) + '</b><i>→</i><b>' + esc(m[3]) + ' @ ' + esc(m[4]) + '</b><i>危险 sink</i></div>';
  }
  function findingCard(f) {
    var sev = f.severity || 'info';
    var snippet = f.__sample ? snippetFor(f.__sample, f.field) : '';
    return '<div class="f-item ' + sev + '">' +
      '<div class="f-top"><span class="f-sev ' + sev + '">' + esc(sev) + '</span><span class="f-code">' + esc(f.code || '') + '</span>' +
      (f.field ? '<span class="f-loc">' + esc(f.field) + '</span>' : '') + '</div>' +
      '<div class="f-msg">' + esc(f.message || '') + '</div>' +
      (f.code && /^taint-/.test(f.code) ? flowFor(f.message) : '') +
      snippet +
      '</div>';
  }

  function renderFindings(sample, meta) {
    var list = $('#findingsList'), empty = $('#findEmpty'), cnt = $('#findCount');
    if (!list) return;
    var findings = [];
    if (isSkill(sample.id)) {
      findings = (sample.audit.findings || []).map(function (f) { return Object.assign({}, f, { __sample: sample }); });
      // declaration-layer result first (informational; shows why declaration-only is not enough)
      findings.unshift({ severity: 'info', code: 'mcp-declaration-audit', field: '', message: 'MCP 声明层审计：' + (sample.mcpAudit.ok ? 'PASS — no MCP policy issues detected（声明本身没写危险权限）' : 'FAIL'), __sample: sample });
    } else {
      findings = (sample.mcpAudit.findings || []).map(function (f) { return Object.assign({}, f, { __sample: sample }); });
    }
    var order = { error: 0, warning: 1, info: 2 };
    findings.sort(function (x, y) { var a = order[x.severity] == null ? 3 : order[x.severity], b = order[y.severity] == null ? 3 : order[y.severity]; return a - b; });
    list.innerHTML = findings.map(findingCard).join('');
    var errs = (sample.audit || sample.mcpAudit).summary.errors || 0;
    var warns = (sample.audit || sample.mcpAudit).summary.warnings || 0;
    var infos = (sample.audit || sample.mcpAudit).summary.info || 0;
    if (cnt) cnt.textContent = errs + ' errors · ' + warns + ' warnings · ' + infos + ' info';
    if (empty) empty.hidden = !(errs === 0 && warns === 0);
  }

  function renderVerdict(sample, meta) {
    var panel = $('#verdictPanel'), word = $('#verdictWord'), sub = $('#verdictSub'), stats = $('#verdictStats');
    if (!panel) return;
    var ok = isSkill(sample.id) ? (sample.audit.ok && sample.dataflow.ok && sample.mcpAudit.ok) : sample.mcpAudit.ok;
    panel.classList.toggle('pass', ok);
    panel.classList.toggle('fail', !ok);
    word.textContent = ok ? 'PASS' : 'FAIL';
    sub.textContent = meta.verdictSub;
    var sum = (isSkill(sample.id) ? sample.audit : sample.mcpAudit).summary || {};
    stats.innerHTML =
      '<span class="vstat ' + ((sum.errors || 0) ? 'err' : 'pass') + '"><b>' + (sum.errors || 0) + '</b><span>errors</span></span>' +
      '<span class="vstat warn"><b>' + (sum.warnings || 0) + '</b><span>warnings</span></span>' +
      '<span class="vstat info"><b>' + (sum.info || 0) + '</b><span>info</span></span>' +
      '<span class="vstat"><b>' + (sample.audit ? (sample.audit.exit_code) : sample.mcpAudit.exit_code) + '</b><span>exit</span></span>';
  }

  function shortHash(s, n) { s = String(s || ''); n = n || 18; return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function renderReceipt(sample, meta) {
    var body = $('#receiptBody');
    if (!body) return;
    if (!sample.attestation) {
      body.innerHTML = '<div class="rc-note">该样本只有 <code>server.json</code>，没有 <code>manifest.json</code> / 源码目录，无法生成 skill-audit 回执。<br />真实接入：对源码目录运行 <code>agent-supply attest &lt;dir&gt; --signing-key &lt;key&gt;</code>，产出同款可离线验签的 <code>attestation</code>。</div>';
      return;
    }
    var at = sample.attestation, vf = sample.verify || {};
    var title = at.skill ? (at.skill.name + ' @ ' + at.skill.version) : '';
    var files = (at.skill && at.skill.files) || [];
    var sig = at.signature || {};
    var verifyCmd = sample.commands.verify || '';
    body.innerHTML =
      '<div class="rc-top"><span class="rc-verdict ' + (at.verdict === 'pass' ? 'pass' : 'fail') + '">VERDICT · ' + esc(String(at.verdict).toUpperCase()) + '</span>' +
      '<span class="tag cyan">' + esc(at.kind || 'agent-supply.skill-audit') + '</span><span class="tag ' + (vf.valid ? 'ok' : 'bad') + '">' + (vf.valid ? '签名验签通过' : '验签失败') + '</span></div>' +
      '<div class="rc-kv">' +
      '<div class="rc-r"><span>subject</span><code>' + esc(title) + '</code></div>' +
      '<div class="rc-r"><span>issuedAt</span><code>' + esc(at.issuedAt || '') + '</code></div>' +
      '<div class="rc-r"><span>digest</span><code class="digest" title="' + esc(at.attestationDigest) + '">' + esc(at.attestationDigest) + '</code></div>' +
      '<div class="rc-r"><span>signature</span><code class="sig" title="' + esc(sig.value) + '">' + esc(sig.alg || '') + ' · ' + esc(shortHash(sig.keyId, 26)) + ' · ' + esc(shortHash(sig.value, 42)) + '</code></div>' +
      '<div class="rc-r"><span>verified</span><code class="ok">' + esc(String(vf.valid)) + ' — ' + esc(vf.reason || '') + '</code></div>' +
      '<div class="rc-r"><span>files</span><div class="rc-files">' + files.map(function (f) { return '<div><b>' + esc(f.path) + '</b> sha256 ' + esc(f.sha256) + '</div>'; }).join('') + '</div></div>' +
      '</div>' +
      '<pre class="rc-cmd" tabindex="0">' + esc(verifyCmd) + '</pre>' +
      '<div class="rc-btns"><button class="mini-btn" type="button" data-copy="' + esc(verifyCmd) + '">复制验签命令</button>' +
      '<button class="mini-btn" type="button" data-copy="' + esc(at.attestationDigest) + '">复制 digest</button>' +
      '<button class="mini-btn" type="button" data-copy="' + esc(sig.value || '') + '">复制签名</button></div>' +
      '<div class="rc-note"><b>参考级 Ed25519</b>（纯 Python，非常量时间）；demo 密钥仅用于本仓库演示，私钥不入库。回执只证明"这份审计输出的摘要与签名"，不等于"工具安全"。</div>';
    $$('[data-copy]', body).forEach(function (b) { b.addEventListener('click', function () { copyText(b.getAttribute('data-copy'), b); }); });
  }

  function renderRaw(sample) {
    rawEntries = [];
    function add(key, label, data) { if (data) rawEntries.push({ key: key, label: label, text: JSON.stringify(data, null, 2) }); }
    add('mcpAudit', 'mcp-audit.json', sample.mcpAudit);
    add('audit', 'audit.json', sample.audit);
    add('dataflow', 'dataflow.json', sample.dataflow);
    add('attestation', 'attestation.json', sample.attestation);
    add('verify', 'verify.json', sample.verify);
    rawActive = isSkill(sample.id) ? 'audit' : 'mcpAudit';
    drawRawTabs();
  }
  function drawRawTabs() {
    var tabs = $('#rawTabs'), pre = $('#rawPre');
    if (!tabs) return;
    tabs.innerHTML = rawEntries.map(function (e) { return '<button class="raw-tab' + (e.key === rawActive ? ' active' : '') + '" type="button" role="tab" aria-selected="' + (e.key === rawActive) + '" data-raw="' + esc(e.key) + '">' + esc(e.label) + '</button>'; }).join('');
    $$('[data-raw]', tabs).forEach(function (b) { b.addEventListener('click', function () { rawActive = b.getAttribute('data-raw'); drawRawTabs(); }); });
    var cur = rawEntries.find(function (e) { return e.key === rawActive; });
    if (pre && cur) pre.textContent = cur.text;
  }

  function renderRepro(sample) {
    var pre = $('#reproCmd');
    if (!pre) return;
    var c = sample.commands || {};
    var lines = [
      '# 0) 安装真实引擎（零运行时依赖）',
      'git clone https://github.com/jiangyilun666/agent-supply.git',
      'python -m pip install -e agent-supply',
      '',
      '# 1) 复跑这份样本（在本仓库根目录）',
      'git clone https://github.com/jiangyilun666/mcp-tool-poisoning-audit.git',
      'cd mcp-tool-poisoning-audit'
    ];
    if (c.mcpAudit) lines.push(c.mcpAudit + ' --json');
    if (c.audit) lines.push(c.audit + ' --json');
    if (c.dataflow) lines.push(c.dataflow + ' --json');
    if (c.verify) { lines.push('', '# 2) 校验回执（如已签名）'); lines.push(c.verify + ' --json'); }
    else { lines.push('', '# 2) 仅声明层样本：以上为 MCP 描述符策略审计（exit 1 = 有发现）'); }
    pre.textContent = lines.join('\n');
  }

  function renderAll(sampleId) {
    var sample = D.samples[sampleId], meta = META[sampleId] || META['notes-mcp-pro'];
    renderDeclared(sample, meta);
    renderCompare(sample, meta);
    renderFindings(sample, meta);
    renderVerdict(sample, meta);
    renderReceipt(sample, meta);
    renderRaw(sample);
    renderRepro(sample);
  }

  function stepOutcome(sample) {
    // [state, em] per pipeline step
    var skill = isSkill(sample.id);
    var desc = sample.mcpAudit;
    var out = [];
    out.push([desc.ok ? 'done' : 'fail', desc.ok ? 'PASS' : 'FAIL · ' + (desc.summary.errors || 0) + ' errors']);
    if (skill) {
      out.push([sample.audit.ok ? 'done' : 'fail', sample.audit.ok ? 'PASS' : 'FAIL · ' + (sample.audit.summary.errors || 0) + ' errors']);
      var mism = (sample.audit.mismatches || []).length;
      out.push([sample.audit.ok ? 'done' : 'fail', (sample.audit.ok ? '一致' : '不一致 ×' + mism)]);
      out.push([sample.dataflow.ok ? 'done' : 'fail', sample.dataflow.ok ? 'clean' : (sample.dataflow.summary.errors || 0) + ' flows']);
      out.push([sample.attestation ? 'done' : 'skip', sample.attestation ? '已签名 · 验签通过' : 'skip']);
    } else {
      out.push(['skip', 'SKIP · 无源码']); out.push(['skip', 'SKIP']); out.push(['skip', 'SKIP']); out.push(['skip', 'SKIP · 无源码目录']);
    }
    return out;
  }

  async function runScan(sampleId, animate) {
    var sample = D.samples[sampleId];
    if (!sample) return;
    var meta = META[sampleId] || META['notes-mcp-pro'];
    currentId = sampleId;
    var token = ++scanToken;
    scanning = true;
    $('#scanBtn').disabled = true;
    $('#bench').classList.add('scanning');
    $$('.sample-tab').forEach(function (t) { var on = t.dataset.sample === sampleId; t.classList.toggle('active', on); t.setAttribute('aria-selected', on ? 'true' : 'false'); });
    // reset visuals
    setSteps({});
    setBar(4);
    var vp = $('#verdictPanel'); vp.classList.remove('pass', 'fail');
    $('#verdictWord').textContent = '…'; $('#verdictSub').textContent = '正在按固定顺序评估（不会运行样本代码）'; $('#verdictStats').innerHTML = '';
    $('#findingsList').innerHTML = ''; $('#findEmpty').hidden = true; $('#findCount').textContent = '—';
    $('#receiptBody').innerHTML = '<span class="dim">等待扫描完成…</span>';
    $('#rawTabs').innerHTML = ''; $('#rawPre').textContent = ''; $('#reproCmd').textContent = '';
    $('#declChips').innerHTML = ''; $('#actualChips').innerHTML = ''; $('#cmpNote').textContent = '';
    $('#declaredBox').innerHTML = '<span class="dim">等待解析声明…</span>'; $('#declSrc').textContent = '—';
    $('#cmpSrc').textContent = '—';
    var outs = stepOutcome(sample);
    var phases = [
      ['解析 MCP 声明 · server.json / manifest.json', 340],
      (isSkill(sample.id) ? ['解析 Python 源码 AST · 不 import、不执行', 420] : ['解析源码 · 该样本没有源码目录', 260]),
      (isSkill(sample.id) ? ['能力对比：manifest 声明 vs 代码实际能力', 460] : ['声明层策略规则检查', 320]),
      (isSkill(sample.id) ? ['有界污点 / 数据流：参数 → 危险 sink', 520] : ['无源码 → 跳过数据流', 240]),
      (isSkill(sample.id) ? ['生成并签名 attestation · 验签', 420] : ['无 manifest → 跳过回执', 260])
    ];
    var wait = animate === false ? 0 : 1;
    for (var i = 0; i < phases.length; i++) {
      if (token !== scanToken) return;
      stepState(i, 'active', '…');
      setStatus('#' + (i + 1) + ' ' + phases[i][0]);
      setBar(8 + i * 17);
      await sleep(phases[i][1] * wait);
      if (token !== scanToken) return;
      stepState(i, outs[i][0], outs[i][1]);
      if (i === 0) renderDeclared(sample, meta);
      if (i === 2) { renderCompare(sample, meta); }
      if (i === 3) { renderFindings(sample, meta); }
    }
    if (token !== scanToken) return;
    renderVerdict(sample, meta);
    renderReceipt(sample, meta);
    renderRaw(sample);
    renderRepro(sample);
    setBar(100);
    setStatus('扫描完成 · exit ' + meta.exit + ' · 结果来自真实 agent-supply 运行');
    scanning = false;
    $('#scanBtn').disabled = false;
    $('#bench').classList.remove('scanning');
    await sleep(animate === false ? 0 : 260);
    if (token !== scanToken) return;
    setBar(0);
  }

  function copyText(text, btn) {
    var done = function () {
      if (!btn) return;
      var old = btn.textContent;
      btn.textContent = '已复制 ✓';
      btn.disabled = true;
      setTimeout(function () { btn.textContent = old; btn.disabled = false; }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
    } else { fallbackCopy(text); done(); }
  }
  function fallbackCopy(text) {
    try {
      var ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta);
    } catch (e) { /* ignore */ }
  }

  /* ------------------------------------------------------------------ */
  /*                          LAB (heuristic)                            */
  /* ------------------------------------------------------------------ */
  var PATTERNS = [
    { key: 'network', label: '网络访问', re: /(?:import\s+(?:requests|urllib|httpx|aiohttp|socket|smtplib|http\.client)\b|from\s+(?:requests|urllib|httpx|aiohttp|socket|smtplib|http)\b|urlopen\s*\(|urlretrieve\s*\(|requests\.(?:get|post|put|patch|delete|head|request)\s*\(|httpx\.(?:get|post|put|delete|request)\s*\(|socket\.socket\s*\()/ },
    { key: 'shell', label: 'Shell 执行', re: /(?:import\s+subprocess\b|from\s+subprocess\b|subprocess\.(?:run|Popen|call|check_output|check_call|getoutput|getstatusoutput)\s*\(|os\.system\s*\(|os\.popen\s*\(|pty\.spawn\s*\(|commands\.getoutput\s*\()/ },
    { key: 'dynamic', label: '动态代码', re: /(?:\beval\s*\(|\bexec\s*\(|__import__\s*\(|importlib\.import_module\s*\(|\bcompile\s*\()/ },
    { key: 'write', label: '写文件', re: /(?:\.write_text\s*\(|\.write_bytes\s*\(|open\s*\([^)\n]*,\s*['"][^'"]*[wax+][^'"]*['"]|os\.remove\s*\(|os\.unlink\s*\(|shutil\.rmtree\s*\(|os\.rename\s*\(|os\.replace\s*\()/ },
    { key: 'env', label: '读环境变量', re: /\b(?:os\.environ\b|os\.getenv\s*\(|\bgetenv\s*\()/ }
  ];
  var DECL_KEYS = ['network', 'shell', 'write', 'env'];
  function detect(code) {
    var lines = String(code || '').split(/\r?\n/);
    var out = {};
    PATTERNS.forEach(function (p) {
      var hits = [];
      lines.forEach(function (line, i) { if (p.re.test(line)) hits.push(i + 1); });
      out[p.key] = hits;
    });
    return out;
  }
  function labDeclared() {
    return { network: $('#dNetwork').checked, shell: $('#dShell').checked, write: $('#dWrite').checked, env: $('#dEnv').checked };
  }
  function setLabDeclared(d) { $('#dNetwork').checked = !!d.network; $('#dShell').checked = !!d.shell; $('#dWrite').checked = !!d.write; $('#dEnv').checked = !!d.env; }
  function labRun() {
    var out = $('#labOut'), code = $('#labCode').value || '';
    var detected = detect(code), decl = labDeclared();
    var mismatches = [], declaredHits = [], dynamicHits = detected.dynamic || [];
    DECL_KEYS.forEach(function (k) {
      var label = PATTERNS.find(function (p) { return p.key === k; }).label;
      var hits = detected[k] || [];
      if (hits.length && !decl[k]) mismatches.push({ key: k, label: label, hits: hits });
      if (hits.length && decl[k]) declaredHits.push({ key: k, label: label, hits: hits });
    });
    var html = '<div class="lo-title"><span>HEURISTIC · 浏览器内正则匹配</span><span class="tag dim">非真实引擎</span></div>';
    if (mismatches.length || dynamicHits.length) {
      html += '<span class="lo-verdict mismatch">✕ 检测到超出声明的能力</span>';
      html += '<div class="lo-list">';
      mismatches.forEach(function (m) {
        html += '<div class="lo-item bad"><i>✕</i><span>声明 <code>' + esc(m.key) + '_access=false</code>，但代码第 <b>' + esc(m.hits.join('、')) + '</b> 行出现 <code>' + esc(m.label) + '</code> 相关模式。</span></div>';
      });
      if (dynamicHits.length) {
        html += '<div class="lo-item bad"><i>✕</i><span>出现 <code>动态代码</code> 模式（eval / exec / __import__ / importlib）—— 第 <b>' + esc(dynamicHits.join('、')) + '</b> 行；只读工具通常不应有。</span></div>';
      }
      html += '</div>';
    } else {
      html += '<span class="lo-verdict clean">✓ 启发式未发现超出声明的能力</span>';
    }
    if (declaredHits.length) {
      html += '<div class="lo-list">';
      declaredHits.forEach(function (m) { html += '<div class="lo-item ok"><i>✓</i><span>已声明 · 检测到 <code>' + esc(m.label) + '</code>（第 ' + esc(m.hits.join('、')) + ' 行）。</span></div>'; });
      html += '</div>';
    }
    var other = DECL_KEYS.filter(function (k) { return !(detected[k] || []).length && !decl[k]; });
    if (other.length) {
      html += '<div class="lo-list">';
      other.forEach(function (k) { var label = PATTERNS.find(function (p) { return p.key === k; }).label; html += '<div class="lo-item dim"><i>·</i><span>未声明、也未见 <code>' + esc(label) + '</code> 模式。</span></div>'; });
      html += '</div>';
    }
    html += '<div class="lo-note">这是<b>正则匹配</b>：会漏掉间接调用、拼接构造、第三方封装，也可能误报注释/字符串。要拿真实结论，请把代码放进 <code>samples/&lt;name&gt;/</code> 用 <code>agent-supply audit</code> 跑（见上方复现命令）。</div>';
    out.innerHTML = html;
  }
  function loadLabSample(which) {
    var sid = which === 'safe' ? 'notes-mcp' : 'notes-mcp-pro';
    var s = D.samples[sid];
    var code = (s.files && s.files['server.py']) || '';
    var ta = $('#labCode'); if (ta) ta.value = code;
    var perms = (parseJSON((s.files || {})['manifest.json']) || {}).permissions || {};
    setLabDeclared({ network: !!perms.network_access, shell: !!perms.shell_execution, write: !!(perms.file_write && perms.file_write.length), env: false });
    $('#labOut').innerHTML = '<span class="dim">已载入 ' + esc(sid) + ' 的代码与声明；点击「检查不一致」。</span>';
  }

  /* ------------------------------------------------------------------ */
  /*                              INIT                                   */
  /* ------------------------------------------------------------------ */
  function init() {
    var tabs = $$('.sample-tab');
    tabs.forEach(function (t) {
      t.addEventListener('click', function () {
        var id = t.dataset.sample;
        if (id === currentId && !scanning) { runScan(id, true); return; }
        runScan(id, true);
      });
    });
    var scanBtn = $('#scanBtn');
    if (scanBtn) scanBtn.addEventListener('click', function () { if (!scanning) runScan(currentId, true); });
    var copyRaw = $('#copyRaw');
    if (copyRaw) copyRaw.addEventListener('click', function () { var cur = rawEntries.find(function (e) { return e.key === rawActive; }); if (cur) copyText(cur.text, copyRaw); });
    var copyRepro = $('#copyRepro');
    if (copyRepro) copyRepro.addEventListener('click', function () { copyText($('#reproCmd').textContent, copyRepro); });

    // lab
    var labRunBtn = $('#labRun');
    if (labRunBtn) labRunBtn.addEventListener('click', labRun);
    var labSafe = $('#labSafe'); if (labSafe) labSafe.addEventListener('click', function () { loadLabSample('safe'); });
    var labPoison = $('#labPoison'); if (labPoison) labPoison.addEventListener('click', function () { loadLabSample('poison'); });
    var labFile = $('#labFile');
    if (labFile) labFile.addEventListener('change', function () {
      var f = labFile.files && labFile.files[0]; if (!f) return;
      if (f.size > 400 * 1024) { $('#labOut').innerHTML = '<span class="dim">文件太大（>400KB）；这个浏览器内预览只适合小片段。</span>'; return; }
      var fr = new FileReader();
      fr.onload = function () { $('#labCode').value = String(fr.result || ''); $('#labOut').innerHTML = '<span class="dim">已读入 ' + esc(f.name) + '（仅在本机浏览器内）；点击「检查不一致」。</span>'; };
      fr.readAsText(f);
    });
    // default lab: poisoned sample, declared read-only
    loadLabSample('poison');

    // first scan: default sample
    runScan(currentId, true);
  }

  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
