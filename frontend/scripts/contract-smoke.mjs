/** Real loopback API + React SSR integration. This is not a browser E2E test. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { createRequire, Module } from 'node:module';
import { setTimeout as delay } from 'node:timers/promises';
import ts from 'typescript';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
assert(args.length === 0 || (args.length === 2 && args[0] === '--base-url'), 'Usage: npm run smoke -- --base-url http://127.0.0.1:8000');
const base = new URL(args[1] || 'http://127.0.0.1:8000');
assert(['127.0.0.1', '[::1]'].includes(base.hostname) && base.protocol === 'http:' && !base.username && !base.password && base.pathname === '/' && !base.search && !base.hash, 'Smoke accepts only an explicit numeric loopback HTTP origin.');
// Start the backend with the same VIBEAUDIT_SESSION_TOKEN, or copy the token from its printed URL.
const token = process.env.VIBEAUDIT_SESSION_TOKEN || '';
assert(token, 'Set VIBEAUDIT_SESSION_TOKEN to the startup token printed by the local service.');
let cookie = '';
let csrf = '';
async function request(path, body) {
  // Every request after the startup exchange carries the CSRF token; the cookie alone opens nothing.
  const headers = { Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}), ...(path === '/session' ? { 'X-VibeAudit-Token': token } : csrf ? { 'X-CSRF-Token': csrf } : {}) };
  if (body !== undefined) Object.assign(headers, { 'Content-Type': 'application/json', Origin: base.origin });
  const response = await fetch(new URL(`/api${path}`, base), {
    method: body === undefined ? 'GET' : 'POST', headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60000), redirect: 'error',
  });
  const setCookie = response.headers.getSetCookie();
  if (setCookie.length) cookie = setCookie.map(value => value.split(';')[0]).join('; ');
  const text = await response.text();
  assert(response.ok, `${path}: HTTP ${response.status} ${text.slice(0, 500)}`);
  return response.headers.get('content-type')?.includes('application/json') ? JSON.parse(text) : text;
}

const session = await request('/session');
csrf = session.csrf_token;
assert(csrf && cookie, 'Session must establish CSRF and cookie.');
for (const path of ['/session', '/runs']) {
  const response = await fetch(new URL(`/api${path}`, base), { headers: { Accept: 'application/json', Cookie: cookie }, redirect: 'error' });
  assert([401, 403].includes(response.status), `${path} must refuse the session cookie without its CSRF token.`);
  assert(!(await response.text()).includes(csrf), `${path} must not reveal the CSRF token to a cookie-only caller.`);
}
const capabilities = await request('/capabilities');
const created = await request('/runs', { name: '前端契約驗證 · 合成示範', mode: 'demo' });
assert.equal(created.mode, 'demo');
await request(`/runs/${created.id}/start`, {});
let run;
const deadline = Date.now() + 120000;
do {
  run = await request(`/runs/${created.id}`);
  if (!['created', 'running', 'cancelling'].includes(run.status)) break;
  await delay(250);
} while (Date.now() < deadline);
assert.equal(run.status, 'incomplete', 'Demo must truthfully retain its intentionally incomplete observation.');
assert.equal(run.reviews.length, 3);
assert(run.reviews.every(review => review.simulated === true));
assert.equal(run.usage.model_calls, 0);
assert.equal(run.usage.tokens, 0);
const outcomes = new Set(run.executions.map(ex => (ex.result ?? ex).status));
for (const status of ['pass', 'fail', 'inconclusive']) assert(outcomes.has(status), `Missing demo outcome: ${status}`);
assert(run.artifacts.length > 0);
for (const artifact of run.artifacts) {
  const evidence = await request(`/runs/${run.id}/evidence/${artifact.id}`);
  assert.equal(evidence.run_id, run.id);
  assert.equal(evidence.id, artifact.id);
}
const summary = {workflow: 'finished', coverage: 'partial', gap_count: run.gaps.length,
  unresolved_count: 1, evidence_integrity: 'verified'};
assert.deepEqual(run.report_summary, {...summary, evidence_integrity: 'unchecked'});
for (const format of ['markdown', 'json', 'sarif']) {
  const report = await request(`/runs/${run.id}/report?format=${format}`);
  if (format === 'json') {
    assert.equal(report.id, run.id);
    assert.deepEqual(report.report_summary, summary);
  } else if (format === 'sarif') {
    assert.equal(report.version, '2.1.0');
    const properties = report.runs[0].properties;
    assert.equal(properties.synthetic, true);
    assert.equal(properties.status, run.status);
    assert.equal(properties.stage, run.stage);
    assert.deepEqual(properties.report_summary, summary);
  } else {
    assert(/demo|synthetic|合成|示範/i.test(report));
    assert(report.includes('Coverage: partial') && report.includes('Evidence integrity: verified'));
  }
}

// Use the actual components without adding testing exports to the production bundle.
// TypeScript's in-process transpiler avoids spawning a compiler or a browser.
const require = createRequire(resolve(root, 'package.json'));
function compile(source, name, overrides = {}) {
  // The in-process loader must mount the transpiled CommonJS as .cjs: under
  // Node 24 a .ts/.tsx filename inside this "type": "module" package makes the
  // module load as ESM, where `exports` does not exist. The TypeScript filename
  // is still needed for transpileModule to strip type-only syntax.
  const cjs = name.replace(/\.[cm]?[jt]sx?$/, '.cjs');
  const mod = new Module(resolve(root, 'src', cjs));
  mod.filename = resolve(root, 'src', cjs);
  mod.paths = require.resolve.paths('react');
  mod.require = id => Object.hasOwn(overrides, id) ? overrides[id] : require(id);
  const output = ts.transpileModule(source, { compilerOptions: {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
    jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true,
  }, fileName: name });
  mod._compile(output.outputText, mod.filename);
  return mod.exports;
}
const i18n = compile(await readFile(resolve(root, 'src/i18n.ts'), 'utf8'), 'i18n.ts');
const api = compile(await readFile(resolve(root, 'src/api.ts'), 'utf8'), 'api.ts', { './i18n': i18n });
// The engine's messages read in Chinese through the table the real backend serves, as in the browser.
const messages = compile(await readFile(resolve(root, 'src/messages.ts'), 'utf8'), 'messages.ts', { './api': { api: path => request(path) }, './i18n': i18n });
await messages.loadMessages();
assert.equal(messages.zh('Oracle kind is not implemented.'), '尚未實作這種 oracle。', 'The console must read the backend message table.');
const extensions = compile(await readFile(resolve(root, 'src/extensions.tsx'), 'utf8'), 'extensions.tsx', { './api': api, './extensions.css': {}, './i18n': i18n, './messages': messages });
// The screens, each compiled with the modules it imports, as the bundle links them.
const ui = compile(await readFile(resolve(root, 'src/ui.tsx'), 'utf8'), 'ui.tsx', { './i18n': i18n });
const screens = { './api': api, './extensions': extensions, './i18n': i18n, './messages': messages, './ui': ui };
const runDetailPanels = compile(await readFile(resolve(root, 'src/run-detail-panels.tsx'), 'utf8'), 'run-detail-panels.tsx', screens);
const createFormHelpers = compile(await readFile(resolve(root, 'src/create-form-helpers.tsx'), 'utf8'), 'create-form-helpers.tsx', screens);
const runDetail = compile(await readFile(resolve(root, 'src/run-detail.tsx'), 'utf8'), 'run-detail.tsx', { ...screens, './run-detail-panels': runDetailPanels });
const createForm = compile(await readFile(resolve(root, 'src/create-form.tsx'), 'utf8'), 'create-form.tsx', { ...screens, './create-form-helpers': createFormHelpers });
const governance = compile(await readFile(resolve(root, 'src/governance.tsx'), 'utf8'), 'governance.tsx', {
  './i18n': i18n, './governance.css': {},
  './governance-baseline.json': JSON.parse(await readFile(resolve(root, 'src/governance-baseline.json'), 'utf8')),
});
const capabilitiesView = compile(await readFile(resolve(root, 'src/capabilities.tsx'), 'utf8'), 'capabilities.tsx', screens);
const components = { ...ui, ...runDetail, ...createForm, ...capabilitiesView };
const source = await readFile(resolve(root, 'src/App.tsx'), 'utf8');
// Vite statically replaces import.meta.env.* at build time (false for a
// production bundle); transpileModule cannot transform import.meta, so the
// smoke applies the same substitution before compiling. The shell is compiled
// so that a broken import there fails the smoke too.
const progress = compile(await readFile(resolve(root, 'src/useRunProgress.ts'), 'utf8'), 'useRunProgress.ts', { './api': api, './i18n': i18n });
const app = compile(source.replace(/import\.meta\.env\.\w+/g, 'false'), 'App.tsx', { ...screens, './governance': governance, './useRunProgress': progress, './capabilities': capabilitiesView, './create-form': createForm, './run-detail': runDetail });
assert.equal(typeof app.default, 'function', 'App.tsx must export the shell component.');
const noop = () => {};
const render = (component, props) => renderToStaticMarkup(React.createElement(component, props));
const tabs = ['overview', 'trace', 'findings', 'evidence', 'activity'];
for (const tab of tabs) {
  const html = render(components.RunDetail, { run, tab, setTab: noop, action: async () => {}, busy: '' });
  assert(html.includes('合成示範'), `Missing synthetic banner in ${tab}`);
  assert(html.includes('部分涵蓋') && html.includes('未決案例 1'));
  assert(html.includes('未完整完成'), `Missing truthful completion state in ${tab}`);
  assert(html.includes(`tab-${tab}`));
  if (tab === 'trace') for (const threat of run.threat_model.threats) assert(html.includes(threat.id));
  if (tab === 'evidence') for (const artifact of run.artifacts) assert(html.includes(artifact.id));
}
assert(render(components.CreateForm, { onCreate: async () => {}, busy: false, connected: true }).includes('合成示範'));
assert(render(components.CapabilitiesView, { capabilities, session }).includes('已知限制'));
assert(render(components.CapabilitiesView, { capabilities, session }).includes(capabilities.limitations_zh[0]));
// The same components in the English interface: interface labels switch, and none of the Chinese ones remain.
assert(render(governance.Governance, {}).includes('供應鏈風險'));
i18n.setLang('en');
assert(render(governance.Governance, {}).includes('Supply chain risks'));
for (const tab of tabs) {
  const html = render(components.RunDetail, { run, tab, setTab: noop, action: async () => {}, busy: '' });
  assert(html.includes('Synthetic demo · not a real security assessment'), `Missing English synthetic banner in ${tab}`);
  assert(html.includes('Partial coverage') && html.includes('Unresolved cases 1'));
  assert(html.includes('Incomplete') && !html.includes('未完整完成'), `Completion state not in English in ${tab}`);
  assert(html.includes('Overview and models') && !html.includes('總覽與模型'), `Tabs not in English in ${tab}`);
}
const englishForm = render(components.CreateForm, { onCreate: async () => {}, busy: false, connected: true });
assert(englishForm.includes('Synthetic demo') && englishForm.includes('Create and start') && !englishForm.includes('建立並開始'));
const englishCapabilities = render(components.CapabilitiesView, { capabilities, session });
assert(englishCapabilities.includes('Known limitations') && englishCapabilities.includes(capabilities.limitations[0]));
assert(capabilities.tools.every(tool => englishCapabilities.includes(tool.detail_en.replace(/'/g, '&#x27;'))));
i18n.setLang('zh-Hant');
const hostile = '<script>alert("unsafe")</script><img src=x onerror=alert(1)>';
const safeHtml = render(components.SafeText, { value: hostile });
assert(!safeHtml.includes('<script>') && !safeHtml.includes('<img'));
assert(safeHtml.includes('&lt;script&gt;'));
console.log(JSON.stringify({ check: 'loopback API + React SSR, not browser E2E', run_id: run.id, status: run.status,
  reviews: run.reviews.length, outcomes: [...outcomes], tabs_rendered: tabs,
  evidence_verified: run.artifacts.length, report_formats: ['markdown', 'json', 'sarif'],
  safe_text_escaped: true, live_models_tested: false }, null, 2));
