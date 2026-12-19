import test from 'node:test';import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
test('dashboard HTML has no literal escaped newline between sections',async()=>{
 const html=await readFile(new URL('../public/index.html',import.meta.url),'utf8');
 assert.doesNotMatch(html,/<\/section>\\n<section/);
});

test('dashboard exposes authenticated audit traceability workspace',async()=>{
 const html=await readFile(new URL('../public/index.html',import.meta.url),'utf8');
 const js=await readFile(new URL('../public/dashboard.js',import.meta.url),'utf8');
 const ui=html+'\n'+js;
 assert.match(html,/id="audittrace"/);
 assert.match(ui,/loadAuditTrace\(\)/);
 assert.equal(ui.includes("/audit-package.'+format"),true);
 assert.match(html,/Download PDF/);
 assert.match(html,/Download DOCX/);
 assert.match(html,/Download XLSX/);
});

test('premium Aegis identity and dashboard hero are present',async()=>{
 const html=await readFile('public/index.html','utf8'),landing=await readFile('public/landing.html','utf8');
 assert.match(html,/executive-hero/);assert.match(html,/AEGIS COMMAND CENTER/);assert.match(landing,/aegis-logo\.svg/);
});

test('rendered HTML has no literal escaped newline markup artifacts',async()=>{
 const html=await readFile(new URL('../public/index.html',import.meta.url),'utf8');
 const bodyMarkup=html.slice(html.indexOf('</head>')+7,html.indexOf('<script>'));
 assert.doesNotMatch(bodyMarkup,/>\\n</);
});

test('server prevents stale HTML shell caching',async()=>{
 const server=await readFile(new URL('../src/server.ts',import.meta.url),'utf8');
 assert.match(server,/no-store, max-age=0, must-revalidate/);
});

test('login supports profile enrollment MFA recovery and password visibility',async()=>{
 const html=await readFile('public/landing.html','utf8'),js=await readFile('public/auth.js','utf8');
 for(const marker of ['Create account','Full name','Job title / designation','Company / organization','Department / function','Google Authenticator','Microsoft Authenticator','Forgot password?','togglePassword'])assert.ok(html.includes(marker),marker);
 assert.match(js,/\/api\/auth\/reset-password/);assert.doesNotMatch(html,/Welcome back!/i);
});

test('audit dashboard exposes conservative breach impact review',async()=>{
 const html=await readFile(new URL('../public/index.html',import.meta.url),'utf8');
 assert.match(html,/Breach & Data Exposure Review/);
 assert.match(html,/id="breachImpactRows"/);
 const js=await readFile(new URL('../public/dashboard.js',import.meta.url),'utf8');
 const ui=html+'\n'+js;
 assert.match(ui,/renderBreachImpact/);
 assert.match(ui,/breachAssessmentsRequiringReview/);
 assert.match(html,/never treats this panel as forensic or regulatory confirmation/);
});

test('authentication controls are bound by the isolated authentication runtime',async()=>{
 const js=await readFile('public/auth.js','utf8'),html=await readFile('public/landing.html','utf8');
 assert.match(js,/document\.getElementById/);
 for(const action of ['doLogin()','startEnroll()','finishEnroll()','openReset()','closeReset()','resetPassword()'])assert.ok(js.includes(action)&&html.includes(action),action);
 assert.match(js,/dataset\.aegisAuth='ready'/);
});

test('core UI delegation is registered before optional startup',async()=>{
 const js=await readFile('public/dashboard.js','utf8');
 const listener=js.indexOf("document.addEventListener('click'");
 assert.ok(listener>=0&&listener<js.indexOf('function sparkle'));
 assert.match(js,/function runAegisUiAction/);
});

test('decorative startup is optional',async()=>{
 const js=await readFile('public/dashboard.js','utf8');
 assert.match(js,/function sparkle\(\)/);assert.match(js,/function ambient\(\)/);
});

test('all shipped browser JavaScript parses successfully in Node',()=>{for(const file of ['public/auth.js','public/dashboard.js','public/enhancements.js','public/architecture-3d.js','public/enterprise-ops.js','public/enterprise-v2.js','public/enterprise-ux-v3.js','public/learning-hub-v2.js']){const result=spawnSync(process.execPath,['--check',file],{encoding:'utf8'});assert.equal(result.status,0,file+' failed syntax validation: '+result.stderr);}});

test('extracted dashboard stylesheet contains no HTML or escaped-newline migration artifacts',async()=>{const css=await readFile('public/dashboard.css','utf8');assert.equal(css.includes('<style>'),false);assert.equal(css.includes('\\n'),false);assert.match(css,/\.loginbox\.auth-reference\{[^}]*width:min\(1180px,96vw\)/);assert.match(css,/\.profile-shell\{position:relative\}/)});
test('enterprise shell presents one workspace identity and top-right profile action',async()=>{const html=await readFile('public/index.html','utf8');const css=await readFile('public/dashboard.css','utf8');assert.equal((html.match(/Security & GRC Workspace/g)||[]).length,0);assert.match(html,/class="top-actions"[\s\S]*id="profileAvatar"/);assert.match(css,/\.top\{display:flex;justify-content:space-between;align-items:center\}/);assert.match(css,/\.top-actions\{display:flex;align-items:center;gap:12px\}/);assert.match(css,/\.profile-shell\{position:relative\}/)});


test('authentication controls have one runtime owner',async()=>{
 const landing=await readFile('public/landing.html','utf8'),auth=await readFile('public/auth.js','utf8'),dashboard=await readFile('public/dashboard.js','utf8');
 assert.match(landing,/<script src="\/auth\.js"><\/script>/);
 assert.doesNotMatch(landing,/dashboard\.js/);
 assert.match(auth,/bind\('#signinTab'/);assert.match(auth,/bind\('#signupTab'/);
 assert.match(dashboard,/event\.target\.closest\('#login'\)\)return/);
});
