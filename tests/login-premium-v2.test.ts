import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
test('public login uses responsive styling and isolated authentication controls',async()=>{
 const h=await readFile('public/landing.html','utf8'),css=await readFile('public/login-public-premium.css','utf8'),auth=await readFile('public/auth.js','utf8');
 assert.match(h,/login-public-premium\.css/);
 assert.match(css,/@media/);
 for(const x of ['doLogin()','startEnroll()','finishEnroll()','openReset()']){assert.ok(h.includes(x),x);assert.ok(auth.includes(x),x)}
 assert.match(h,/\/auth\.js/);
});
