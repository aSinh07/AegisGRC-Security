import test from 'node:test';
import assert from 'node:assert/strict';
import {decodeAutomationArtifact} from '../src/automation-evidence-bridge.js';
test('automation accepts canonical bounded evidence bytes',()=>{
 const bytes=Buffer.from('{"control":"reviewed"}');assert.deepEqual(decodeAutomationArtifact(bytes.toString('base64')),bytes);
});
test('automation rejects malformed, empty and oversized evidence',()=>{
 for(const input of [null,'','!!!!','YQ','YR==',Buffer.alloc(2*1024*1024+1).toString('base64')])assert.throws(()=>decodeAutomationArtifact(input));
});

import crypto from 'node:crypto';
import {pool} from '../src/db-pool.js';
import {initUsers,beginRegistration} from '../src/user-auth.js';
import {initOrganizations,createOrganization,createScope} from '../src/grc-organizations.js';
import {initControlRegistry,createCanonicalControl,setScopeControl} from '../src/grc-controls.js';
import {initEvidenceEngine,createEvidenceRequest,validateEvidence} from '../src/grc-evidence.js';
import {initAutomationEvidenceBridge,createEvidenceConnector,receiveAutomationEvidence,revokeEvidenceConnector} from '../src/automation-evidence-bridge.js';
const ciDb=process.env.NODE_ENV==='test'&&/^postgres(?:ql)?:\/\/[^/]*@(?:localhost|127\.0\.0\.1):5432\//.test(process.env.DATABASE_URL||'');
test('PostgreSQL automation delivery is scoped, idempotent, revocable and independently reviewed',{skip:!ciDb,timeout:30000},async()=>{
 let orgId='',otherId='',user='',reviewer='';
 try{
  await initUsers();await initOrganizations();await initControlRegistry();await initEvidenceEngine();await initAutomationEvidenceBridge();
  const suffix=crypto.randomUUID(),pw='Aegis-Test-'+crypto.randomBytes(16).toString('hex');
  user=(await beginRegistration('automation-'+suffix+'@example.test',pw,{fullName:'Test User',designation:'Analyst',companyName:'Test Company'})).userId;
  reviewer=(await beginRegistration('review-'+suffix+'@example.test',pw,{fullName:'Test User',designation:'Analyst',companyName:'Test Company'})).userId;
  orgId=(await createOrganization(user,{name:'Automation '+suffix})).id;
  otherId=(await createOrganization(reviewer,{name:'Other '+suffix})).id;
  await pool.query("INSERT INTO grc_organization_members(organization_id,user_id,role) VALUES($1,$2,'REVIEWER')",[orgId,reviewer]);
  const scope=await createScope(user,orgId,{name:'Scope'}),control=await createCanonicalControl(user,orgId,{controlKey:'T'+suffix.replaceAll('-','').slice(0,24),title:'Access review'});
  const sc=await setScopeControl(user,orgId,scope.id,{controlId:control.id,applicability:'APPLICABLE'});
  const request=await createEvidenceRequest(user,orgId,{scopeControlId:sc.id,title:'Access evidence'});
  await assert.rejects(()=>createEvidenceConnector(reviewer,orgId,request.id,'Collector'),/Insufficient/);
  const c=await createEvidenceConnector(user,orgId,request.id,'Collector');
  const input={deliveryId:'run-1',contentType:'application/json',base64:Buffer.from('{"result":"observed"}').toString('base64')};
  await assert.rejects(()=>receiveAutomationEvidence(otherId,c.id,c.token,input),/authentication/);
  await assert.rejects(()=>receiveAutomationEvidence(orgId,c.id,'wrong',input),/authentication/);
  const [first,second]=await Promise.all([receiveAutomationEvidence(orgId,c.id,c.token,input),receiveAutomationEvidence(orgId,c.id,c.token,input)]);
  assert.equal(first.versionId,second.versionId);
  await assert.rejects(()=>receiveAutomationEvidence(orgId,c.id,c.token,{...input,base64:Buffer.from('changed').toString('base64')}),/different content/);
  await pool.query("UPDATE grc_organization_members SET role='GRC_MANAGER' WHERE organization_id=$1 AND user_id=$2",[orgId,user]);
  await assert.rejects(()=>validateEvidence(user,orgId,request.id,first.versionId,{approved:true}),/cannot validate own/);
  await validateEvidence(reviewer,orgId,request.id,first.versionId,{approved:true});
  await pool.query("UPDATE grc_organization_members SET role='ORG_ADMIN' WHERE organization_id=$1 AND user_id=$2",[orgId,user]);
  await revokeEvidenceConnector(user,orgId,c.id);
  await assert.rejects(()=>receiveAutomationEvidence(orgId,c.id,c.token,input),/authentication/);
 }finally{
  if(orgId||otherId)await pool.query('DELETE FROM grc_organizations WHERE id=ANY($1::uuid[])',[[orgId,otherId].filter(Boolean)]);
  if(user||reviewer)await pool.query('DELETE FROM app_users WHERE id=ANY($1::uuid[])',[[user,reviewer].filter(Boolean)]);
 }
});
