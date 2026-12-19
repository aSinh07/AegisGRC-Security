import crypto from 'node:crypto';
import {pool} from './db-pool.js';
import {requireOrgPermission} from './grc-organizations.js';
import {submitVerifiedEvidence} from './grc-evidence.js';

const digest=(token:string)=>crypto.createHash('sha256').update(token).digest('hex');
const fail=(message:string,statusCode:number)=>Object.assign(new Error(message),{statusCode});
export function decodeAutomationArtifact(value:unknown):Buffer{
 if(typeof value!=='string'||value.length>2_800_000||!value.length||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw fail('Valid base64 evidence up to 2 MiB required',400);
 const bytes=Buffer.from(value,'base64');if(!bytes.length||bytes.length>2*1024*1024||bytes.toString('base64')!==value)throw fail('Invalid evidence encoding or size',400);return bytes;
}
export async function initAutomationEvidenceBridge(){
 await pool.query(`CREATE TABLE IF NOT EXISTS grc_automation_evidence_connectors(
 id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES grc_organizations(id) ON DELETE CASCADE,
 request_id uuid NOT NULL REFERENCES grc_evidence_requests(id) ON DELETE CASCADE,
 created_by uuid NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
 name text NOT NULL, token_hash text NOT NULL UNIQUE, revoked_at timestamptz,
 last_success_at timestamptz, created_at timestamptz NOT NULL DEFAULT now())`);
}
export async function createEvidenceConnector(user:string,org:string,requestId:string,name:string){
 await requireOrgPermission(user,org,'manageOrg');
 await requireOrgPermission(user,org,'manageControl');
 name=String(name||'').trim();if(name.length<3||name.length>120)throw fail('Connector name must be 3–120 characters',400);
 const req=(await pool.query('SELECT id FROM grc_evidence_requests WHERE id=$1 AND organization_id=$2',[requestId,org])).rows[0];if(!req)throw fail('Evidence request not found',404);
 const id=crypto.randomUUID(),token=crypto.randomBytes(32).toString('base64url');
 await pool.query('INSERT INTO grc_automation_evidence_connectors(id,organization_id,request_id,created_by,name,token_hash) VALUES($1,$2,$3,$4,$5,$6)',[id,org,requestId,user,name,digest(token)]);
 return {id,requestId,name,token};
}
export async function listEvidenceConnectors(user:string,org:string){
 await requireOrgPermission(user,org,'manageOrg');
 return (await pool.query('SELECT id,request_id,name,created_at,revoked_at,last_success_at FROM grc_automation_evidence_connectors WHERE organization_id=$1 ORDER BY created_at DESC',[org])).rows;
}
export async function revokeEvidenceConnector(user:string,org:string,id:string){
 await requireOrgPermission(user,org,'manageOrg');
 const r=await pool.query('UPDATE grc_automation_evidence_connectors SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1 AND organization_id=$2 RETURNING id',[id,org]);if(!r.rowCount)throw fail('Connector not found',404);return {revoked:true};
}
export async function receiveAutomationEvidence(org:string,id:string,token:string,input:any){
 if(!token||token.length>200)throw fail('Connector authentication failed',401);
 const c=(await pool.query('SELECT * FROM grc_automation_evidence_connectors WHERE organization_id=$1 AND id=$2 AND revoked_at IS NULL AND token_hash=$3',[org,id,digest(token)])).rows[0];
 if(!c)throw fail('Connector authentication failed',401);
 const deliveryId=String(input?.deliveryId||'');if(!/^[A-Za-z0-9._:-]{1,120}$/.test(deliveryId))throw fail('Valid deliveryId required',400);
 const bytes=decodeAutomationArtifact(input?.base64);
 const contentType=String(input?.contentType||'application/octet-stream');
 if(!['application/octet-stream','application/json','text/plain','text/csv','application/pdf'].includes(contentType))throw fail('Unsupported content type',400);
 // Recheck the creator's current permissions through the normal evidence submission path.
 const version=await submitVerifiedEvidence(c.created_by,org,c.request_id,{contentType,sourceRef:'automation:'+id},bytes,{connectorId:id,deliveryId});
 await pool.query('UPDATE grc_automation_evidence_connectors SET last_success_at=now() WHERE id=$1',[id]);
 return {versionId:version.id,sha256:version.sha256,status:'SUBMITTED',independentReviewRequired:true};
}
