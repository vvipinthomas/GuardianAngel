// Cloud key-management adapters used by keystore slots. Each wraps/unwraps the 32-byte root key
// with a non-exportable key held by the cloud provider, authenticating with the platform's own
// workload identity — so no long-lived secret has to be stored next to GuardianAngel.
//
//   Azure Key Vault  managed identity (App Service / Container Apps / VM / AKS workload identity)
//                    or AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET
//   AWS KMS          ECS/EKS task role, IRSA (web identity), EC2 instance profile (IMDSv2)
//                    or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY [/ AWS_SESSION_TOKEN]
//   GCP Cloud KMS    attached service account (metadata server) or a service-account key file
//                    in GOOGLE_APPLICATION_CREDENTIALS
//
// Standard endpoint overrides are honoured (AZURE_AUTHORITY_HOST, AWS_ENDPOINT_URL_KMS,
// CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDKMS, GCE_METADATA_HOST) for sovereign clouds and testing.
import crypto from 'node:crypto';
import fs from 'node:fs';

export const KMS_TYPES = ['azure-kv', 'aws-kms', 'gcp-kms'];
const env = process.env;
const fail = (m) => Object.assign(new Error(m), { status: 502 });
const local = (u) => { try { const x = new URL(u); return x.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(x.hostname); } catch { return false; } };
const httpsOrLocal = (u) => { try { return new URL(u).protocol === 'https:' || local(u); } catch { return false; } };

async function req(url, init = {}, what = 'request') {
  const r = await fetch(url, { ...init, signal: AbortSignal.timeout(init.timeout || 10000) });
  const t = await r.text();
  if (!r.ok) throw fail(`${what} failed (${r.status}): ${t.replace(/\s+/g, ' ').slice(0, 240)}`);
  return t;
}
const jreq = async (url, init, what) => JSON.parse(await req(url, init, what));

// ---------------- Azure Key Vault ----------------
let azTok = null;
async function azureToken() {
  if (azTok && azTok.exp > Date.now() + 60000) return azTok.v;
  const resource = 'https://vault.azure.net';
  let j;
  if (env.AZURE_TENANT_ID && env.AZURE_CLIENT_ID && (env.AZURE_CLIENT_SECRET || env.AZURE_FEDERATED_TOKEN_FILE)) {
    const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: env.AZURE_CLIENT_ID, scope: resource + '/.default' });
    if (env.AZURE_CLIENT_SECRET) form.set('client_secret', env.AZURE_CLIENT_SECRET);
    else { form.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'); form.set('client_assertion', fs.readFileSync(env.AZURE_FEDERATED_TOKEN_FILE, 'utf8').trim()); }
    const host = (env.AZURE_AUTHORITY_HOST || 'https://login.microsoftonline.com').replace(/\/$/, '');
    j = await jreq(`${host}/${encodeURIComponent(env.AZURE_TENANT_ID)}/oauth2/v2.0/token`, { method: 'POST', body: form }, 'Entra token');
    azTok = { v: j.access_token, exp: Date.now() + (+j.expires_in || 3000) * 1000 };
  } else if (env.IDENTITY_ENDPOINT && env.IDENTITY_HEADER) { // App Service, Container Apps, Functions
    const u = new URL(env.IDENTITY_ENDPOINT); u.searchParams.set('resource', resource); u.searchParams.set('api-version', '2019-08-01');
    if (env.AZURE_CLIENT_ID) u.searchParams.set('client_id', env.AZURE_CLIENT_ID);
    j = await jreq(u, { headers: { 'X-IDENTITY-HEADER': env.IDENTITY_HEADER } }, 'Managed identity token');
    azTok = { v: j.access_token, exp: (+j.expires_on || 0) * 1000 || Date.now() + 3000000 };
  } else { // VM / VMSS instance metadata
    const u = new URL('http://169.254.169.254/metadata/identity/oauth2/token'); u.searchParams.set('api-version', '2018-02-01'); u.searchParams.set('resource', resource);
    if (env.AZURE_CLIENT_ID) u.searchParams.set('client_id', env.AZURE_CLIENT_ID);
    j = await jreq(u, { headers: { Metadata: 'true' }, timeout: 3000 }, 'Azure instance metadata token');
    azTok = { v: j.access_token, exp: (+j.expires_on || 0) * 1000 || Date.now() + 3000000 };
  }
  return azTok.v;
}
async function azureWrap(cfg, rk) {
  const keyId = String(cfg.keyId || '').replace(/\/$/, '');
  if (!httpsOrLocal(keyId) || !/\/keys\/[\w-]+(\/[\w-]+)?$/.test(keyId)) throw Object.assign(new Error('Key identifier must look like https://<vault>.vault.azure.net/keys/<name>[/<version>]'), { status: 400 });
  const j = await jreq(`${keyId}/wrapkey?api-version=7.4`, { method: 'POST', headers: { authorization: 'Bearer ' + await azureToken(), 'content-type': 'application/json' }, body: JSON.stringify({ alg: 'RSA-OAEP-256', value: rk.toString('base64url') }) }, 'Key Vault wrapKey');
  return { keyId, kidUsed: j.kid, wrapped: j.value };
}
async function azureUnwrap(s) {
  const j = await jreq(`${s.kidUsed}/unwrapkey?api-version=7.4`, { method: 'POST', headers: { authorization: 'Bearer ' + await azureToken(), 'content-type': 'application/json' }, body: JSON.stringify({ alg: 'RSA-OAEP-256', value: s.wrapped }) }, 'Key Vault unwrapKey');
  return Buffer.from(j.value, 'base64url');
}

// ---------------- AWS KMS (Signature Version 4) ----------------
const hmac = (k, s) => crypto.createHmac('sha256', k).update(s).digest();
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
/** SigV4 signing key — exported so tests can check it against AWS's published example. */
// nosemgrep: node_secret — "AWS4" is the constant prefix defined by the SigV4 specification, not a secret
export function sigv4Key(secret, date, region, service) { return hmac(hmac(hmac(hmac('AWS4' + secret, date), region), service), 'aws4_request'); }
export function sigv4(method, url, headers, body, { accessKeyId, secretAccessKey, sessionToken }, region, service, now = new Date()) {
  const u = new URL(url);
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''), date = amzDate.slice(0, 8);
  const h = { ...headers, host: u.host, 'x-amz-date': amzDate, ...(sessionToken ? { 'x-amz-security-token': sessionToken } : {}) };
  const names = Object.keys(h).map((k) => k.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), String(v).trim()]));
  const canonical = [method, u.pathname || '/', u.searchParams.toString(), names.map((n) => `${n}:${lower[n]}\n`).join(''), names.join(';'), sha(body)].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha(canonical)].join('\n');
  const sig = crypto.createHmac('sha256', sigv4Key(secretAccessKey, date, region, service)).update(toSign).digest('hex');
  return { ...h, authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${sig}` };
}
let awsCreds = null;
async function awsCredentials(region) {
  if (env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) return { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN };
  if (awsCreds && awsCreds.exp > Date.now() + 120000) return awsCreds;
  let c;
  if (env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN) { // EKS IRSA
    const form = new URLSearchParams({ Action: 'AssumeRoleWithWebIdentity', Version: '2011-06-15', RoleArn: env.AWS_ROLE_ARN, RoleSessionName: 'guardianangel', WebIdentityToken: fs.readFileSync(env.AWS_WEB_IDENTITY_TOKEN_FILE, 'utf8').trim() });
    const x = await req(`https://sts.${region}.amazonaws.com/`, { method: 'POST', body: form }, 'STS AssumeRoleWithWebIdentity');
    const g = (t) => new RegExp(`<${t}>([^<]+)</${t}>`).exec(x)?.[1];
    c = { accessKeyId: g('AccessKeyId'), secretAccessKey: g('SecretAccessKey'), sessionToken: g('SessionToken'), exp: Date.parse(g('Expiration')) };
  } else if (env.AWS_CONTAINER_CREDENTIALS_FULL_URI || env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI) { // ECS task role, EKS Pod Identity
    const url = env.AWS_CONTAINER_CREDENTIALS_FULL_URI || 'http://169.254.170.2' + env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
    const tok = env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE ? fs.readFileSync(env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE, 'utf8').trim() : env.AWS_CONTAINER_AUTHORIZATION_TOKEN;
    const j = await jreq(url, { headers: tok ? { authorization: tok } : {}, timeout: 3000 }, 'Container credentials');
    c = { accessKeyId: j.AccessKeyId, secretAccessKey: j.SecretAccessKey, sessionToken: j.Token, exp: Date.parse(j.Expiration) };
  } else { // EC2 instance profile via IMDSv2
    const base = 'http://169.254.169.254/latest';
    const t = await req(base + '/api/token', { method: 'PUT', headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '21600' }, timeout: 2000 }, 'EC2 metadata token');
    const role = (await req(base + '/meta-data/iam/security-credentials/', { headers: { 'X-aws-ec2-metadata-token': t }, timeout: 2000 }, 'EC2 role')).split('\n')[0];
    const j = JSON.parse(await req(`${base}/meta-data/iam/security-credentials/${role}`, { headers: { 'X-aws-ec2-metadata-token': t }, timeout: 2000 }, 'EC2 credentials'));
    c = { accessKeyId: j.AccessKeyId, secretAccessKey: j.SecretAccessKey, sessionToken: j.Token, exp: Date.parse(j.Expiration) };
  }
  if (!c.accessKeyId) throw fail('No AWS credentials found (task role, instance profile, IRSA or AWS_ACCESS_KEY_ID)');
  awsCreds = c; return c;
}
const awsRegion = (keyId) => /^arn:aws[\w-]*:kms:([\w-]+):/.exec(keyId)?.[1] || env.AWS_REGION || env.AWS_DEFAULT_REGION;
async function awsCall(region, target, payload) {
  const url = env.AWS_ENDPOINT_URL_KMS || env.AWS_ENDPOINT_URL || `https://kms.${region}.amazonaws.com/`;
  const body = JSON.stringify(payload);
  const headers = sigv4('POST', url, { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': 'TrentService.' + target }, body, await awsCredentials(region), region, 'kms');
  delete headers.host;
  return jreq(url, { method: 'POST', headers, body }, 'AWS KMS ' + target);
}
async function awsWrap(cfg, rk, ctx) {
  const keyId = String(cfg.keyId || '').trim();
  if (!/^(arn:aws[\w-]*:kms:[\w-]+:\d{12}:(key|alias)\/[\w/-]+|alias\/[\w/-]+|[0-9a-f-]{36})$/.test(keyId)) throw Object.assign(new Error('Key ID must be a KMS key ARN, key ID or alias/<name>'), { status: 400 });
  const region = awsRegion(keyId); if (!region) throw Object.assign(new Error('Set AWS_REGION or use a full key ARN'), { status: 400 });
  const j = await awsCall(region, 'Encrypt', { KeyId: keyId, Plaintext: rk.toString('base64'), EncryptionContext: ctx });
  return { keyId, region, blob: j.CiphertextBlob };
}
async function awsUnwrap(s, ctx) {
  const j = await awsCall(s.region, 'Decrypt', { KeyId: s.keyId, CiphertextBlob: s.blob, EncryptionContext: ctx });
  return Buffer.from(j.Plaintext, 'base64');
}

// ---------------- GCP Cloud KMS ----------------
let gcpTok = null;
async function gcpToken() {
  if (gcpTok && gcpTok.exp > Date.now() + 60000) return gcpTok.v;
  const scope = 'https://www.googleapis.com/auth/cloudkms';
  let j;
  const file = env.GOOGLE_APPLICATION_CREDENTIALS;
  const sa = file && JSON.parse(fs.readFileSync(file, 'utf8'));
  if (sa?.type === 'service_account') {
    const now = Math.floor(Date.now() / 1000), aud = sa.token_uri || 'https://oauth2.googleapis.com/token';
    const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = enc({ alg: 'RS256', typ: 'JWT', kid: sa.private_key_id }) + '.' + enc({ iss: sa.client_email, scope, aud, iat: now, exp: now + 3600 });
    const assertion = unsigned + '.' + crypto.sign('sha256', Buffer.from(unsigned), sa.private_key).toString('base64url');
    j = await jreq(aud, { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }) }, 'Google token');
  } else if (sa) throw fail(`GOOGLE_APPLICATION_CREDENTIALS type "${sa.type}" is not supported; attach a service account to the workload instead`);
  else {
    const host = env.GCE_METADATA_HOST || 'metadata.google.internal';
    j = await jreq(`http://${host}/computeMetadata/v1/instance/service-accounts/default/token?scopes=${encodeURIComponent(scope)}`, { headers: { 'Metadata-Flavor': 'Google' }, timeout: 3000 }, 'GCP metadata token');
  }
  gcpTok = { v: j.access_token, exp: Date.now() + (+j.expires_in || 3000) * 1000 };
  return gcpTok.v;
}
const gcpBase = () => (env.CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDKMS || 'https://cloudkms.googleapis.com/').replace(/\/?$/, '/');
async function gcpWrap(cfg, rk, ctx) {
  const name = String(cfg.name || '').trim();
  if (!/^projects\/[\w.-]+\/locations\/[\w-]+\/keyRings\/[\w-]+\/cryptoKeys\/[\w-]+$/.test(name)) throw Object.assign(new Error('Key name must be projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>'), { status: 400 });
  const j = await jreq(`${gcpBase()}v1/${name}:encrypt`, { method: 'POST', headers: { authorization: 'Bearer ' + await gcpToken(), 'content-type': 'application/json' }, body: JSON.stringify({ plaintext: rk.toString('base64'), additionalAuthenticatedData: Buffer.from(JSON.stringify(ctx)).toString('base64') }) }, 'Cloud KMS encrypt');
  return { name, blob: j.ciphertext };
}
async function gcpUnwrap(s, ctx) {
  const j = await jreq(`${gcpBase()}v1/${s.name}:decrypt`, { method: 'POST', headers: { authorization: 'Bearer ' + await gcpToken(), 'content-type': 'application/json' }, body: JSON.stringify({ ciphertext: s.blob, additionalAuthenticatedData: Buffer.from(JSON.stringify(ctx)).toString('base64') }) }, 'Cloud KMS decrypt');
  return Buffer.from(j.plaintext, 'base64');
}

/** Wrap the root key. ctx binds the result to this keystore (AWS encryption context / GCP AAD). */
export async function kmsWrap(type, cfg, rk, ctx) {
  if (type === 'azure-kv') return azureWrap(cfg, rk);
  if (type === 'aws-kms') return awsWrap(cfg, rk, ctx);
  if (type === 'gcp-kms') return gcpWrap(cfg, rk, ctx);
  throw Object.assign(new Error('Unknown KMS type'), { status: 400 });
}
export async function kmsUnwrap(slot, ctx) {
  if (slot.type === 'azure-kv') return azureUnwrap(slot);
  if (slot.type === 'aws-kms') return awsUnwrap(slot, ctx);
  if (slot.type === 'gcp-kms') return gcpUnwrap(slot, ctx);
  throw new Error('Unknown KMS type');
}
