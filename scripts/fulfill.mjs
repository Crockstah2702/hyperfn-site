// hyperfn order fulfiller — runs in GitHub Actions every 5 minutes.
// Polls the seller's Solana address for HFN:<order>:<tier>:<days>:<hwid> memos,
// checks the received lamports against prices.json, and mints the signed
// license key into keys/<order>.txt. The private key lives in a repo secret.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const ADDRESS = process.env.SELLER_ADDRESS || '5rHpT6Q7ZgjSVH8hBswfHTL5EhrtEgAfuUAnk23mF3Hu';
const RPC = process.env.SOLANA_RPC || 'https://api.mainnet-beta.solana.com';
const MEMO_V2 = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
const MEMO_V1 = 'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const prices = JSON.parse(fs.readFileSync(path.join(root, 'prices.json'), 'utf8'));

function lamportsFor(tier, days) {
  const p = prices.plans.find((x) => x.tier === tier && x.days === days);
  return p ? Math.round(p.sol * 1e9) : null;
}

async function rpc(method, params) {
  const r = await fetch(RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const j = await r.json();
  if (j.error) throw new Error(method + ': ' + JSON.stringify(j.error));
  return j.result;
}

function b32(buf) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '', val = 0, bits = 0;
  for (const b of buf) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) { bits -= 5; out += A[(val >> bits) & 31]; }
  }
  if (bits > 0) out += A[(val << (5 - bits)) & 31];
  return out;
}

function loadPrivateKey() {
  const b64 = process.env.SELLER_PRIVATE_KEY;
  if (!b64) throw new Error('SELLER_PRIVATE_KEY missing');
  const blob = Buffer.from(b64, 'base64');
  if (blob.length !== 104 || blob.toString('latin1', 0, 4) !== 'ECS2') throw new Error('bad private key blob');
  const x = blob.subarray(8, 40), y = blob.subarray(40, 72), d = blob.subarray(72, 104);
  return crypto.createPrivateKey({
    key: { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url'), d: d.toString('base64url') },
    format: 'jwk',
  });
}

function daysSince2025() {
  return Math.floor(Date.now() / 86400000) - 20089;
}

function mintKey(privKey, tier, days, hwid, orderId) {
  const payload = Buffer.alloc(16);
  payload[0] = 0x48; payload[1] = 0x46; payload[2] = 2; payload[3] = tier & 0xff;
  const expiry = days > 0 ? daysSince2025() + days : 0;
  payload[4] = expiry & 0xff; payload[5] = (expiry >> 8) & 0xff;
  const h = crypto.createHash('sha256').update(orderId).digest();
  let serial = ((h[0] << 8) | h[1]) & 0xffff;
  if (serial === 0) serial = 1;
  payload[6] = serial & 0xff; payload[7] = (serial >> 8) & 0xff;
  payload[8] = hwid & 0xff; payload[9] = (hwid >> 8) & 0xff; payload[10] = (hwid >> 16) & 0xff; payload[11] = (hwid >>> 24) & 0xff;
  payload[12] = 3;
  const sig = crypto.sign('sha256', payload, { key: privKey, dsaEncoding: 'ieee-p1363' });
  const raw = Buffer.concat([payload, sig]);
  const b = b32(raw);
  let out = 'HFN2-';
  for (let i = 0; i < b.length; i += 8) { if (i) out += '-'; out += b.slice(i, i + 8); }
  return out;
}

function findMemo(tx) {
  const check = (ixs) => {
    for (const ix of ixs || []) {
      const pid = ix.programId || (ix.programId && ix.programId.toBase58 && ix.programId.toBase58());
      if (pid === MEMO_V2 || pid === MEMO_V1) {
        const m = typeof ix.parsed === 'string' ? ix.parsed : (ix.parsed && ix.parsed.info) || null;
        if (typeof m === 'string') return m;
      }
    }
    return null;
  };
  const msg = tx.transaction.message;
  const top = check(msg.instructions);
  if (top) return top;
  for (const inner of tx.meta.innerInstructions || []) {
    const m = check(inner.instructions);
    if (m) return m;
  }
  return null;
}

async function main() {
  const args = process.argv.slice(2);
  const priv = loadPrivateKey();

  if (args[0] === '--test') {
    const tier = parseInt(args[1] || '1', 10), days = parseInt(args[2] || '365', 10);
    const hwid = parseInt(args[3] || '0', 16) >>> 0;
    console.log(mintKey(priv, tier, days, hwid, args[4] || 'testorder'));
    return;
  }

  const sigs = await rpc('getSignaturesForAddress', [ADDRESS, { limit: 100 }]);
  let fulfilled = 0;
  for (const s of sigs) {
    if (s.err) continue;
    let tx;
    try { tx = await rpc('getTransaction', [s.signature, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 }]); } catch { continue; }
    if (!tx || !tx.meta) continue;
    const memo = findMemo(tx);
    if (!memo || !memo.startsWith('HFN:')) continue;
    const parts = memo.split(':');
    if (parts.length < 5) continue;
    const orderId = parts[1];
    const tier = parseInt(parts[2], 10), days = parseInt(parts[3], 10);
    const hwid = parseInt(parts[4], 16) >>> 0;
    if (!/^[a-f0-9]{8,16}$/.test(orderId)) continue;
    const price = lamportsFor(tier, days);
    if (!price) continue;
    const keys = tx.transaction.message.accountKeys.map((k) => (typeof k === 'string' ? k : k.pubkey));
    const idx = keys.indexOf(ADDRESS);
    if (idx < 0) continue;
    const delta = tx.meta.postBalances[idx] - tx.meta.preBalances[idx];
    if (delta < price) continue;
    const file = path.join(root, 'keys', orderId + '.txt');
    if (fs.existsSync(file)) continue;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const key = mintKey(priv, tier, days, hwid, orderId);
    fs.writeFileSync(file, key + '\n');
    console.log('fulfilled', orderId, 'tier', tier, 'days', days, 'hwid', hwid.toString(16), 'delta', delta);
    fulfilled++;
  }
  console.log('done, fulfilled', fulfilled, 'of', sigs.length, 'signatures');
}

main().catch((e) => { console.error(e); process.exit(1); });
