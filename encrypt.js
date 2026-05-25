#!/usr/bin/env node
/* AES-256-GCM HTML encryptor — pairs with the decryption JS in the output.
 *
 * Usage:
 *   node encrypt.js <source.html> <password> [output.html]
 *
 * Defaults output.html to ./index.html in the current working directory.
 * The source HTML stays OUTSIDE the repo. Only the encrypted output is published.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const [, , sourcePath, password, outPath = 'index.html'] = process.argv;
if (!sourcePath || !password) {
  console.error('Usage: node encrypt.js <source.html> <password> [output.html]');
  process.exit(1);
}

const PBKDF2_ITERATIONS = 600000;
const KEY_LEN = 32;   // 256-bit AES key
const SALT_LEN = 16;
const IV_LEN = 12;    // GCM standard
const TAG_LEN = 16;

const plaintext = fs.readFileSync(sourcePath, 'utf8');
const salt = crypto.randomBytes(SALT_LEN);
const iv = crypto.randomBytes(IV_LEN);
const key = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LEN, 'sha256');

const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
const tag = cipher.getAuthTag();

// On-disk format: salt(16) | iv(12) | tag(16) | ciphertext(rest), base64.
const blob = Buffer.concat([salt, iv, tag, ct]).toString('base64');

const titleMatch = plaintext.match(/<title>([^<]+)<\/title>/i);
const innerTitle = titleMatch ? titleMatch[1].trim() : 'Protected page';

const wrapper = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>🔒 ${innerTitle.replace(/[<>&]/g, '')}</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
    background:linear-gradient(135deg,#0f172a 0%,#1e293b 60%,#0f172a 100%);
    color:#e2e8f0;font-family:"Hiragino Sans","Noto Sans CJK SC","Microsoft YaHei",system-ui,sans-serif;
    padding:24px;line-height:1.55;}
  .gate{width:100%;max-width:380px;background:rgba(15,23,42,0.85);
    border:1px solid rgba(148,163,184,0.2);border-radius:16px;padding:32px 28px;
    box-shadow:0 24px 48px rgba(0,0,0,0.4);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);}
  .icon{font-size:42px;text-align:center;margin-bottom:10px}
  h1{font-size:16px;margin:0 0 4px;text-align:center;font-weight:600;color:#f1f5f9}
  .sub{font-size:11px;color:#94a3b8;text-align:center;margin-bottom:24px;letter-spacing:0.18em}
  input{width:100%;padding:13px 14px;border-radius:8px;border:1px solid #334155;
    background:#0b1220;color:#f1f5f9;font-size:14px;font-family:inherit;outline:none;
    transition:border-color 0.15s;margin-bottom:14px;}
  input:focus{border-color:#3b82f6}
  button{width:100%;padding:13px;border:none;border-radius:8px;
    background:linear-gradient(135deg,#3b82f6 0%,#2563eb 100%);
    color:#fff;font-size:14px;font-weight:600;cursor:pointer;
    font-family:inherit;letter-spacing:0.02em;transition:transform 0.15s, box-shadow 0.15s;}
  button:hover{transform:translateY(-1px);box-shadow:0 6px 16px rgba(59,130,246,0.35)}
  button:disabled{opacity:0.5;cursor:wait;transform:none;box-shadow:none}
  .err{margin-top:12px;font-size:12.5px;color:#fca5a5;text-align:center;min-height:18px}
  .foot{margin-top:18px;font-size:11px;color:#64748b;text-align:center;letter-spacing:0.04em}
</style>
</head>
<body>
<div class="gate">
  <div class="icon">🔒</div>
  <h1>受保护的页面 · Protected</h1>
  <div class="sub">DASHBOARD ACCESS</div>
  <form id="form">
    <input id="pw" type="password" placeholder="请输入访问密码" autocomplete="current-password" autofocus required>
    <button id="btn" type="submit">解锁查看</button>
    <div class="err" id="err"></div>
  </form>
  <div class="foot">AES-256-GCM · PBKDF2-SHA256 ${PBKDF2_ITERATIONS.toLocaleString()} iters</div>
</div>
<script>
(function(){
  const BLOB_B64 = ${JSON.stringify(blob)};
  const ITER = ${PBKDF2_ITERATIONS};
  const SALT_LEN = ${SALT_LEN}, IV_LEN = ${IV_LEN}, TAG_LEN = ${TAG_LEN};

  function b64ToBytes(b64){
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i=0; i<bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  async function deriveKey(password, salt){
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey(
      'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name:'PBKDF2', salt, iterations: ITER, hash:'SHA-256' },
      base, { name:'AES-GCM', length: 256 }, false, ['decrypt']);
  }

  async function tryDecrypt(password){
    const blob = b64ToBytes(BLOB_B64);
    const salt = blob.slice(0, SALT_LEN);
    const iv = blob.slice(SALT_LEN, SALT_LEN + IV_LEN);
    const tag = blob.slice(SALT_LEN + IV_LEN, SALT_LEN + IV_LEN + TAG_LEN);
    const ct = blob.slice(SALT_LEN + IV_LEN + TAG_LEN);
    // WebCrypto AES-GCM expects ciphertext || tag concatenated
    const ctWithTag = new Uint8Array(ct.length + tag.length);
    ctWithTag.set(ct, 0); ctWithTag.set(tag, ct.length);
    const key = await deriveKey(password, salt);
    const plain = await crypto.subtle.decrypt({ name:'AES-GCM', iv }, key, ctWithTag);
    return new TextDecoder('utf-8').decode(plain);
  }

  function renderDecrypted(html){
    // Render the decrypted document in a full-viewport iframe so its <head>,
    // CSS, Chart.js CDN script, and inline scripts all run in a clean context.
    document.documentElement.style.overflow = 'hidden';
    document.body.innerHTML = '';
    document.body.style.cssText = 'margin:0;padding:0;background:#fff;overflow:hidden;';
    const iframe = document.createElement('iframe');
    iframe.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;border:0;background:#fff;';
    document.body.appendChild(iframe);
    const doc = iframe.contentDocument;
    doc.open(); doc.write(html); doc.close();
  }

  const form = document.getElementById('form');
  const pw = document.getElementById('pw');
  const btn = document.getElementById('btn');
  const err = document.getElementById('err');

  form.addEventListener('submit', async function(e){
    e.preventDefault();
    err.textContent = '';
    btn.disabled = true;
    btn.textContent = '解密中… (首次约 1-2 秒)';
    try {
      const html = await tryDecrypt(pw.value);
      renderDecrypted(html);
    } catch (ex) {
      err.textContent = '密码错误，请重试';
      btn.disabled = false;
      btn.textContent = '解锁查看';
      pw.select();
    }
  });
})();
</script>
</body>
</html>
`;

fs.writeFileSync(outPath, wrapper, 'utf8');
const blobBytes = Buffer.from(blob, 'base64').length;
console.error('Encrypted -> ' + path.resolve(outPath));
console.error('  iterations: ' + PBKDF2_ITERATIONS.toLocaleString());
console.error('  blob bytes: ' + blobBytes.toLocaleString());
console.error('  wrapper bytes: ' + Buffer.byteLength(wrapper, 'utf8').toLocaleString());
