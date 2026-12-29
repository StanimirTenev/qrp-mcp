import { createHash, createHmac as mac, randomBytes, type Hash } from 'node:crypto';
import * as crypto from 'crypto';
import bcrypt from 'bcryptjs';
import argon2 from 'argon2';
import CryptoJS from 'crypto-js';
import AES from 'crypto-js/aes';
import md5 from 'md5';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac';
import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { gcm } from '@noble/ciphers/aes.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { sha256 as own } from './own';
const { scryptSync, createCipheriv } = require('crypto');

const ALGORITHM = 'aes-256-cbc';
const quote = /['"]/g;
const a = createHash('sha256').update(x).digest('hex'); //~ SHA-256
const b = mac('sha512', key).update(x); //~ HMAC;digest=SHA-512
const c = createCipheriv('aes-256-gcm', key, iv); //~ AES;mode=gcm;bits=256
const d = crypto.createDecipheriv(ALGORITHM, key, iv); //~ AES;mode=cbc;bits=256
const e = crypto.createHash(name); //~ hash
const f = scryptSync(p, s, 64); //~ scrypt
const g = crypto.pbkdf2Sync(p, s, 100000, 64, 'sha512'); //~ PBKDF2;digest=SHA-512
const h = crypto.hkdfSync('sha256', k, s, i, 32); //~ HKDF;digest=SHA-256
const i = await crypto.subtle.digest('SHA-384', x); //~ SHA-384
const j = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, x); //~ AES;mode=gcm
const k = await window.crypto.subtle.generateKey({ name: 'AES-CBC', length: 256 }, true, u); //~ AES;mode=cbc;bits=256
const l = await crypto.subtle.importKey('raw', k, { name: 'HMAC', hash: 'SHA-256' }, false, u); //~ HMAC;digest=SHA-256
const m = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 9, hash: 'SHA-256' }, k, 256); //~ PBKDF2;digest=SHA-256
const n = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, k, x);
const o = bcrypt.hashSync(p, 10); //~ bcrypt;role=password storage
const q = await argon2.verify(h, p); //~ Argon2;role=password storage
const r = CryptoJS.SHA1(x).toString(); //~ SHA1
const s = CryptoJS.AES.encrypt(x, k, { mode: CryptoJS.mode.CTR }); //~ AES;mode=ctr
const t = AES.decrypt(x, k); //~ AES
const u = md5(x); //~ MD5
const v = sha256(x); //~ SHA-256
const w = hmac(sha256, k, x); //~ HMAC;digest=SHA-256
const y = pbkdf2(sha256, p, s, { c: 9 }); //~ PBKDF2;digest=SHA-256
const z = gcm(k, n).encrypt(x); //~ AES;mode=gcm
const aa = xchacha20poly1305(k, n); //~ ChaCha20-Poly1305
const ab = require('crypto').createHash('md5'); //~ MD5
const ac = randomBytes(16); //~ CSPRNG
const ad = `${md5(x)}-id`; //~ MD5
if (sig !== createHash('sha1').update(x).digest('hex')) { } //~ SHA1
const ae = { id: md5(x), hash: sha256 }; //~ MD5,SHA-256
// createHash('md5')
console.log("createHash('md5')", 'sha256');
const names = ['sha256', 'aes-256-cbc'];
own(x);
const verify = crypto.createVerify('RSA-SHA256');
function createHashOf(h: Hash) { return h.sha256; }
export { sha256 };
