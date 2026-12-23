// VOCALINK ACCOUNT(公式サイトのSupabase OAuth 2.1サーバー)でのログイン。
// 認可コード+PKCE。受け取ったトークンは本人確認にだけ使い、保存しない。
import crypto from 'node:crypto';
import https from 'node:https';
import tls from 'node:tls';
import { openTunnel } from './net.js';

export const DEFAULT_ISSUER = 'https://qvxoxrzvxyyribqjnpkb.supabase.co/auth/v1';
export const ACCOUNT_URL = 'https://www.vocalink-team.com/account.html';
const b64 = (s) => Buffer.from(s, 'base64url');
const sha = (s) => crypto.createHash('sha256').update(s).digest('base64url');

export function verifyIdToken(token, keys, { issuer, clientId, nonce, now = Date.now() }) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('IDトークンの形式が不正です');
  const head = JSON.parse(b64(parts[0])), claims = JSON.parse(b64(parts[1]));
  const kind = { ES256: 'EC', RS256: 'RSA' }[head.alg];
  if (!kind) throw new Error(`対応していない署名方式です (${head.alg})`);
  const jwk = keys.find((k) => k.kid === head.kid && k.kty === kind);
  if (!jwk) throw Object.assign(new Error('署名の鍵が見つかりません'), { unknownKey: true });
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  if (!crypto.verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), kind === 'EC' ? { key, dsaEncoding: 'ieee-p1363' } : key, b64(parts[2]))) throw new Error('IDトークンの署名が不正です');
  const aud = [claims.aud].flat();
  if (claims.iss !== issuer || !aud.includes(clientId) || (aud.length > 1 && claims.azp !== clientId)) throw new Error('IDトークンの発行元か宛先が違います');
  if (!(claims.exp * 1000 > now - 60e3) || claims.iat * 1000 > now + 60e3) throw new Error('IDトークンの期限が切れています');
  if (claims.nonce !== nonce) throw new Error('IDトークンのnonceが違います');
  if (typeof claims.sub !== 'string' || !claims.sub) throw new Error('IDトークンに利用者のIDがありません');
  return claims;
}

export function createOidc({ clientId, clientSecret, issuer = DEFAULT_ISSUER, redirectUri, proxy = null, ca }) {
  const base = new URL(issuer);
  if (base.protocol !== 'https:') throw new Error('VOCALINK_ISSUERはhttps://で始まるURLにしてください');

  // 診断用の通信(net.js)と違い、証明書を必ず検証する
  async function json(url, { method = 'GET', headers = {}, body } = {}) {
    const u = new URL(url), signal = AbortSignal.timeout(10_000), port = Number(u.port || 443);
    const raw = proxy && await openTunnel(proxy, u.hostname, port, signal);
    return new Promise((ok, ng) => {
      const req = https.request({
        host: u.hostname, port, servername: u.hostname, ca, path: u.pathname + u.search, method, signal,
        headers: { host: u.host, accept: 'application/json', ...headers, ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) },
        ...(raw ? { createConnection: () => tls.connect({ socket: raw, servername: u.hostname, ca, rejectUnauthorized: true }) } : { agent: false }),
      }, (res) => {
        let s = ''; res.setEncoding('utf8');
        res.on('data', (c) => { s += c; if (s.length > 256 * 1024) res.destroy(new Error('応答が大きすぎます')); });
        res.on('error', ng);
        res.on('end', () => {
          let j = {}; try { j = JSON.parse(s); } catch { /* 下の状態コードで判定 */ }
          if (res.statusCode !== 200) return ng(new Error(`VOCALINK ACCOUNTが${res.statusCode}を返しました (${String(j.error_code ?? j.error ?? '').slice(0, 60)})`));
          ok(j);
        });
      });
      req.on('error', ng); req.end(body);
    });
  }
  let keys = [];
  const loadKeys = async () => { keys = (await json(`${issuer}/.well-known/jwks.json`)).keys ?? []; };

  return {
    authorizeUrl({ state, nonce, verifier }) {
      return `${issuer}/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope: 'openid email profile', state, nonce, code_challenge: sha(verifier), code_challenge_method: 'S256' })}`;
    },
    async exchange({ code, verifier, nonce }) {
      const t = await json(`${issuer}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString('base64')}` },
        body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier }).toString(),
      });
      const check = () => verifyIdToken(t.id_token, keys, { issuer, clientId, nonce });
      if (!keys.length) await loadKeys();
      try { return check(); } catch (e) { if (!e.unknownKey) throw e; }
      await loadKeys(); // 鍵が更新された場合
      return check();
    },
  };
}
