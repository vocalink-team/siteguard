import test from 'node:test';
import assert from 'node:assert/strict';
import { checkHeaders } from '../src/scanner/checks.js';

const ids = (body, headers = {}) => checkHeaders({ url: 'https://a.example/', headers: { 'content-type': 'text/html', ...headers }, body }).map((x) => x.id);
const meta = (p) => `<html><head><meta http-equiv="Content-Security-Policy" content="${p}"></head><body></body>`;

test('HTML内のCSPも評価する', () => {
  const frame = { 'content-security-policy': "frame-ancestors 'none'" };
  assert.ok(ids('', frame).includes('csp-script'));
  assert.ok(!ids(meta("script-src 'self'"), frame).some((i) => i.startsWith('csp')));
  assert.ok(ids(meta("script-src 'self' 'unsafe-inline'")).includes('csp-inline'));
  assert.ok(!ids(meta("script-src 'self' 'unsafe-inline'"), { 'content-security-policy': "script-src 'self'" }).includes('csp-inline'));
});

test('効かない場所のCSPは数えない', () => {
  assert.ok(ids(`<!-- ${meta("script-src 'self'")} -->`).includes('csp'));
  assert.ok(ids(`<head></head><body>${meta("script-src 'self'")}`).includes('csp'));
  assert.ok(ids(meta("default-src 'self'; frame-ancestors 'none'")).includes('frame')); // metaのframe-ancestorsは無効
});
