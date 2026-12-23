import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { startCheck } from '../src/check.js';

test('確認ページがサーバーの条件を表示する', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); t.after(() => fs.rmSync(dir, { recursive: true }));
  const yes = async () => true, conns = (e443, e80) => async () => [{ host: 'a.jp', port: 443, error: e443 }, { host: 'a.jp', port: 80, error: e80 }, { host: 'discord.com', port: 443, error: '' }];
  const open = async (probes, headers = {}) => {
    const s = startCheck({ port: 0, host: '127.0.0.1', dir, probes }); await once(s, 'listening');
    const r = await (await fetch(`http://127.0.0.1:${s.address().port}/`, { headers })).text(); s.closeAllConnections(); s.close(); return r;
  };
  const a = await open({ connections: conns('EPERM', 'ETIMEDOUT'), txt: yes, proxy: async () => null });
  assert.match(a, /再起動し/); assert.match(a, /443番: 不可 \/ 80番: 不可/); assert.match(a, /応答なし \(ETIMEDOUT\)/); assert.match(a, /禁止 \(EPERM\)/); assert.match(a, /HTTPSを確認できません/);
  const b = await open({ connections: conns('', ''), txt: yes, proxy: async () => null }, { 'x-forwarded-proto': 'https', 'x-forwarded-for': '1.1.1.1, 2.2.2.2' });
  const c = await open({ connections: conns('ETIMEDOUT', 'ETIMEDOUT'), txt: yes, proxy: async () => [{ name: 'IP指定・443番', error: '' }, { name: 'IP指定・80番', error: '拒否' }] });
  assert.match(c, /443番: 可 \/ 80番: 不可\(プロキシ経由\)/);
  assert.match(b, /起動2回目/); assert.match(b, /443番: 可 \/ 80番: 可/); assert.match(b, /<td class="ok">OK<\/td><th>HTTPS/); assert.match(b, /目安<\/th><td>2</);
});
