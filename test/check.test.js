import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { startCheck } from '../src/check.js';

test('確認ページがサーバーの条件を表示する', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); t.after(() => fs.rmSync(dir, { recursive: true }));
  const yes = async () => true, no = async () => false;
  const open = async (probes, headers = {}) => {
    const s = startCheck({ port: 0, host: '127.0.0.1', dir, probes }); await once(s, 'listening');
    const r = await (await fetch(`http://127.0.0.1:${s.address().port}/`, { headers })).text(); s.closeAllConnections(); s.close(); return r;
  };
  const a = await open({ https: yes, http: no, txt: yes });
  assert.match(a, /再起動し/); assert.match(a, /80番: 不可/); assert.match(a, /HTTPSを確認できません/);
  const b = await open({ https: yes, http: yes, txt: yes }, { 'x-forwarded-proto': 'https', 'x-forwarded-for': '1.1.1.1, 2.2.2.2' });
  assert.match(b, /起動2回目/); assert.match(b, /<td class="ok">OK<\/td><th>HTTPS/); assert.match(b, /目安<\/th><td>2</);
});
