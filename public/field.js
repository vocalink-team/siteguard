// ヘッダーのサービス切り替えは、外側を押すかEscキーで閉じる
(() => {
  const menu = document.querySelector('.site-switch');
  document.addEventListener('click', (e) => { if (!menu.contains(e.target)) menu.open = false; });
  menu.addEventListener('keydown', (e) => { if (e.key === 'Escape' && menu.open) { menu.open = false; menu.querySelector('summary').focus(); } });
})();
// 背景の点と線。公式サイトのsite.jsと同じ動き(飾りだけで、機能には関わらない)
(() => {
  const canvas = document.getElementById('field');
  if (!canvas || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const ctx = canvas.getContext('2d'); let w, h, pts, raf = 0;
  const resize = () => {
    const dpr = Math.min(devicePixelRatio || 1, 2); w = innerWidth; h = innerHeight;
    canvas.width = w * dpr; canvas.height = h * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    pts = Array.from({ length: Math.round(Math.min(90, w * h / 18000)) }, () => ({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .25, vy: (Math.random() - .5) * .25, c: Math.random() < .5 ? '10,10,10' : '36,87,214' }));
  };
  const frame = () => {
    ctx.clearRect(0, 0, w, h);
    pts.forEach((p, i) => {
      p.x += p.vx; p.y += p.vy; if (p.x < 0 || p.x > w) p.vx *= -1; if (p.y < 0 || p.y > h) p.vy *= -1;
      for (let j = i + 1; j < pts.length; j++) {
        const q = pts[j], d = Math.hypot(p.x - q.x, p.y - q.y);
        if (d < 140) { ctx.strokeStyle = `rgba(36,87,214,${(1 - d / 140) * .1})`; ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke(); }
      }
      ctx.fillStyle = `rgba(${p.c},.35)`; ctx.beginPath(); ctx.arc(p.x, p.y, 1.1, 0, 7); ctx.fill();
    });
    raf = requestAnimationFrame(frame);
  };
  addEventListener('resize', resize);
  document.addEventListener('visibilitychange', () => { cancelAnimationFrame(raf); if (!document.hidden) frame(); });
  resize(); frame();
})();
