// Small progressive enhancements for the public pages (no inline script — strict CSP).
{
  // Copy buttons on code blocks
  for (const pre of document.querySelectorAll('pre')) {
    const b = document.createElement('button'); b.className = 'copy'; b.type = 'button'; b.textContent = 'Copy';
    b.addEventListener('click', async () => { try { await navigator.clipboard.writeText(pre.innerText.replace(/^Copy\n?/, '')); b.textContent = 'Copied'; } catch { b.textContent = 'Select & copy'; } setTimeout(() => (b.textContent = 'Copy'), 1600); });
    pre.append(b);
  }
  // Label stacked table cells on phones
  for (const t of document.querySelectorAll('table.stack')) {
    const heads = [...t.querySelectorAll('thead th')].map((th) => th.textContent);
    for (const tr of t.querySelectorAll('tbody tr')) [...tr.cells].forEach((c, i) => (c.dataset.l = heads[i] || ''));
  }
  // Highlight the current guide section in the table of contents
  const links = [...document.querySelectorAll('.toc a[href^="#"]')];
  if (links.length && 'IntersectionObserver' in window) {
    const map = new Map(links.map((a) => [a.getAttribute('href').slice(1), a]));
    const io = new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) { for (const a of links) a.removeAttribute('aria-current'); map.get(e.target.id)?.setAttribute('aria-current', 'true'); } }, { rootMargin: '-20% 0px -70% 0px' });
    for (const id of map.keys()) { const el = document.getElementById(id); if (el) io.observe(el); }
  }
}
