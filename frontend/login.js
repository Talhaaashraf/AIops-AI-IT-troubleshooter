// Login page behaviour, kept out of login.html so the Content-Security-Policy can forbid inline scripts.
// ---- Form: show/hide password, help, loading state, error from the server ----
(() => {
  const form = document.getElementById('login');
  const input = document.getElementById('password');
  const toggle = document.getElementById('toggle');
  const error = document.getElementById('login-error');
  const failure = new URLSearchParams(location.search).get('error');
  if (failure) {
    if (failure === 'locked') error.textContent = 'Too many wrong passwords. Wait 15 minutes, then try again.';
    error.hidden = false;
  }
  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    document.getElementById('eye').hidden = show;
    document.getElementById('eye-off').hidden = !show;
    input.focus();
  });
  document.getElementById('forgot').addEventListener('click', (event) => {
    const help = document.getElementById('help');
    help.hidden = !help.hidden;
    event.currentTarget.setAttribute('aria-expanded', String(!help.hidden));
  });
  form.addEventListener('submit', (event) => {
    if (!input.value) { event.preventDefault(); error.textContent = 'Enter the dashboard password.'; error.hidden = false; input.focus(); return; }
    input.type = 'password';  // never send the page away with the password visible
    const button = document.getElementById('submit');
    button.disabled = true;
    button.classList.add('loading');
    document.getElementById('cta-text').textContent = 'Authenticating...';
  });
  // Back button after a failed or slow attempt: never leave the button stuck in its loading state.
  window.addEventListener('pageshow', () => {
    const button = document.getElementById('submit');
    button.disabled = false;
    button.classList.remove('loading');
    document.getElementById('cta-text').textContent = 'Authenticate & Launch Console';
  });
})();

// ---- Background: neural mesh of telemetry nodes, travelling data packets, cursor links ----
(() => {
  const canvas = document.getElementById('mesh');
  const ctx = canvas.getContext('2d');
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  const LINK = 150, CURSOR_LINK = 190;
  let width = 0, height = 0, dpr = 1, nodes = [], packets = [], frame = null, last = 0, hueClock = 0;
  const mouse = { x: -9999, y: -9999, active: false };

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth; height = window.innerHeight;
    canvas.width = Math.floor(width * dpr); canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const count = Math.max(28, Math.min(95, Math.round(width * height / 16000)));
    while (nodes.length < count) nodes.push(node());
    nodes.length = count;
    for (const item of nodes) { item.x = Math.min(item.x, width); item.y = Math.min(item.y, height); }
    packets = packets.filter((packet) => packet.a < nodes.length && packet.b < nodes.length);
    if (reduced.matches) draw(0);
  }

  function node() {
    const speed = 0.12 + Math.random() * 0.28, angle = Math.random() * Math.PI * 2;
    return { x: Math.random() * width, y: Math.random() * height, vx: Math.cos(angle) * speed, vy: Math.sin(angle) * speed,
             r: 4 + Math.random() * 3, server: Math.random() < 0.18, phase: Math.random() * Math.PI * 2, hue: Math.random() * 360 };
  }

  function spawnPacket() {
    // A pulse leaves a random node toward one of its current neighbours.
    const a = Math.floor(Math.random() * nodes.length);
    const near = [];
    for (let b = 0; b < nodes.length; b++) {
      if (b !== a && Math.hypot(nodes[a].x - nodes[b].x, nodes[a].y - nodes[b].y) < LINK) near.push(b);
    }
    if (near.length) packets.push({ a, b: near[Math.floor(Math.random() * near.length)], t: 0, speed: 0.006 + Math.random() * 0.01 });
  }

  function draw(dt) {
    ctx.clearRect(0, 0, width, height);
    const step = Math.min(dt / 16.7, 3);
    if (!reduced.matches) hueClock = (hueClock + 1 * step) % 360;  // about one full RGB cycle every 6 s
    for (const item of nodes) {
      if (!reduced.matches) {
        item.x += item.vx * step; item.y += item.vy * step;
        if (item.x < 0 || item.x > width) item.vx *= -1;
        if (item.y < 0 || item.y > height) item.vy *= -1;
        item.phase += 0.03 * step;
      }
    }
    // Links between nearby nodes, brighter when closer.
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j], d = Math.hypot(a.x - b.x, a.y - b.y);
        if (d < LINK) {
          const alpha = (1 - d / LINK) * 0.45;
          const gradient = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
          gradient.addColorStop(0, `rgba(0, 242, 254, ${alpha})`);
          gradient.addColorStop(1, `rgba(79, 172, 254, ${alpha})`);
          ctx.strokeStyle = gradient; ctx.lineWidth = 0.8;
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        }
      }
    }
    // Cursor: nearby nodes reach out to it.
    if (mouse.active) {
      for (const item of nodes) {
        const d = Math.hypot(item.x - mouse.x, item.y - mouse.y);
        if (d < CURSOR_LINK) {
          ctx.strokeStyle = `rgba(0, 242, 254, ${(1 - d / CURSOR_LINK) * 0.6})`; ctx.lineWidth = 1;
          ctx.shadowColor = 'rgba(0, 242, 254, 0.8)'; ctx.shadowBlur = 8;
          ctx.beginPath(); ctx.moveTo(item.x, item.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
          ctx.shadowBlur = 0;
        }
      }
    }
    // Data packets travelling along live links (dropped when their link stretches too far).
    if (!reduced.matches) {
      if (packets.length < 26 && Math.random() < 0.12 * step) spawnPacket();
      packets = packets.filter((packet) => {
        const a = nodes[packet.a], b = nodes[packet.b];
        if (!a || !b || Math.hypot(a.x - b.x, a.y - b.y) > LINK * 1.15) return false;
        packet.t += packet.speed * step;
        if (packet.t >= 1) return false;
        const x = a.x + (b.x - a.x) * packet.t, y = a.y + (b.y - a.y) * packet.t;
        const glow = ctx.createRadialGradient(x, y, 0, x, y, 7);
        glow.addColorStop(0, 'rgba(230, 255, 255, 0.95)'); glow.addColorStop(0.35, 'rgba(0, 242, 254, 0.75)'); glow.addColorStop(1, 'rgba(0, 242, 254, 0)');
        ctx.fillStyle = glow; ctx.beginPath(); ctx.arc(x, y, 7, 0, Math.PI * 2); ctx.fill();
        return true;
      });
    }
    // Nodes: glowing telemetry points with a halo and a bright core; larger "servers" with a ring.
    for (const item of nodes) {
      const pulse = 0.6 + Math.sin(item.phase) * 0.4;
      const near = mouse.active && Math.hypot(item.x - mouse.x, item.y - mouse.y) < CURSOR_LINK;
      const size = item.r * (item.server ? 1.5 : 1) * (near ? 1.35 : 1);
      // Neon RGB: every node cycles through the colour wheel, each from its own starting hue.
      const hue = (item.hue + hueClock) % 360;
      const neon = (alpha) => `hsla(${hue}, 100%, 60%, ${alpha})`;
      const halo = ctx.createRadialGradient(item.x, item.y, 0, item.x, item.y, size * 5);
      halo.addColorStop(0, neon(0.5 * pulse));
      halo.addColorStop(1, neon(0));
      ctx.fillStyle = halo;
      ctx.beginPath(); ctx.arc(item.x, item.y, size * 5, 0, Math.PI * 2); ctx.fill();
      ctx.shadowColor = neon(0.95); ctx.shadowBlur = 16;
      if (item.server) {
        ctx.strokeStyle = neon(0.6 + 0.4 * pulse); ctx.lineWidth = 1.6;
        ctx.beginPath(); ctx.arc(item.x, item.y, size + 5, 0, Math.PI * 2); ctx.stroke();
        ctx.fillStyle = neon(1);
        ctx.fillRect(item.x - size * 0.75, item.y - size * 0.75, size * 1.5, size * 1.5);
      } else {
        ctx.fillStyle = neon(0.85 + 0.15 * pulse);
        ctx.beginPath(); ctx.arc(item.x, item.y, size, 0, Math.PI * 2); ctx.fill();
        ctx.fillStyle = 'rgba(230, 255, 255, 0.95)';  // white-hot core
        ctx.beginPath(); ctx.arc(item.x, item.y, size * 0.45, 0, Math.PI * 2); ctx.fill();
      }
      ctx.shadowBlur = 0;
    }
  }

  function loop(now) {
    const dt = last ? now - last : 16.7;
    last = now;
    draw(dt);
    frame = requestAnimationFrame(loop);
  }

  function start() { if (frame === null && !reduced.matches && !document.hidden) { last = 0; frame = requestAnimationFrame(loop); } }
  function stop() { if (frame !== null) { cancelAnimationFrame(frame); frame = null; } }

  window.addEventListener('resize', resize);
  window.addEventListener('pointermove', (event) => { mouse.x = event.clientX; mouse.y = event.clientY; mouse.active = true; }, { passive: true });
  document.addEventListener('pointerleave', () => { mouse.active = false; });
  window.addEventListener('blur', () => { mouse.active = false; });
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));  // no work in a background tab
  reduced.addEventListener?.('change', () => { stop(); start(); if (reduced.matches) draw(0); });
  resize();
  start();
})();
