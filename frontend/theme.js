// Applies the saved light/dark theme before the page paints. A file, not an inline script, so the
// Content-Security-Policy can forbid inline scripts.
try { const saved = localStorage.getItem('sentinel-theme'); if (saved) document.documentElement.dataset.theme = saved; } catch (_error) {}
