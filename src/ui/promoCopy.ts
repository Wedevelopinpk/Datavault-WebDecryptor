/**
 * CSP-safe (script-src 'self') copy-box handler for the non-clickable Play Store banner.
 * Works on both index.html and security.html with zero network requests.
 */
function initPromoCopyBoxes(): void {
  const buttons = document.querySelectorAll<HTMLButtonElement>('[data-copy-target]');

  buttons.forEach((btn) => {
    const targetId = btn.dataset.copyTarget;
    if (!targetId) return;

    const input = document.getElementById(targetId) as HTMLInputElement | null;
    if (!input) return;

    const statusId = btn.dataset.copyStatus;
    const statusEl = statusId ? document.getElementById(statusId) : null;
    const originalLabel = btn.textContent?.trim() || 'Copy Link';

    input.addEventListener('focus', () => {
      input.select();
    });

    input.addEventListener('click', () => {
      input.select();
    });

    btn.addEventListener('click', async () => {
      const linkText = input.value.trim();
      let copied = false;

      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(linkText);
          copied = true;
        }
      } catch {
        copied = false;
      }

      if (!copied) {
        try {
          input.focus();
          input.select();
          input.setSelectionRange(0, linkText.length);
          copied = document.execCommand('copy');
        } catch {
          copied = false;
        }
      }

      if (copied) {
        btn.textContent = 'Copied!';
        if (statusEl) {
          statusEl.textContent =
            'Link copied. Paste it into your browser address bar to open DataVault on Google Play.';
        }
        window.setTimeout(() => {
          btn.textContent = originalLabel;
        }, 2000);
      } else {
        input.focus();
        input.select();
        if (statusEl) {
          statusEl.textContent =
            'Link selected — press Ctrl+C (or tap Copy) and paste it into your browser.';
        }
      }
    });
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initPromoCopyBoxes, { once: true });
} else {
  initPromoCopyBoxes();
}
