/**
 * Lightweight pointer-origin liquid ripple for interactive controls.
 * Respects prefers-reduced-motion and cleans up automatically.
 */
export function installLiquidRipples(): () => void {
  const selector = ".btn, .nav-item, .seg-btn, .engine-card, .accordion-trigger";

  const onPointerDown = (e: PointerEvent) => {
    if (e.button !== 0) return;
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return;

    const target = (e.target as HTMLElement | null)?.closest(selector) as HTMLElement | null;
    if (!target || (target as HTMLButtonElement).disabled) return;

    const rect = target.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const size = Math.max(rect.width, rect.height) * 1.65;
    const x = e.clientX ? e.clientX - rect.left - size / 2 : rect.width / 2 - size / 2;
    const y = e.clientY ? e.clientY - rect.top - size / 2 : rect.height / 2 - size / 2;

    const ripple = document.createElement("span");
    ripple.className = "liquid-ripple";
    ripple.style.width = `${size}px`;
    ripple.style.height = `${size}px`;
    ripple.style.left = `${x}px`;
    ripple.style.top = `${y}px`;

    target.appendChild(ripple);
    window.setTimeout(() => {
      ripple.remove();
    }, 560);
  };

  document.addEventListener("pointerdown", onPointerDown, { passive: true });
  return () => document.removeEventListener("pointerdown", onPointerDown);
}
