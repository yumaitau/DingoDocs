/**
 * Scrolls `container` (never the page) so that `child` is inside it. Does
 * nothing when the child is already fully visible.
 */
export function revealInScroller(container: HTMLElement, child: HTMLElement) {
  const outer = container.getBoundingClientRect();
  const inner = child.getBoundingClientRect();
  if (inner.left < outer.left || inner.right > outer.right)
    container.scrollLeft +=
      inner.left - outer.left - (outer.width - inner.width) / 2;
  if (inner.top < outer.top || inner.bottom > outer.bottom)
    container.scrollTop +=
      inner.top - outer.top - (outer.height - inner.height) / 2;
}
