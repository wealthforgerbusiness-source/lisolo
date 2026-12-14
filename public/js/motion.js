/* Kontra Africa - effets de mouvement legers (aucune dependance, aucun reseau). */
(function () {
  'use strict';

  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduce) return;

  var RIPPLE_SELECTOR = '.btn, .quick button, .chip, .tab-plus button, .plan-pill, .seg button, .auth-tabs button';
  var GLOW_SELECTOR = '.card, .plan, .stat, .steps .step';

  /* Ondulation au toucher */
  document.addEventListener(
    'pointerdown',
    function (event) {
      var target = event.target && event.target.closest ? event.target.closest(RIPPLE_SELECTOR) : null;
      if (!target || target.disabled || target.getAttribute('aria-disabled') === 'true') return;

      var rect = target.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      var size = Math.max(rect.width, rect.height);
      var dot = document.createElement('span');
      dot.className = 'ripple';
      dot.style.width = dot.style.height = size + 'px';
      dot.style.left = event.clientX - rect.left - size / 2 + 'px';
      dot.style.top = event.clientY - rect.top - size / 2 + 'px';

      var pos = window.getComputedStyle(target).position;
      if (pos === 'static') target.style.position = 'relative';
      target.style.overflow = 'hidden';
      target.appendChild(dot);
      setTimeout(function () {
        if (dot.parentNode) dot.parentNode.removeChild(dot);
      }, 700);
    },
    { passive: true }
  );

  /* Reflet de verre qui suit la souris (ordinateur uniquement) */
  var frame = 0;
  var lastEvent = null;
  document.addEventListener(
    'pointermove',
    function (event) {
      if (event.pointerType === 'touch') return;
      lastEvent = event;
      if (frame) return;
      frame = window.requestAnimationFrame(function () {
        frame = 0;
        var e = lastEvent;
        if (!e || !e.target || !e.target.closest) return;
        var card = e.target.closest(GLOW_SELECTOR);
        if (!card) return;
        var rect = card.getBoundingClientRect();
        card.style.setProperty('--mx', e.clientX - rect.left + 'px');
        card.style.setProperty('--my', e.clientY - rect.top + 'px');
      });
    },
    { passive: true }
  );
})();
