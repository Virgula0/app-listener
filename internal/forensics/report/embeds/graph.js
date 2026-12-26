(function () {
  var svg = document.getElementById('graph-svg');
  var vp = document.getElementById('graph-viewport');
  var zoomLbl = document.getElementById('graph-zoom-pct');
  var inspector = document.getElementById('graph-inspector');
  var card = document.getElementById('graph-card');
  if (!svg || !vp || !card) return;

  var natW = parseFloat(svg.getAttribute('data-w')) || 800;
  var natH = parseFloat(svg.getAttribute('data-h')) || 400;
  if (natW <= 0) natW = 800;
  if (natH <= 0) natH = 400;

  vp.classList.add('js-panzoom');
  svg.style.width = '100%';
  svg.style.height = '100%';
  svg.style.display = 'block';

  var nodes = Array.prototype.slice.call(svg.querySelectorAll('g.graph-node'));
  var edges = Array.prototype.slice.call(svg.querySelectorAll('g.graph-edge'));
  var state = { x: 0, y: 0, w: natW, h: natH, fitted: true };

  function vpSize() {
    return { w: Math.max(vp.clientWidth, 1), h: Math.max(vp.clientHeight, 1) };
  }

  function apply() {
    var s = vpSize();
    svg.setAttribute(
      'viewBox',
      state.x.toFixed(2) + ' ' + state.y.toFixed(2) + ' ' + state.w.toFixed(2) + ' ' + state.h.toFixed(2)
    );
    if (zoomLbl) {
      zoomLbl.textContent = Math.round((s.w / state.w) * 100) + '%';
    }
  }

  function fit() {
    var s = vpSize();
    var scale = Math.min(s.w / natW, s.h / natH, 1.0);
    if (scale <= 0) scale = 1.0;
    state.w = s.w / scale;
    state.h = s.h / scale;
    state.x = (natW - state.w) / 2;
    state.y = (natH - state.h) / 2;
    state.fitted = true;
    apply();
  }

  function resetOne() {
    var s = vpSize();
    state.w = s.w;
    state.h = s.h;
    state.x = natW < s.w ? (natW - s.w) / 2 : 0;
    state.y = natH < s.h ? (natH - s.h) / 2 : 0;
    state.fitted = false;
    apply();
  }

  function zoomBy(factor, cx, cy) {
    var s = vpSize();
    var curScale = s.w / state.w;
    var nextScale = Math.min(6.0, Math.max(0.1, curScale * factor));
    if (nextScale === curScale) return;
    var rect = vp.getBoundingClientRect();
    var px = typeof cx === 'number' ? cx - rect.left : s.w / 2;
    var py = typeof cy === 'number' ? cy - rect.top : s.h / 2;
    var wx = state.x + (px / s.w) * state.w;
    var wy = state.y + (py / s.h) * state.h;
    state.w = s.w / nextScale;
    state.h = s.h / nextScale;
    state.x = wx - (px / s.w) * state.w;
    state.y = wy - (py / s.h) * state.h;
    state.fitted = false;
    apply();
  }

  function clearClasses() {
    svg.classList.remove('has-selection');
    nodes.forEach(function (n) { n.classList.remove('is-selected', 'is-neighbor'); });
    edges.forEach(function (e) { e.classList.remove('is-selected', 'is-connected'); });
  }

  function setInspector(text, eventId) {
    if (!inspector) return;
    inspector.textContent = text;
    if (eventId && /^\d+$/.test(eventId)) {
      inspector.appendChild(document.createTextNode(' '));
      var link = document.createElement('a');
      link.href = '#r' + eventId;
      link.textContent = 'Jump to event #' + eventId;
      inspector.appendChild(link);
    }
  }

  function clearSelection() {
    clearClasses();
    setInspector('Drag to pan, scroll to zoom, or click a node or edge to inspect and highlight connections.', '');
  }

  function selectNode(nodeEl) {
    var id = nodeEl.getAttribute('data-id') || '';
    var kind = nodeEl.getAttribute('data-kind') || '';
    var name = nodeEl.getAttribute('data-name') || id;
    clearClasses();
    svg.classList.add('has-selection');
    nodeEl.classList.add('is-selected');
    var neighbors = {};
    var count = 0;
    edges.forEach(function (e) {
      var src = e.getAttribute('data-src');
      var dst = e.getAttribute('data-dst');
      if (src === id || dst === id) {
        e.classList.add('is-connected');
        count++;
        neighbors[src] = true;
        neighbors[dst] = true;
      }
    });
    nodes.forEach(function (n) {
      var nid = n.getAttribute('data-id');
      if (nid !== id && neighbors[nid]) {
        n.classList.add('is-neighbor');
      }
    });
    setInspector('Node [' + kind + ']: ' + name + ' (' + id + ') - ' + count + ' edge(s)', '');
  }

  function selectEdge(edgeEl) {
    var src = edgeEl.getAttribute('data-src') || '';
    var dst = edgeEl.getAttribute('data-dst') || '';
    var lbl = edgeEl.getAttribute('data-label') || '';
    var ev = edgeEl.getAttribute('data-event') || '';
    clearClasses();
    svg.classList.add('has-selection');
    edgeEl.classList.add('is-selected');
    nodes.forEach(function (n) {
      var nid = n.getAttribute('data-id');
      if (nid === src || nid === dst) {
        n.classList.add('is-neighbor');
      }
    });
    setInspector('Edge: ' + lbl + ' (' + src + ' -> ' + dst + ')', ev);
  }

  var drag = null;
  var moved = false;

  vp.addEventListener('pointerdown', function (e) {
    if (e.button !== 0) return;
    drag = { sx: e.clientX, sy: e.clientY, vx: state.x, vy: state.y };
    moved = false;
    vp.classList.add('is-dragging');
    if (vp.setPointerCapture) {
      try { vp.setPointerCapture(e.pointerId); } catch (_) {}
    }
  });

  vp.addEventListener('pointermove', function (e) {
    if (!drag) return;
    var dx = e.clientX - drag.sx;
    var dy = e.clientY - drag.sy;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) moved = true;
    if (!moved) return;
    var s = vpSize();
    state.x = drag.vx - (dx / s.w) * state.w;
    state.y = drag.vy - (dy / s.h) * state.h;
    state.fitted = false;
    apply();
  });

  function endDrag(e) {
    if (!drag) return;
    drag = null;
    vp.classList.remove('is-dragging');
    if (vp.releasePointerCapture && e && e.pointerId !== undefined) {
      try { vp.releasePointerCapture(e.pointerId); } catch (_) {}
    }
  }

  vp.addEventListener('pointerup', endDrag);
  vp.addEventListener('pointercancel', endDrag);

  vp.addEventListener('click', function (e) {
    if (moved) { moved = false; return; }
    var target = e.target;
    while (target && target !== svg) {
      if (target.classList && target.classList.contains('graph-node')) {
        selectNode(target);
        return;
      }
      if (target.classList && target.classList.contains('graph-edge')) {
        selectEdge(target);
        return;
      }
      target = target.parentNode;
    }
    clearSelection();
  });

  vp.addEventListener('wheel', function (e) {
    e.preventDefault();
    var factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
    zoomBy(factor, e.clientX, e.clientY);
  }, { passive: false });

  card.addEventListener('click', function (e) {
    var btn = e.target && e.target.closest ? e.target.closest('button[data-act]') : null;
    if (!btn) return;
    var act = btn.getAttribute('data-act');
    if (act === 'zoom-in') zoomBy(1.25);
    else if (act === 'zoom-out') zoomBy(1 / 1.25);
    else if (act === 'fit') fit();
    else if (act === 'reset') resetOne();
    else if (act === 'clear') clearSelection();
    else if (act === 'labels') {
      var hidden = svg.classList.toggle('hide-labels');
      btn.setAttribute('aria-pressed', hidden ? 'true' : 'false');
      btn.textContent = hidden ? 'Show labels' : 'Hide labels';
    }
  });

  var lastS = vpSize();
  window.addEventListener('resize', function () {
    if (state.fitted) {
      fit();
      lastS = vpSize();
      return;
    }
    var cur = vpSize();
    if (lastS.w > 0 && lastS.h > 0) {
      state.w *= cur.w / lastS.w;
      state.h *= cur.h / lastS.h;
      lastS = cur;
      apply();
    }
  });

  fit();
})();
