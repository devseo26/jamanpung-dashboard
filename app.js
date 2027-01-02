/* 자만풍 유튜브 암호화 대시보드 클라이언트
 * 보안 원칙:
 * 1) PBKDF2-SHA256(600,000회) + AES-256-GCM 브라우저 Web Crypto 복호화
 * 2) innerHTML / outerHTML / insertAdjacentHTML 전면 금지 (DOM API + textContent만 사용)
 * 3) TODO(security): 복호화 PIN은 localStorage/sessionStorage에 저장하지 않고 메모리에만 유지
 *    (브라우저 기본 비밀번호 관리자/생체인증 자동완성으로 1탭 잠금 해제 지원)
 * 4) 외부 URL은 https://www.youtube.com/ 및 https://i.ytimg.com/ 화이트리스트만 허용
 */
(() => {
  'use strict';

  const DATA_URL = './data.enc';
  const SVG_NS = 'http://www.w3.org/2000/svg';

  let activePin = null;
  let activeData = null;
  let currentFilter = 'all';
  let currentSort = 'publishedAt';
  let currentTrendUnit = 'day';
  let currentTrendLimit = 14; // 0 = 전체 기간

  const TREND_RANGE_OPTIONS = {
    day: [
      { value: 14, label: '최근 14일' },
      { value: 30, label: '최근 30일' },
      { value: 60, label: '최근 60일' },
      { value: 0, label: '전체 기간' },
    ],
    week: [
      { value: 12, label: '최근 12주' },
      { value: 26, label: '최근 26주' },
      { value: 52, label: '최근 52주' },
      { value: 0, label: '전체 기간' },
    ],
    month: [
      { value: 12, label: '최근 12개월' },
      { value: 24, label: '최근 24개월' },
      { value: 0, label: '전체 기간' },
    ],
  };

  const lockScreen = document.getElementById('lockScreen');
  const appShell = document.getElementById('appShell');
  const unlockForm = document.getElementById('unlockForm');
  const pinInput = document.getElementById('pinInput');
  const unlockBtn = document.getElementById('unlockBtn');
  const lockError = document.getElementById('lockError');
  const reloadBtn = document.getElementById('reloadBtn');
  const lockBtn = document.getElementById('lockBtn');
  const sortSelect = document.getElementById('sortSelect');
  const trendRangeSelect = document.getElementById('trendRangeSelect');

  function syncTrendRangeOptions(unit, keepSelection = false) {
    if (!trendRangeSelect) return;
    const opts = TREND_RANGE_OPTIONS[unit] || TREND_RANGE_OPTIONS.day;
    const prevVal = Number(trendRangeSelect.value);
    const hasPrev = keepSelection && opts.some((o) => o.value === prevVal);
    currentTrendLimit = hasPrev ? prevVal : opts[0].value;
    trendRangeSelect.replaceChildren();
    for (const o of opts) {
      const optEl = document.createElement('option');
      optEl.value = String(o.value);
      optEl.textContent = o.label;
      if (o.value === currentTrendLimit) optEl.selected = true;
      trendRangeSelect.appendChild(optEl);
    }
  }
  syncTrendRangeOptions(currentTrendUnit, false);

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function isSafeYoutubeUrl(url) {
    if (typeof url !== 'string') return false;
    try {
      const u = new URL(url);
      return u.protocol === 'https:' && (u.hostname === 'www.youtube.com' || u.hostname === 'youtube.com' || u.hostname === 'youtu.be');
    } catch {
      return false;
    }
  }

  function isSafeThumbUrl(url) {
    if (typeof url !== 'string') return false;
    try {
      const u = new URL(url);
      return u.protocol === 'https:' && u.hostname === 'i.ytimg.com';
    } catch {
      return false;
    }
  }

  function fmtNum(n) {
    const v = Number(n);
    if (!Number.isFinite(v)) return '-';
    return v.toLocaleString('ko-KR');
  }

  function fmtPct(n, digits = 1) {
    const v = Number(n);
    if (!Number.isFinite(v)) return '-';
    return `${v.toFixed(digits)}%`;
  }

  async function decryptPayload(bundle, pin) {
    if (!bundle || bundle.alg !== 'AES-256-GCM' || bundle.kdf !== 'PBKDF2-SHA256') {
      throw new Error('지원하지 않는 암호화 형식입니다.');
    }
    const salt = b64ToBytes(bundle.salt);
    const iv = b64ToBytes(bundle.iv);
    const ct = b64ToBytes(bundle.ciphertext);
    const iterations = Number(bundle.iterations) || 600000;

    const baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(pin),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  async function fetchAndDecrypt(pin) {
    const res = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: 'no-store' });
    if (!res.ok) throw new Error('데이터 파일을 불러오지 못했습니다.');
    const bundle = await res.json();
    return decryptPayload(bundle, pin);
  }

  function computeMedian(nums) {
    if (!nums.length) return 0;
    const s = nums.slice().sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 === 1 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  }

  function computeFormatBaselines(videos) {
    const nowMs = Date.now();
    const calc = (list) => {
      if (!list.length) return { median: 0, mean: 0, n: 0, matureOnly: false };
      const mature = list.filter((v) => {
        const ms = Date.parse(v.publishedAt || '');
        return !Number.isFinite(ms) || (nowMs - ms) >= 48 * 3600 * 1000;
      });
      const pool = mature.length >= 3 ? mature : list;
      const vals = pool.map((v) => Number(v.views || 0));
      const mean = vals.reduce((acc, x) => acc + x, 0) / vals.length;
      return {
        median: computeMedian(vals),
        mean,
        n: pool.length,
        matureOnly: mature.length >= 3,
      };
    };
    return {
      long: calc(videos.filter((v) => !v.isShort)),
      short: calc(videos.filter((v) => Boolean(v.isShort))),
    };
  }

  function getOutlierInfo(v, baselines) {
    const b = v.isShort ? baselines.short : baselines.long;
    const fmtLabel = v.isShort ? '쇼츠' : '롱폼';
    const ratio = b.median > 0 ? Number(v.views || 0) / b.median : null;
    const meanRatio = b.mean > 0 ? Number(v.views || 0) / b.mean : null;
    const basisNote = b.matureOnly ? `공개 48h+ 표본 ${b.n}편` : `전체 표본 ${b.n}편`;
    const tip = ratio != null
      ? `${fmtLabel} 중앙값 ${fmtNum(Math.round(b.median))}회 대비 ${ratio.toFixed(2)}x (평균 ${fmtNum(Math.round(b.mean))}회 대비 ${meanRatio != null ? `${meanRatio.toFixed(2)}x` : '-'} · ${basisNote})`
      : '기준 표본 부족';
    return { ratio, meanRatio, baseline: b, fmtLabel, tip };
  }

  function renderKpis(data) {
    const grid = document.getElementById('kpiGrid');
    grid.replaceChildren();
    const ch = data.channel || {};
    const subs = Number(ch.subscribers || 0);
    const views = Number(ch.totalViews || 0);
    const watchHours = Number(ch.watchHours365d || 0);
    const subGoal = 1000;
    const whGoal = 4000;
    const subPct = Math.min(100, (subs / subGoal) * 100);
    const whPct = Math.min(100, (watchHours / whGoal) * 100);

    const allVideos = data.videos || [];
    const baselines = computeFormatBaselines(allVideos);
    const best = allVideos.slice().sort((a, b) => (b.views || 0) - (a.views || 0))[0];
    const bestOutlier = best ? getOutlierInfo(best, baselines) : null;
    const sub28Text = ch.subsGained28d != null
      ? `28일 +${fmtNum(ch.subsGained28d)} / -${fmtNum(ch.subsLost28d || 0)} (순 ${ch.subsGained28d - (ch.subsLost28d || 0) >= 0 ? '+' : ''}${fmtNum(ch.subsGained28d - (ch.subsLost28d || 0))})`
      : null;
    const cards = [
      {
        label: '구독자 (수익화 목표 1,000명)',
        value: `${fmtNum(subs)}명`,
        delta: sub28Text || (ch.deltaSubscribers != null ? `전일 대비 ${ch.deltaSubscribers >= 0 ? '+' : ''}${fmtNum(ch.deltaSubscribers)}명 · ${subPct.toFixed(1)}%` : `목표 대비 ${subPct.toFixed(1)}%`),
        bar: subPct,
      },
      {
        label: '누적 조회수',
        value: `${fmtNum(views)}회`,
        delta: ch.deltaViews != null ? `전일 대비 +${fmtNum(ch.deltaViews)}회 · 영상 ${fmtNum(ch.videoCount)}편` : `공개 영상 ${fmtNum(ch.videoCount)}편`,
        bar: null,
      },
      {
        label: '최근 1년 시청 시간 (목표 4,000h)',
        value: `${watchHours.toFixed(1)}h`,
        delta: `수익화 기준 대비 ${whPct.toFixed(1)}%`,
        bar: whPct,
      },
      {
        label: '최고 조회 영상 (중앙값 · 구독 배수)',
        value: best ? `${fmtNum(best.views)}회` : '-',
        delta: best
          ? `${best.title.slice(0, 18)}${best.title.length > 18 ? '…' : ''} · 중앙값 ${bestOutlier && bestOutlier.ratio != null ? `${bestOutlier.ratio.toFixed(1)}x` : '-'} / 구독 ${subs > 0 ? `${(best.views / subs).toFixed(1)}x` : '-'}`
          : '영상 없음',
        bar: null,
      },
    ];

    for (const c of cards) {
      const card = el('article', 'kpi-card');
      card.appendChild(el('div', 'kpi-label', c.label));
      card.appendChild(el('div', 'kpi-value', c.value));
      card.appendChild(el('div', 'kpi-delta', c.delta));
      if (c.bar !== null) {
        const bar = el('div', 'kpi-bar');
        const fill = el('div', 'kpi-bar-fill');
        fill.style.width = `${Math.max(2, c.bar)}%`;
        bar.appendChild(fill);
        card.appendChild(bar);
      }
      grid.appendChild(card);
    }
  }

  function renderActions(data) {
    const box = document.getElementById('actionList');
    box.replaceChildren();
    const list = data.recommendations || [];
    if (!list.length) {
      box.appendChild(el('div', 'action-item', '데이터가 더 쌓이면 자동 개선 제안이 표시됩니다.'));
      return;
    }
    for (const item of list.slice(0, 3)) {
      const tone = item.level === 'good' ? 'good' : item.level === 'warn' ? 'warn' : '';
      const card = el('div', `action-item ${tone}`.trim());
      card.appendChild(el('div', 'action-title', item.title || '개선 제안'));
      card.appendChild(el('div', 'action-desc', item.detail || ''));
      box.appendChild(card);
    }
  }

  function getWeekStartDateStr(dateStr) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
    if (!m) return String(dateStr || '');
    const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
    const offset = (d.getUTCDay() + 6) % 7; // Monday = 0
    d.setUTCDate(d.getUTCDate() - offset);
    const y = d.getUTCFullYear();
    const mo = String(d.getUTCMonth() + 1).padStart(2, '0');
    const da = String(d.getUTCDate()).padStart(2, '0');
    return `${y}-${mo}-${da}`;
  }

  function buildTrendSeries(hist, unit, updatedDate, limit) {
    const clean = hist
      .map((h) => ({
        date: String(h.date || ''),
        total: Number.isFinite(Number(h.totalViews)) ? Number(h.totalViews) : 0,
      }))
      .filter((h) => h.date)
      .sort((a, b) => a.date.localeCompare(b.date));

    if (!clean.length) return { series: [], totalCount: 0 };

    const sliceByLimit = (arr) => {
      const lim = Number(limit);
      return Number.isFinite(lim) && lim > 0 ? arr.slice(-lim) : arr;
    };

    if (unit === 'day') {
      const full = clean.map((item, i) => ({
        key: item.date,
        label: item.date.slice(5),
        fullLabel: item.date,
        total: item.total,
        daily: i > 0 ? Math.max(0, item.total - clean[i - 1].total) : null,
        isInProgress: i === clean.length - 1 && Boolean(updatedDate) && item.date === updatedDate,
        note: i === 0 ? '기준일' : '',
      }));
      return { series: sliceByLimit(full), totalCount: full.length };
    }

    const buckets = [];
    const byKey = new Map();
    for (const item of clean) {
      const key = unit === 'week' ? getWeekStartDateStr(item.date) : item.date.slice(0, 7);
      let b = byKey.get(key);
      if (!b) {
        b = { key, items: [] };
        byKey.set(key, b);
        buckets.push(b);
      }
      b.items.push(item);
    }

    const currentKey = updatedDate
      ? (unit === 'week' ? getWeekStartDateStr(updatedDate) : updatedDate.slice(0, 7))
      : '';

    const full = buckets.map((b, idx) => {
      const first = b.items[0];
      const last = b.items[b.items.length - 1];
      let inc = null;
      let note = '';
      if (idx > 0) {
        const prevLast = buckets[idx - 1].items[buckets[idx - 1].items.length - 1];
        inc = Math.max(0, last.total - prevLast.total);
      } else if (b.items.length >= 2) {
        inc = Math.max(0, last.total - first.total);
        note = `${first.date.slice(5)}~${last.date.slice(5)} 부분 집계`;
      } else {
        note = '기준 구간';
      }
      const label = unit === 'week'
        ? `${b.key.slice(5).replace('-', '/')}주`
        : `${b.key.slice(2, 4)}.${b.key.slice(5, 7)}`;
      const fullLabel = unit === 'week'
        ? `${b.key} 주간 (${first.date.slice(5)}~${last.date.slice(5)})`
        : `${b.key} 월간 (${first.date.slice(5)}~${last.date.slice(5)})`;
      const isInProgress = idx === buckets.length - 1 && Boolean(currentKey) && b.key === currentKey;
      return {
        key: b.key,
        label,
        fullLabel,
        total: last.total,
        daily: inc,
        isInProgress,
        note,
      };
    });

    return { series: sliceByLimit(full), totalCount: full.length };
  }

  function renderTrendChart(data) {
    const box = document.getElementById('trendChart');
    box.replaceChildren();
    const hist = Array.isArray(data.history) ? data.history : [];
    const unit = currentTrendUnit;
    const unitMeta = unit === 'week'
      ? { name: '주별', suffix: '주', countUnit: '주', inProg: '이번 주 진행중' }
      : unit === 'month'
        ? { name: '월별', suffix: '월', countUnit: '개월', inProg: '이번 달 진행중' }
        : { name: '일별', suffix: '일', countUnit: '일', inProg: '오늘 진행중' };

    const updatedDate = String(data.updatedAtKst || '').slice(0, 10);
    const { series, totalCount } = buildTrendSeries(hist, unit, updatedDate, currentTrendLimit);

    const rangeNote = currentTrendLimit === 0
      ? `전체 ${series.length}${unitMeta.countUnit}`
      : (totalCount > series.length ? `최근 ${series.length}/${totalCount}${unitMeta.countUnit}` : `최근 ${series.length}${unitMeta.countUnit}`);
    document.getElementById('trendSub').textContent =
      `${rangeNote} · 실시간 공개 조회수(KST) 기준`;

    if (hist.length < 2 || series.length < 1) {
      box.appendChild(el('p', 'panel-sub', '스냅샷이 2일 이상 쌓이면 일별 · 누적 조회수 그래프가 표시됩니다.'));
      return;
    }

    const dailyVals = series.map((s) => s.daily).filter((v) => v !== null);
    const maxDailyRaw = dailyVals.length ? Math.max(...dailyVals) : 100;
    const niceStep = (val) => {
      if (val <= 100) return 50;
      if (val <= 500) return 100;
      if (val <= 2000) return 500;
      if (val <= 10000) return 1000;
      if (val <= 50000) return 5000;
      return 10000;
    };
    const dStep = niceStep(maxDailyRaw);
    const maxDaily = Math.max(dStep * 2, Math.ceil((maxDailyRaw * 1.25) / (dStep * 2)) * (dStep * 2));

    const totals = series.map((s) => s.total);
    const minT = Math.min(...totals);
    const maxT = Math.max(...totals);
    const spanT = Math.max(100, maxT - minT);
    const cStep = niceStep(spanT / 2);
    const cumMin = Math.max(0, Math.floor((minT - spanT * 0.12) / cStep) * cStep);
    const cumMaxRaw = Math.ceil((maxT + spanT * 0.14) / cStep) * cStep;
    const cumSpanSteps = Math.max(2, Math.ceil((cumMaxRaw - cumMin) / cStep));
    const evenSteps = cumSpanSteps % 2 === 0 ? cumSpanSteps : cumSpanSteps + 1;
    const cumMax = cumMin + evenSteps * cStep;
    const cumSpan = Math.max(1, cumMax - cumMin);

    const fmtCompact = (n, trimZero = false) => {
      const v = Number(n);
      if (!Number.isFinite(v)) return '-';
      if (v >= 1000000) {
        const s = (v / 1000000).toFixed(1);
        return `${trimZero && s.endsWith('.0') ? s.slice(0, -2) : s}M`;
      }
      if (v >= 1000) {
        const s = (v / 1000).toFixed(1);
        return `${trimZero && s.endsWith('.0') ? s.slice(0, -2) : s}K`;
      }
      return fmtNum(Math.round(v));
    };

    // Legend bar (pure DOM API)
    const legend = el('div', 'chart-legend');
    const addLegend = (swatchCls, label) => {
      const item = el('span', 'chart-legend-item');
      item.appendChild(el('span', swatchCls));
      item.appendChild(el('span', '', label));
      legend.appendChild(item);
    };
    addLegend('swatch-bar', `${unitMeta.name} 순증 (좌축)`);
    addLegend('swatch-line', '누적 조회수 (우축)');
    if (series[series.length - 1].isInProgress) {
      addLegend('swatch-dash', unitMeta.inProg);
    }
    box.appendChild(legend);

    const W = 460;
    const H = 252;
    const pad = { l: 50, r: 54, t: 38, b: 36 };
    const plotW = W - pad.l - pad.r;
    const plotH = H - pad.t - pad.b;
    const slotW = plotW / series.length;
    const barW = Math.min(44, Math.max(3.5, slotW * (series.length > 20 ? 0.64 : 0.50)));
    const denseMode = series.length > 20;

    const svg = svgEl('svg', {
      viewBox: `0 0 ${W} ${H}`,
      width: '100%',
      role: 'img',
      'aria-label': `${unitMeta.name} 순증 막대와 누적 조회수 꺾은선 이중축 차트`,
    });

    // Top axis captions (Left: Period increment, Right: Cumulative)
    const capL = svgEl('text', {
      x: pad.l - 6,
      y: 16,
      fill: '#7dd3fc',
      'font-size': 11.5,
      'font-weight': 700,
      'text-anchor': 'end',
    });
    capL.textContent = unitMeta.name;
    svg.appendChild(capL);

    const capR = svgEl('text', {
      x: W - pad.r + 6,
      y: 16,
      fill: '#fcd34d',
      'font-size': 11.5,
      'font-weight': 700,
      'text-anchor': 'start',
    });
    capR.textContent = '누적';
    svg.appendChild(capR);

    // Horizontal grid + Left Y (Period increment, cyan) + Right Y (Cumulative, gold)
    for (let g = 0; g <= 2; g += 1) {
      const ratio = g / 2;
      const gy = pad.t + ratio * plotH;
      svg.appendChild(svgEl('line', {
        x1: pad.l,
        y1: gy,
        x2: W - pad.r,
        y2: gy,
        stroke: 'rgba(148,163,184,0.20)',
        'stroke-width': 1,
      }));

      const dVal = Math.round(maxDaily * (1 - ratio));
      const lblL = svgEl('text', {
        x: pad.l - 8,
        y: gy + 4.5,
        fill: '#7dd3fc',
        'font-size': 13,
        'font-weight': 700,
        'text-anchor': 'end',
      });
      lblL.textContent = dVal === 0 ? '0' : fmtCompact(dVal, true);
      svg.appendChild(lblL);

      const cVal = Math.round(cumMax - ratio * cumSpan);
      const lblR = svgEl('text', {
        x: W - pad.r + 8,
        y: gy + 4.5,
        fill: '#fcd34d',
        'font-size': 13,
        'font-weight': 700,
        'text-anchor': 'start',
      });
      lblR.textContent = fmtCompact(cVal, true);
      svg.appendChild(lblR);
    }

    const pts = series.map((s, i) => {
      const x = pad.l + slotW * (i + 0.5);
      const yCum = H - pad.b - ((s.total - cumMin) / cumSpan) * plotH;
      const yBar = s.daily !== null ? H - pad.b - (s.daily / maxDaily) * plotH : H - pad.b;
      const barH = s.daily !== null ? Math.max(2, (H - pad.b) - yBar) : 0;
      return { ...s, x, yCum, yBar, barH };
    });

    // 1) Period increment bars (background layer)
    const showBarLabels = pts.length <= 10;
    const barRects = [];
    pts.forEach((p, idx) => {
      if (p.daily === null) {
        barRects.push(null);
        const baseLbl = svgEl('text', {
          x: p.x,
          y: H - pad.b - 6,
          fill: '#94a3b8',
          'font-size': 10.5,
          'font-weight': 600,
          'text-anchor': 'middle',
        });
        baseLbl.textContent = '기준';
        svg.appendChild(baseLbl);
        return;
      }
      const baseFill = p.isInProgress ? 'rgba(56,189,248,0.18)' : 'rgba(56,189,248,0.34)';
      const rect = svgEl('rect', {
        x: (p.x - barW / 2).toFixed(1),
        y: p.yBar.toFixed(1),
        width: barW.toFixed(1),
        height: p.barH.toFixed(1),
        rx: 4,
        fill: baseFill,
        stroke: '#38bdf8',
        'stroke-width': 1.5,
      });
      if (p.isInProgress) rect.setAttribute('stroke-dasharray', '4 3');
      rect.dataset.baseFill = baseFill;
      barRects.push(rect);
      const tip = svgEl('title');
      const noteTxt = p.note ? ` · ${p.note}` : '';
      tip.textContent = `${p.fullLabel}: ${unitMeta.name} +${fmtNum(p.daily)}회 · 누적 ${fmtNum(p.total)}회${p.isInProgress ? ` (${unitMeta.inProg})` : ''}${noteTxt}`;
      rect.appendChild(tip);
      svg.appendChild(rect);
      void idx;
    });

    // 2) Cumulative total line (foreground layer)
    if (pts.length >= 2) {
      const linePath = pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.yCum.toFixed(1)}`).join(' ');
      svg.appendChild(svgEl('path', {
        d: linePath,
        fill: 'none',
        stroke: '#f5b942',
        'stroke-width': 3,
        'stroke-linecap': 'round',
        'stroke-linejoin': 'round',
      }));
    }

    // X-axis labels (all labels if <= 7, else up to 5 evenly spaced including first & last)
    const labelIdx = new Set();
    if (pts.length <= 7) {
      pts.forEach((_, i) => labelIdx.add(i));
    } else {
      labelIdx.add(0);
      labelIdx.add(pts.length - 1);
      for (let k = 1; k <= 3; k += 1) {
        labelIdx.add(Math.round((k * (pts.length - 1)) / 4));
      }
    }

    let lastGoldPillBox = null;
    pts.forEach((p, i) => {
      const isLast = i === pts.length - 1;
      const dot = svgEl('circle', {
        cx: p.x.toFixed(1),
        cy: p.yCum.toFixed(1),
        r: isLast ? 4.8 : (denseMode ? 2.2 : 3.8),
        fill: isLast ? '#fef3c7' : '#f5b942',
        stroke: '#0b1220',
        'stroke-width': denseMode && !isLast ? 1 : 2,
      });
      const tip = svgEl('title');
      tip.textContent = `${p.fullLabel}: 누적 ${fmtNum(p.total)}회${p.daily !== null ? ` (${unitMeta.name} +${fmtNum(p.daily)}회)` : ' (기준)'}`;
      dot.appendChild(tip);
      svg.appendChild(dot);

      if (labelIdx.has(i)) {
        const tx = svgEl('text', {
          x: p.x.toFixed(1),
          y: H - 10,
          fill: '#cbd5e1',
          'font-size': 12.5,
          'font-weight': 600,
          'text-anchor': 'middle',
        });
        tx.textContent = p.label;
        svg.appendChild(tx);
      }

      if (isLast) {
        const pillTxt = fmtNum(p.total);
        const pillW = Math.max(54, pillTxt.length * 8.2 + 12);
        const pillX = Math.min(W - pad.r - pillW, Math.max(pad.l, p.x - pillW + 4));
        const pillY = Math.max(2, p.yCum - 29);
        lastGoldPillBox = { x: pillX, y: pillY, w: pillW, h: 20 };
        svg.appendChild(svgEl('rect', {
          x: pillX.toFixed(1),
          y: pillY.toFixed(1),
          width: pillW.toFixed(1),
          height: 20,
          rx: 6,
          fill: 'rgba(11,18,32,0.92)',
          stroke: '#f5b942',
          'stroke-width': 1.2,
        }));
        const valLbl = svgEl('text', {
          x: (pillX + pillW / 2).toFixed(1),
          y: (pillY + 14.2).toFixed(1),
          fill: '#fde68a',
          'font-size': 12,
          'font-weight': 800,
          'text-anchor': 'middle',
          stroke: 'none',
        });
        valLbl.textContent = pillTxt;
        svg.appendChild(valLbl);
      }
    });

    // 3) Bar value pills (topmost layer, zero SVG text-stroke so mobile dark-mode never turns text into white blobs)
    if (showBarLabels) {
      const compactLabels = pts.length >= 9;
      const lblFont = compactLabels ? 9.5 : 10.5;
      const pillH = compactLabels ? 15 : 16;
      const charW = compactLabels ? 5.9 : 6.4;
      pts.forEach((p, i) => {
        if (p.daily === null) return;
        const txt = `+${fmtCompact(p.daily, false)}`;
        const pw = Math.min(slotW - 2.5, Math.max(28, txt.length * charW + 7));
        const px = Math.min(W - pad.r - pw, Math.max(pad.l, p.x - pw / 2));
        let py = Math.max(pad.t + 1, p.yBar - pillH - 4);
        // Avoid colliding with the orange cumulative dot on this column
        if (Math.abs((py + pillH / 2) - p.yCum) < 12) {
          if (p.barH >= pillH + 10) {
            py = p.yBar + 4;
          } else {
            py = Math.max(pad.t + 1, p.yCum - pillH - 8);
          }
        }
        // Avoid colliding with the final gold cumulative pill
        if (i === pts.length - 1 && lastGoldPillBox) {
          const overlapsGold = py < lastGoldPillBox.y + lastGoldPillBox.h + 2
            && py + pillH > lastGoldPillBox.y - 2;
          if (overlapsGold) {
            py = p.barH >= pillH + 10 ? p.yBar + 4 : Math.min(H - pad.b - pillH - 2, lastGoldPillBox.y + lastGoldPillBox.h + 4);
          }
        }
        svg.appendChild(svgEl('rect', {
          x: px.toFixed(1),
          y: py.toFixed(1),
          width: pw.toFixed(1),
          height: pillH,
          rx: 4,
          fill: 'rgba(11,18,32,0.90)',
          stroke: 'rgba(56,189,248,0.34)',
          'stroke-width': 0.8,
        }));
        const bLbl = svgEl('text', {
          x: (px + pw / 2).toFixed(1),
          y: (py + pillH - 4.2).toFixed(1),
          fill: '#e0f2fe',
          'font-size': lblFont,
          'font-weight': 700,
          'text-anchor': 'middle',
          stroke: 'none',
        });
        bLbl.textContent = txt;
        svg.appendChild(bLbl);
      });
    }

    // Build default summary footer text first so tap interaction can toggle cleanly
    const completed = series.filter((s) => s.daily !== null && !s.isInProgress);
    const statPool = completed.length ? completed : series.filter((s) => s.daily !== null);
    let defaultFootText = '막대나 날짜를 탭하면 해당 시점 상세 수치를 볼 수 있습니다.';
    if (statPool.length) {
      const avgInc = Math.round(statPool.reduce((acc, s) => acc + s.daily, 0) / statPool.length);
      const peak = statPool.slice().sort((a, b) => b.daily - a.daily)[0];
      const latest = series[series.length - 1];
      const inProgNote = latest.isInProgress && latest.daily !== null
        ? ` · ${unitMeta.inProg} +${fmtNum(latest.daily)}회`
        : '';
      defaultFootText = `${unitMeta.name} 평균 +${fmtNum(avgInc)}회/${unitMeta.suffix} · 최고 ${peak.label} (+${fmtNum(peak.daily)}회)${inProgNote}`;
    }

    const footEl = el('div', 'chart-foot', defaultFootText);
    let selectedIdx = -1;

    // Mobile-friendly invisible full-column tap targets for each date slot
    pts.forEach((p, idx) => {
      const hit = svgEl('rect', {
        x: (pad.l + idx * slotW).toFixed(1),
        y: pad.t,
        width: slotW.toFixed(1),
        height: plotH + 22,
        fill: 'transparent',
        class: 'chart-bar-hit',
      });
      const tip = svgEl('title');
      tip.textContent = `${p.fullLabel}: ${p.daily !== null ? `${unitMeta.name} +${fmtNum(p.daily)}회 · ` : ''}누적 ${fmtNum(p.total)}회`;
      hit.appendChild(tip);
      hit.addEventListener('click', () => {
        if (selectedIdx === idx) {
          selectedIdx = -1;
          barRects.forEach((r) => {
            if (r) {
              r.setAttribute('fill', r.dataset.baseFill || 'rgba(56,189,248,0.34)');
              r.setAttribute('stroke-width', '1.5');
            }
          });
          footEl.textContent = defaultFootText;
          footEl.classList.remove('is-selected');
          return;
        }
        selectedIdx = idx;
        barRects.forEach((r, ri) => {
          if (!r) return;
          if (ri === idx) {
            r.setAttribute('fill', 'rgba(56,189,248,0.62)');
            r.setAttribute('stroke-width', '2.4');
          } else {
            r.setAttribute('fill', r.dataset.baseFill || 'rgba(56,189,248,0.34)');
            r.setAttribute('stroke-width', '1.5');
          }
        });
        const incTxt = p.daily !== null ? `${unitMeta.name} +${fmtNum(p.daily)}회` : (p.note || '기준일');
        const extra = p.isInProgress ? ` (${unitMeta.inProg})` : (p.note && p.daily !== null ? ` (${p.note})` : '');
        footEl.textContent = `선택: ${p.fullLabel} · ${incTxt} · 누적 ${fmtNum(p.total)}회${extra}`;
        footEl.classList.add('is-selected');
      });
      svg.appendChild(hit);
    });

    box.appendChild(svg);
    box.appendChild(footEl);
    box.appendChild(el(
      'div',
      'chart-note',
      '※ 막대/날짜를 탭하면 상세 수치가 표시됩니다 · 스튜디오(PST 1~2일 지연)와 달리 실시간 공개 조회수(KST) 기준입니다.'
    ));
  }

  function renderBreakdown(data) {
    const box = document.getElementById('breakdownBox');
    box.replaceChildren();
    const bd = data.breakdown || {};

    function addGroup(title, rows, fillCls) {
      const grp = el('div');
      grp.appendChild(el('div', 'bar-group-title', title));
      if (!rows || !rows.length) {
        grp.appendChild(el('div', 'panel-sub', '데이터 수집 대기 중'));
      } else {
        for (const r of rows.slice(0, 5)) {
          const row = el('div', 'bar-row');
          row.appendChild(el('span', '', r.label));
          const track = el('div', 'bar-track');
          const fill = el('div', `bar-fill ${fillCls || ''}`.trim());
          fill.style.width = `${Math.min(100, Math.max(2, Number(r.pct || 0)))}%`;
          track.appendChild(fill);
          row.appendChild(track);
          row.appendChild(el('span', 'num', fmtPct(r.pct, 0)));
          grp.appendChild(row);
        }
      }
      box.appendChild(grp);
    }

    addGroup('시청 국가 TOP 5', bd.countries, '');
    addGroup('유입 경로 TOP 5', bd.trafficSources, 'gold');
  }

  const CHANNEL_LAUNCH_FALLBACK = '2026-12-18T00:00:00+09:00';
  const BENCHMARK_REVERT_SUBS = 100;
  const BENCHMARK_REVERT_DAYS = 30;

  function getBenchmarkProfile(data) {
    const subs = Number((data && data.channel && data.channel.subscribers) || 0);
    const videos = (data && data.videos) || [];
    let earliestMs = Date.parse(CHANNEL_LAUNCH_FALLBACK);
    for (const v of videos) {
      const t = Date.parse(v && v.publishedAt);
      if (Number.isFinite(t) && t < earliestMs) earliestMs = t;
    }
    const channelDays = Math.max(0, Math.floor((Date.now() - earliestMs) / 86400000));
    const isStandard = subs >= BENCHMARK_REVERT_SUBS || channelDays >= BENCHMARK_REVERT_DAYS;

    if (isStandard) {
      return {
        stage: 'standard',
        badgeText: '정식 성장 기준 자동 적용 중',
        badgeCls: 'badge-good',
        subText: `구독자 ${fmtNum(subs)}명 · 채널 게시 D+${channelDays}일 (구독 ${BENCHMARK_REVERT_SUBS}명 또는 ${BENCHMARK_REVERT_DAYS}일 기준 달성 → 정식 기준 원복 완료)`,
        long: {
          subLabel: '5~20분 본편 · 정식 기준',
          vpdWarn: 10, vpdGood: 50, vpdTip: '[정식] 롱폼 보통 10~30/일 · 우수 50+/일',
          likeWarn: 2.0, likeGood: 5.0, likeTip: '[정식] 롱폼 보통 2~4% · 우수 5%+',
          retWarn: 25, retGood: 45, retTip: '[정식] 롱폼 보통 30~40% · 우수 45%+',
          subWarn: 0.5, subGood: 2.5, subTip: '[정식] 롱폼 구독 전환율 보통 0.5~1.5% · 우수 2.5%+',
          rows: [
            ['노출 클릭률 (CTR · Studio)', '< 3.5%', '4 ~ 6%', '8%+'],
            ['초반 30초 유지율 (Studio)', '< 50%', '50 ~ 60%', '65%+'],
            ['평균 시청 지속률 (표: 지속률)', '< 25%', '30 ~ 40%', '45%+'],
            ['좋아요율 (표: 좋아요율)', '< 2.0%', '2 ~ 4%', '5%+'],
            ['구독 전환율 (구독+ ÷ 조회수)', '< 0.5%', '0.5 ~ 1.5%', '2.5%+'],
            ['일평균 속도 (표: 속도/일)', '< 10/일', '10 ~ 30/일', '50+/일'],
          ],
        },
        short: {
          subLabel: '30~60초 쇼츠 · 정식 기준',
          vpdWarn: 50, vpdGood: 300, vpdTip: '[정식] 쇼츠 보통 50~200/일 · 우수 300+/일',
          likeWarn: 2.5, likeGood: 6.0, likeTip: '[정식] 쇼츠 보통 3~5% · 우수 6%+',
          retWarn: 60, retGood: 95, retTip: '[정식] 쇼츠 보통 65~85% · 우수 95%+',
          subWarn: 0.2, subGood: 1.5, subTip: '[정식] 쇼츠 구독 전환율 보통 0.2~0.8% · 우수 1.5%+',
          rows: [
            ['계속 시청률 (스와이프 안 함 · Studio)', '< 60%', '65 ~ 75%', '80%+'],
            ['평균 시청 지속률 (표: 지속률)', '< 60%', '65 ~ 85%', '95%+'],
            ['좋아요율 (표: 좋아요율)', '< 2.5%', '3 ~ 5%', '6%+'],
            ['구독 전환율 (구독+ ÷ 조회수)', '< 0.2%', '0.2 ~ 0.8%', '1.5%+'],
            ['일평균 속도 (표: 속도/일)', '< 50/일', '50 ~ 200/일', '300+/일'],
          ],
        },
      };
    }

    return {
      stage: 'early',
      badgeText: `초기 현실 기준 (구독 ${fmtNum(subs)}/${BENCHMARK_REVERT_SUBS}명 · D+${channelDays}/${BENCHMARK_REVERT_DAYS}일)`,
      badgeCls: 'badge-info',
      subText: `20분 라이딩 롱폼 · 50초 스토리 쇼츠 초기 현실화 기준 · 구독 ${BENCHMARK_REVERT_SUBS}명 또는 게시 ${BENCHMARK_REVERT_DAYS}일 도달 시 정식 기준으로 자동 원복`,
      long: {
        subLabel: '20분 라이딩 본편 · 초기 현실 기준',
        vpdWarn: 5, vpdGood: 40, vpdTip: '[초기] 롱폼 보통 5~20/일 · 우수 40+/일 (정식 원복 시 10/50)',
        likeWarn: 1.5, likeGood: 4.5, likeTip: '[초기] 롱폼 보통 1.5~3.5% · 우수 4.5%+ (정식 원복 시 2/5%)',
        retWarn: 18, retGood: 35, retTip: '[초기] 20분 롱폼 보통 20~30% · 우수 35%+ (정식 원복 시 25/45%)',
        subWarn: 0.5, subGood: 2.5, subTip: '[초기] 롱폼 구독 전환율 보통 0.5~1.5% · 우수 2.5%+',
        rows: [
          ['노출 클릭률 (CTR · Studio)', '< 3.0%', '3.5 ~ 6%', '8%+'],
          ['초반 30초 유지율 (Studio)', '< 45%', '45 ~ 55%', '60%+'],
          ['평균 시청 지속률 (20분 본편)', '< 18%', '20 ~ 30%', '35%+'],
          ['좋아요율 (표: 좋아요율)', '< 1.5%', '1.5 ~ 3.5%', '4.5%+'],
          ['구독 전환율 (구독+ ÷ 조회수)', '< 0.5%', '0.5 ~ 1.5%', '2.5%+'],
          ['일평균 속도 (표: 속도/일)', '< 5/일', '5 ~ 20/일', '40+/일'],
        ],
      },
      short: {
        subLabel: '45~60초 스토리 쇼츠 · 초기 현실 기준',
        vpdWarn: 30, vpdGood: 300, vpdTip: '[초기] 쇼츠 보통 30~150/일 · 우수 300+/일 (정식 원복 시 50/300)',
        likeWarn: 1.5, likeGood: 4.5, likeTip: '[초기] 쇼츠 보통 1.5~3.5% · 우수 4.5%+ (정식 원복 시 2.5/6%)',
        retWarn: 45, retGood: 80, retTip: '[초기] 50초 쇼츠 보통 50~70% · 우수 80%+ (정식 원복 시 60/95%)',
        subWarn: 0.1, subGood: 1.0, subTip: '[초기] 쇼츠 구독 전환율 보통 0.1~0.5% · 우수 1.0%+ (정식 원복 시 0.2/1.5%)',
        rows: [
          ['계속 시청률 (스와이프 안 함 · Studio)', '< 55%', '55 ~ 70%', '75%+'],
          ['평균 시청 지속률 (50초 쇼츠)', '< 45%', '50 ~ 70%', '80%+'],
          ['좋아요율 (표: 좋아요율)', '< 1.5%', '1.5 ~ 3.5%', '4.5%+'],
          ['구독 전환율 (구독+ ÷ 조회수)', '< 0.1%', '0.1 ~ 0.5%', '1.0%+'],
          ['일평균 속도 (표: 속도/일)', '< 30/일', '30 ~ 150/일', '300+/일'],
        ],
      },
    };
  }

  function renderBenchmarks(data) {
    const profile = getBenchmarkProfile(data);
    const badge = document.getElementById('benchStageBadge');
    const sub = document.getElementById('benchSub');
    const grid = document.getElementById('benchGrid');
    if (badge) {
      badge.className = `badge ${profile.badgeCls}`;
      badge.textContent = profile.badgeText;
    }
    if (sub) sub.textContent = profile.subText;
    if (!grid) return;
    grid.replaceChildren();

    const specs = [
      { badgeText: '롱폼 16:9', badgeCls: 'badge-long', cfg: profile.long, extraNote: null },
      { badgeText: '쇼츠 9:16', badgeCls: 'badge-short', cfg: profile.short, extraNote: '관련 동영상 → 본편 유입 연결' },
    ];

    for (const s of specs) {
      const card = el('article', 'bench-card');
      const head = el('div', 'bench-title');
      head.appendChild(el('span', `badge ${s.badgeCls}`, s.badgeText));
      head.appendChild(el('span', '', s.cfg.subLabel));
      card.appendChild(head);

      const tbl = el('table', 'bench-table');
      const thead = document.createElement('thead');
      const htr = document.createElement('tr');
      htr.appendChild(el('th', '', '지표'));
      htr.appendChild(el('th', 'num', '보완'));
      htr.appendChild(el('th', 'num', '보통'));
      htr.appendChild(el('th', 'num', '우수'));
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = document.createElement('tbody');
      for (const [label, warnTxt, midTxt, goodTxt] of s.cfg.rows) {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', '', label));
        tr.appendChild(el('td', 'num metric-warn', warnTxt));
        tr.appendChild(el('td', 'num', midTxt));
        tr.appendChild(el('td', 'num metric-good', goodTxt));
        tbody.appendChild(tr);
      }
      if (s.extraNote) {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', '', '핵심 역할 (자만풍 전략)'));
        const td = el('td', 'num', s.extraNote);
        td.colSpan = 3;
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      card.appendChild(tbl);
      grid.appendChild(card);
    }
  }

  function renderVideos(data) {
    const profile = getBenchmarkProfile(data);
    const tbody = document.getElementById('videoTbody');
    tbody.replaceChildren();
    const all = data.videos || [];
    const baselines = computeFormatBaselines(all);
    const filtered = all.filter((v) => {
      if (currentFilter === 'long') return !v.isShort;
      if (currentFilter === 'short') return Boolean(v.isShort);
      return true;
    });

    filtered.sort((a, b) => {
      if (currentSort === 'publishedAt') return String(b.publishedAt || '').localeCompare(String(a.publishedAt || ''));
      if (currentSort === 'views') return (b.views || 0) - (a.views || 0);
      if (currentSort === 'outlier') return (getOutlierInfo(b, baselines).ratio ?? -1) - (getOutlierInfo(a, baselines).ratio ?? -1);
      if (currentSort === 'viewsPerDay') return (b.viewsPerDay || 0) - (a.viewsPerDay || 0);
      if (currentSort === 'engagement') return (b.engagementRate || 0) - (a.engagementRate || 0);
      if (currentSort === 'avgPct') return (b.avgViewPct || 0) - (a.avgViewPct || 0);
      if (currentSort === 'subsGained') return ((b.netSubs ?? b.subsGained ?? -9999) - (a.netSubs ?? a.subsGained ?? -9999));
      return 0;
    });

    const longs = all.filter((v) => !v.isShort).length;
    const shorts = all.filter((v) => v.isShort).length;
    const longMedTxt = baselines.long.median > 0 ? ` · 중앙값 ${fmtNum(Math.round(baselines.long.median))}회` : '';
    const shortMedTxt = baselines.short.median > 0 ? ` · 중앙값 ${fmtNum(Math.round(baselines.short.median))}회` : '';
    document.getElementById('videoCountSub').textContent = `총 ${all.length}편 (롱폼 ${longs}${longMedTxt} / 쇼츠 ${shorts}${shortMedTxt})`;

    for (const v of filtered) {
      const tr = document.createElement('tr');
      const pubMs = Date.parse(v.publishedAt || '');
      const isFresh = Number.isFinite(pubMs) && (Date.now() - pubMs) < 48 * 3600 * 1000;

      // Video thumbnail + title
      const tdVid = document.createElement('td');
      const cell = el('div', 'vid-cell');
      if (isSafeThumbUrl(v.thumbnail)) {
        const img = el('img', 'vid-thumb');
        img.src = v.thumbnail;
        img.alt = '';
        img.loading = 'lazy';
        cell.appendChild(img);
      }
      const info = el('div');
      if (isSafeYoutubeUrl(v.url)) {
        const a = el('a', 'vid-link', v.title || '(제목 없음)');
        a.href = v.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        info.appendChild(a);
      } else {
        info.appendChild(el('div', 'vid-link', v.title || '(제목 없음)'));
      }
      const pub = String(v.publishedAt || '').slice(0, 10);
      info.appendChild(el('div', 'vid-meta', `${pub} · ${v.durationText || '-'}`));
      cell.appendChild(info);
      tdVid.appendChild(cell);
      tr.appendChild(tdVid);

      // Format badge
      const tdFmt = document.createElement('td');
      tdFmt.appendChild(el('span', `badge ${v.isShort ? 'badge-short' : 'badge-long'}`, v.isShort ? '쇼츠' : '롱폼'));
      tr.appendChild(tdFmt);

      // Metrics (dynamic 2-stage benchmark coloring & tooltip)
      const bm = v.isShort ? profile.short : profile.long;
      const toneOf = (val, warn, good) => (val >= good ? 'metric-good' : val < warn ? 'metric-warn' : '');

      tr.appendChild(el('td', 'num', fmtNum(v.views)));

      const outInfo = getOutlierInfo(v, baselines);
      const tdOut = el('td', 'num');
      if (outInfo.ratio != null) {
        tdOut.textContent = `${outInfo.ratio.toFixed(1)}x`;
        const outCls = outInfo.ratio >= 2.0 ? 'metric-good' : outInfo.ratio < 0.5 ? 'metric-warn' : '';
        if (outCls && !(isFresh && outCls === 'metric-warn')) tdOut.classList.add(outCls);
        if (outInfo.meanRatio != null) {
          tdOut.appendChild(el('span', 'metric-sub', `평균 ${outInfo.meanRatio.toFixed(1)}x`));
        }
        tdOut.title = outInfo.tip;
      } else {
        tdOut.textContent = '-';
      }
      tr.appendChild(tdOut);

      const tdVpd = el('td', 'num');
      if (v.viewsPerDay != null) {
        const vpd = Math.round(v.viewsPerDay);
        tdVpd.textContent = fmtNum(vpd);
        const cls = toneOf(vpd, bm.vpdWarn, bm.vpdGood);
        if (cls) tdVpd.classList.add(cls);
        tdVpd.title = bm.vpdTip;
      } else {
        tdVpd.textContent = '-';
      }
      tr.appendChild(tdVpd);

      const likeRate = v.views > 0 ? ((v.likes || 0) / v.views) * 100 : 0;
      const tdLike = el('td', 'num', `${fmtNum(v.likes)} (${likeRate.toFixed(1)}%)`);
      if (v.views >= 20) {
        const cls = toneOf(likeRate, bm.likeWarn, bm.likeGood);
        if (cls) tdLike.classList.add(cls);
      }
      tdLike.title = bm.likeTip;
      tr.appendChild(tdLike);

      tr.appendChild(el('td', 'num', fmtNum(v.comments)));

      const tdRet = el('td', 'num', v.avgViewPct != null ? fmtPct(v.avgViewPct, 1) : '-');
      if (v.avgViewPct != null) {
        const retVal = Number(v.avgViewPct);
        if (isFresh && retVal === 0) {
          tdRet.textContent = '집계 중';
          tdRet.title = '공개 48시간 이내 — YouTube Analytics 집계 대기 중';
        } else {
          const cls = toneOf(retVal, bm.retWarn, bm.retGood);
          if (cls && !(isFresh && cls === 'metric-warn')) tdRet.classList.add(cls);
          tdRet.title = bm.retTip;
        }
      }
      tr.appendChild(tdRet);

      const tdSub = document.createElement('td');
      tdSub.className = 'num';
      if (v.subsGained != null || v.subsLost != null) {
        const gained = Number(v.subsGained || 0);
        tdSub.appendChild(el('span', 'sub-gain', `+${fmtNum(gained)}`));
        if ((v.subsLost || 0) > 0) {
          tdSub.appendChild(el('span', 'sub-loss', `/ -${fmtNum(v.subsLost)}`));
        }
        if (v.views >= 20) {
          const subRate = (gained / v.views) * 100;
          const rateCls = toneOf(subRate, bm.subWarn, bm.subGood);
          const appliedCls = (isFresh && rateCls === 'metric-warn') ? '' : rateCls;
          tdSub.appendChild(el('span', `metric-sub ${appliedCls}`.trim(), isFresh && gained === 0 ? '집계 중' : `전환 ${subRate.toFixed(1)}%`));
          tdSub.title = isFresh && gained === 0 ? '공개 48시간 이내 — 구독 증감 집계 대기 중' : bm.subTip;
        }
      } else {
        tdSub.textContent = '-';
      }
      tr.appendChild(tdSub);

      // Diagnostic badge
      const tdDiag = document.createElement('td');
      const d = v.diagnosis || { label: '관찰 중', tone: 'info' };
      const toneCls = d.tone === 'good' ? 'badge-good' : d.tone === 'warn' ? 'badge-warn' : d.tone === 'fix' ? 'badge-fix' : 'badge-info';
      const badge = el('span', `badge ${toneCls}`, d.label);
      if (d.reason) badge.title = d.reason;
      tdDiag.appendChild(badge);
      tr.appendChild(tdDiag);

      tbody.appendChild(tr);
    }
  }

  function renderGlossary(data) {
    const grid = document.getElementById('glossaryGrid');
    if (!grid) return;
    grid.replaceChildren();

    const ch = data.channel || {};
    const subs = Number(ch.subscribers || 0);
    const videos = data.videos || [];
    const baselines = computeFormatBaselines(videos);

    const shortTitle = (v, maxLen = 20) => {
      if (!v || !v.title) return '대표 영상';
      return v.title.length > maxLen ? `${v.title.slice(0, maxLen)}…` : v.title;
    };

    const bestAll = videos.slice().sort((a, b) => (b.views || 0) - (a.views || 0))[0];
    const bestLong = videos.filter((v) => !v.isShort).sort((a, b) => (b.views || 0) - (a.views || 0))[0];
    const bestShort = videos.filter((v) => v.isShort).sort((a, b) => (b.views || 0) - (a.views || 0))[0];
    const bestRet = videos.filter((v) => v.avgViewPct != null && v.avgViewPct > 0).sort((a, b) => (b.avgViewPct || 0) - (a.avgViewPct || 0))[0];
    const bestSub = videos.filter((v) => (v.subsGained || 0) > 0).sort((a, b) => (b.subsGained || 0) - (a.subsGained || 0))[0];

    const longMed = Math.round(baselines.long.median);
    const longMean = Math.round(baselines.long.mean);
    const shortMed = Math.round(baselines.short.median);
    const shortMean = Math.round(baselines.short.mean);

    const longRatioTxt = bestLong && longMed > 0 ? `${(bestLong.views / longMed).toFixed(1)}x` : '-';
    const shortRatioTxt = bestShort && shortMed > 0 ? `${(bestShort.views / shortMed).toFixed(1)}x` : '-';
    const viralTxt = bestAll && subs > 0 ? `${(bestAll.views / subs).toFixed(1)}x` : '-';
    const bestSubRateTxt = bestSub && bestSub.views > 0 ? `${((bestSub.subsGained / bestSub.views) * 100).toFixed(2)}%` : '-';

    const items = [
      {
        title: '아웃라이어 배수 (중앙값)',
        tag: '핵심',
        tagCls: 'badge-good',
        oneLiner: '내 평소 영상(중앙값) 대비 몇 배 터졌는지',
        liveChip: bestLong && bestShort
          ? `지금 롱폼 최고 ${longRatioTxt} · 쇼츠 최고 ${shortRatioTxt}`
          : '표본 수집 중',
        formula: '조회수 ÷ 같은 포맷 채널 중앙값 (48h+)',
        desc: '대박 1편에 흔들리는 평균 대신 중앙값을 씁니다. 롱폼·쇼츠를 따로 계산하며 2.0x 이상이면 알고리즘 히트입니다.',
        example: bestLong && bestShort
          ? `롱폼 중앙값 ${fmtNum(longMed)}회 기준 「${shortTitle(bestLong, 16)}」 ${longRatioTxt} / 쇼츠 중앙값 ${fmtNum(shortMed)}회 기준 「${shortTitle(bestShort, 16)}」 ${shortRatioTxt}`
          : '영상 3편 이상 쌓이면 자동 계산됩니다.',
      },
      {
        title: '바이럴 배수 (구독자)',
        tag: '보조',
        tagCls: 'badge-info',
        oneLiner: '구독자 수 대비 외부로 몇 배 퍼졌는지',
        liveChip: bestAll && subs > 0 ? `지금 최고 ${viralTxt} (구독 ${fmtNum(subs)}명)` : '집계 중',
        formula: '조회수 ÷ 현재 구독자 수',
        desc: '구독자 1,000명 미만 초기엔 높게 튀므로 아웃라이어를 우선 봅니다. 중형(1만+) 롱폼 정상은 0.15~0.35x입니다.',
        example: bestAll && subs > 0
          ? `「${shortTitle(bestAll, 16)}」 ${fmtNum(bestAll.views)}회 ÷ ${fmtNum(subs)}명 = ${viralTxt} (초기엔 중앙값 배수와 함께 확인)`
          : '구독자·영상 집계 후 자동 표시됩니다.',
      },
      {
        title: '시청 지속률 · 100% 초과',
        tag: '유지력',
        tagCls: 'badge-long',
        oneLiner: '끝까지 본 비율 (쇼츠는 반복 재생 시 100%+)',
        liveChip: bestRet ? `지금 최고 ${fmtPct(bestRet.avgViewPct, 1)}` : '집계 중',
        formula: '평균 시청 시간 ÷ 영상 길이 (%)',
        desc: '쇼츠는 끝나면 0초부터 자동 반복(루프)되므로, 다시 본 횟수가 더해져 초반이나 전체가 100%를 넘을 수 있습니다.',
        example: bestRet
          ? `현재 1위 「${shortTitle(bestRet, 16)}」 ${fmtPct(bestRet.avgViewPct, 1)} (롱폼 40%+ 우수 · 쇼츠 70%+ 양호 · 100%+ 루프 활발)`
          : 'Analytics 집계 후 자동 표시됩니다.',
      },
      {
        title: '구독 전환율 · 속도/일',
        tag: '성장',
        tagCls: 'badge-good',
        oneLiner: '조회수가 실제 구독자로 바뀐 비율',
        liveChip: bestSub ? `최다 유입 +${fmtNum(bestSub.subsGained)}명 (${bestSubRateTxt})` : '집계 중',
        formula: '신규 구독 ÷ 조회수 × 100',
        desc: '조회수만 높고 구독이 안 붙는 영상과 진짜 팬을 데려오는 영상을 가르는 지표입니다.',
        example: bestSub
          ? `1위 「${shortTitle(bestSub, 16)}」 +${fmtNum(bestSub.subsGained)}명 (${bestSubRateTxt} · 롱폼 1%+ / 쇼츠 0.15%+ 우수)`
          : '구독 증감 집계 후 자동 표시됩니다.',
      },
      {
        title: '유효 조회수 · 순 시청자',
        tag: 'Studio 앱',
        tagCls: 'badge-short',
        oneLiner: '스쳐간 노출 뺀 진짜 시청 수와 고유 사람 수',
        liveChip: '예시: 유효 628 ÷ 순 603 = 1인당 1.04회',
        formula: '반복 시청률 = 유효 조회수 ÷ 순 시청자',
        desc: '피드에서 0.1초 넘긴 조회수를 제외하고 실제로 멈춰 본 진짜 조회수(수익화 기준)입니다.',
        example: '49초 쇼츠 기준 노출 1,435회 중 유효 628회 · 순 603명 → 겉보기보다 유효 조회수가 진짜 성과입니다.',
      },
      {
        title: '계속 시청함 · 하이프',
        tag: 'Studio 앱',
        tagCls: 'badge-short',
        oneLiner: '쇼츠 안 넘기고 멈춰 본 비율 (목표 60%+)',
        liveChip: '목표: 60%+ 양호 · 70%+ 확장',
        formula: '계속 시청함(%) = 100% − 이탈함(%)',
        desc: '쇼츠 알고리즘 1순위 지표입니다. 50% 미만이면 초반 3초 훅 보완이 핵심입니다. 하이프는 구독자 500명+ 응원 기능이라 초기 0이 정상입니다.',
        example: '49초 쇼츠 46.9% / 이탈 53.1% → 0초 음성 훅 + 20~35초 압축이 가장 빠른 개선 레버입니다.',
      },
    ];

    for (const item of items) {
      const card = document.createElement('details');
      card.className = 'glossary-card';

      const summary = document.createElement('summary');
      summary.className = 'glossary-summary';

      const head = el('div', 'glossary-head');
      const titleRow = el('div', 'glossary-title-row');
      titleRow.appendChild(el('span', 'glossary-title', item.title));
      titleRow.appendChild(el('span', `badge ${item.tagCls}`, item.tag));
      head.appendChild(titleRow);
      head.appendChild(el('span', 'glossary-chevron', '▼'));
      summary.appendChild(head);

      summary.appendChild(el('p', 'glossary-one-liner', item.oneLiner));
      summary.appendChild(el('div', 'glossary-live-chip', item.liveChip));
      card.appendChild(summary);

      const body = el('div', 'glossary-body');
      body.appendChild(el('div', 'glossary-formula', item.formula));
      body.appendChild(el('p', 'glossary-desc', item.desc));

      const exBox = el('div', 'glossary-example');
      exBox.appendChild(el('span', 'glossary-example-label', '우리 채널 해석'));
      exBox.appendChild(document.createTextNode(item.example));
      body.appendChild(exBox);

      card.appendChild(body);
      grid.appendChild(card);
    }
  }

  function renderAll(data) {
    activeData = data;
    document.getElementById('channelName').textContent = (data.channel && data.channel.title) || '자전거로 만나는 풍경';
    document.getElementById('updatedAt').textContent = `마지막 갱신: ${data.updatedAtKst || '-'} · Analytics 기준: ${data.analyticsWindow || '-'}`;
    document.getElementById('demoBadge').hidden = !data.isDemo;
    renderKpis(data);
    renderActions(data);
    renderTrendChart(data);
    renderBreakdown(data);
    renderBenchmarks(data);
    renderVideos(data);
    renderGlossary(data);
  }

  const SESSION_PIN_KEY = 'jamanpung_dash_session_pin_v1';
  const LOCAL_PIN_KEY = 'jamanpung_dash_local_pin_v1';
  const REMEMBER_TTL_MS = 30 * 24 * 3600 * 1000;
  const rememberDevice = document.getElementById('rememberDevice');

  function readSavedPin() {
    try {
      const sPin = sessionStorage.getItem(SESSION_PIN_KEY);
      if (sPin) return { pin: sPin, persistent: false };
    } catch { /* ignore storage restrictions */ }
    try {
      const raw = localStorage.getItem(LOCAL_PIN_KEY);
      if (raw) {
        const obj = JSON.parse(raw);
        if (obj && typeof obj.pin === 'string' && Number(obj.expiresAt) > Date.now()) {
          return { pin: obj.pin, persistent: true };
        }
        localStorage.removeItem(LOCAL_PIN_KEY);
      }
    } catch { /* ignore storage restrictions */ }
    return null;
  }

  function savePin(pin, remember30d) {
    try { sessionStorage.setItem(SESSION_PIN_KEY, pin); } catch { /* ignore */ }
    try {
      if (remember30d) {
        localStorage.setItem(LOCAL_PIN_KEY, JSON.stringify({ pin, expiresAt: Date.now() + REMEMBER_TTL_MS }));
      } else {
        localStorage.removeItem(LOCAL_PIN_KEY);
      }
    } catch { /* ignore */ }
  }

  function clearSavedPins() {
    try { sessionStorage.removeItem(SESSION_PIN_KEY); } catch { /* ignore */ }
    try { localStorage.removeItem(LOCAL_PIN_KEY); } catch { /* ignore */ }
  }

  async function unlockWithPin(pin, remember30d, isAuto = false) {
    lockError.hidden = true;
    unlockBtn.disabled = true;
    unlockBtn.textContent = isAuto ? '자동 잠금 해제 중...' : '복호화 중...';
    try {
      const data = await fetchAndDecrypt(pin);
      activePin = pin;
      savePin(pin, remember30d);
      pinInput.value = '';
      lockScreen.hidden = true;
      appShell.hidden = false;
      renderAll(data);
      return true;
    } catch {
      if (isAuto) {
        clearSavedPins();
      } else {
        lockError.textContent = '비밀번호가 맞지 않거나 데이터를 불러올 수 없습니다.';
        lockError.hidden = false;
      }
      return false;
    } finally {
      unlockBtn.disabled = false;
      unlockBtn.textContent = '잠금 해제';
    }
  }

  unlockForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const pin = pinInput.value.trim();
    if (!pin) return;
    await unlockWithPin(pin, Boolean(rememberDevice && rememberDevice.checked), false);
  });

  reloadBtn.addEventListener('click', async () => {
    if (!activePin) return;
    reloadBtn.disabled = true;
    try {
      const data = await fetchAndDecrypt(activePin);
      renderAll(data);
    } catch {
      lockError.textContent = '새로고침에 실패했습니다.';
    } finally {
      reloadBtn.disabled = false;
    }
  });

  lockBtn.addEventListener('click', () => {
    activePin = null;
    activeData = null;
    clearSavedPins();
    window.location.reload();
  });

  // Auto-unlock on refresh (sessionStorage) or 30-day remembered device (localStorage)
  const saved = readSavedPin();
  if (saved) {
    if (rememberDevice) rememberDevice.checked = saved.persistent;
    unlockWithPin(saved.pin, saved.persistent, true);
  }

  const filterBtns = document.querySelectorAll('.seg-btn[data-filter]');
  for (const btn of filterBtns) {
    btn.addEventListener('click', () => {
      for (const b of filterBtns) b.classList.remove('active');
      btn.classList.add('active');
      currentFilter = btn.getAttribute('data-filter') || 'all';
      if (activeData) renderVideos(activeData);
    });
  }

  const trendUnitBtns = document.querySelectorAll('.seg-btn[data-trend-unit]');
  for (const btn of trendUnitBtns) {
    btn.addEventListener('click', () => {
      for (const b of trendUnitBtns) b.classList.remove('active');
      btn.classList.add('active');
      currentTrendUnit = btn.getAttribute('data-trend-unit') || 'day';
      syncTrendRangeOptions(currentTrendUnit, false);
      if (activeData) renderTrendChart(activeData);
    });
  }

  if (trendRangeSelect) {
    trendRangeSelect.addEventListener('change', () => {
      const val = Number(trendRangeSelect.value);
      currentTrendLimit = Number.isFinite(val) && val >= 0 ? val : 14;
      if (activeData) renderTrendChart(activeData);
    });
  }

  sortSelect.addEventListener('change', () => {
    currentSort = sortSelect.value;
    if (activeData) renderVideos(activeData);
  });
})();
