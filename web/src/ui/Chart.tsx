import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { fmtTime } from "../util";

export interface Series {
  label: string;
  color: string;
  values: number[];
}

/** 轻量 SVG 面积图：多序列、自适应宽度、悬停读数 */
export function AreaChart({
  times,
  series,
  height = 160,
  format,
  max,
}: {
  times: number[];
  series: Series[];
  height?: number;
  format: (v: number) => string;
  max?: number;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(600);
  const [hover, setHover] = useState<number | null>(null);

  useLayoutEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(200, e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const pad = { l: 56, r: 8, t: 8, b: 22 };
  const w = width - pad.l - pad.r;
  const h = height - pad.t - pad.b;
  const n = times.length;

  const yMax = useMemo(() => {
    if (max !== undefined) return max;
    const m = Math.max(0, ...series.flatMap((s) => s.values));
    if (m <= 0) return 1;
    // 取一个“好看”的上限
    const p = Math.pow(10, Math.floor(Math.log10(m)));
    const steps = [1, 2, 2.5, 5, 10];
    return (steps.find((s) => s * p >= m) ?? 10) * p;
  }, [series, max]);

  const x = (i: number) => pad.l + (n <= 1 ? w / 2 : (i / (n - 1)) * w);
  const y = (v: number) => pad.t + h - (Math.min(v, yMax) / yMax) * h;

  const paths = series.map((s) => {
    if (n === 0) return { line: "", area: "" };
    const pts = s.values.map((v, i) => `${x(i).toFixed(1)},${y(v || 0).toFixed(1)}`);
    const line = "M" + pts.join("L");
    const area = `${line}L${x(n - 1).toFixed(1)},${pad.t + h}L${x(0).toFixed(1)},${pad.t + h}Z`;
    return { line, area };
  });

  const ticks = [0, 0.5, 1].map((f) => f * yMax);
  const xTicks = n > 1 ? [0, Math.floor((n - 1) / 2), n - 1] : n === 1 ? [0] : [];

  const onMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (n === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - rect.left - pad.l;
    const i = Math.round((px / w) * (n - 1));
    setHover(Math.max(0, Math.min(n - 1, i)));
  };

  return (
    <div className="chart" ref={wrap}>
      <svg height={height} viewBox={`0 0 ${width} ${height}`} onPointerMove={onMove} onPointerLeave={() => setHover(null)} role="img">
        <g className="grid">
          {ticks.map((t) => (
            <line key={t} x1={pad.l} x2={pad.l + w} y1={y(t)} y2={y(t)} strokeDasharray={t === 0 ? undefined : "3 4"} />
          ))}
        </g>
        <g className="axis">
          {ticks.map((t) => (
            <text key={t} x={pad.l - 8} y={y(t) + 4} textAnchor="end">
              {format(t)}
            </text>
          ))}
          {xTicks.map((i, k) => (
            <text key={i} x={x(i)} y={height - 4} textAnchor={k === 0 && xTicks.length > 1 ? "start" : k === xTicks.length - 1 && xTicks.length > 1 ? "end" : "middle"}>
              {fmtTime(times[i])}
            </text>
          ))}
        </g>
        {paths.map((p, i) => (
          <g key={series[i].label}>
            <path d={p.area} fill={series[i].color} fillOpacity={0.12} />
            <path d={p.line} fill="none" stroke={series[i].color} strokeWidth={1.6} strokeLinejoin="round" />
          </g>
        ))}
        {hover !== null && (
          <g>
            <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + h} stroke="var(--line-strong)" />
            {series.map((s) => (
              <circle key={s.label} cx={x(hover)} cy={y(s.values[hover] || 0)} r={3} fill={s.color} stroke="var(--surface)" strokeWidth={1.5} />
            ))}
          </g>
        )}
        {n === 0 && (
          <text x={pad.l + w / 2} y={pad.t + h / 2} textAnchor="middle" fill="var(--muted)" fontSize={12}>
            暂无数据
          </text>
        )}
      </svg>
      {hover !== null && (
        <div className="chart-tip" style={{ left: Math.min(x(hover) + 10, width - 160) }}>
          <div className="muted">{fmtTime(times[hover])}</div>
          {series.map((s) => (
            <div key={s.label}>
              <i style={{ background: s.color }} />
              {s.label} {format(s.values[hover] || 0)}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
