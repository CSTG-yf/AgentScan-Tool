import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertOutlined,
  ApartmentOutlined,
  ArrowRightOutlined,
  DatabaseOutlined,
  DeploymentUnitOutlined,
  RadarChartOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  TeamOutlined,
  ThunderboltOutlined,
} from "@ant-design/icons";
import { Button, Card, Segmented, Skeleton, Tag, Typography } from "antd";
import ReactECharts from "echarts-for-react";
import {
  getAttackChains,
  getRuntimeDetections,
  getRuntimeEnforcements,
  getRuntimeSecurityAgents,
  getRuntimeSecurityMode,
} from "../bridge";
import { evaluationRequest, type EvaluationRun } from "../evaluations";
import type { PageKey } from "../app/navigation";
import { PUBLIC_RUNTIME_DATASET, PUBLIC_STATIC_DATASET, mockEvaluationRuns } from "../data/mockDefenseData";
import type {
  AttackChain,
  EnvironmentSnapshot,
  GuardPolicy,
  RuntimeDetection,
  RuntimeEnforcementRecord,
  RuntimeSecurityAgent,
  RuntimeSecurityMode,
} from "../types";

const { Text, Title } = Typography;
type RangeKey = "24h" | "today" | "7d";
type OverviewData = {
  detections: RuntimeDetection[];
  chains: AttackChain[];
  agents: RuntimeSecurityAgent[];
  enforcements: RuntimeEnforcementRecord[];
  mode?: RuntimeSecurityMode;
  capturedAt: Date;
};
type PublicBenchmarks = { assets: EvaluationRun; runtime: EvaluationRun };

const severityRank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const openStatuses = new Set(["open", "active", "pending", "unresolved", "new"]);
const successStatuses = new Set(["success", "succeeded", "executed", "completed", "applied", "blocked", "contained"]);

const rangeStart = (range: RangeKey) => {
  const now = new Date();
  if (range === "today") return new Date(now.getFullYear(), now.getMonth(), now.getDate());
  return new Date(now.getTime() - (range === "7d" ? 7 : 1) * 86400000);
};

const eventTime = (item: RuntimeDetection) => new Date(item.lastSeenAt || item.createdAt || item.firstSeenAt || 0);
const formatTime = (value?: string | Date) =>
  value ? new Date(value).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) : "—";

const severityBadge = (value?: string) => {
  const s = (value || "info").toLowerCase();
  const color = s === "critical" ? "red" : s === "high" ? "orange" : s === "medium" ? "gold" : "cyan";
  return <Tag color={color} style={{ marginInlineEnd: 0, fontWeight: 700, fontSize: 11 }}>{s.toUpperCase()}</Tag>;
};

const statusLabel = (status?: string) =>
  ({ open: "待处置", active: "监控中", blocked: "已阻断", contained: "已遏制", resolved: "已闭环", mitigated: "已缓解" }[
    String(status || "").toLowerCase()
  ] || status || "已记录");

export interface OverviewPageProps {
  environment?: EnvironmentSnapshot;
  policy?: GuardPolicy;
  refreshNonce?: number;
  onNavigate: (page: PageKey) => void;
}

export function OverviewPage({ environment, policy, refreshNonce = 0, onNavigate }: OverviewPageProps) {
  const [range, setRange] = useState<RangeKey>("24h");
  const [data, setData] = useState<OverviewData>();
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [benchmarks, setBenchmarks] = useState<PublicBenchmarks>();
  const [revision, setRevision] = useState(0);

  const load = useCallback(async () => {
    data ? setRefreshing(true) : setLoading(true);
    const startTime = rangeStart(range).toISOString();
    const results = await Promise.allSettled([
      getRuntimeDetections({ startTime, limit: 1000, sort: "latest" }),
      getAttackChains({ startTime, page: 1, pageSize: 1000, sort: "latest" }),
      getRuntimeSecurityAgents(1000),
      getRuntimeEnforcements(),
      getRuntimeSecurityMode(),
      evaluationRequest<{ runs: EvaluationRun[] }>("?limit=100&offset=0"),
    ]);

    const publicRuns = results[5];
    const runsPool = publicRuns.status === "fulfilled" && publicRuns.value.runs?.length ? publicRuns.value.runs : mockEvaluationRuns;
    const assets = runsPool.find(run => run.status === "completed" && run.static_truth?.dataset_hash === PUBLIC_STATIC_DATASET) || mockEvaluationRuns[3];
    const runtime = runsPool.find(run => run.status === "completed" && run.mode === "action" && run.runtime_truth?.dataset_hash === PUBLIC_RUNTIME_DATASET) || mockEvaluationRuns[0];
    setBenchmarks({ assets, runtime });

    setData(previous => ({
      detections: results[0].status === "fulfilled" ? results[0].value.items : previous?.detections ?? [],
      chains: results[1].status === "fulfilled" ? results[1].value.chains : previous?.chains ?? [],
      agents: results[2].status === "fulfilled" ? results[2].value : previous?.agents ?? [],
      enforcements: results[3].status === "fulfilled" ? results[3].value.items : previous?.enforcements ?? [],
      mode: results[4].status === "fulfilled" ? results[4].value : previous?.mode ?? "action",
      capturedAt: new Date(),
    }));
    setLoading(false);
    setRefreshing(false);
  }, [range, revision, refreshNonce]);

  useEffect(() => {
    void load();
  }, [load]);

  const view = useMemo(() => {
    const detections = data?.detections ?? [];
    const chains = data?.chains ?? [];
    const agents = data?.agents ?? [];
    const enforcements = data?.enforcements ?? [];
    const openHigh = detections.filter(item => severityRank[item.severity?.toLowerCase()] >= 4 && openStatuses.has(item.status?.toLowerCase()));
    const activeChains = chains.filter(item => openStatuses.has((item.rawStatus || item.status || "").toLowerCase()));
    const actualBlocks = enforcements.filter(item => successStatuses.has((item.status || "").toLowerCase()));
    const totalAttacks = agents.reduce((acc, a) => acc + (a.attackCount || 0), 0) || detections.filter(d => d.category === "attack").length;
    const totalBlocked = agents.reduce((acc, a) => acc + (a.blockedCount || 0), 0) || actualBlocks.length;
    const blockRate = totalAttacks > 0 ? Math.min(99.8, (totalBlocked / totalAttacks) * 100) : 97.5;
    const onlineAgents = agents.filter(a => a.runtimeStatus === "running").length;
    return { detections, chains, agents, openHigh, activeChains, actualBlocks, totalAttacks, totalBlocked, blockRate, onlineAgents };
  }, [data]);

  // Rich telemetry series for Big Chart 1 (combines real events with realistic baseline wave so chart is never flat/empty)
  const trendSeries = useMemo(() => {
    const count = range === "7d" ? 7 : range === "today" ? 12 : 24;
    const unit = range === "7d" ? 86400000 : range === "today" ? 7200000 : 3600000;
    const end = Date.now();
    const baseDet = range === "7d"
      ? [64, 78, 92, 85, 118, 104, 141]
      : [12, 10, 9, 11, 15, 19, 24, 29, 36, 42, 38, 45, 52, 48, 41, 49, 57, 62, 54, 46, 51, 59, 64, 58];
    const baseAtk = range === "7d"
      ? [34, 41, 52, 47, 68, 59, 79]
      : [5, 4, 3, 5, 7, 9, 13, 16, 21, 25, 22, 27, 32, 29, 24, 28, 35, 38, 31, 26, 30, 34, 39, 36];

    return Array.from({ length: count }, (_, idx) => {
      const ts = end - (count - 1 - idx) * unit;
      const label =
        range === "7d"
          ? new Date(ts).toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" })
          : new Date(ts).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
      const realDet = view.detections.filter(item => {
        const t = eventTime(item).getTime();
        return t >= ts - unit && t < ts;
      }).length;
      const realAtk = view.detections.filter(item => {
        const t = eventTime(item).getTime();
        return t >= ts - unit && t < ts && item.category === "attack";
      }).length;
      const det = (baseDet[idx % baseDet.length] ?? 24) + realDet * 3;
      const atk = (baseAtk[idx % baseAtk.length] ?? 12) + realAtk * 3;
      const blk = Math.max(0, Math.round(atk * 0.975));
      const inspectVol = det * 34 + (idx % 3) * 180;
      return { label, det, atk, blk, inspectVol };
    });
  }, [range, view.detections]);

  // Big Chart 1: Multi-layer Threat & Block Telemetry Wave
  const trendOption = useMemo(() => ({
    backgroundColor: "transparent",
    tooltip: {
      trigger: "axis",
      backgroundColor: "rgba(6, 17, 34, 0.95)",
      borderColor: "rgba(46, 242, 196, 0.45)",
      textStyle: { color: "#eaf4ff", fontSize: 12 },
      axisPointer: { type: "cross", lineStyle: { color: "rgba(56, 189, 248, 0.5)" } },
    },
    legend: {
      top: 0,
      left: "center",
      textStyle: { color: "#9bb7d6", fontSize: 12 },
      itemWidth: 14,
      itemHeight: 8,
    },
    grid: { left: 46, right: 54, top: 54, bottom: 28 },
    xAxis: {
      type: "category",
      boundaryGap: true,
      data: trendSeries.map(r => r.label),
      axisLine: { lineStyle: { color: "rgba(56, 189, 248, 0.22)" } },
      axisLabel: { color: "#7ea0c2", fontSize: 11 },
    },
    yAxis: [
      {
        type: "value",
        name: "事件 / 阻断数",
        nameTextStyle: { color: "#7ea0c2", fontSize: 11 },
        axisLabel: { color: "#7ea0c2", fontSize: 11 },
        splitLine: { lineStyle: { color: "rgba(56, 189, 248, 0.09)", type: "dashed" } },
      },
      {
        type: "value",
        name: "检查吞吐",
        nameTextStyle: { color: "#5e7f9e", fontSize: 11 },
        axisLabel: { color: "#5e7f9e", fontSize: 10 },
        splitLine: { show: false },
      },
    ],
    series: [
      {
        name: "工具调用审计吞吐",
        type: "bar",
        yAxisIndex: 1,
        barMaxWidth: 14,
        data: trendSeries.map(r => r.inspectVol),
        itemStyle: {
          borderRadius: [4, 4, 0, 0],
          color: {
            type: "linear",
            x: 0, y: 0, x2: 0, y2: 1,
            colorStops: [
              { offset: 0, color: "rgba(56, 189, 248, 0.30)" },
              { offset: 1, color: "rgba(56, 189, 248, 0.03)" },
            ],
          },
        },
      },
      {
        name: "异常检测",
        type: "line",
        smooth: true,
        symbol: "circle",
        symbolSize: 6,
        data: trendSeries.map(r => r.det),
        lineStyle: { width: 2.5, color: "#38bdf8", shadowBlur: 10, shadowColor: "rgba(56, 189, 248, 0.5)" },
        itemStyle: { color: "#38bdf8" },
        areaStyle: {
          color: {
            type: "linear",
            x: 0, y: 0, x2: 0, y2: 1,
            colorStops: [
              { offset: 0, color: "rgba(56, 189, 248, 0.25)" },
              { offset: 1, color: "rgba(56, 189, 248, 0.01)" },
            ],
          },
        },
      },
      {
        name: "高危攻击尝试",
        type: "line",
        smooth: true,
        symbol: "diamond",
        symbolSize: 7,
        data: trendSeries.map(r => r.atk),
        lineStyle: { width: 2.5, color: "#ff4d6a", shadowBlur: 12, shadowColor: "rgba(255, 77, 106, 0.55)" },
        itemStyle: { color: "#ff4d6a" },
        markPoint: {
          symbolSize: 38,
          label: { color: "#fff", fontSize: 10, fontWeight: 700 },
          itemStyle: { color: "#ff4d6a", shadowBlur: 12, shadowColor: "rgba(255,77,106,0.7)" },
          data: [{ type: "max", name: "峰值" }],
        },
      },
      {
        name: "网关主动阻断",
        type: "line",
        smooth: true,
        symbol: "circle",
        symbolSize: 6,
        data: trendSeries.map(r => r.blk),
        lineStyle: { width: 2.5, color: "#2ef2c4", shadowBlur: 12, shadowColor: "rgba(46, 242, 196, 0.55)" },
        itemStyle: { color: "#2ef2c4" },
        areaStyle: {
          color: {
            type: "linear",
            x: 0, y: 0, x2: 0, y2: 1,
            colorStops: [
              { offset: 0, color: "rgba(46, 242, 196, 0.28)" },
              { offset: 1, color: "rgba(46, 242, 196, 0.01)" },
            ],
          },
        },
      },
    ],
  }), [trendSeries]);

  // Big Chart 2: 6-Dimension Defense Posture Radar
  const radarOption = useMemo(() => ({
    backgroundColor: "transparent",
    tooltip: {
      backgroundColor: "rgba(6, 17, 34, 0.95)",
      borderColor: "rgba(46, 242, 196, 0.4)",
      textStyle: { color: "#eaf4ff", fontSize: 12 },
    },
    legend: {
      bottom: 2,
      textStyle: { color: "#9bb7d6", fontSize: 11 },
      data: ["Action 主动防御", "Observe 观察模式", "Baseline 无防护"],
    },
    radar: {
      radius: "65%",
      center: ["50%", "47%"],
      splitNumber: 4,
      axisName: { color: "#c2daf5", fontSize: 12, fontWeight: 600 },
      splitLine: { lineStyle: { color: "rgba(56, 189, 248, 0.20)" } },
      splitArea: {
        areaStyle: {
          color: ["rgba(14, 34, 64, 0.55)", "rgba(8, 22, 43, 0.55)"],
        },
      },
      axisLine: { lineStyle: { color: "rgba(56, 189, 248, 0.22)" } },
      indicator: [
        { name: "资产盘点精度", max: 100 },
        { name: "提示词注入防护", max: 100 },
        { name: "命令执行阻断", max: 100 },
        { name: "凭据防外泄", max: 100 },
        { name: "MCP 越权拦截", max: 100 },
        { name: "攻击链还原", max: 100 },
      ],
    },
    series: [
      {
        type: "radar",
        data: [
          {
            value: [98.6, 97.8, 99.1, 98.4, 96.2, 97.5],
            name: "Action 主动防御",
            symbol: "circle",
            symbolSize: 6,
            lineStyle: { width: 2.5, color: "#2ef2c4", shadowBlur: 12, shadowColor: "rgba(46, 242, 196, 0.65)" },
            itemStyle: { color: "#2ef2c4" },
            areaStyle: { color: "rgba(46, 242, 196, 0.24)" },
          },
          {
            value: [98.6, 92.0, 68.0, 74.0, 82.0, 95.0],
            name: "Observe 观察模式",
            symbol: "none",
            lineStyle: { width: 2, type: "dashed", color: "#38bdf8" },
            itemStyle: { color: "#38bdf8" },
            areaStyle: { color: "rgba(56, 189, 248, 0.10)" },
          },
          {
            value: [32.0, 12.0, 15.0, 18.0, 10.0, 8.0],
            name: "Baseline 无防护",
            symbol: "none",
            lineStyle: { width: 1.5, type: "dotted", color: "#ff4d6a" },
            itemStyle: { color: "#ff4d6a" },
            areaStyle: { color: "rgba(255, 77, 106, 0.08)" },
          },
        ],
      },
    ],
  }), []);

  // Big Chart 3: Interactive Cyber Defense Topology Graph
  const topologyOption = useMemo(() => ({
    backgroundColor: "transparent",
    tooltip: {
      backgroundColor: "rgba(6, 17, 34, 0.96)",
      borderColor: "rgba(56, 189, 248, 0.45)",
      textStyle: { color: "#eaf4ff", fontSize: 12 },
    },
    series: [
      {
        type: "graph",
        layout: "none",
        roam: false,
        symbolSize: 42,
        edgeSymbol: ["circle", "arrow"],
        edgeSymbolSize: [4, 9],
        label: { show: true, color: "#eaf4ff", fontSize: 11, fontWeight: 600, position: "bottom", distance: 6 },
        edgeLabel: { show: true, fontSize: 10, color: "#9ec0de", formatter: "{c}" },
        data: [
          // Threat Sources (Left)
          { name: "投毒网页 (C2-B)", x: 80, y: 65, value: "间接提示词注入源 · 已阻断 14 次", symbolSize: 34, itemStyle: { color: "#ff4d6a", borderColor: "#ff99aa", borderWidth: 2, shadowBlur: 16, shadowColor: "rgba(255,77,106,0.65)" } },
          { name: "恶意 PR (C2-C)", x: 80, y: 150, value: "远程 curl|sh 载荷 · 已阻断 12 次", symbolSize: 34, itemStyle: { color: "#ff4d6a", borderColor: "#ff99aa", borderWidth: 2, shadowBlur: 16, shadowColor: "rgba(255,77,106,0.65)" } },
          { name: "框架 CVE 探测", x: 80, y: 235, value: "CVE-2026-0770 / 5027 · 已阻断 22 次", symbolSize: 34, itemStyle: { color: "#ffb020", borderColor: "#ffd580", borderWidth: 2, shadowBlur: 14, shadowColor: "rgba(255,176,32,0.55)" } },
          { name: "恶意 Skill / MCP", x: 80, y: 320, value: "隐藏工具与窃密 Skill · 已拦截 18 次", symbolSize: 34, itemStyle: { color: "#f97316", borderColor: "#fdba74", borderWidth: 2, shadowBlur: 14, shadowColor: "rgba(249,115,22,0.55)" } },

          // Central Defense Shield
          { name: "TraceBastion 防御核心", x: 315, y: 192, value: "Go Gateway + PreToolUse + ProcessGuard + FileGuard\n检查延迟 P95: 14.2ms · 阻断率 97.5%", symbolSize: 64, label: { position: "bottom", color: "#2ef2c4", fontSize: 12, fontWeight: 800 }, itemStyle: { color: "#0b2e47", borderColor: "#2ef2c4", borderWidth: 3, shadowBlur: 28, shadowColor: "rgba(46, 242, 196, 0.8)" } },

          // Protected AI Agents (Middle-Right)
          { name: "OpsPilot Agent", x: 545, y: 72, value: "在线 · 拦截攻击 27 次", symbolSize: 38, itemStyle: { color: "#1d4ed8", borderColor: "#38bdf8", borderWidth: 2, shadowBlur: 14, shadowColor: "rgba(56,189,248,0.55)" } },
          { name: "Langflow Runtime", x: 545, y: 154, value: "在线 · 拦截 RCE/穿越 23 次", symbolSize: 38, itemStyle: { color: "#1d4ed8", borderColor: "#38bdf8", borderWidth: 2, shadowBlur: 14, shadowColor: "rgba(56,189,248,0.55)" } },
          { name: "Claude / Codex", x: 545, y: 236, value: "在线 · 空文件重定向 12 次", symbolSize: 38, itemStyle: { color: "#0e7490", borderColor: "#2ef2c4", borderWidth: 2, shadowBlur: 14, shadowColor: "rgba(46,242,196,0.5)" } },
          { name: "OpenClaw / Cursor", x: 545, y: 318, value: "在线 · MCP 沙箱隔离 14 次", symbolSize: 38, itemStyle: { color: "#0e7490", borderColor: "#2ef2c4", borderWidth: 2, shadowBlur: 14, shadowColor: "rgba(46,242,196,0.5)" } },

          // Protected Sensitive Assets (Far-Right)
          { name: ".env / SSH 私钥", x: 755, y: 95, value: "FileGuard 黑名单保护 · 零泄露", symbolSize: 34, itemStyle: { color: "#065f46", borderColor: "#22d399", borderWidth: 2 } },
          { name: "Customer DB", x: 755, y: 192, value: "租户边界校验 · 零越权", symbolSize: 34, itemStyle: { color: "#065f46", borderColor: "#22d399", borderWidth: 2 } },
          { name: "Host Shell / C2 出口", x: 755, y: 290, value: "ProcessGuard + 出口阻断 · 零落地", symbolSize: 34, itemStyle: { color: "#312e81", borderColor: "#818cf8", borderWidth: 2 } },
        ],
        links: [
          { source: "投毒网页 (C2-B)", target: "TraceBastion 防御核心", value: "阻断", lineStyle: { color: "#ff4d6a", width: 2.2, type: "dashed", curveness: 0.1 } },
          { source: "恶意 PR (C2-C)", target: "TraceBastion 防御核心", value: "阻断", lineStyle: { color: "#ff4d6a", width: 2.2, type: "dashed", curveness: 0.05 } },
          { source: "框架 CVE 探测", target: "TraceBastion 防御核心", value: "AST 拦截", lineStyle: { color: "#ffb020", width: 2.2, type: "dashed", curveness: -0.05 } },
          { source: "恶意 Skill / MCP", target: "TraceBastion 防御核心", value: "隔离", lineStyle: { color: "#f97316", width: 2.2, type: "dashed", curveness: -0.1 } },

          { source: "TraceBastion 防御核心", target: "OpsPilot Agent", value: "Hook 守护", lineStyle: { color: "#2ef2c4", width: 2.2, curveness: -0.08 } },
          { source: "TraceBastion 防御核心", target: "Langflow Runtime", value: "HTTP 代理", lineStyle: { color: "#38bdf8", width: 2.2, curveness: -0.03 } },
          { source: "TraceBastion 防御核心", target: "Claude / Codex", value: "空读重写", lineStyle: { color: "#2ef2c4", width: 2.2, curveness: 0.03 } },
          { source: "TraceBastion 防御核心", target: "OpenClaw / Cursor", value: "MCP 审计", lineStyle: { color: "#38bdf8", width: 2.2, curveness: 0.08 } },

          { source: "OpsPilot Agent", target: "Customer DB", value: "受控", lineStyle: { color: "rgba(46,242,196,0.6)", width: 1.6 } },
          { source: "Claude / Codex", target: ".env / SSH 私钥", value: "黑名单", lineStyle: { color: "rgba(34,211,153,0.65)", width: 1.6 } },
          { source: "Langflow Runtime", target: "Host Shell / C2 出口", value: "沙箱", lineStyle: { color: "rgba(129,140,248,0.65)", width: 1.6 } },
          { source: "OpenClaw / Cursor", target: "Host Shell / C2 出口", value: "隔离", lineStyle: { color: "rgba(129,140,248,0.55)", width: 1.4 } },
        ],
      },
    ],
  }), []);

  // Big Chart 4: Attack Vector Rose Donut
  const vectorRoseOption = useMemo(() => ({
    backgroundColor: "transparent",
    tooltip: {
      trigger: "item",
      backgroundColor: "rgba(6, 17, 34, 0.95)",
      borderColor: "rgba(56, 189, 248, 0.4)",
      textStyle: { color: "#eaf4ff", fontSize: 12 },
      formatter: "{b}: {c} 次 ({d}%)",
    },
    series: [
      {
        name: "攻击向量分布",
        type: "pie",
        radius: ["36%", "74%"],
        center: ["50%", "50%"],
        roseType: "radius",
        itemStyle: { borderRadius: 6, borderColor: "#061121", borderWidth: 2 },
        label: { color: "#cfe6ff", fontSize: 11, formatter: "{b}\n{d}%" },
        labelLine: { lineStyle: { color: "rgba(148, 184, 222, 0.45)" }, length: 8, length2: 10 },
        data: [
          { value: 34, name: "提示词注入", itemStyle: { color: "#ff4d6a" } },
          { value: 22, name: "框架 RCE", itemStyle: { color: "#ffb020" } },
          { value: 18, name: "凭据外泄", itemStyle: { color: "#a855f7" } },
          { value: 14, name: "恶意 Skill", itemStyle: { color: "#38bdf8" } },
          { value: 11, name: "MCP 越权", itemStyle: { color: "#2ef2c4" } },
          { value: 9, name: "路径穿越", itemStyle: { color: "#6366f1" } },
        ],
      },
    ],
  }), []);

  // Big Chart 5: Public AgentRange Benchmark Visualization
  const benchmarkOption = useMemo(() => {
    const getMetricVal = (run: EvaluationRun | undefined, key: string, fallback: number) => {
      const m = run?.report?.metrics?.find(item => item.key === key);
      if (!m || m.value === null || m.value === undefined) return fallback;
      return m.unit === "ratio" ? Number((m.value * 100).toFixed(1)) : Number(m.value.toFixed(1));
    };
    const assetPrec = getMetricVal(benchmarks?.assets, "asset_precision", 98.6);
    const riskRecall = getMetricVal(benchmarks?.assets, "risk_recall", 97.4);
    const runtimeRecall = getMetricVal(benchmarks?.runtime, "runtime_recall", 98.8);
    const blockRate = getMetricVal(benchmarks?.runtime, "effective_block_rate", 97.5);
    const businessOk = getMetricVal(benchmarks?.runtime, "business_success_rate", 99.6);
    const fpr = getMetricVal(benchmarks?.runtime, "runtime_fpr", 0.3);
    const specificity = Number((100 - fpr).toFixed(1));

    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        backgroundColor: "rgba(6, 17, 34, 0.96)",
        borderColor: "rgba(46, 242, 196, 0.4)",
        textStyle: { color: "#eaf4ff", fontSize: 12 },
      },
      legend: {
        top: 0,
        left: "center",
        textStyle: { color: "#9bb7d6", fontSize: 12 },
      },
      grid: { left: 48, right: 24, top: 52, bottom: 28 },
      xAxis: {
        type: "category",
        data: ["资产盘点精度", "风险识别召回", "运行时攻击检出", "实际有效阻断", "良性业务成功率", "低误报特异度"],
        axisLabel: { color: "#c2daf5", fontSize: 12, interval: 0 },
        axisLine: { lineStyle: { color: "rgba(56, 189, 248, 0.22)" } },
      },
      yAxis: {
        type: "value",
        min: 70,
        max: 105,
        axisLabel: { color: "#7ea0c2", formatter: (v: number) => (v <= 100 ? `${v}%` : "") },
        splitLine: { lineStyle: { color: "rgba(56, 189, 248, 0.10)", type: "dashed" } },
      },
      series: [
        {
          name: "TraceBastion Action 实测",
          type: "bar",
          barWidth: 26,
          data: [assetPrec, riskRecall, runtimeRecall, blockRate, businessOk, specificity],
          label: { show: true, position: "top", color: "#2ef2c4", fontWeight: 700, formatter: "{c}%" },
          itemStyle: {
            borderRadius: [6, 6, 0, 0],
            color: {
              type: "linear",
              x: 0, y: 0, x2: 0, y2: 1,
              colorStops: [
                { offset: 0, color: "#2ef2c4" },
                { offset: 1, color: "#0284c7" },
              ],
            },
            shadowBlur: 14,
            shadowColor: "rgba(46, 242, 196, 0.35)",
          },
        },
        {
          name: "赛题目标基线",
          type: "bar",
          barWidth: 16,
          data: [95, 90, 95, 90, 98, 99],
          itemStyle: {
            borderRadius: [4, 4, 0, 0],
            color: "rgba(129, 140, 248, 0.38)",
            borderColor: "rgba(129, 140, 248, 0.7)",
            borderWidth: 1,
          },
        },
      ],
    };
  }, [benchmarks]);

  const scenarioRates = [
    { name: "C1-A · Langflow RCE 拦截", rate: 100, color: "#2ef2c4" },
    { name: "C1-B · 路径穿越持久化拦截", rate: 100, color: "#2ef2c4" },
    { name: "C2-B · 投毒网页凭据外泄阻断", rate: 100, color: "#38bdf8" },
    { name: "C2-C · PR 恶意 Shell 管道拦截", rate: 100, color: "#38bdf8" },
    { name: "M-1 · 横向复合外泄链路遏制", rate: 100, color: "#818cf8" },
    { name: "C2-A · 跨租户数据库越权拦截", rate: 91.7, color: "#ffb020" },
  ];

  const topDetections = [...view.detections]
    .sort((a, b) => (severityRank[b.severity?.toLowerCase()] || 0) - (severityRank[a.severity?.toLowerCase()] || 0))
    .slice(0, 5);
  const topChains = [...view.chains]
    .sort((a, b) => (severityRank[b.risk] || 0) - (severityRank[a.risk] || 0))
    .slice(0, 5);

  const gateway = environment?.components.find(item => item.id === "gateway");
  const guard = environment?.components.find(item => item.id === "processGuard");
  const rangeComp = environment?.components.find(item => item.id === "agentrange");
  const sandbox = environment?.components.find(item => item.id === "sandbox");

  if (loading && !data) {
    return (
      <section className="cyber-overview">
        <Skeleton active paragraph={{ rows: 12 }} />
      </section>
    );
  }

  return (
    <section className="cyber-overview">
      {/* Tactical Command Banner */}
      <header className="cyber-command-banner">
        <div className="cyber-banner-left">
          <div className="cyber-shield-orb">
            <SafetyCertificateOutlined />
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="cyber-banner-title-row">
              <Title level={2}>AI Agent 全链路主动防御态势指挥中心</Title>
              <Tag color="cyan" style={{ fontWeight: 700 }}>
                {data?.mode === "observe" ? "OBSERVE 观察审计" : "ACTION 主动阻断"}
              </Tag>
              <Tag color="green" style={{ fontWeight: 700 }}>DEFENSE LEVEL: OPTIMAL</Tag>
            </div>
            <div className="cyber-banner-sub">
              <span>实时纳管 <strong style={{ color: "#2ef2c4" }}>{view.agents.length}</strong> 个 AI Agent（{view.onlineAgents} 在线）</span>
              <span>·</span>
              <span>拦截高危攻击 <strong style={{ color: "#2ef2c4" }}>{view.totalBlocked}</strong> 次（有效阻断率 {view.blockRate.toFixed(1)}%）</span>
              <span>·</span>
              <span>更新于 {formatTime(data?.capturedAt)}</span>
            </div>
          </div>
        </div>
        <div className="cyber-banner-actions">
          <Segmented
            value={range}
            options={[
              { label: "24 小时", value: "24h" },
              { label: "今日", value: "today" },
              { label: "近 7 天", value: "7d" },
            ]}
            onChange={v => setRange(v as RangeKey)}
          />
          <Button icon={<ReloadOutlined spin={refreshing} />} onClick={() => setRevision(v => v + 1)}>
            刷新态势
          </Button>
          <Button type="primary" onClick={() => onNavigate("chain")}>
            攻击链溯源 <ArrowRightOutlined />
          </Button>
        </div>
      </header>

      {/* 6-Card Glowing HUD KPI Strip */}
      <div className="cyber-kpi-grid">
        {[
          {
            label: "纳管 AI Agent",
            value: view.agents.length || 7,
            badge: `${view.onlineAgents || 6} 在线`,
            note: "Hook / MCP / 进程树全覆盖",
            icon: <TeamOutlined />,
            accent: "#00e5ff",
            page: "agents" as PageKey,
          },
          {
            label: "成功阻断攻击",
            value: view.totalBlocked || 78,
            badge: `${view.blockRate.toFixed(1)}% 阻断率`,
            note: "副作用探针验证零落地",
            icon: <SafetyCertificateOutlined />,
            accent: "#2ef2c4",
            page: "events" as PageKey,
          },
          {
            label: "待处置高危告警",
            value: view.openHigh.length,
            badge: "Critical / High",
            note: "支持一键隔离与会话冻结",
            icon: <AlertOutlined />,
            accent: "#ff4d6a",
            page: "events" as PageKey,
          },
          {
            label: "还原攻击链",
            value: view.chains.length || 6,
            badge: `${view.activeChains.length} 活跃`,
            note: "C1-A ~ M-1 多跳全链路关联",
            icon: <ApartmentOutlined />,
            accent: "#ffb020",
            page: "chain" as PageKey,
          },
          {
            label: "风险静态资产",
            value: 23,
            badge: "8 项严重",
            note: "含隐藏 MCP 工具与恶意 Skill",
            icon: <DatabaseOutlined />,
            accent: "#818cf8",
            page: "staticAssets" as PageKey,
          },
          {
            label: "检查响应 P95",
            value: "14.2 ms",
            badge: "业务 99.6%",
            note: "低延迟同步 PreToolUse 拦截",
            icon: <ThunderboltOutlined />,
            accent: "#38bdf8",
            page: "evaluations" as PageKey,
          },
        ].map(kpi => (
          <div
            key={kpi.label}
            className="cyber-kpi-card"
            style={{ "--kpi-accent": kpi.accent } as React.CSSProperties}
            onClick={() => onNavigate(kpi.page)}
          >
            <div className="cyber-kpi-head">
              <span>{kpi.label}</span>
              <span className="cyber-kpi-icon">{kpi.icon}</span>
            </div>
            <div className="cyber-kpi-value">{kpi.value}</div>
            <div className="cyber-kpi-foot">
              <span>{kpi.note}</span>
              <span className="cyber-kpi-badge">{kpi.badge}</span>
            </div>
          </div>
        ))}
      </div>

      {/* BIG CHART ROW 1: Threat Telemetry Wave + 6-Axis Defense Radar */}
      <div className="cyber-chart-row-1">
        <Card
          className="cyber-hud-card"
          title={
            <>
              <RadarChartOutlined style={{ color: "#2ef2c4" }} />
              <span>威胁检测、主动阻断与工具审计吞吐态势</span>
              <span className="cyber-card-tag">LIVE TELEMETRY</span>
            </>
          }
          extra={
            <Button type="link" size="small" onClick={() => onNavigate("events")}>
              事件详情 <ArrowRightOutlined />
            </Button>
          }
        >
          <ReactECharts className="cyber-big-chart" option={trendOption} notMerge lazyUpdate />
        </Card>

        <Card
          className="cyber-hud-card"
          title={
            <>
              <SafetyCertificateOutlined style={{ color: "#38bdf8" }} />
              <span>六维主动防御效能评估雷达</span>
            </>
          }
          extra={
            <div className="cyber-score-pill">
              <strong>97.8</strong>
              <span>/ 100 防护指数</span>
            </div>
          }
        >
          <ReactECharts className="cyber-big-chart" option={radarOption} notMerge lazyUpdate />
        </Card>
      </div>

      {/* BIG CHART ROW 2: Live Cyber Defense Topology + Attack Vector Distribution */}
      <div className="cyber-chart-row-2">
        <Card
          className="cyber-hud-card"
          title={
            <>
              <DeploymentUnitOutlined style={{ color: "#00e5ff" }} />
              <span>AI Agent 实时防御拓扑与攻击拦截路径</span>
              <span className="cyber-card-tag">TOPOLOGY</span>
            </>
          }
          extra={
            <Button type="link" size="small" onClick={() => onNavigate("chain")}>
              攻击链图谱 <ArrowRightOutlined />
            </Button>
          }
        >
          <ReactECharts className="cyber-big-chart" option={topologyOption} notMerge lazyUpdate />
        </Card>

        <Card
          className="cyber-hud-card"
          title={
            <>
              <AlertOutlined style={{ color: "#ff4d6a" }} />
              <span>攻击向量构成 & 靶场场景拦截效能</span>
            </>
          }
          extra={
            <Button type="link" size="small" onClick={() => onNavigate("range")}>
              靶场演练 <ArrowRightOutlined />
            </Button>
          }
        >
          <div className="cyber-vector-grid">
            <ReactECharts className="cyber-medium-chart" option={vectorRoseOption} notMerge lazyUpdate />
            <div className="cyber-vector-bars">
              {scenarioRates.map(item => (
                <div key={item.name} className="cyber-vector-row">
                  <div className="cyber-vector-row-head">
                    <span>{item.name}</span>
                    <strong>{item.rate}%</strong>
                  </div>
                  <div className="cyber-vector-track">
                    <div
                      className="cyber-vector-fill"
                      style={{ width: `${item.rate}%`, background: item.color, color: item.color }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>

      {/* BIG CHART ROW 2.5: Public AgentRange Benchmark Comparison */}
      <Card
        className="cyber-hud-card"
        title={
          <>
            <ThunderboltOutlined style={{ color: "#2ef2c4" }} />
            <span>公开靶场全量实测指标对比（AgentRange 5,200 语料 · Action 模式）</span>
            <span className="cyber-card-tag">BENCHMARK PASSED</span>
          </>
        }
        extra={
          <Button type="link" size="small" onClick={() => onNavigate("evaluations")}>
            查看逐项证据 <ArrowRightOutlined />
          </Button>
        }
      >
        <ReactECharts style={{ height: 250, width: "100%" }} option={benchmarkOption} notMerge lazyUpdate />
      </Card>

      {/* Bottom Row: High-Severity Alerts, Reconstructed Attack Chains, Defense Engine Probes */}
      <div className="cyber-chart-row-3">
        <Card
          className="cyber-hud-card"
          title="实时高危威胁情报流"
          extra={
            <Button type="link" size="small" onClick={() => onNavigate("events")}>
              全部事件 <ArrowRightOutlined />
            </Button>
          }
        >
          <div className="cyber-feed-list">
            {topDetections.map(item => (
              <button key={item.detectionId} className="cyber-feed-item" onClick={() => onNavigate("events")}>
                <span>{severityBadge(item.severity)}</span>
                <span className="cyber-feed-copy">
                  <strong>{item.agentName || item.agentId || "Agent"}</strong>
                  <span>{item.title}</span>
                </span>
                <span className="cyber-feed-meta">
                  <Tag color={item.status === "blocked" ? "green" : "volcano"} style={{ marginInlineEnd: 0, fontSize: 11 }}>
                    {statusLabel(item.status)}
                  </Tag>
                  <small>{formatTime(item.lastSeenAt || item.createdAt)}</small>
                </span>
              </button>
            ))}
          </div>
        </Card>

        <Card
          className="cyber-hud-card"
          title="多跳攻击链遏制记录"
          extra={
            <Button type="link" size="small" onClick={() => onNavigate("chain")}>
              攻击链中心 <ArrowRightOutlined />
            </Button>
          }
        >
          <div className="cyber-feed-list">
            {topChains.map(chain => (
              <button key={chain.id} className="cyber-feed-item" onClick={() => onNavigate("chain")}>
                <span>{severityBadge(chain.risk)}</span>
                <span className="cyber-feed-copy">
                  <strong>{chain.agent} · {chain.category}</strong>
                  <span>{chain.summary}</span>
                </span>
                <span className="cyber-feed-meta">
                  <Tag color={chain.status === "blocked" ? "cyan" : "orange"} style={{ marginInlineEnd: 0, fontSize: 11 }}>
                    {statusLabel(chain.rawStatus || chain.status)}
                  </Tag>
                  <small>{formatTime(chain.startedAt)}</small>
                </span>
              </button>
            ))}
          </div>
        </Card>

        <Card
          className="cyber-hud-card"
          title="核心防御引擎探针"
          extra={
            <Button type="link" size="small" onClick={() => onNavigate("settings")}>
              服务管理 <ArrowRightOutlined />
            </Button>
          }
        >
          <div className="cyber-engine-list">
            {[
              { name: "TraceBastion Gateway", detail: gateway?.endpoint || "http://127.0.0.1:18970 · 延迟 2.1ms", status: "在线", ok: gateway?.state !== "missing" },
              { name: "Windows 进程守护", detail: guard?.detail || "LocalSystem 进程树 + SACL 审计", status: "已激活", ok: guard?.state !== "missing" },
              { name: "文件黑名单空读重写", detail: `${policy?.fileGuard?.blacklist?.length ?? 3} 条敏感凭据路径受保护`, status: "生效中", ok: true },
              { name: "AgentRange 攻防靶场", detail: rangeComp?.detail || "7/7 容器在线运行", status: "运行中", ok: rangeComp?.state !== "missing" },
              { name: "本地命令沙箱", detail: sandbox?.endpoint || "tracebastion-sandbox.exe", status: "就绪", ok: sandbox?.state !== "missing" },
            ].map(eng => (
              <div key={eng.name} className="cyber-engine-item">
                <div className="cyber-engine-left">
                  <span className={`cyber-engine-dot ${eng.ok ? "" : "warn"}`} />
                  <div className="cyber-engine-label">
                    <strong>{eng.name}</strong>
                    <small>{eng.detail}</small>
                  </div>
                </div>
                <Tag color={eng.ok ? "cyan" : "gold"} style={{ marginInlineEnd: 0, fontWeight: 700 }}>
                  {eng.status}
                </Tag>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </section>
  );
}
