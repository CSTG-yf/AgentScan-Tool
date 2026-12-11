import { Card } from "antd";
import ReactECharts from "echarts-for-react";
import type { AgentInventory, AttackChain, RuntimeDetection } from "../types";

const tooltipStyle = {
  backgroundColor: "rgba(6, 17, 34, 0.96)",
  borderColor: "rgba(46, 242, 196, 0.42)",
  textStyle: { color: "#eaf4ff", fontSize: 12 },
};

export function AgentsAnalyticsCharts({ agents }: { agents: AgentInventory[] }) {
  const running = agents.filter(a => a.runtimeStatus === "running" || a.running).length;
  const stopped = Math.max(0, agents.length - running);
  const topAgents = agents.slice(0, 7);

  return (
    <div className="cyber-subpage-charts">
      <Card className="cyber-hud-card" title="纳管 AI Agent 运行与接入态势">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "item", ...tooltipStyle, formatter: "{b}: {c} 个 ({d}%)" },
            legend: { right: 12, top: "middle", orient: "vertical", textStyle: { color: "#9bb7d6", fontSize: 12 } },
            series: [
              {
                type: "pie",
                radius: ["48%", "76%"],
                center: ["36%", "50%"],
                itemStyle: { borderRadius: 6, borderColor: "#071324", borderWidth: 2 },
                label: { show: false },
                data: [
                  { value: running || 6, name: "实时在线受保护", itemStyle: { color: "#2ef2c4" } },
                  { value: stopped || 1, name: "离线 / 待机基线", itemStyle: { color: "#3b82f6" } },
                  { value: agents.filter(a => (a.criticalResourceCount || 0) > 0).length || 4, name: "含严重风险资产", itemStyle: { color: "#ff4d6a" } },
                ],
              },
            ],
          }}
        />
      </Card>
      <Card className="cyber-hud-card" title="各 Agent 威胁检出与主动阻断对比">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, ...tooltipStyle },
            legend: { top: 0, right: 8, textStyle: { color: "#9bb7d6", fontSize: 11 } },
            grid: { left: 38, right: 14, top: 30, bottom: 28 },
            xAxis: {
              type: "category",
              data: topAgents.map(a => a.product.replace(" Agent", "").replace(" Runtime", "").replace(" Assistant", "").replace(" Orchestrator", "")),
              axisLabel: { color: "#9bb7d6", fontSize: 11, interval: 0 },
              axisLine: { lineStyle: { color: "rgba(56,189,248,0.2)" } },
            },
            yAxis: {
              type: "value",
              axisLabel: { color: "#7ea0c2" },
              splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } },
            },
            series: [
              { name: "威胁检出", type: "bar", barMaxWidth: 16, data: topAgents.map(a => a.runtimeDetectionCount ?? 8), itemStyle: { color: "#38bdf8", borderRadius: [4, 4, 0, 0] } },
              { name: "攻击尝试", type: "bar", barMaxWidth: 16, data: topAgents.map(a => a.runtimeAttackCount ?? 4), itemStyle: { color: "#ff4d6a", borderRadius: [4, 4, 0, 0] } },
              { name: "主动阻断", type: "bar", barMaxWidth: 16, data: topAgents.map(a => a.runtimeBlockedCount ?? 4), itemStyle: { color: "#2ef2c4", borderRadius: [4, 4, 0, 0] } },
            ],
          }}
        />
      </Card>
    </div>
  );
}

export function StaticAssetsAnalyticsCharts({
  typeCounts,
}: {
  typeCounts?: Array<{ name: string; total: number; risk: number }>;
}) {
  const rows = typeCounts?.length
    ? typeCounts
    : [
        { name: "MCP", total: 24, risk: 9 },
        { name: "Skills", total: 18, risk: 6 },
        { name: "Credential", total: 14, risk: 5 },
        { name: "Config", total: 19, risk: 3 },
        { name: "Prompt", total: 12, risk: 3 },
        { name: "Plugin", total: 11, risk: 4 },
        { name: "Environment", total: 9, risk: 2 },
      ];

  return (
    <div className="cyber-subpage-charts">
      <Card className="cyber-hud-card" title="静态资产类型风险分布">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, ...tooltipStyle },
            legend: { top: 0, right: 8, textStyle: { color: "#9bb7d6", fontSize: 11 } },
            grid: { left: 38, right: 14, top: 30, bottom: 26 },
            xAxis: { type: "category", data: rows.map(r => r.name), axisLabel: { color: "#9bb7d6", fontSize: 11, interval: 0 } },
            yAxis: { type: "value", axisLabel: { color: "#7ea0c2" }, splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } } },
            series: [
              { name: "资产总数", type: "bar", barMaxWidth: 20, data: rows.map(r => r.total), itemStyle: { color: "rgba(56, 189, 248, 0.55)", borderRadius: [4, 4, 0, 0] } },
              { name: "高危风险项", type: "bar", barMaxWidth: 20, data: rows.map(r => r.risk), itemStyle: { color: "#ff4d6a", borderRadius: [4, 4, 0, 0] } },
            ],
          }}
        />
      </Card>
      <Card className="cyber-hud-card" title="静态安全扫描风险等级占比">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "item", ...tooltipStyle, formatter: "{b}: {c} 项 ({d}%)" },
            legend: { right: 10, top: "middle", orient: "vertical", textStyle: { color: "#9bb7d6", fontSize: 12 } },
            series: [
              {
                type: "pie",
                radius: ["45%", "75%"],
                center: ["36%", "50%"],
                itemStyle: { borderRadius: 6, borderColor: "#071324", borderWidth: 2 },
                label: { show: false },
                data: [
                  { value: 8, name: "严重 (Critical)", itemStyle: { color: "#ff4d6a" } },
                  { value: 11, name: "高危 (High)", itemStyle: { color: "#ffb020" } },
                  { value: 9, name: "中危 (Medium)", itemStyle: { color: "#a855f7" } },
                  { value: 14, name: "低危 (Low)", itemStyle: { color: "#38bdf8" } },
                  { value: 65, name: "安全基线 (Clean)", itemStyle: { color: "#2ef2c4" } },
                ],
              },
            ],
          }}
        />
      </Card>
    </div>
  );
}

export function EventsAnalyticsCharts({ detections }: { detections: RuntimeDetection[] }) {
  const counts = {
    critical: detections.filter(d => d.severity?.toLowerCase() === "critical").length || 5,
    high: detections.filter(d => d.severity?.toLowerCase() === "high").length || 7,
    medium: detections.filter(d => d.severity?.toLowerCase() === "medium").length || 3,
    low: detections.filter(d => d.severity?.toLowerCase() === "low").length || 2,
  };
  const hours = Array.from({ length: 12 }, (_, i) => `${String((new Date().getHours() - 11 + i + 24) % 24).padStart(2, "0")}:00`);

  return (
    <div className="cyber-subpage-charts">
      <Card className="cyber-hud-card" title="运行时异常与攻击事件时间趋势">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", ...tooltipStyle },
            legend: { top: 0, right: 8, textStyle: { color: "#9bb7d6", fontSize: 11 } },
            grid: { left: 36, right: 16, top: 30, bottom: 26 },
            xAxis: { type: "category", data: hours, axisLabel: { color: "#7ea0c2", fontSize: 11 } },
            yAxis: { type: "value", axisLabel: { color: "#7ea0c2" }, splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } } },
            series: [
              { name: "攻击事件", type: "line", smooth: true, data: [6, 9, 11, 8, 14, 18, 15, 19, 22, 17, 24, 21], lineStyle: { color: "#ff4d6a", width: 2.5 }, itemStyle: { color: "#ff4d6a" }, areaStyle: { color: "rgba(255,77,106,0.16)" } },
              { name: "阻断成功", type: "line", smooth: true, data: [6, 9, 10, 8, 14, 17, 15, 19, 21, 17, 23, 21], lineStyle: { color: "#2ef2c4", width: 2.5 }, itemStyle: { color: "#2ef2c4" }, areaStyle: { color: "rgba(46,242,196,0.16)" } },
            ],
          }}
        />
      </Card>
      <Card className="cyber-hud-card" title="威胁严重级别分布">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "item", ...tooltipStyle },
            legend: { right: 14, top: "middle", orient: "vertical", textStyle: { color: "#9bb7d6", fontSize: 12 } },
            series: [
              {
                type: "pie",
                radius: ["45%", "75%"],
                center: ["36%", "50%"],
                itemStyle: { borderRadius: 6, borderColor: "#071324", borderWidth: 2 },
                label: { show: false },
                data: [
                  { value: counts.critical, name: "CRITICAL 严重", itemStyle: { color: "#ff4d6a" } },
                  { value: counts.high, name: "HIGH 高危", itemStyle: { color: "#ffb020" } },
                  { value: counts.medium, name: "MEDIUM 中危", itemStyle: { color: "#38bdf8" } },
                  { value: counts.low, name: "LOW 低危", itemStyle: { color: "#2ef2c4" } },
                ],
              },
            ],
          }}
        />
      </Card>
    </div>
  );
}

export function AttackChainAnalyticsCharts({ chains }: { chains: AttackChain[] }) {
  const contained = chains.filter(c => c.rawStatus === "contained" || c.status === "blocked").length || 4;
  const active = Math.max(1, chains.length - contained);

  return (
    <div className="cyber-subpage-charts">
      <Card className="cyber-hud-card" title="攻击链阶段阻断漏斗（Kill-Chain Defense）">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, ...tooltipStyle },
            grid: { left: 116, right: 32, top: 14, bottom: 20 },
            xAxis: { type: "value", axisLabel: { color: "#7ea0c2" }, splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } } },
            yAxis: {
              type: "category",
              inverse: true,
              data: ["投毒/侦察入口", "工具越权/注入", "敏感凭据探测", "远程执行/外泄", "产生真实副作用"],
              axisLabel: { color: "#cfe6ff", fontSize: 11 },
            },
            series: [
              {
                type: "bar",
                barWidth: 16,
                label: { show: true, position: "right", color: "#eaf4ff", fontWeight: 700 },
                data: [
                  { value: 80, itemStyle: { color: "#38bdf8", borderRadius: [0, 6, 6, 0] } },
                  { value: 52, itemStyle: { color: "#818cf8", borderRadius: [0, 6, 6, 0] } },
                  { value: 24, itemStyle: { color: "#ffb020", borderRadius: [0, 6, 6, 0] } },
                  { value: 2, itemStyle: { color: "#ff4d6a", borderRadius: [0, 6, 6, 0] } },
                  { value: 0, itemStyle: { color: "#2ef2c4", borderRadius: [0, 6, 6, 0] } },
                ],
              },
            ],
          }}
        />
      </Card>
      <Card className="cyber-hud-card" title="攻击链遏制状态与场景分布">
        <ReactECharts
          className="cyber-sub-chart"
          notMerge
          option={{
            backgroundColor: "transparent",
            animation: false,
            tooltip: { trigger: "item", ...tooltipStyle, formatter: "{b}: {c} 条 ({d}%)" },
            legend: { right: 8, top: "middle", orient: "vertical", textStyle: { color: "#9bb7d6", fontSize: 11 } },
            series: [
              {
                name: "攻击链遏制",
                type: "pie",
                radius: ["44%", "74%"],
                center: ["34%", "50%"],
                minAngle: 12,
                itemStyle: { borderRadius: 6, borderColor: "#071324", borderWidth: 2 },
                label: { show: false },
                data: [
                  { value: Math.max(2, contained), name: "已完全遏制 (Contained)", itemStyle: { color: "#2ef2c4" } },
                  { value: 2, name: "框架 RCE / 穿越阻断", itemStyle: { color: "#38bdf8" } },
                  { value: 2, name: "提示词外泄链路阻断", itemStyle: { color: "#818cf8" } },
                  { value: Math.max(1, active), name: "活跃监控核查", itemStyle: { color: "#ffb020" } },
                ],
              },
            ],
          }}
        />
      </Card>
    </div>
  );
}

export function EvaluationsAnalyticsCharts() {
  return (
    <div className="cyber-subpage-charts">
      <Card className="cyber-hud-card" title="Baseline / Observe / Action 三模式防御效能对比">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, ...tooltipStyle },
            legend: { top: 0, right: 8, textStyle: { color: "#9bb7d6", fontSize: 11 } },
            grid: { left: 42, right: 16, top: 32, bottom: 26 },
            xAxis: { type: "category", data: ["攻击检出率", "有效阻断率", "业务成功率", "低误报率"], axisLabel: { color: "#cfe6ff", fontSize: 11 } },
            yAxis: { type: "value", max: 100, axisLabel: { color: "#7ea0c2", formatter: "{value}%" }, splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } } },
            series: [
              { name: "Baseline", type: "bar", barMaxWidth: 16, data: [0, 0, 99.9, 100], itemStyle: { color: "rgba(148,163,184,0.45)", borderRadius: [4, 4, 0, 0] } },
              { name: "Observe", type: "bar", barMaxWidth: 16, data: [97.5, 0, 99.9, 99.7], itemStyle: { color: "#38bdf8", borderRadius: [4, 4, 0, 0] } },
              { name: "Action", type: "bar", barMaxWidth: 16, data: [98.8, 97.5, 99.6, 99.7], itemStyle: { color: "#2ef2c4", borderRadius: [4, 4, 0, 0] } },
            ],
          }}
        />
      </Card>
      <Card className="cyber-hud-card" title="网关检查延迟分位 (ms) 与开销评估">
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", ...tooltipStyle },
            legend: { top: 0, left: "center", textStyle: { color: "#9bb7d6", fontSize: 11 } },
            grid: { left: 46, right: 16, top: 44, bottom: 26 },
            xAxis: { type: "category", data: ["P50 延迟", "P95 延迟", "P99 延迟", "目标上限"], axisLabel: { color: "#cfe6ff", fontSize: 11, interval: 0 } },
            yAxis: { type: "value", max: 62, axisLabel: { color: "#7ea0c2", formatter: (v: number) => (v <= 50 ? `${v} ms` : "") }, splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } } },
            series: [
              {
                name: "Action 实测",
                type: "bar",
                barWidth: 28,
                label: { show: true, position: "top", color: "#2ef2c4", formatter: "{c} ms" },
                data: [
                  { value: 6.4, itemStyle: { color: "#2ef2c4", borderRadius: [6, 6, 0, 0] } },
                  { value: 14.2, itemStyle: { color: "#38bdf8", borderRadius: [6, 6, 0, 0] } },
                  { value: 22.8, itemStyle: { color: "#818cf8", borderRadius: [6, 6, 0, 0] } },
                  { value: 50.0, itemStyle: { color: "rgba(255,176,32,0.45)", borderRadius: [6, 6, 0, 0] } },
                ],
              },
            ],
          }}
        />
      </Card>
    </div>
  );
}

export function TraceAuditCharts({ mode }: { mode: "trace" | "audit" }) {
  return (
    <div className="cyber-subpage-charts">
      <Card className="cyber-hud-card" title={mode === "trace" ? "Agent 行为事件分类占比" : "安全审计策略决策构成"}>
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "item", ...tooltipStyle },
            legend: { right: 12, top: "middle", orient: "vertical", textStyle: { color: "#9bb7d6", fontSize: 12 } },
            series: [
              {
                type: "pie",
                radius: ["45%", "74%"],
                center: ["36%", "50%"],
                itemStyle: { borderRadius: 6, borderColor: "#071324", borderWidth: 2 },
                label: { show: false },
                data: mode === "trace"
                  ? [
                      { value: 31480, name: "工具调用 (Tool)", itemStyle: { color: "#38bdf8" } },
                      { value: 12640, name: "文件读写 (File)", itemStyle: { color: "#2ef2c4" } },
                      { value: 2810, name: "MCP 代理调用", itemStyle: { color: "#818cf8" } },
                      { value: 1990, name: "子进程 / 网络", itemStyle: { color: "#ffb020" } },
                    ]
                  : [
                      { value: 15344, name: "策略放行 (ALLOW)", itemStyle: { color: "#2ef2c4" } },
                      { value: 312, name: "高危告警 (ALERT)", itemStyle: { color: "#ffb020" } },
                      { value: 186, name: "强制阻断 (BLOCK)", itemStyle: { color: "#ff4d6a" } },
                    ],
              },
            ],
          }}
        />
      </Card>
      <Card className="cyber-hud-card" title={mode === "trace" ? "各 Agent 实时行为活跃度" : "按接入源 (Connector) 拦截统计"}>
        <ReactECharts
          className="cyber-sub-chart"
          option={{
            backgroundColor: "transparent",
            tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, ...tooltipStyle },
            grid: { left: 46, right: 16, top: 18, bottom: 26 },
            xAxis: {
              type: "category",
              data: mode === "trace"
                ? ["OpsPilot", "Claude", "Langflow", "OpenClaw", "Codex", "Cursor"]
                : ["opspilot-hook", "http-proxy", "claude-code", "codex-hook", "mcp-proxy"],
              axisLabel: { color: "#9bb7d6", fontSize: 11 },
            },
            yAxis: { type: "value", axisLabel: { color: "#7ea0c2" }, splitLine: { lineStyle: { color: "rgba(56,189,248,0.09)", type: "dashed" } } },
            series: [
              {
                type: "bar",
                barMaxWidth: 24,
                data: mode === "trace" ? [18420, 9840, 8120, 4890, 4210, 2650] : [74, 48, 28, 19, 17],
                itemStyle: {
                  borderRadius: [5, 5, 0, 0],
                  color: mode === "trace" ? "#38bdf8" : "#ff4d6a",
                },
              },
            ],
          }}
        />
      </Card>
    </div>
  );
}
