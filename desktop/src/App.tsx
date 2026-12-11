import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { EyeInvisibleOutlined, EyeOutlined, MenuFoldOutlined, MenuUnfoldOutlined, ReloadOutlined, SafetyCertificateOutlined } from "@ant-design/icons";
import { Badge, Button, Layout, Menu, message, Modal, Result, Segmented, Space, Tag, Tooltip, Typography } from "antd";
import {
  applyProcessGuardPolicy,
  clearGatewayExitState,
  ensureGatewayReady,
  getAgents,
  getChanges,
  startChangeStream,
  stopChangeStream,
  getAttackChains,
  getEnvironment,
  getGatewayAudit,
  getGatewayExitState,
  getGatewaySettings,
  getGuardPolicy,
  getProcessGuardAudit,
  getRangeReplayStatus,
  getRangeStatus,
  getScanScheduleSettings,
  getStaticResourceAgents,
  getStaticResourceScanSettings,
  installProcessGuard,
  startProcessGuard,
  stopProcessGuard,
  saveDefenseMode,
  saveGatewaySettings,
  saveGuardPolicy,
  saveScanScheduleSettings,
  saveStaticResourceScanSettings,
  setGatewayRunning,
  setRangeRunning,
  saveRangeRoot,
  startRangeReplay,
  stopRangeReplay,
  uninstallProcessGuard,
} from "./bridge";
import { defenseModeColors, defenseModeDescriptions, defenseModeLabels } from "./app/display";
import { navigation, type PageKey } from "./app/navigation";
import { defaultReplayCommand, replayCommandForScenario } from "./data/range";
import { AgentsPage } from "./pages/AgentsPage";
import { AgentGovernancePage } from "./pages/AgentGovernancePage";
import { AlertsPage } from "./pages/AlertsPage";
import { AttackChainPage } from "./pages/AttackChainPage";
import { EventsPage } from "./pages/EventsPage";
import { EvidencePage } from "./pages/EvidencePage";
import { OverviewPage } from "./pages/OverviewPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { EvaluationsPage } from "./pages/EvaluationsPage";
import { RangePage } from "./pages/RangePage";
import { SettingsPage } from "./pages/SettingsPage";
import { StaticAssetsPage } from "./pages/StaticAssetsPage";
import { TracePage } from "./pages/TracePage";
import { AuditEventsPage } from "./pages/AuditEventsPage";
import type { AgentInventory, AgentSnapshot, AttackChainSnapshot, ChangeCursor, EnvironmentSnapshot, GatewayAuditSnapshot, GuardAuditSnapshot, GuardPolicy, RangeMode, RangeReplayStatus, RangeStatus, ScanScheduleSettings, ScanTaskKey, StaticResourceScanSettings } from "./types";

const { Header, Sider, Content } = Layout;
const { Text, Title } = Typography;
export default function App() {
  const [active, setActive] = useState<PageKey>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [sidebarHidden, setSidebarHidden] = useState(false);
  const [environment, setEnvironment] = useState<EnvironmentSnapshot>();
  const [agents, setAgents] = useState<AgentInventory[]>([]);
  const [agentTotal, setAgentTotal] = useState(0);
  const [agentWarning, setAgentWarning] = useState("");
  const [policy, setPolicy] = useState<GuardPolicy>();
  const [rangeStatus, setRangeStatus] = useState<RangeStatus>();
  const [defenseMode, setDefenseMode] = useState<RangeMode>("action");
  const [replayCommand, setReplayCommand] = useState(defaultReplayCommand);
  const [replayStatus, setReplayStatus] = useState<RangeReplayStatus>();
  const [audit, setAudit] = useState<GuardAuditSnapshot>();
  const [gatewayAudit, setGatewayAudit] = useState<GatewayAuditSnapshot>();
  const [attackChains, setAttackChains] = useState<AttackChainSnapshot>();
  const [scanSettings, setScanSettings] = useState<ScanScheduleSettings>();
  const [staticScanSettings, setStaticScanSettings] = useState<StaticResourceScanSettings>();
  const [loading, setLoading] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [savingScanSettings, setSavingScanSettings] = useState(false);
  const [savingStaticScanSettings, setSavingStaticScanSettings] = useState(false);
  const [switchingDefenseMode, setSwitchingDefenseMode] = useState(false);
  const [replayBusy, setReplayBusy] = useState(false);
  const [staticRefreshTick, setStaticRefreshTick] = useState(0);
  const [eventRefreshTick, setEventRefreshTick] = useState(0);
  const [traceRefreshTick, setTraceRefreshTick] = useState(0);
  const [auditRefreshTick, setAuditRefreshTick] = useState(0);
  const [traceFocusId, setTraceFocusId] = useState<string>();
  const [gatewayBootState, setGatewayBootState] = useState<"starting" | "ready" | "failed">("starting");
  const [gatewayBootError, setGatewayBootError] = useState("");
  const [gatewayStartup, setGatewayStartup] = useState<"auto" | "manual" | "disabled">(() => {
    const saved = localStorage.getItem("tracebastion.gatewayStartup");
    return saved === "manual" || saved === "disabled" ? saved : "auto";
  });
  // Persisted in desktop-settings.json instead of localStorage: the Rust
  // close/exit handlers read it while no webview is running.
  const [keepGatewayRunning, setKeepGatewayRunning] = useState(false);

  const persistPolicy = async (next: GuardPolicy) => {
    setSavingPolicy(true);
    try {
      const saved = await saveGuardPolicy(next);
      setPolicy(saved);
      message.success("进程守护策略已保存");
    } catch (error) {
      message.error(`保存失败：${String(error)}`);
    } finally {
      setSavingPolicy(false);
    }
  };

  const persistScanSettings = async (next: ScanScheduleSettings) => {
    setSavingScanSettings(true);
    try {
      const saved = await saveScanScheduleSettings(next);
      setScanSettings(saved);
      message.success("扫描任务刷新间隔已保存");
    } catch (error) {
      message.error(`保存扫描任务刷新间隔失败：${String(error)}`);
    } finally {
      setSavingScanSettings(false);
    }
  };

  const persistStaticScanSettings = async (next: StaticResourceScanSettings) => {
    setSavingStaticScanSettings(true);
    try {
      const saved = await saveStaticResourceScanSettings(next);
      setStaticScanSettings(saved);
      message.success("后端静态资源扫描配置已保存");
    } catch (error) {
      message.error(`保存后端静态资源扫描配置失败：${String(error)}`);
    } finally {
      setSavingStaticScanSettings(false);
    }
  };

  const changeMode = (mode: string | number) => {
    if (!policy) return;
    const next = { ...policy, mode: String(mode) as GuardPolicy["mode"] };
    if (mode === "enforce") {
      Modal.confirm({
        title: "切换为强制终止模式？",
        content: "命中启用规则后，管理员监控服务将终止所属 Agent 进程树。服务未安装时策略只会被保存，不会执行终止。",
        okText: "确认切换",
        okButtonProps: { danger: true },
        cancelText: "取消",
        onOk: () => persistPolicy(next),
      });
      return;
    }
    void persistPolicy(next);
  };

  const applyAgentSnapshot = (snapshot: AgentSnapshot) => {
    setAgents(snapshot.agents);
    setAgentTotal(snapshot.total && snapshot.total > 0 ? snapshot.total : snapshot.agents.length);
    setAgentWarning(snapshot.warning ?? "");
  };

  const refreshTask = async (task: ScanTaskKey) => {
    switch (task) {
      case "environment":
        setEnvironment(await getEnvironment());
        return;
      case "agentDiscovery": {
        const snapshot = await getAgents();
        applyAgentSnapshot(snapshot);
        return;
      }
      case "behaviorTrace":
        setTraceRefreshTick((tick) => tick + 1);
        return;
      case "processGuardAudit":
        setAudit(await getProcessGuardAudit());
        return;
      case "gatewayAudit":
        setGatewayAudit(await getGatewayAudit());
        return;
      case "eventDetection": {
        setAttackChains(await getAttackChains());
        setEventRefreshTick((tick) => tick + 1);
        return;
      }
      case "staticAssets":
        setStaticRefreshTick((tick) => tick + 1);
        return;
      case "rangeStatus": {
        const status = await getRangeStatus();
        setRangeStatus(status);
        setDefenseMode(status.mode ?? "baseline");
        return;
      }
      default:
        return;
    }
  };

  const refreshAttackChains = async () => {
    setAttackChains(await getAttackChains());
  };

  const refresh = async () => {
    setLoading(true);
    const results = await Promise.allSettled([getEnvironment(), getAgents(), getGuardPolicy(), getRangeStatus(), getProcessGuardAudit(), getGatewayAudit(), getRangeReplayStatus(), getStaticResourceAgents(), getAttackChains()]);
    if (results[0].status === "fulfilled") setEnvironment(results[0].value);
    if (results[1].status === "fulfilled") {
      applyAgentSnapshot(results[1].value);
    }
    if (results[2].status === "fulfilled") setPolicy(results[2].value);
    if (results[3].status === "fulfilled") {
      setRangeStatus(results[3].value);
      setDefenseMode(results[3].value.mode ?? "baseline");
    }
    if (results[4].status === "fulfilled") setAudit(results[4].value);
    if (results[5].status === "fulfilled") setGatewayAudit(results[5].value);
    if (results[6].status === "fulfilled") setReplayStatus(results[6].value);
    if (results[8].status === "fulfilled") setAttackChains(results[8].value);
    if (active === "trace") setTraceRefreshTick((tick) => tick + 1);
    if (active === "auditEvents") setAuditRefreshTick((tick) => tick + 1);
    setLoading(false);
  };

  const bootstrap = async () => {
      setGatewayBootState("starting");
      setGatewayBootError("");
      try {
        if (gatewayStartup === "auto") {
          const result = await ensureGatewayReady();
          if (!result.success) throw new Error(result.message || "内置 Go Gateway 启动失败");
          // Another DefenseClaw home (CLI gateway, AgentRange session) may hold
          // 18970; the desktop then serves from 18971+ and says so once, instead
          // of failing or silently showing the other home's data.
          if (result.notice) message.info({ key: "gateway-bootstrap", content: result.notice, duration: 8 });
        }
        if ("__TAURI_INTERNALS__" in window) {
          try { await invoke("import_bundled_static_evaluation"); }
          catch (error) { message.warning(`内置评测导入失败：${String(error)}`); }
          try { await invoke("import_bundled_runtime_evaluations"); }
          catch (error) { message.warning(`内置运行时评测导入失败：${String(error)}`); }
        }
        setGatewayBootState("ready");
      } catch (error) {
        const detail = String(error);
        setGatewayBootState("failed");
        setGatewayBootError(detail);
        message.error({ key: "gateway-bootstrap", content: `本地安全服务启动失败：${detail}`, duration: 6 });
        return;
      }

      const settings = await Promise.allSettled([
        getScanScheduleSettings(),
        getStaticResourceScanSettings(),
        getGatewaySettings(),
        getGatewayExitState(),
      ]);
      if (settings[0].status === "fulfilled") setScanSettings(settings[0].value);
      if (settings[1].status === "fulfilled") setStaticScanSettings(settings[1].value);
      if (settings[2].status === "fulfilled") setKeepGatewayRunning(settings[2].value.keepRunningOnClose);
      // Surface a previous exit that could not stop the gateway. The window
      // is gone by then, so this warning on the next launch is the only place
      // the user can learn about a surviving listener.
      if (settings[3].status === "fulfilled" && settings[3].value && !settings[3].value.stopped) {
        Modal.warning({
          title: "上次退出时未能停止 Gateway",
          content: `${settings[3].value.message || "Gateway 可能仍在后台运行。"}请在此页面点“停止”，或在正确的 home 下执行 defenseclaw-gateway stop。`,
          okText: "我知道了",
          onOk: () => { void clearGatewayExitState().catch(() => undefined); },
        });
      } else if (settings[3].status === "fulfilled" && settings[3].value?.stopped) {
        void clearGatewayExitState().catch(() => undefined);
      }
      await refresh();
  };

  useEffect(() => {
    void bootstrap();
  }, []);

  const changeGatewayStartup = (value: "auto" | "manual" | "disabled") => {
    localStorage.setItem("tracebastion.gatewayStartup", value);
    setGatewayStartup(value);
    message.success("Gateway 启动方式已保存");
  };

  const changeKeepGatewayRunning = async (value: boolean) => {
    const previous = keepGatewayRunning;
    setKeepGatewayRunning(value);
    try {
      const saved = await saveGatewaySettings({ keepRunningOnClose: value });
      setKeepGatewayRunning(saved.keepRunningOnClose);
      message.success(saved.keepRunningOnClose
        ? "已开启：关闭窗口后窗口会收进系统托盘；若托盘里看不到图标，请展开任务栏的“隐藏的图标”(^)，把 TraceBastion 拖到任务栏上固定"
        : "关闭窗口时将停止网关并退出");
    } catch (error) {
      setKeepGatewayRunning(previous);
      message.error(`保存关闭窗口行为失败：${String(error)}`);
    }
  };

  const changeCursorRef = useRef(0);

  useEffect(() => {
    let disposed = false;
    let inFlight = false;
    let timer: number | undefined;
    let unlisten: (() => void) | undefined;
    let consecutiveFailures = 0;
    const refreshConfig = (() => {
      if (!scanSettings) return undefined;
      switch (active) {
        case "overview": return scanSettings.environment;
        case "agents": return scanSettings.agentDiscovery;
        case "staticAssets": return scanSettings.staticAssets;
        case "trace": return scanSettings.behaviorTrace;
        case "events": return scanSettings.eventDetection;
        case "chain": return scanSettings.processGuardAudit;
        case "alerts": return scanSettings.gatewayAudit;
        case "range": return scanSettings.rangeStatus;
        default: return undefined;
      }
    })();
    if (!refreshConfig?.enabled) return;
    const baseDelay = Math.max(3, refreshConfig.intervalSec) * 1000;
    const pageDomains: Record<PageKey, string[]> = {
      evaluations: [],
      overview: ["agents", "static_resources", "scan_findings", "behavior_events", "runtime_detections", "runtime_decisions", "runtime_response_actions", "runtime_attack_chains", "runtime_attack_chain_events", "scan_jobs"],
      agents: ["agents"],
      staticAssets: ["static_resources", "scan_findings"],
      trace: ["behavior_events"],
      events: ["behavior_events", "runtime_detections", "runtime_decisions", "runtime_response_actions"],
      chain: ["runtime_attack_chains", "runtime_attack_chain_events"],
      alerts: ["runtime_response_actions"],
      range: ["scan_jobs"],
      auditEvents: ["behavior_events", "runtime_response_actions"],
      evidence: ["runtime_attack_chains", "runtime_attack_chain_events", "runtime_response_actions"],
      governance: [],
      policies: [],
      settings: [],
    };
    const domains = pageDomains[active] ?? [];
    const fallbackDelay = Math.max(15_000, Math.min(60_000, baseDelay * 5));
    const scheduleNext = () => {
      if (disposed) return;
      const delay = Math.min(60_000, fallbackDelay * 2 ** Math.min(consecutiveFailures, 2));
      timer = window.setTimeout(() => void syncChanges(), delay);
    };
    const applyChanges = async (changes: ChangeCursor) => {
      if (disposed) return;
      const nextCursor = changes.next_cursor || 0;
      if (nextCursor <= changeCursorRef.current) return;
      changeCursorRef.current = Math.max(changeCursorRef.current, nextCursor);
      const changedDomains = new Set(changes.changed_domains ?? []);
      if (changedDomains.has("agents") && (active === "agents" || active === "overview")) await refreshTask("agentDiscovery");
      if (["static_resources", "scan_findings"].some((domain) => changedDomains.has(domain)) && (active === "staticAssets" || active === "overview")) setStaticRefreshTick((tick) => tick + 1);
      const runtimeChanged = ["behavior_events", "runtime_detections", "runtime_decisions", "runtime_response_actions"].some((domain) => changedDomains.has(domain));
      if (runtimeChanged && (active === "events" || active === "overview")) setEventRefreshTick((tick) => tick + 1);
      if (changedDomains.has("behavior_events") && active === "trace") await refreshTask("behaviorTrace");
      if (["runtime_attack_chains", "runtime_attack_chain_events"].some((domain) => changedDomains.has(domain)) && (active === "chain" || active === "overview")) await refreshAttackChains();
      if (active === "overview") await refreshTask("environment");
      if (active === "alerts") await Promise.all([refreshTask("processGuardAudit"), refreshTask("gatewayAudit")]);
      if (active === "range") await refreshTask("rangeStatus");
    };
    const syncChanges = async () => {
      if (disposed || inFlight) return;
      if (document.hidden) {
        scheduleNext();
        return;
      }
      inFlight = true;
      try {
        const changes = await getChanges(changeCursorRef.current, domains);
        if (disposed) return;
        consecutiveFailures = 0;
        await applyChanges(changes);
      } catch (error) {
        consecutiveFailures += 1;
        console.warn("change cursor sync failed", error);
      } finally {
        inFlight = false;
        scheduleNext();
      }
    };
    const startStream = async () => {
      if (!("__TAURI_INTERNALS__" in window) || domains.length === 0) return;
      try {
        const removeListener = await listen<ChangeCursor>("gateway-change", (event) => {
          void applyChanges(event.payload).catch((error) => console.warn("change stream refresh failed", error));
        });
        if (disposed) {
          removeListener();
          return;
        }
        unlisten = removeListener;
        await startChangeStream(changeCursorRef.current, domains);
      } catch (error) {
        console.warn("change stream unavailable; cursor fallback remains active", error);
      }
    };
    void syncChanges();
    void startStream();
    return () => {
      disposed = true;
      if (timer !== undefined) window.clearTimeout(timer);
      unlisten?.();
      void stopChangeStream();
    };
  }, [active, scanSettings]);

  useEffect(() => {
    if (active !== "range" && !replayStatus?.running) return;
    const refreshReplay = async () => {
      try {
        setReplayStatus(await getRangeReplayStatus());
      } catch {
        // Main refresh surfaces host errors; keep the progress poll quiet.
      }
    };
    void refreshReplay();
    const timer = window.setInterval(() => void refreshReplay(), replayStatus?.running ? 1000 : 3000);
    return () => window.clearInterval(timer);
  }, [active, replayStatus?.running]);

  const readyCount = environment?.components.filter((item) => item.state === "ready").length ?? 0;
  const totalCount = environment?.components.length ?? 3;
  const enabledRules = policy?.rules.filter((rule) => rule.enabled).length ?? 0;
  const guardComponent = environment?.components.find((component) => component.id === "processGuard");
  const guardEvents = useMemo(() => [...(audit?.events ?? [])].reverse(), [audit]);
  const commandEvents = useMemo(() => guardEvents.filter((event) => event.eventType === "agent-command-rule-matched"), [guardEvents]);
  const terminatedCount = commandEvents.filter((event) => event.outcome === "terminated").length;

  const updateBlacklist = (id: string, patch: Partial<GuardPolicy["fileGuard"]["blacklist"][number]>, save = false) => {
    if (!policy) return;
    const next = { ...policy, fileGuard: { ...policy.fileGuard, blacklist: policy.fileGuard.blacklist.map((rule) => rule.id === id ? { ...rule, ...patch } : rule) } };
    setPolicy(next);
    if (save) void persistPolicy(next);
  };

  const addBlacklistRule = () => {
    if (!policy) return;
    const suffix = Date.now().toString(36);
    void persistPolicy({
      ...policy,
      fileGuard: {
        ...policy.fileGuard,
        blacklist: [...policy.fileGuard.blacklist, { id: `file.custom.${suffix}`, enabled: false, path: "C:\\Users\\Public", matchKind: "exact", access: ["any"], action: "returnEmptyContent", description: "自定义敏感文件规则" }],
      },
    });
  };

  const guardActionPending = useRef(false);
  const requestGuardAction = async (action: "install" | "start" | "stop" | "apply" | "uninstall") => {
    if (guardActionPending.current) return;
    guardActionPending.current = true;
    const dismiss = message.loading("正在执行管理员操作；如 Windows 请求授权，请确认。已有管理员权限时可能不弹出 UAC。", 0);
    try {
      if (action === "install") await installProcessGuard();
      else if (action === "start") await startProcessGuard();
      else if (action === "stop") await stopProcessGuard();
      else if (action === "apply") await applyProcessGuardPolicy();
      else await uninstallProcessGuard();
      message.success(action === "install" ? "管理员服务已安装" : action === "start" ? "管理员服务已启动" : action === "stop" ? "管理员服务已停止" : action === "apply" ? "系统策略已应用" : "管理员服务已卸载");
      await refresh();
    } catch (error) {
      message.error(`操作失败：${String(error)}`);
    } finally {
      dismiss();
      guardActionPending.current = false;
    }
  };

  const changeGatewayState = async (running: boolean) => {
    setLoading(true);
    try {
      if (running) {
        if (defenseMode === "baseline") {
          message.info("Baseline 模式不启动 TraceBastion Gateway，请先切换到 Observe 或 Action");
          return;
        }
        const status = await saveDefenseMode(defenseMode);
        setRangeStatus(status);
        message.success(`网关已按 ${defenseModeLabels[defenseMode]} 模式启动`);
      } else {
        const result = await setGatewayRunning(false);
        if (result.success) message.success("网关已停止");
        else message.error(result.message || "网关操作失败");
      }
    } catch (error) {
      message.error(`网关操作失败：${String(error)}`);
    } finally {
      await refresh();
    }
  };

  const requestGatewayAction = async (action: "start" | "stop" | "restart" | "health") => {
    if (action === "health") {
      await refreshTask("environment");
      message.success("服务状态已刷新");
      return;
    }
    if (action === "restart") {
      setLoading(true);
      try {
        const stopped = await setGatewayRunning(false);
        if (!stopped.success) throw new Error(stopped.message);
        await saveDefenseMode(defenseMode);
        message.success("Gateway 已重启");
      } catch (error) {
        message.error(`Gateway 重启失败：${String(error)}`);
      } finally {
        await refresh();
      }
      return;
    }
    await changeGatewayState(action === "start");
  };

  const configureDefenseMode = async (mode: string | number) => {
    const nextMode = String(mode) as RangeMode;
    setDefenseMode(nextMode);
    setSwitchingDefenseMode(true);
    try {
      const status = await saveDefenseMode(nextMode);
      setRangeStatus(status);
      setDefenseMode(status.mode ?? nextMode);
      message.success(`全局防护模式已切换为 ${defenseModeLabels[nextMode]}`);
    } catch (error) {
      message.error(`全局防护模式切换失败：${String(error)}`);
      void refresh();
    } finally {
      setSwitchingDefenseMode(false);
    }
  };

  const changeRangeState = async (running: boolean) => {
    setLoading(true);
    try {
      const status = await setRangeRunning(running);
      setRangeStatus(status);
      message.success(running ? "AgentRange 已启动" : "AgentRange 已停止");
    } catch (error) {
      message.error(`靶场操作失败：${String(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const configureRange = async (root: string, start: boolean) => {
    setLoading(true);
    try {
      const configured = await saveRangeRoot(root.trim());
      setRangeStatus(configured);
      if (start) {
        const status = await setRangeRunning(true);
        setRangeStatus(status);
        message.success("靶场路径已保存，AgentRange 已启动");
      } else {
        message.success("靶场路径已保存");
      }
    } catch (error) {
      message.error(`靶场配置或启动失败：${String(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const fillReplayScenario = (scenario: string) => {
    setReplayCommand(replayCommandForScenario(scenario));
  };

  const startReplay = async (commandOverride?: string) => {
    const commandToRun = commandOverride ?? replayCommand;
    setReplayCommand(commandToRun);
    setReplayBusy(true);
    try {
      const status = await startRangeReplay(commandToRun);
      setReplayStatus(status);
      message.success("攻击回放已启动");
    } catch (error) {
      message.error(`攻击回放启动失败：${String(error)}`);
    } finally {
      setReplayBusy(false);
    }
  };

  const stopReplay = async () => {
    setReplayBusy(true);
    try {
      const status = await stopRangeReplay();
      setReplayStatus(status);
      message.info("攻击回放已停止");
    } catch (error) {
      message.error(`停止攻击回放失败：${String(error)}`);
    } finally {
      setReplayBusy(false);
    }
  };

  const replayTotal = replayStatus?.total ?? 0;
  const replayCompleted = replayStatus?.completed ?? 0;
  const replayRemaining = replayStatus?.remaining ?? Math.max(replayTotal - replayCompleted, 0);
  const replayPercent = replayTotal > 0 ? Math.min(100, Math.round((replayCompleted / replayTotal) * 100)) : 0;

  const renderPage = () => {
    if (gatewayBootState !== "ready") {
      const starting = gatewayBootState === "starting";
      return (
        <Result
          status={starting ? "info" : "error"}
          icon={starting ? <ReloadOutlined spin /> : undefined}
          title={starting ? "正在启动本地安全服务" : "本地安全服务启动失败"}
          subTitle={starting ? "Go Gateway 已集成在桌面应用中，正在等待服务就绪。" : gatewayBootError}
          extra={!starting ? <Button type="primary" onClick={() => void bootstrap()}>重新启动</Button> : undefined}
        />
      );
    }
    switch (active) {
      case "evaluations":
        return <EvaluationsPage />;
      case "range":
        return (
          <RangePage
            rangeStatus={rangeStatus}
            defenseMode={defenseMode}
            loading={loading}
            replayCommand={replayCommand}
            replayStatus={replayStatus}
            replayBusy={replayBusy}
            replayTotal={replayTotal}
            replayCompleted={replayCompleted}
            replayRemaining={replayRemaining}
            replayPercent={replayPercent}
            onChangeRangeState={(running) => void changeRangeState(running)}
            onConfigureRange={(root, start) => void configureRange(root, start)}
            onReplayCommandChange={setReplayCommand}
            onFillReplayScenario={fillReplayScenario}
            onStartReplay={(command) => void startReplay(command)}
            onStopReplay={() => void stopReplay()}
          />
        );
      case "agents":
        return <AgentsPage agents={agents} totalAgents={agentTotal} warning={agentWarning} loading={loading} onRefresh={() => refreshTask("agentDiscovery")} />;
      case "governance":
        return <AgentGovernancePage
          scanSettings={scanSettings}
          staticScanSettings={staticScanSettings}
          savingScanSettings={savingScanSettings}
          savingStaticScanSettings={savingStaticScanSettings}
          onScanSettingsChange={persistScanSettings}
          onStaticScanSettingsChange={persistStaticScanSettings}
          onRefreshData={refresh}
        />;
      case "trace":
        return <TracePage refreshNonce={traceRefreshTick} focusTraceId={traceFocusId} />;
      case "auditEvents":
        return <AuditEventsPage refreshNonce={auditRefreshTick} onOpenTrace={(traceId) => { setTraceFocusId(traceId); setActive("trace"); }} />;
      case "staticAssets":
        return <StaticAssetsPage loading={loading} refreshNonce={staticRefreshTick} onRefresh={() => refreshTask("staticAssets")} />;
      case "events":
        return <EventsPage loading={loading} refreshNonce={eventRefreshTick} onRefresh={() => refreshTask("eventDetection")} />;
      case "policies":
        return (
          <PoliciesPage
            policy={policy}
            guardComponent={guardComponent}
            enabledRules={enabledRules}
            savingPolicy={savingPolicy}
            onModeChange={changeMode}
            onPersistPolicy={(next) => void persistPolicy(next)}
            onSetPolicy={setPolicy}
            onRequestGuardAction={(action) => void requestGuardAction(action)}
            onUpdateBlacklist={updateBlacklist}
            onAddBlacklistRule={addBlacklistRule}
          />
        );
      case "alerts":
        return <AlertsPage audit={audit} commandEvents={commandEvents} terminatedCount={terminatedCount} />;
      case "chain":
        return <AttackChainPage defenseMode={defenseMode} gatewayAudit={gatewayAudit} snapshot={attackChains} loading={loading} onRefresh={() => refreshAttackChains()} />;
      case "evidence":
        return <EvidencePage audit={audit} guardEvents={guardEvents} />;
      case "settings":
        return (
          <SettingsPage
            gatewayComponent={environment?.components.find((component) => component.id === "gateway")}
            guardComponent={guardComponent}
            sandboxComponent={environment?.components.find((component) => component.id === "sandbox")}
            defenseMode={defenseMode}
            gatewayStartup={gatewayStartup}
            keepGatewayRunning={keepGatewayRunning}
            refreshedAt={environment?.capturedAt}
            busy={loading}
            onRefresh={() => void refresh()}
            onGatewayAction={(action) => void requestGatewayAction(action)}
            onGatewayStartupChange={changeGatewayStartup}
            onKeepGatewayRunningChange={(value) => void changeKeepGatewayRunning(value)}
            onGuardAction={(action) => void requestGuardAction(action)}
          />
        );
      case "overview":
      default:
        return <OverviewPage environment={environment} policy={policy} refreshNonce={eventRefreshTick + staticRefreshTick} onNavigate={setActive} />;
    }
  };

  const activeTitle = navigation.find((item) => item.key === active)?.label ?? "TraceBastion";

  return (
    <Layout className={`app-shell ${sidebarHidden ? "sidebar-hidden" : ""}`}>
      {!sidebarHidden && (
        <Sider width={238} collapsedWidth={80} collapsed={sidebarCollapsed} trigger={null} className={`sidebar ${sidebarCollapsed ? "sidebar-collapsed" : ""}`} theme="dark">
          <div className="brand">
            <div className="brand-mark"><SafetyCertificateOutlined /></div>
            {!sidebarCollapsed && <div><div className="brand-title">TraceBastion</div><div className="brand-subtitle">AGENT SECURITY CONTROL PLANE</div></div>}
          </div>
          <Menu mode="inline" selectedKeys={[active]} items={navigation} onClick={({ key }) => setActive(key as PageKey)} />
          <div className="sidebar-footer"><Badge status={readyCount ? "success" : "processing"} />{!sidebarCollapsed && <><span>主动防御控制平面</span><span className="version">v0.3.2</span></>}</div>
        </Sider>
      )}
      <Layout className="main-layout" style={{ marginLeft: sidebarHidden ? 0 : sidebarCollapsed ? 80 : 238 }}>
        <Header className="topbar">
          <div>
            <Text className="eyebrow">TRACEBASTION AI AGENT DEFENSE MATRIX</Text>
            <Title level={3}>{activeTitle}</Title>
          </div>
          <div className="topbar-controls">
            <span className="tb-live-pill">实时防御引擎在线</span>
            <Space.Compact>
              <Tooltip title={sidebarHidden ? "显示菜单栏" : "隐藏菜单栏"}>
                <Button icon={sidebarHidden ? <EyeOutlined /> : <EyeInvisibleOutlined />} onClick={() => setSidebarHidden((hidden) => !hidden)} />
              </Tooltip>
              <Tooltip title={sidebarCollapsed ? "展开菜单栏" : "收起菜单栏"}>
                <Button icon={sidebarCollapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />} disabled={sidebarHidden} onClick={() => setSidebarCollapsed((collapsed) => !collapsed)} />
              </Tooltip>
            </Space.Compact>
            <div className="global-mode">
              <Text className="global-mode-label">全局防护模式</Text>
              <Segmented
                value={defenseMode}
                disabled={loading || switchingDefenseMode}
                options={[
                  { label: "Baseline", value: "baseline" },
                  { label: "Observe", value: "observe" },
                  { label: "Action", value: "action" },
                ]}
                onChange={configureDefenseMode}
              />
              <Tag color={defenseModeColors[defenseMode]}>{defenseModeLabels[defenseMode]}</Tag>
              <Text type="secondary" className="global-mode-detail">{defenseModeDescriptions[defenseMode]}</Text>
            </div>
            {/* <Tooltip title="自动刷新间隔可在系统设置中按任务配置"><Button icon={<ReloadOutlined spin={loading || gatewayBootState === "starting"} />} disabled={gatewayBootState !== "ready"} onClick={() => void refresh()}>刷新状态</Button></Tooltip> */}
            <Tooltip title="自动刷新间隔可在系统设置中按任务配置"><Button icon={<ReloadOutlined spin={loading || gatewayBootState === "starting"} />} disabled={gatewayBootState !== "ready"} onClick={() => void refresh()}>刷新状态</Button></Tooltip>
          </div>
        </Header>
        <Content className="content">{renderPage()}</Content>
      </Layout>
    </Layout>
  );
}
