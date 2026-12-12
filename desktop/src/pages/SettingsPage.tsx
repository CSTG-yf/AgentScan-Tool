import { useEffect, useMemo, useState } from "react";
import {
  BellOutlined, CloudServerOutlined, DatabaseOutlined, DeleteOutlined, DownloadOutlined, EditOutlined,
  ExperimentOutlined, LockOutlined, PlusOutlined, ReloadOutlined, SearchOutlined,
  SafetyCertificateOutlined, SendOutlined, ToolOutlined, WarningOutlined,
} from "@ant-design/icons";
import { Alert, Button, Card, Checkbox, Drawer, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography } from "antd";
import type { TableProps } from "antd";
import { exportDiagnostics, getNotificationSettings, getPrivacySettings, getStorageSettings, getVersionSettings, getWebhookSettings, runDiagnostics, saveNotificationSettings, savePrivacySettings, saveWebhookSettings, testWebhookChannel } from "../bridge";
import type { DiagnosticReport, NotificationSettings, PrivacySettings, StorageSettings, VersionSettings, WebhookChannelInput, WebhookChannelView, WebhookSettings, WebhookTestResult } from "../bridge";
import type { EnvironmentComponent, RangeMode } from "../types";

const { Text, Title } = Typography;
type SectionKey = "services" | "storage" | "privacy" | "notifications" | "updates" | "diagnostics";
type GuardAction = "install" | "start" | "stop" | "apply" | "uninstall";

const sections: Array<{ key: SectionKey; label: string; description: string; icon: React.ReactNode }> = [
  { key: "services", label: "服务管理", description: "Gateway 与系统进程守护", icon: <CloudServerOutlined /> },
  { key: "storage", label: "数据与存储", description: "数据保留和本机容量", icon: <DatabaseOutlined /> },
  { key: "privacy", label: "隐私与脱敏", description: "敏感内容采集和导出", icon: <LockOutlined /> },
  { key: "notifications", label: "通知", description: "桌面安全通知", icon: <BellOutlined /> },
  { key: "updates", label: "更新与版本", description: "组件版本和兼容性", icon: <DownloadOutlined /> },
  { key: "diagnostics", label: "诊断与高级设置", description: "健康检查和诊断信息", icon: <ToolOutlined /> },
];

interface SettingsPageProps {
  gatewayComponent?: EnvironmentComponent;
  guardComponent?: EnvironmentComponent;
  sandboxComponent?: EnvironmentComponent;
  defenseMode: RangeMode;
  gatewayStartup: "auto" | "manual" | "disabled";
  /** True when closing the window keeps the gateway (and a tray icon) alive. */
  keepGatewayRunning: boolean;
  refreshedAt?: string;
  busy?: boolean;
  onRefresh: () => void;
  onGatewayAction: (action: "start" | "stop" | "restart" | "health") => void;
  onGatewayStartupChange: (value: "auto" | "manual" | "disabled") => void;
  onKeepGatewayRunningChange: (value: boolean) => void;
  onGuardAction: (action: GuardAction) => void;
}

export function SettingsPage({ gatewayComponent, guardComponent, sandboxComponent, defenseMode, gatewayStartup, keepGatewayRunning, refreshedAt, busy, onRefresh, onGatewayAction, onGatewayStartupChange, onKeepGatewayRunningChange, onGuardAction }: SettingsPageProps) {
  const [section, setSection] = useState<SectionKey>("services");
  const [query, setQuery] = useState("");
  const visible = useMemo(() => sections.filter(item => `${item.label} ${item.description}`.toLowerCase().includes(query.trim().toLowerCase())), [query]);
  const gatewayReady = gatewayComponent?.state === "ready";
  const guardReady = guardComponent?.state === "ready";
  const guardMissing = guardComponent?.state === "missing";
  const abnormal = [gatewayComponent, guardComponent].filter(item => item && !["ready", "missing"].includes(item.state)).length;

  const uninstall = () => Modal.confirm({
    title: "卸载系统进程守护？",
    icon: <WarningOutlined />,
    content: "卸载后系统级进程防护将停止，已有审计记录不会自动删除。",
    okText: "确认卸载", okButtonProps: { danger: true }, cancelText: "取消",
    onOk: () => onGuardAction("uninstall"),
  });

  return <section className="system-settings-page">
    <header className="settings-header">
      <div><Text className="eyebrow">SYSTEM SETTINGS</Text><Title level={2}>系统设置</Title><Text type="secondary">管理本机服务、数据、隐私、通知、更新与诊断能力。</Text></div>
      <div className="settings-header-tools">
        <Input allowClear prefix={<SearchOutlined />} placeholder="搜索设置" value={query} onChange={event => setQuery(event.target.value)} />
        <span className="settings-save-state">配置由 Gateway 管理</span>
        <Text type="secondary">状态更新于 {refreshedAt ? new Date(refreshedAt).toLocaleTimeString("zh-CN", { hour12: false }) : "—"}</Text>
        <Button icon={<ReloadOutlined />} loading={busy} onClick={onRefresh}>刷新状态</Button>
      </div>
    </header>
    <div className="settings-mobile-nav"><Select value={section} options={visible.map(item => ({ value: item.key, label: item.label }))} onChange={setSection} /></div>
    <div className="settings-layout">
      <nav className="settings-navigation" aria-label="系统设置分类">
        {visible.map(item => <button key={item.key} className={section === item.key ? "active" : ""} onClick={() => setSection(item.key)}>
          <span className="settings-nav-icon">{item.icon}</span><span><strong>{item.label}</strong><small>{item.description}</small></span>
        </button>)}
        {!visible.length && <Text type="secondary">没有匹配的设置</Text>}
      </nav>
      <main className="settings-content">
        {section === "services" && <>
          <div className="settings-section-heading"><div><Title level={3}>服务管理</Title><Text type="secondary">查看真实运行状态并管理本机安全服务生命周期。</Text></div><Tag color={abnormal ? "orange" : "green"}>{abnormal ? `${abnormal} 项异常` : "服务正常"}</Tag></div>
          <div className="service-summary">
            <Metric label="运行中服务" value={[gatewayReady, guardReady].filter(Boolean).length} note="当前受管服务" />
            <Metric label="异常服务" value={abnormal} note="降级或停止" tone={abnormal ? "warning" : "normal"} />
            <Metric label="需要重启" value={0} note="尚未生效的配置" />
          </div>
          <ServiceCard
            icon={<CloudServerOutlined />} title="TraceBastion Gateway" state={gatewayComponent?.state} detail={gatewayComponent?.detail}
            facts={[["监听地址", gatewayComponent?.endpoint ?? "未监听"], ["运行模式", defenseMode === "baseline" ? "Baseline（Gateway 不启动）" : defenseMode === "action" ? "Action" : "Observe"], ["版本", gatewayComponent?.version || "随桌面应用"], ["健康检查", refreshedAt ? new Date(refreshedAt).toLocaleTimeString("zh-CN", { hour12: false }) : "未检查"]]}
            actions={gatewayReady
              ? <><Button type="primary" loading={busy} onClick={() => onGatewayAction("restart")}>重启</Button><Button loading={busy} onClick={() => onGatewayAction("stop")}>停止</Button><Button onClick={() => onGatewayAction("health")}>健康检查</Button></>
              : <><Button type="primary" disabled={defenseMode === "baseline"} loading={busy} onClick={() => onGatewayAction("start")}>启动</Button><Button onClick={() => onGatewayAction("health")}>健康检查</Button></>}
          />
          <Card className="service-preferences-card" title="Gateway 启动设置">
            <div><div><Text strong>随应用启动</Text><Text type="secondary">自动会在桌面应用启动时确保 Gateway 就绪；手动和禁用不会自动启动。</Text></div>
              <Select aria-label="Gateway 启动方式" value={gatewayStartup} style={{ width: 220 }} options={[{ value: "auto", label: "随应用自动启动" }, { value: "manual", label: "手动启动" }, { value: "disabled", label: "禁用" }]} onChange={onGatewayStartupChange} />
            </div>
            <div><div><Text strong>关闭窗口后保持网关后台运行</Text><Text type="secondary">{keepGatewayRunning
              ? "关闭窗口只隐藏界面，Gateway 继续在后台服务；通过系统托盘可重新打开或彻底退出。"
              : "关闭窗口将停止由桌面端启动的 Gateway 并退出（默认）。"}</Text></div>
              <Select aria-label="关闭窗口后的网关行为" value={keepGatewayRunning ? "keep" : "stop"} style={{ width: 220 }} options={[{ value: "stop", label: "退出时停止（默认）" }, { value: "keep", label: "保持后台运行" }]} onChange={(value) => onKeepGatewayRunningChange(value === "keep")} />
            </div>
          </Card>
          {defenseMode === "baseline" && <Alert showIcon type="info" message="Baseline 模式不启动 Gateway" description="请在顶部全局防护模式中切换为 Observe 或 Action 后再启动。" />}
          <ServiceCard
            icon={<SafetyCertificateOutlined />} title={guardComponent?.label || "系统进程守护"} state={guardComponent?.state} detail={guardComponent?.detail}
            facts={[["系统服务", "DefenseClawProcessGuard / systemd"], ["运行账户", "系统服务账户"], ["启动类型", guardMissing ? "未安装" : "自动"], ["防护模式", defenseMode === "action" ? "Enforce" : "Observe"]]}
            actions={<>
              {!guardReady && <Button type="primary" loading={busy} onClick={() => onGuardAction(guardMissing ? "install" : "start")}>{guardMissing ? "安装 / 修复服务" : "启动服务"}</Button>}
              {guardReady && <Button loading={busy} onClick={() => onGuardAction("stop")}>停止服务</Button>}
              <Button disabled={!guardReady} loading={busy} onClick={() => onGuardAction("apply")}>应用最新策略</Button>
            </>}
          />
          <ServiceCard
            icon={<SafetyCertificateOutlined />} title="本地命令沙箱" state={sandboxComponent?.state} detail={sandboxComponent?.detail}
            facts={[["命令工具", sandboxComponent?.endpoint || "未打包"], ["生效范围", "由工具启动的命令及其子进程"]]}
            actions={<Text type="secondary">在终端运行该工具的 status 或 exec 命令；不会自动隔离已启动的 Agent。</Text>}
          />
          <Card className="settings-danger-zone" title={<span><WarningOutlined /> 危险操作</span>}>
            <div><div><Text strong>卸载系统进程守护</Text><Text type="secondary">停止系统级防护并移除系统服务，审计数据仍会保留。</Text></div><Button danger disabled={guardMissing} onClick={uninstall}>卸载服务</Button></div>
          </Card>
        </>}
        {section === "privacy" && <PrivacySettingsSection />}
        {section === "notifications" && <NotificationSettingsSection />}
        {section === "storage" && <StorageSettingsSection />}
        {section === "updates" && <VersionSettingsSection />}
        {section === "diagnostics" && <DiagnosticsSection />}
      </main>
    </div>
  </section>;
}

function PrivacySettingsSection() {
  const [settings, setSettings] = useState<PrivacySettings>();
  const [original, setOriginal] = useState<PrivacySettings>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [restart, setRestart] = useState<string[]>([]);
  useEffect(() => {
    let active = true;
    void getPrivacySettings().then(value => {
      if (active) { setSettings(value); setOriginal(value); setError(""); }
    }).catch(cause => { if (active) setError(String(cause)); });
    return () => { active = false; };
  }, []);
  const persist = async () => {
    if (!settings) return;
    setBusy(true);
    setError("");
    try {
      const result = await savePrivacySettings(settings);
      setSettings(result.settings);
      setOriginal(result.settings);
      setRestart(result.restartRequired);
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  };
  const save = () => {
    if (original?.redactionEnabled && settings && !settings.redactionEnabled) {
      Modal.confirm({
        title: "关闭敏感内容脱敏？",
        content: "关闭后，审计、日志和外部接收端可能获得未脱敏内容。仅应在受控单租户环境使用。",
        okText: "确认关闭并保存", okButtonProps: { danger: true }, cancelText: "取消",
        onOk: persist,
      });
      return;
    }
    void persist();
  };
  return <><div className="settings-section-heading"><div><Title level={3}>隐私与脱敏</Title><Text type="secondary">以下值来自 Gateway 配置，保存后写入本机配置文件。</Text></div></div>
    {error && <Alert showIcon type="error" message="设置不可用" description={error} />}
    {restart.length > 0 && <Alert showIcon type="warning" message="需要重启 Gateway" description={`变更 ${restart.join("、")} 已保存，但需重启后完整生效。`} />}
    {settings && <Card title="采集与持久化">
      <div className="settings-form-row"><div><Text strong>敏感字段脱敏</Text><br /><Text type="secondary">控制审计、日志和遥测接收端的统一脱敏。</Text></div><Switch checked={settings.redactionEnabled} onChange={value => setSettings({ ...settings, redactionEnabled: value })} /></div>
      <div className="settings-form-row"><div><Text strong>保留 Judge 原始响应</Text><br /><Text type="secondary">保留本地取证内容；关闭后新响应不再持久化，现有数据不会自动删除。</Text></div><Switch checked={settings.retainJudgeBodies} onChange={value => setSettings({ ...settings, retainJudgeBodies: value })} /></div>
      {!settings.redactionEnabled && <Alert showIcon type="warning" message="脱敏已关闭，敏感数据可能流向持久化和外部接收端。" />}
      <div className="service-actions"><Button type="primary" loading={busy} disabled={JSON.stringify(settings) === JSON.stringify(original)} onClick={save}>保存隐私设置</Button></div>
    </Card>}
  </>;
}

function NotificationSettingsSection() {
  const [settings, setSettings] = useState<NotificationSettings>();
  const [original, setOriginal] = useState<NotificationSettings>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [restart, setRestart] = useState<string[]>([]);
  // Enabling notifications is a promise that alerts actually arrive somewhere,
  // so the switch first proves a channel can receive a message.
  const [channels, setChannels] = useState<WebhookChannelView[]>([]);
  const [verifying, setVerifying] = useState(false);
  const [verdict, setVerdict] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => {
    let active = true;
    void getNotificationSettings().then(value => {
      if (active) { setSettings(value); setOriginal(value); setError(""); }
    }).catch(cause => { if (active) setError(String(cause)); });
    return () => { active = false; };
  }, []);
  useEffect(() => {
    let active = true;
    void getWebhookSettings().then(value => { if (active) setChannels(value.channels); }).catch(() => undefined);
    return () => { active = false; };
  }, []);
  const activeChannels = channels.filter(channel => channel.enabled);
  /** Only switch on after a real delivery attempt succeeds. */
  const enableWithCheck = async () => {
    if (!settings || verifying) return;
    if (activeChannels.length === 0) {
      setVerdict({ ok: false, text: channels.length === 0 ? "还没有添加飞书机器人，先在下方添加并测试通过。" : "告警通道都是停用状态，先启用一个通道。" });
      return;
    }
    setVerifying(true);
    setVerdict(null);
    try {
      const results = await Promise.all(activeChannels.map(channel => testWebhookChannel({ name: channel.name, type: channel.type, url: "" })));
      const passed = results.findIndex(result => result.ok);
      if (passed < 0) {
        setVerdict({ ok: false, text: `飞书连接失败：${testVerdictText(results[0])}。通知没有启用。` });
        return;
      }
      const result = await saveNotificationSettings({ ...settings, enabled: true });
      setSettings(result.settings);
      setOriginal(result.settings);
      setRestart(result.restartRequired);
      setVerdict({ ok: true, text: `「${activeChannels[passed].name}」连接正常，通知已开启。` });
    } catch (cause) {
      setVerdict({ ok: false, text: `飞书连接失败：${String(cause)}` });
    } finally {
      setVerifying(false);
    }
  };
  const save = async () => {
    if (!settings) return;
    setBusy(true);
    setError("");
    try {
      const result = await saveNotificationSettings(settings);
      setSettings(result.settings);
      setOriginal(result.settings);
      setRestart(result.restartRequired);
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  };
  const toggle = (field: keyof NotificationSettings, value: boolean) => {
    if (field === "enabled" && value) { void enableWithCheck(); return; }
    if (field === "enabled" && !value) setVerdict(null);
    setSettings(current => current ? { ...current, [field]: value } : current);
  };
  return <><div className="settings-section-heading"><div><Title level={3}>通知</Title><Text type="secondary">配置真实的本机安全通知和去重节流。</Text></div></div>
    {error && <Alert showIcon type="error" message="设置不可用" description={error} />}
    {restart.length > 0 && <Alert showIcon type="warning" message="需要重启 Gateway" description={restart.join("、")} />}
    {verdict && <Alert showIcon type={verdict.ok ? "success" : "warning"} message={verdict.ok ? "飞书连接正常" : "无法开启通知"} description={verdict.text} />}
    {settings && <Card title="本机通知">
      {([
        ["enabled", "启用通知"], ["blockEnforced", "实际阻断"], ["blockWouldBlock", "Observe 模式预阻断"],
        ["hitlApproval", "人工审批"], ["hook", "Agent Hook 来源"], ["guardrail", "Guardrail 来源"], ["assetPolicy", "资源策略来源"],
      ] as Array<[keyof NotificationSettings, string]>).map(([field, label]) => <div className="settings-form-row" key={field}><Text strong>{label}</Text><Switch checked={Boolean(settings[field])} loading={field === "enabled" && verifying} onChange={value => toggle(field, value)} /></div>)}
      <div className="settings-form-row"><Text strong>相同通知去重（秒）</Text><InputNumber min={1} max={3600} value={settings.dedupSeconds} onChange={value => value !== null && setSettings({ ...settings, dedupSeconds: value })} /></div>
      <div className="settings-form-row"><Text strong>每分钟通知上限</Text><InputNumber min={1} max={600} value={settings.maxPerMinute} onChange={value => value !== null && setSettings({ ...settings, maxPerMinute: value })} /></div>
      <Text type="secondary" style={{ display: "block", marginBottom: 12 }}>开启通知前会先给飞书群发一条测试消息，确认能收到才会打开。</Text>
      <div className="service-actions"><Button type="primary" loading={busy} disabled={JSON.stringify(settings) === JSON.stringify(original)} onClick={() => void save()}>保存通知设置</Button></div>
    </Card>}
    <WebhookSettingsSection onChannelsChanged={setChannels} />
  </>;
}

const WEBHOOK_SEVERITY_LABEL: Record<string, string> = { "": "全部", INFO: "提示", LOW: "低", MEDIUM: "中", HIGH: "高", CRITICAL: "严重" };
const WEBHOOK_TYPE_LABEL: Record<string, string> = { feishu: "飞书", generic: "通用", slack: "Slack", pagerduty: "PagerDuty", webex: "Webex" };

/** User-facing wording for a connectivity test; raw codes stay out of the UI. */
function testVerdictText(result: WebhookTestResult): string {
  if (result.ok) return "已送达";
  if (result.httpStatus === -1) return "浏览器预览不会真正发送，请在桌面端测试";
  if (result.httpStatus === 0) return "无法连接，请检查网络后重试";
  switch (result.code) {
    case 19001:
    case 19002:
      return "Webhook 地址无效，请重新复制";
    case 19021:
      return "签名校验未通过，请检查密钥";
    case 19022:
      return "发送来源未被允许";
    case 19024:
      return "消息未包含群要求的关键词";
    case 11232:
      return "发送过于频繁，请稍后再试";
    default:
      return "发送失败，请稍后再试";
  }
}

function emptyWebhookForm(): WebhookChannelInput {
  return { name: "", type: "feishu", url: "", secret: "", minSeverity: "HIGH", events: [], cooldownSeconds: 300, timeoutSeconds: 10, enabled: true };
}

/**
 * Alert channels (Feishu / generic webhooks). Deliberately no QR login: a Feishu
 * group custom bot is just a webhook URL plus an optional signing secret, so the
 * whole flow is "paste URL → send a real test message → read the returned code".
 */
function WebhookSettingsSection({ onChannelsChanged }: { onChannelsChanged?: (channels: WebhookChannelView[]) => void }) {
  const [settings, setSettings] = useState<WebhookSettings>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingName, setEditingName] = useState<string | null>(null);
  const [form, setForm] = useState<WebhookChannelInput>(emptyWebhookForm());
  const [testResults, setTestResults] = useState<Record<string, WebhookTestResult>>({});
  const [testingName, setTestingName] = useState("");
  // Editing an existing channel must not clear its stored secret just because the
  // password field is left blank — that needs an explicit opt-in.
  const [clearSecret, setClearSecret] = useState(false);

  /** Translate the drawer form into the write payload, preserving untouched secrets. */
  const formPayload = (): WebhookChannelInput => {
    const typed = form.secret?.trim() ?? "";
    const secret = clearSecret ? "" : typed ? typed : editingName ? undefined : "";
    return { ...form, secret };
  };

  const load = () => getWebhookSettings()
    .then(value => { setSettings(value); setError(""); onChannelsChanged?.(value.channels); })
    .catch(cause => setError(String(cause)));
  useEffect(() => { void load(); }, []);

  /** Every channel that already exists is submitted with `url: ""` (keep stored). */
  const toInputs = (channels: WebhookChannelView[]): WebhookChannelInput[] => channels.map(channel => ({
    name: channel.name,
    type: channel.type,
    url: "",
    roomId: channel.roomId,
    minSeverity: channel.minSeverity,
    events: channel.events,
    cooldownSeconds: channel.cooldownSeconds,
    timeoutSeconds: channel.timeoutSeconds,
    enabled: channel.enabled,
  }));

  const persist = async (channels: WebhookChannelInput[], successText: string) => {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await saveWebhookSettings(channels);
      setSettings(result.settings);
      onChannelsChanged?.(result.settings.channels);
      setNotice(result.live ? successText : `${successText}（需重启 Gateway 才会生效）`);
      return true;
    } catch (cause) {
      setError(String(cause));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const openNew = () => { setEditingName(null); setForm(emptyWebhookForm()); setClearSecret(false); setDrawerOpen(true); };
  const openEdit = (channel: WebhookChannelView) => {
    setEditingName(channel.name);
    setForm({
      name: channel.name,
      type: channel.type,
      url: "",
      secret: "",
      roomId: channel.roomId,
      minSeverity: channel.minSeverity,
      events: channel.events,
      cooldownSeconds: channel.cooldownSeconds,
      timeoutSeconds: channel.timeoutSeconds,
      enabled: channel.enabled,
    });
    setClearSecret(false);
    setDrawerOpen(true);
  };

  const submitForm = async () => {
    const channels = settings?.channels ?? [];
    const others = channels.filter(channel => channel.name !== editingName);
    const payload = formPayload();
    const merged = editingName
      ? channels.map(channel => channel.name === editingName ? { ...toInputs([channel])[0], ...payload } : toInputs([channel])[0])
      : [...toInputs(others), payload];
    const ok = await persist(merged, editingName ? "已更新告警通道。" : "已新增告警通道。");
    if (ok) setDrawerOpen(false);
  };

  const removeChannel = async (channel: WebhookChannelView) => {
    await persist(toInputs((settings?.channels ?? []).filter(item => item.name !== channel.name)), "已删除告警通道。");
  };

  const toggleChannel = async (channel: WebhookChannelView, enabled: boolean) => {
    const inputs = toInputs(settings?.channels ?? []).map(input => input.name === channel.name ? { ...input, enabled } : input);
    await persist(inputs, enabled ? "已启用该通道。" : "已停用该通道。");
  };

  /** Change one field of an existing channel straight from the table row. */
  const patchChannel = async (channel: WebhookChannelView, patch: Partial<WebhookChannelInput>, successText: string) => {
    const inputs = toInputs(settings?.channels ?? []).map(input => input.name === channel.name ? { ...input, ...patch } : input);
    await persist(inputs, successText);
  };

  const runTest = async (key: string, payload: WebhookChannelInput) => {
    setTestingName(key);
    setError("");
    try {
      const result = await testWebhookChannel(payload);
      setTestResults(current => ({ ...current, [key]: result }));
    } catch (cause) {
      setError(String(cause));
    } finally {
      setTestingName("");
    }
  };

  const eventLabel = (value: string) => settings?.eventOptions.find(option => option.value === value)?.label ?? value;

  const renderVerdict = (result?: WebhookTestResult) => {
    if (!result) return <Text type="secondary">未测试</Text>;
    return <Tag color={result.ok ? "green" : "red"}>{testVerdictText(result)}</Tag>;
  };

  const columns: TableProps<WebhookChannelView>["columns"] = [
    { title: "名称", dataIndex: "name", key: "name", width: 96, ellipsis: true },
    { title: "类型", dataIndex: "type", key: "type", width: 66, render: (value: string) => <Tag>{WEBHOOK_TYPE_LABEL[value] ?? value}</Tag> },
    {
      title: "地址",
      dataIndex: "urlMasked",
      key: "urlMasked",
      // The masked URL is long and unbreakable; it must be the column that
      // gives way (ellipsis + tooltip), not the controls on the right.
      ellipsis: { showTitle: false },
      render: (value: string) => <Tooltip title={value} placement="topLeft"><Text code className="webhook-url-cell">{value}</Text></Tooltip>,
    },
    {
      title: "签名密钥",
      key: "secret",
      width: 84,
      render: (_, row) => row.hasSecret ? <Tag color="green">已配置</Tag> : <Tag>未配置</Tag>,
    },
    {
      title: "最低级别",
      dataIndex: "minSeverity",
      key: "minSeverity",
      width: 100,
      // Editable in place: the threshold is the setting people actually change
      // after the first alert, and burying it behind the edit drawer meant it
      // looked read-only.
      render: (value: string, row) => <Select
        size="small"
        style={{ width: 84 }}
        value={value}
        disabled={busy}
        options={(settings?.severityOptions ?? [""]).map(option => ({ value: option, label: WEBHOOK_SEVERITY_LABEL[option] ?? option }))}
        onChange={next => void patchChannel(row, { minSeverity: next }, `最低级别已改为「${WEBHOOK_SEVERITY_LABEL[next] ?? next}」。`)}
      />,
    },
    {
      title: "事件",
      dataIndex: "events",
      key: "events",
      width: 72,
      // Only the count fits; the full list lives in the tooltip so the row stays one line.
      render: (events: string[]) => events.length
        ? <Tooltip title={events.map(eventLabel).join("、")}><Tag>{`${events.length} 类`}</Tag></Tooltip>
        : <Tag>全部</Tag>,
    },
    {
      title: "冷却",
      dataIndex: "cooldownSeconds",
      key: "cooldownSeconds",
      width: 96,
      render: (value: number, row) => <InputNumber
        size="small"
        style={{ width: 84 }}
        min={0}
        max={86400}
        value={value}
        disabled={busy}
        suffix="s"
        onChange={next => { if (typeof next === "number") void patchChannel(row, { cooldownSeconds: next }, `冷却时间已改为 ${next} 秒。`); }}
      />,
    },
    { title: "启用", dataIndex: "enabled", key: "enabled", width: 56, render: (value: boolean, row) => <Switch size="small" checked={value} disabled={busy} onChange={next => void toggleChannel(row, next)} /> },
    { title: "最近测试", key: "verdict", width: 96, render: (_, row) => renderVerdict(testResults[row.name]) },
    {
      title: "操作",
      key: "actions",
      width: 128,
      render: (_, row) => <Space size={4}>
        <Tooltip title="发送测试消息"><Button size="small" icon={<SendOutlined />} loading={testingName === row.name} onClick={() => void runTest(row.name, { name: row.name, type: row.type, url: "" })} /></Tooltip>
        <Tooltip title="编辑"><Button size="small" icon={<EditOutlined />} onClick={() => openEdit(row)} /></Tooltip>
        <Popconfirm title={`删除通道「${row.name}」？`} okText="删除" cancelText="取消" okButtonProps={{ danger: true }} onConfirm={() => void removeChannel(row)}>
          <Button size="small" danger icon={<DeleteOutlined />} />
        </Popconfirm>
      </Space>,
    },
  ];

  return <>
    <div className="settings-section-heading"><div><Title level={3}>告警通道</Title><Text type="secondary">把安全事件推送到飞书群。</Text></div></div>
    {error && <Alert showIcon type="error" message="告警通道不可用" description={error} />}
    {notice && <Alert showIcon type="success" message={notice} />}
    {settings && <Card
      title="告警通道（Webhook / 飞书）"
      extra={<Space><Button icon={<ReloadOutlined />} onClick={() => void load()}>刷新</Button><Button type="primary" icon={<PlusOutlined />} onClick={openNew}>新增飞书机器人</Button></Space>}
    >
      <Alert
        showIcon
        type="info"
        style={{ marginBottom: 12 }}
        message="接入飞书群机器人"
        description={<Text type="secondary">在飞书群里添加一个「自定义机器人」，把它的 Webhook 地址粘贴到这里即可；群里开启了签名校验的，再把密钥一起填上。</Text>}
      />
      <Table<WebhookChannelView>
        size="small"
        rowKey="name"
        tableLayout="fixed"
        scroll={{ x: 780 }}
        loading={busy && !drawerOpen}
        dataSource={settings.channels}
        columns={columns}
        pagination={false}
        locale={{ emptyText: "还没有告警通道，点右上角「新增飞书机器人」开始。" }}
      />
      <Text type="secondary" style={{ display: "block", marginTop: 12 }}>
        签名密钥只保存在本机，页面上不会显示原文；Webhook 地址按脱敏形式展示。
      </Text>
      <Text type="secondary" style={{ display: "block", marginTop: 6 }}>
        会推送的情况：Agent 技能、MCP 服务、配置文件和提示词被改动，凭据泄露，以及运行时护栏拦截。普通文档改动不在监控范围内。
      </Text>
    </Card>}
    <Drawer
      title={editingName ? `编辑告警通道 · ${editingName}` : "新增飞书机器人"}
      width={460}
      open={drawerOpen}
      onClose={() => setDrawerOpen(false)}
      destroyOnClose
      extra={<Space>
        <Button loading={testingName === "form"} icon={<SendOutlined />} onClick={() => void runTest("form", formPayload())}>发送测试</Button>
        <Button type="primary" loading={busy} onClick={() => void submitForm()}>保存</Button>
      </Space>}
    >
      <Space direction="vertical" size="middle" style={{ width: "100%" }}>
        <div><Text strong>名称</Text><Input value={form.name} disabled={Boolean(editingName)} placeholder="例如：安全告警群" onChange={event => setForm({ ...form, name: event.target.value })} /></div>
        <div><Text strong>类型</Text><Select style={{ width: "100%" }} value={form.type} options={(settings?.supportedTypes ?? ["feishu"]).map(type => ({ value: type, label: WEBHOOK_TYPE_LABEL[type] ?? type }))} onChange={type => setForm({ ...form, type })} /></div>
        <div>
          <Text strong>Webhook 地址</Text>
          <Input.Password
            value={form.url}
            placeholder={editingName ? "留空 = 保持现有地址" : "https://open.feishu.cn/open-apis/bot/v2/hook/…"}
            onChange={event => setForm({ ...form, url: event.target.value })}
          />
          <Text type="secondary">地址本身就是凭据，请勿外传。</Text>
        </div>
        <div>
          <Text strong>签名密钥</Text>
          <Input.Password
            value={form.secret ?? ""}
            disabled={clearSecret}
            placeholder={editingName ? "留空 = 不修改" : "群机器人「安全设置」里的签名校验密钥（可留空）"}
            onChange={event => setForm({ ...form, secret: event.target.value })}
          />
          <Text type="secondary">群机器人开了「签名校验」就填这里，否则可以留空。</Text>
          {editingName && <Checkbox checked={clearSecret} onChange={event => setClearSecret(event.target.checked)}>清除已保存的密钥</Checkbox>}
        </div>
        <div><Text strong>最低严重度</Text><Select style={{ width: "100%" }} value={form.minSeverity} options={(settings?.severityOptions ?? [""]).map(value => ({ value, label: WEBHOOK_SEVERITY_LABEL[value] ?? value }))} onChange={minSeverity => setForm({ ...form, minSeverity })} /></div>
        <div>
          <Text strong>事件类型</Text>
          <Checkbox.Group
            style={{ display: "flex", flexDirection: "column", gap: 4 }}
            value={form.events ?? []}
            options={(settings?.eventOptions ?? []).map(option => ({ value: option.value, label: option.label }))}
            onChange={values => setForm({ ...form, events: values as string[] })}
          />
          <Text type="secondary">留空表示接收全部事件。</Text>
        </div>
        <div><Text strong>冷却（秒）</Text><InputNumber min={0} max={86400} style={{ width: "100%" }} value={form.cooldownSeconds} onChange={value => setForm({ ...form, cooldownSeconds: value ?? undefined })} /></div>
        <div><Text strong>启用</Text><Switch checked={form.enabled ?? true} onChange={enabled => setForm({ ...form, enabled })} /></div>
        {testResults.form && <Alert showIcon type={testResults.form.ok ? "success" : "error"} message={testResults.form.ok ? "测试消息已发送到群里" : "测试未通过"} description={<Text type="secondary">{testVerdictText(testResults.form)}</Text>} />}
      </Space>
    </Drawer>
  </>;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function StorageSettingsSection() {
  const [settings, setSettings] = useState<StorageSettings>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const refresh = () => {
    setBusy(true);
    void getStorageSettings().then(value => { setSettings(value); setError(""); }).catch(cause => setError(String(cause))).finally(() => setBusy(false));
  };
  useEffect(() => { refresh(); }, []);
  return <><div className="settings-section-heading"><div><Title level={3}>数据与存储</Title><Text type="secondary">读取 Gateway 当前配置和磁盘上的真实文件大小。</Text></div><Button icon={<ReloadOutlined />} loading={busy} onClick={refresh}>重新读取</Button></div>
    {error && <Alert showIcon type="error" message="存储状态不可用" description={error} />}
    {settings && <Card title="本机数据">
      <div className="settings-form-row"><Text strong>数据目录</Text><Text copyable>{settings.dataDir}</Text></div>
      {([
        ["审计数据库", settings.auditDb], ["Judge 响应数据库", settings.judgeBodiesDb], ["Gateway 日志", settings.gatewayLog],
      ] as const).map(([label, file]) => <div className="settings-form-row" key={label}><div><Text strong>{label}</Text><br /><Text type="secondary" copyable>{file.path}</Text></div><Text>{file.error || (file.exists ? formatBytes(file.bytes) : "尚未创建")}</Text></div>)}
      <div className="settings-form-row"><Text strong>已列文件合计</Text><Text strong>{formatBytes(settings.knownStoredBytes)}</Text></div>
      <Alert showIcon type="info" message={settings.note} />
    </Card>}
  </>;
}

function VersionSettingsSection() {
  const [settings, setSettings] = useState<VersionSettings>();
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void getVersionSettings().then(value => { if (active) setSettings(value); }).catch(cause => { if (active) setError(String(cause)); });
    return () => { active = false; };
  }, []);
  return <><div className="settings-section-heading"><div><Title level={3}>更新与版本</Title><Text type="secondary">读取当前桌面应用与 Gateway 的版本和运行平台。</Text></div></div>
    {error && <Alert showIcon type="error" message="版本状态不可用" description={error} />}
    {settings && <Card title="已安装版本">
      <div className="settings-form-row"><Text strong>TraceBastion Desktop</Text><Text>{settings.desktopVersion}</Text></div>
      <div className="settings-form-row"><Text strong>Gateway</Text><Text>{settings.gateway?.gatewayVersion || "离线 / 未知"}</Text></div>
      {settings.gateway && <>
        <div className="settings-form-row"><Text strong>事件 Schema</Text><Text>{settings.gateway.schemaVersion}</Text></div>
        <div className="settings-form-row"><Text strong>配置代数</Text><Text>{settings.gateway.configGeneration}</Text></div>
        <div className="settings-form-row"><Text strong>运行平台</Text><Text>{settings.gateway.os} / {settings.gateway.architecture}</Text></div>
      </>}
      {settings.gatewayError && <Alert showIcon type="warning" message="Gateway 版本暂不可用" description={settings.gatewayError} />}
      <Alert showIcon type="info" message="此页只显示当前安装版本，不会自行下载或安装更新。" />
    </Card>}
  </>;
}

function DiagnosticsSection() {
  const [report, setReport] = useState<DiagnosticReport>();
  const [exportPath, setExportPath] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setError("");
    try { setReport(await runDiagnostics()); } catch (cause) { setError(String(cause)); } finally { setBusy(false); }
  };
  const save = async () => {
    setBusy(true);
    setError("");
    try { const result = await exportDiagnostics(); setExportPath(result.path); } catch (cause) { setError(String(cause)); } finally { setBusy(false); }
  };
  return <><div className="settings-section-heading"><div><Title level={3}>诊断与高级设置</Title><Text type="secondary">检查配置、数据库和 Gateway 组件状态。</Text></div></div>
    {error && <Alert showIcon type="error" message="诊断失败" description={error} />}
    <Card title="诊断操作"><Space wrap><Button type="primary" loading={busy} onClick={() => void run()}>运行诊断</Button><Button loading={busy} onClick={() => void save()}>导出脱敏报告</Button></Space>
      {exportPath && <Alert showIcon type="success" message="报告已导出" description={<Text copyable>{exportPath}</Text>} />}
      <Text type="secondary">导出仅包含状态、版本和文件大小，不包含原始日志、事件内容或凭据。</Text>
    </Card>
    {report && <Card title={`诊断结果 · ${new Date(report.capturedAt).toLocaleString("zh-CN")}`}>
      {report.checks.map(check => <div className="settings-form-row" key={check.name}><Text strong>{check.name}</Text><Space><Text type="secondary">{check.detail}</Text><Tag color={check.status === "ok" || check.status === "running" ? "green" : check.status === "fail" || check.status === "error" ? "red" : "orange"}>{check.status}</Tag></Space></div>)}
    </Card>}
  </>;
}

function Metric({ label, value, note, tone = "normal" }: { label: string; value: number; note: string; tone?: string }) {
  return <Card className={`service-summary-card ${tone}`}><Text type="secondary">{label}</Text><strong>{value}</strong><Text type="secondary">{note}</Text></Card>;
}

function ServiceCard({ icon, title, state, detail, facts, actions }: { icon: React.ReactNode; title: string; state?: string; detail?: string; facts: string[][]; actions: React.ReactNode }) {
  const ready = state === "ready";
  const stateText = ready ? "在线" : state === "missing" ? "未安装" : state === "degraded" ? "已停止 / 降级" : state || "状态未知";
  return <Card className="managed-service-card">
    <div className="managed-service-heading"><span className={ready ? "ready" : "inactive"}>{icon}</span><div><Title level={4}>{title}</Title><Text type="secondary">{detail || "正在读取服务状态"}</Text></div><Tag color={ready ? "green" : state === "missing" ? "default" : "orange"}>{stateText}</Tag></div>
    <div className="service-facts">{facts.map(([label, value]) => <div key={label}><Text type="secondary">{label}</Text><strong>{value}</strong></div>)}</div>
    <div className="service-actions"><Space wrap>{actions}</Space></div>
  </Card>;
}
