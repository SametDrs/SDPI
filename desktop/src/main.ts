import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";

type Phase = "stopped" | "starting" | "running" | "stopping" | "error";
interface Preferences {
  general: Record<string, boolean | string>;
  engine: Record<string, unknown>;
  tcp_strategy: Record<string, unknown>;
  quic_strategy: { mode: string };
}
interface Snapshot {
  revision: number;
  engine_state: Phase;
  ui_error?: string;
  ui_warning?: string;
  last_error?: string;
  last_warning?: string;
  ping_ms?: number | null;
  stats?: { active_discord_processes?: number; uptime_ms?: number; dns_queries_fixed?: number };
  settings: Preferences;
}

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Arayüz öğesi bulunamadı: ${id}`);
  return node as T;
}
const button = (id: string) => element<HTMLButtonElement>(id);
const phaseText: Record<Phase, [string, string]> = {
  stopped: ["Kapalı", "Bağlanmak için güç düğmesine basın."],
  starting: ["Bağlanıyor…", "Motorun hazır olması bekleniyor."],
  running: ["Koruma aktif", "Discord trafiği yönlendiriliyor."],
  stopping: ["Durduruluyor…", "Bağlantı güvenle kapatılıyor."],
  error: ["Hata", "Yeniden denemek için güç düğmesine basın."],
};
let latest: Snapshot | undefined;
let formBase: Preferences | undefined;
let pending = false;
let feedback = "";
let feedbackTone = "";
let dismissed = "";
let timer: number | undefined;
const number = new Intl.NumberFormat("tr-TR");

function banner() {
  const error = latest?.ui_error || latest?.last_error;
  const message = feedback || error || latest?.ui_warning || latest?.last_warning || "";
  element("message").textContent = message;
  element("banner").dataset.tone = feedback ? feedbackTone : error ? "error" : "warning";
  element("banner").hidden = !message || dismissed === message;
}
function notify(message: string, tone = "error") {
  window.clearTimeout(timer);
  dismissed = "";
  feedback = message;
  feedbackTone = tone;
  banner();
  if (tone === "success") timer = window.setTimeout(() => { feedback = ""; banner(); }, 3200);
}
function controls() {
  const phase = latest?.engine_state;
  button("power").disabled = pending || !phase || phase === "starting" || phase === "stopping";
  button("launch").disabled = pending || !latest || (latest.stats?.active_discord_processes ?? 0) > 0;
  for (const id of ["repair", "settings-open", "save", "reset", "logs"]) button(id).disabled = pending || !latest;
}
function render(snapshot: Snapshot) {
  if (latest && latest.revision > snapshot.revision) return;
  const prevWarning = latest?.ui_error || latest?.last_error || latest?.ui_warning || latest?.last_warning;
  latest = snapshot;
  if (prevWarning !== (snapshot.ui_error || snapshot.last_error || snapshot.ui_warning || snapshot.last_warning)) dismissed = "";
  const phase = snapshot.engine_state;
  const [title, subtitle] = phaseText[phase];
  document.body.dataset.state = phase;
  element("state-title").textContent = title;
  element("subtitle").textContent = subtitle;
  const action = phase === "running" ? "Korumayı durdur" : phase === "error" ? "Yeniden dene" : "Korumayı başlat";
  button("power").setAttribute("aria-label", action);
  button("power").title = action;
  button("power").setAttribute("aria-pressed", String(phase === "running"));
  const stats = snapshot.stats;
  element("ping-value").textContent = snapshot.ping_ms == null ? "—" : `${number.format(snapshot.ping_ms)} ms`;
  const seconds = Math.floor((stats?.uptime_ms ?? 0) / 1000);
  element("uptime").textContent = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(n => String(n).padStart(2, "0")).join(":");
  element("dns-value").textContent = number.format(stats?.dns_queries_fixed ?? 0);
  const online = (stats?.active_discord_processes ?? 0) > 0;
  element("presence").textContent = online ? "Çalışıyor" : "Çalışmıyor";
  element("presence").classList.toggle("online", online);
  banner();
  controls();
}

async function perform(job: () => Promise<void>, success?: string) {
  if (pending) return;
  pending = true;
  feedback = "";
  controls();
  banner();
  try {
    await job();
    if (success) notify(success, "success");
  } catch (e) {
    notify(String(e));
  } finally {
    pending = false;
    controls();
  }
}

const rows = [
  ["general-options", "general", "start_with_windows", "Windows ile başlat"],
  ["general-options", "general", "start_minimized", "Simge durumunda başlat"],
  ["general-options", "general", "auto_connect_on_start", "Açılışta otomatik bağlan"],
  ["general-options", "general", "minimize_to_tray", "Kapatınca tepsiye küçült"],
  ["general-options", "general", "launch_discord_on_start", "Motor başlayınca Discord'u aç"],
  ["general-options", "general", "auto_fallback", "Otomatik yedek strateji"],
  ["network-options", "tcp_strategy", "reverse_order", "Ters sıra"],
  ["network-options", "engine", "ipv6", "IPv6"],
  ["network-options", "engine", "dns_fix", "DNS düzeltme"],
  ["network-options", "quic_strategy", "mode", "QUIC engelle"],
] as const;
for (const [group, , key, title] of rows) {
  const label = document.createElement("label");
  label.className = "toggle-row";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.id = `pref-${key}`;
  input.setAttribute("role", "switch");
  const track = document.createElement("span");
  track.className = "switch";
  label.append(title, input, track);
  element(group).append(label);
}

const splits = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="split"]'));
const fakes = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="fake"]'));
const stopPolicy = element<HTMLSelectElement>("stop-policy");
function openSettings() {
  if (!latest) return;
  formBase = structuredClone(latest.settings);
  for (const [, group, key] of rows) {
    const raw = (formBase[group] as Record<string, unknown>)[key];
    element<HTMLInputElement>(`pref-${key}`).checked = group === "quic_strategy" ? raw === "drop_discord_quic_443" : raw === true;
  }
  splits.forEach(input => { input.checked = input.value === formBase?.tcp_strategy.split_mode; });
  fakes.forEach(input => { input.checked = input.value === formBase?.engine.fake_mode; });
  stopPolicy.value = String(formBase.general.on_stop_discord_action);
  element("settings-panel").inert = false;
  element("dashboard").inert = true;
  document.body.classList.add("settings-open");
  element("back").focus();
}
function closeSettings() {
  formBase = undefined;
  document.body.classList.remove("settings-open");
  element("settings-panel").inert = true;
  element("dashboard").inert = false;
  element("settings-open").focus();
}
function collect(): Preferences {
  if (!latest || !formBase) throw new Error("Ayarlar henüz yüklenmedi.");
  const next = structuredClone(latest.settings);
  for (const [, group, key] of rows) {
    const checked = element<HTMLInputElement>(`pref-${key}`).checked;
    const value = group === "quic_strategy" ? (checked ? "drop_discord_quic_443" : "observe") : checked;
    if (value !== (formBase[group] as Record<string, unknown>)[key]) {
      (next[group] as Record<string, unknown>)[key] = value;
    }
  }
  const mode = splits.find(input => input.checked)?.value;
  if (mode && mode !== formBase.tcp_strategy.split_mode) next.tcp_strategy.split_mode = mode;
  const fake = fakes.find(input => input.checked)?.value;
  if (fake && fake !== formBase.engine.fake_mode) next.engine.fake_mode = fake;
  if (stopPolicy.value !== formBase.general.on_stop_discord_action) next.general.on_stop_discord_action = stopPolicy.value;
  return next;
}
async function finishSettings(command: string, args?: {settings: Preferences}) {
  await invoke(command, args);
  render(await invoke<Snapshot>("get_state"));
  closeSettings();
}

button("settings-open").onclick = openSettings;
button("back").onclick = closeSettings;
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && formBase && !pending) closeSettings();
});
element("settings-form").onsubmit = event => {
  event.preventDefault();
  void perform(() => finishSettings("save_settings", {settings: collect()}), "Ayarlar kaydedildi.");
};
button("reset").onclick = () => void perform(() => finishSettings("reset_settings"), "Varsayılan ayarlar uygulandı.");
button("power").onclick = () => void perform(() => invoke("toggle"));
button("launch").onclick = () => void perform(() => invoke("launch_discord"), "Discord başlatıldı.");
button("repair").onclick = () => void perform(() => invoke("repair_discord"), "Bağlantı onarıldı.");
button("logs").onclick = () => void perform(() => invoke("open_logs_folder"));
button("github").onclick = () => void perform(() => invoke("open_github"));
button("minimize").onclick = () => void getCurrentWindow().minimize().catch(e => notify(String(e)));
button("close").onclick = () => void getCurrentWindow().close().catch(e => notify(String(e)));
button("dismiss").onclick = () => {
  if (feedback) feedback = "";
  else dismissed = element("message").textContent ?? "";
  banner();
};

async function initialize() {
  controls();
  try {
    await listen<Snapshot>("status", event => render(event.payload));
    render(await invoke<Snapshot>("get_state"));
  } catch (e) {
    notify(String(e));
  } finally {
    await invoke("ui_ready").catch(e => notify(String(e)));
  }
}
void initialize();
