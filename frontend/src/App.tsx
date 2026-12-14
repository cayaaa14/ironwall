import { useCallback, useEffect, useRef, useState } from "react";
import {
  Shield,
  Server,
  Layers,
  FileDiff,
  Activity,
  ScrollText,
  LogOut,
} from "lucide-react";
import { api, setCsrfToken } from "./api";
import { ToastList } from "./components/Toast";
import { LoginPage } from "./pages/LoginPage";
import { DashboardPage } from "./pages/DashboardPage";
import { SetsPage } from "./pages/SetsPage";
import { PreviewPage } from "./pages/PreviewPage";
import { RuntimePage } from "./pages/RuntimePage";
import { AuditPage } from "./pages/AuditPage";
import type {
  GroupItem,
  MeResponse,
  ServerItem,
  SetCatalogItem,
  SetEntryItem,
  ToastMessage,
} from "./types";

type Tab = "dashboard" | "sets" | "preview" | "runtime" | "audit";

export function App() {
  const [me, setMe] = useState<MeResponse | null>(null);
  const [loadingAuth, setLoadingAuth] = useState(true);
  const [tab, setTab] = useState<Tab>("dashboard");
  const [selectedServerId, setSelectedServerId] = useState<number | null>(null);

  const [servers, setServers] = useState<ServerItem[]>([]);
  const [groups, setGroups] = useState<GroupItem[]>([]);
  const [catalog, setCatalog] = useState<SetCatalogItem[]>([]);
  const [entries, setEntries] = useState<SetEntryItem[]>([]);

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const toastCounter = useRef(0);

  const notify = useCallback((kind: "success" | "error", text: string) => {
    toastCounter.current += 1;
    const id = toastCounter.current;
    setToasts((prev) => [...prev, { id, kind, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const loadCoreData = useCallback(async () => {
    const [srvRes, grpRes, catRes, setRes] = await Promise.all([
      api.listServers(),
      api.listGroups(),
      api.getSetCatalog(),
      api.listSets(),
    ]);
    setServers(srvRes.servers);
    setGroups(grpRes.groups);
    setCatalog(catRes.sets);
    setEntries(setRes.entries);
  }, []);

  const checkSession = useCallback(async () => {
    setLoadingAuth(true);
    try {
      const info = await api.getMe();
      setMe(info);
      setCsrfToken(info.csrf_token);
      if (info.authenticated) {
        await loadCoreData();
      }
    } catch {
      setMe({
        authenticated: false,
        email: null,
        csrf_token: null,
        google_sso_enabled: false,
        password_auth_enabled: true,
      });
    } finally {
      setLoadingAuth(false);
    }
  }, [loadCoreData]);

  useEffect(() => {
    void checkSession();
  }, [checkSession]);

  async function handleLogout() {
    try {
      await api.logout();
      setCsrfToken(null);
      await checkSession();
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Logout failed");
    }
  }

  if (loadingAuth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400 text-sm">
        Loading Ironwall Control Plane...
      </div>
    );
  }

  if (!me?.authenticated) {
    return (
      <LoginPage
        googleSsoEnabled={me?.google_sso_enabled ?? false}
        passwordAuthEnabled={me?.password_auth_enabled ?? true}
        onLoggedIn={checkSession}
      />
    );
  }

  const navItems: { id: Tab; label: string; icon: typeof Server }[] = [
    { id: "dashboard", label: "Fleet", icon: Server },
    { id: "sets", label: "Sets & Rules", icon: Layers },
    { id: "preview", label: "Preview & Diff", icon: FileDiff },
    { id: "runtime", label: "Runtime", icon: Activity },
    { id: "audit", label: "Audit Logs", icon: ScrollText },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2.5">
              <Shield className="h-6 w-6 text-indigo-400" />
              <span className="font-bold tracking-tight text-white">Ironwall</span>
            </div>
            <nav className="flex items-center gap-1" aria-label="Main navigation">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setTab(item.id)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                      active
                        ? "bg-indigo-600/20 text-indigo-200"
                        : "text-slate-400 hover:bg-slate-800 hover:text-white"
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
          </div>
          <div className="flex items-center gap-3">
            <span className="hidden sm:inline text-xs text-slate-400">{me.email}</span>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6">
        {tab === "dashboard" && (
          <DashboardPage
            servers={servers}
            onRefresh={loadCoreData}
            onNavigate={(nextTab, serverId) => {
              setSelectedServerId(serverId);
              setTab(nextTab);
            }}
            notify={notify}
          />
        )}
        {tab === "sets" && (
          <SetsPage
            catalog={catalog}
            entries={entries}
            servers={servers}
            groups={groups}
            onRefresh={loadCoreData}
            notify={notify}
          />
        )}
        {tab === "preview" && (
          <PreviewPage
            servers={servers}
            selectedServerId={selectedServerId}
            onSelectServer={setSelectedServerId}
            notify={notify}
          />
        )}
        {tab === "runtime" && (
          <RuntimePage
            servers={servers}
            selectedServerId={selectedServerId}
            onSelectServer={setSelectedServerId}
            notify={notify}
          />
        )}
        {tab === "audit" && <AuditPage notify={notify} />}
      </main>

      <ToastList
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
