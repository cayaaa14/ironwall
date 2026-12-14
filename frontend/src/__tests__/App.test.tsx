import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LoginPage } from "../pages/LoginPage";
import { DashboardPage } from "../pages/DashboardPage";
import { SetsPage } from "../pages/SetsPage";
import type { GroupItem, ServerItem, SetCatalogItem } from "../types";

const sampleCatalog: SetCatalogItem[] = [
  {
    key: "staff",
    label: "Staff / Admin IPs",
    description: "Trusted operator IPv4/IPv6 addresses.",
    value_kind: "ip_or_cidr",
    example: "203.0.113.10",
    nft_sets: ["staff_ips", "staff_ipv6"],
  },
  {
    key: "public_tcp_ports",
    label: "Public TCP Ports",
    description: "TCP ports exposed publicly.",
    value_kind: "port_or_range",
    example: "443",
    nft_sets: ["public_tcp_ports"],
  },
];

const sampleServers: ServerItem[] = [
  {
    id: 1,
    name: "web-01",
    hostname: "web-01.internal",
    ssh_port: 22,
    ssh_knock_port: 54321,
    snmp_port: 161,
    enable_public_udp: false,
    enable_port_knock: true,
    enable_trap_ban: true,
    active_revision: 2,
    desired_revision: 2,
    active_sha256: "abc123",
    sync_status: "applied",
    status_label: "In Sync",
    last_error: null,
    last_seen_at: 1765800000,
  },
];

const sampleGroups: GroupItem[] = [
  {
    id: 7,
    name: "edge-nodes",
    description: "Edge servers",
    created_at: 1765800000,
  },
];

describe("Ironwall React Frontend", () => {
  it("renders Google SSO link and password form when both are enabled", () => {
    render(
      <LoginPage
        googleSsoEnabled={true}
        passwordAuthEnabled={true}
        onLoggedIn={vi.fn()}
      />
    );
    const ssoLink = screen.getByRole("link", { name: /sign in with google/i });
    expect(ssoLink).toHaveAttribute("href", "/auth/google/start");
    expect(screen.getByLabelText(/admin email/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /sign in with password/i })).toBeInTheDocument();
  });

  it("shows onboarding empty state when no servers exist", () => {
    render(
      <DashboardPage
        servers={[]}
        onRefresh={vi.fn()}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );
    expect(screen.getByText(/no servers registered yet/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /register first server/i })).toBeInTheDocument();
  });

  it("displays server status badge and opens confirmation modal before Deploy All", () => {
    render(
      <DashboardPage
        servers={sampleServers}
        onRefresh={vi.fn()}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );
    expect(screen.getByText("web-01")).toBeInTheDocument();
    expect(screen.getAllByText("In Sync").length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /deploy all/i }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText(/deploy to entire fleet/i)).toBeInTheDocument();
  });

  it("renders Set Catalog metadata and swaps Scope selector to Group/Server names", () => {
    render(
      <SetsPage
        catalog={sampleCatalog}
        entries={[]}
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={vi.fn()}
        notify={vi.fn()}
      />
    );
    expect(screen.getByText(/trusted operator ipv4\/ipv6 addresses/i)).toBeInTheDocument();

    const scopeSelect = screen.getByLabelText(/^scope$/i);
    fireEvent.change(scopeSelect, { target: { value: "group" } });
    expect(screen.getByRole("option", { name: "edge-nodes" })).toBeInTheDocument();

    fireEvent.change(scopeSelect, { target: { value: "server" } });
    expect(screen.getByRole("option", { name: /web-01/i })).toBeInTheDocument();
  });
});
