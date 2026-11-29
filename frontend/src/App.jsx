import { useState } from "react";
import Dashboard from "./components/Dashboard.jsx";
import ScannerWorkspace from "./components/ScannerWorkspace.jsx";
import ResearchToolsSection from "./components/ResearchToolsSection.jsx";
import AboutSafetySection from "./components/AboutSafetySection.jsx";
import {
  LayoutDashboardIcon,
  CrosshairIcon,
  TerminalIcon,
  ShieldAlertIcon,
  ZapIcon,
  MenuIcon,
  ActivityIcon,
} from "./components/ui/Icons.jsx";

export default function App() {
  // Navigation states: 'dashboard' | 'scanners' | 'research' | 'about'
  const [currentNav, setCurrentNav] = useState("dashboard");
  const [activeScannerMode, setActiveScannerMode] = useState("web");
  const [researchInitialTab, setResearchInitialTab] = useState("apk");
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  function handleNavigate(target, subMode) {
    setCurrentNav(target);
    if (target === "scanners" && subMode) {
      setActiveScannerMode(subMode);
    } else if (target === "research") {
      setResearchInitialTab(subMode || "apk");
    }
    setMobileSidebarOpen(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  const getPageTitle = () => {
    switch (currentNav) {
      case "dashboard":
        return "Threat Intelligence Center";
      case "scanners":
        return activeScannerMode === "web" ? "Web & Link Threat Scanner" : "SMS Smishing Scanner";
      case "research":
        return "Android Security Research Lab";
      case "about":
        return "Platform Safety & Transparency";
      default:
        return "Command Center";
    }
  };

  return (
    <div className="sc-layout-container">
      {/* 1. Professional Cybersecurity Sidebar */}
      <aside className={`sc-sidebar ${mobileSidebarOpen ? "sc-sidebar--open" : ""}`} aria-label="Sidebar Navigation">
        <div className="sc-sidebar__brand-container">
          <a
            className="sc-brand-link"
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              handleNavigate("dashboard");
            }}
            aria-label="SignalCheck Home"
          >
            <div className="sc-brand-icon" aria-hidden="true">
              <span />
            </div>
            <span className="sc-brand-text">
              Signal<span>Check</span>
            </span>
          </a>
        </div>

        <div className="sc-sidebar__section-title">Navigation</div>
        <nav className="sc-sidebar__nav">
          <button
            type="button"
            className={`sc-sidebar__nav-item ${currentNav === "dashboard" ? "sc-sidebar__nav-item--active" : ""}`}
            onClick={() => handleNavigate("dashboard")}
          >
            <LayoutDashboardIcon size={18} />
            <span>Dashboard</span>
            <span className="sc-sidebar__badge">Live</span>
          </button>

          <button
            type="button"
            className={`sc-sidebar__nav-item ${currentNav === "scanners" ? "sc-sidebar__nav-item--active" : ""}`}
            onClick={() => handleNavigate("scanners", "web")}
          >
            <CrosshairIcon size={18} />
            <span>Scanners</span>
            <span className="sc-sidebar__badge">v2</span>
          </button>

          <button
            type="button"
            className={`sc-sidebar__nav-item ${currentNav === "research" ? "sc-sidebar__nav-item--active" : ""}`}
            onClick={() => handleNavigate("research", "apk")}
          >
            <TerminalIcon size={18} />
            <span>Research Lab</span>
            <span className="sc-sidebar__badge">APK</span>
          </button>

          <button
            type="button"
            className={`sc-sidebar__nav-item ${currentNav === "about" ? "sc-sidebar__nav-item--active" : ""}`}
            onClick={() => handleNavigate("about")}
          >
            <ShieldAlertIcon size={18} />
            <span>About &amp; Safety</span>
          </button>
        </nav>

        <div className="sc-sidebar__section-title">Quick Actions</div>
        <div className="sc-sidebar__nav" style={{ flex: "initial", marginBottom: "auto" }}>
          <button
            type="button"
            className="sc-sidebar__nav-item"
            onClick={() => handleNavigate("scanners", "web")}
          >
            <ZapIcon size={16} />
            <span>Quick Web Scan</span>
          </button>
          <button
            type="button"
            className="sc-sidebar__nav-item"
            onClick={() => handleNavigate("scanners", "sms")}
          >
            <ZapIcon size={16} />
            <span>Quick SMS Scan</span>
          </button>
        </div>

        {/* Engine Status Pod */}
        <div className="sc-sidebar__footer">
          <div className="sc-engine-status-card">
            <span className="sc-pulse-dot" aria-hidden="true" />
            <div className="sc-engine-status-text">
              <strong>ML Inference Engine</strong>
              <span>Models Active · Ready</span>
            </div>
          </div>
        </div>
      </aside>

      {/* 2. Main Workspace & Top Navigation */}
      <div className="sc-main-wrapper">
        <header className="sc-topbar">
          <div className="sc-topbar__left">
            <button
              type="button"
              className="sc-mobile-toggle"
              onClick={() => setMobileSidebarOpen(!mobileSidebarOpen)}
              aria-label="Toggle navigation menu"
            >
              <MenuIcon size={20} />
            </button>
            <div className="sc-breadcrumb">
              <span>Platform</span>
              <span aria-hidden="true">/</span>
              <span className="sc-breadcrumb__active">{getPageTitle()}</span>
            </div>
          </div>

          <div className="sc-topbar__right">
            <div className="sc-telemetry-badge">
              <ActivityIcon size={14} />
              <span>TELEMETRY: ONLINE</span>
            </div>
            <button
              type="button"
              className="sc-quick-cta"
              onClick={() => handleNavigate("scanners", "web")}
            >
              <ZapIcon size={15} />
              <span>Launch Threat Scan</span>
            </button>
          </div>
        </header>

        {/* Dynamic Route Content */}
        <main id="top" className="sc-page-content">
          {currentNav === "dashboard" && (
            <Dashboard onNavigate={handleNavigate} />
          )}

          {currentNav === "scanners" && (
            <ScannerWorkspace
              activeMode={activeScannerMode}
              onModeChange={setActiveScannerMode}
            />
          )}

          {currentNav === "research" && (
            <ResearchToolsSection initialTab={researchInitialTab} />
          )}

          {currentNav === "about" && (
            <AboutSafetySection />
          )}
        </main>

        {/* Global Dark Cyber Footer */}
        <footer className="site-footer" style={{ borderTop: "1px solid var(--sc-border-subtle)", background: "rgba(11, 17, 32, 0.6)", padding: "1.5rem 2.5rem" }}>
          <a
            className="brand footer-brand"
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              handleNavigate("dashboard");
            }}
          >
            <div className="sc-brand-icon" style={{ width: "24px", height: "24px", borderRadius: "6px" }} aria-hidden="true">
              <span style={{ width: "10px", height: "10px", borderWidth: "2px" }} />
            </div>
            <span style={{ color: "#fff", fontWeight: 700 }}>Signal<span style={{ color: "var(--sc-color-cyber-cyan)" }}>Check</span></span>
          </a>
          <p style={{ color: "var(--sc-color-slate-400)" }}>
            Clearer signals. Safer choices. Privacy-first local threat intelligence evaluation.
          </p>
          <span style={{ color: "var(--sc-color-slate-500)", fontFamily: "var(--sc-font-mono)", fontSize: "0.75rem" }}>
            Model Guidance · Non-Definitive Security Analysis
          </span>
        </footer>
      </div>
    </div>
  );
}
