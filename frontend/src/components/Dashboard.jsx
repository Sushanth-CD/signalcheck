import { useState, useEffect } from "react";
import {
  GlobeIcon,
  MessageIcon,
  ShieldAlertIcon,
  ZapIcon,
  ActivityIcon,
  CrosshairIcon,
  CheckCircleIcon,
  AlertTriangleIcon,
  FileTextIcon,
  RefreshCwIcon,
} from "./ui/Icons.jsx";
import AwarenessSection from "./AwarenessSection.jsx";
import { fetchAPKHistory } from "../api/analyze.js";

export default function Dashboard({ onNavigate }) {
  const [recentScans, setRecentScans] = useState([]);
  const [isLoadingScans, setIsLoadingScans] = useState(false);

  useEffect(() => {
    let isMounted = true;
    async function getHistory() {
      setIsLoadingScans(true);
      try {
        const data = await fetchAPKHistory(5, 0);
        if (isMounted && data && Array.isArray(data.items)) {
          setRecentScans(data.items);
        }
      } catch {
        // Fallback or offline graceful handling
      } finally {
        if (isMounted) setIsLoadingScans(false);
      }
    }
    getHistory();
    return () => {
      isMounted = false;
    };
  }, []);

  return (
    <div className="sc-dashboard-container">
      {/* 1. SaaS Threat Intelligence Hero Banner */}
      <section className="sc-dash-hero" aria-labelledby="dashboard-title">
        <div className="sc-dash-hero__header">
          <div>
            <div className="sc-dash-hero__tag">
              <ZapIcon size={13} />
              <span>Real-Time Threat Intelligence &amp; Analysis</span>
            </div>
            <h1 id="dashboard-title" className="sc-dash-hero__title">
              Detect Malicious Signals <span>Before You Tap</span>
            </h1>
            <p className="sc-dash-hero__desc">
              SignalCheck analyzes suspect links, social engineering SMS lures, and Android packages
              with privacy-first client-server machine learning pipelines.
            </p>
          </div>

          <div className="sc-dash-hero__actions">
            <button
              type="button"
              className="button button-primary"
              style={{
                background: "linear-gradient(135deg, #06b6d4, #3b82f6)",
                boxShadow: "0 0 20px rgba(6, 182, 212, 0.4)",
                padding: "0.8rem 1.4rem",
                borderRadius: "var(--sc-radius-md)",
                fontWeight: 700,
                display: "inline-flex",
                alignItems: "center",
                gap: "0.5rem",
              }}
              onClick={() => onNavigate("scanners", "web")}
            >
              <GlobeIcon size={16} />
              <span>Open Web Scanner</span>
            </button>
            <button
              type="button"
              className="button button-quiet"
              style={{
                background: "rgba(255, 255, 255, 0.08)",
                border: "1px solid rgba(255, 255, 255, 0.12)",
                color: "#ffffff",
                padding: "0.8rem 1.4rem",
                borderRadius: "var(--sc-radius-md)",
                fontWeight: 700,
                display: "inline-flex",
                alignItems: "center",
                gap: "0.5rem",
              }}
              onClick={() => onNavigate("scanners", "sms")}
            >
              <MessageIcon size={16} />
              <span>Analyze SMS Lure</span>
            </button>
          </div>
        </div>
      </section>

      {/* 2. Live Telemetry & Metrics Overview Cards */}
      <section className="sc-dash-section" aria-label="System Metrics">
        <div className="sc-telemetry-grid">
          <article className="sc-telemetry-card">
            <div className="sc-telemetry-card__header">
              <span className="sc-telemetry-card__title">Web Phish Model</span>
              <div className="sc-telemetry-card__icon-box sc-telemetry-card__icon-box--blue">
                <GlobeIcon size={16} />
              </div>
            </div>
            <div className="sc-telemetry-card__value">98.4%</div>
            <div className="sc-telemetry-card__meta">
              <span className="sc-status-ok">● Active</span>
              <span>· v2 Calibrated</span>
            </div>
          </article>

          <article className="sc-telemetry-card">
            <div className="sc-telemetry-card__header">
              <span className="sc-telemetry-card__title">SMS Smishing AI</span>
              <div className="sc-telemetry-card__icon-box sc-telemetry-card__icon-box--violet">
                <MessageIcon size={16} />
              </div>
            </div>
            <div className="sc-telemetry-card__value">SMS-05-C</div>
            <div className="sc-telemetry-card__meta">
              <span className="sc-status-ok">● Active</span>
              <span>· Linkless Detection</span>
            </div>
          </article>

          <article className="sc-telemetry-card">
            <div className="sc-telemetry-card__header">
              <span className="sc-telemetry-card__title">Static APK Engine</span>
              <div className="sc-telemetry-card__icon-box sc-telemetry-card__icon-box--green">
                <ShieldAlertIcon size={16} />
              </div>
            </div>
            <div className="sc-telemetry-card__value">v1 Static</div>
            <div className="sc-telemetry-card__meta">
              <span className="sc-status-ok">● Worker Ready</span>
              <span>· 25MB Limit</span>
            </div>
          </article>

          <article className="sc-telemetry-card">
            <div className="sc-telemetry-card__header">
              <span className="sc-telemetry-card__title">Threat Evaluation</span>
              <div className="sc-telemetry-card__icon-box sc-telemetry-card__icon-box--amber">
                <ActivityIcon size={16} />
              </div>
            </div>
            <div className="sc-telemetry-card__value">&lt; 150ms</div>
            <div className="sc-telemetry-card__meta">
              <span className="sc-status-ok">● Real-Time</span>
              <span>· Privacy Focused</span>
            </div>
          </article>
        </div>
      </section>

      {/* 3. Scanner Shortcuts & Tactical Workspaces */}
      <section className="sc-dash-section" aria-labelledby="tools-heading">
        <div className="sc-dash-section__header">
          <div>
            <h2 id="tools-heading" className="sc-dash-section__title">
              <CrosshairIcon size={20} style={{ color: "var(--sc-color-cyber-cyan)" }} />
              Specialized Threat Analyzers
            </h2>
            <p className="sc-dash-section__subtitle">
              Select the targeted scanner matching your suspect payload or message vector.
            </p>
          </div>
        </div>

        <div className="sc-scanner-cards-grid">
          {/* Card 1: Web & Link Scanner */}
          <article className="sc-dash-scanner-card" aria-labelledby="tool-web-title">
            <div className="sc-dash-scanner-card__top">
              <div className="sc-dash-scanner-card__icon sc-dash-scanner-card__icon--cyan">
                <GlobeIcon size={22} />
              </div>
              <span className="sc-dash-scanner-card__tag">ML Model v2</span>
            </div>
            <h3 id="tool-web-title" className="sc-dash-scanner-card__name">
              Web &amp; Link Scanner
            </h3>
            <p className="sc-dash-scanner-card__desc">
              Evaluates deceptive URLs, suspicious phishing pages, and credential-harvesting text
              using our linear classifier.
            </p>
            <button
              type="button"
              className="sc-dash-scanner-card__btn"
              onClick={() => onNavigate("scanners", "web")}
            >
              <span>Launch Web Scanner</span>
              <span aria-hidden="true">→</span>
            </button>
          </article>

          {/* Card 2: SMS Smishing Scanner */}
          <article className="sc-dash-scanner-card" aria-labelledby="tool-sms-title">
            <div className="sc-dash-scanner-card__top">
              <div className="sc-dash-scanner-card__icon sc-dash-scanner-card__icon--emerald">
                <MessageIcon size={22} />
              </div>
              <span className="sc-dash-scanner-card__tag">SMS-05-C</span>
            </div>
            <h3 id="tool-sms-title" className="sc-dash-scanner-card__name">
              SMS Smishing Scanner
            </h3>
            <p className="sc-dash-scanner-card__desc">
              Specialized classifier designed for mobile SMS alerts. Analyzes both link-bearing and
              linkless social engineering lures.
            </p>
            <button
              type="button"
              className="sc-dash-scanner-card__btn"
              onClick={() => onNavigate("scanners", "sms")}
            >
              <span>Scan SMS Message</span>
              <span aria-hidden="true">→</span>
            </button>
          </article>

          {/* Card 3: Android APK Analysis */}
          <article className="sc-dash-scanner-card" aria-labelledby="tool-research-title">
            <div className="sc-dash-scanner-card__top">
              <div className="sc-dash-scanner-card__icon sc-dash-scanner-card__icon--violet">
                <ShieldAlertIcon size={22} />
              </div>
              <span className="sc-dash-scanner-card__tag">Static Parser</span>
            </div>
            <h3 id="tool-research-title" className="sc-dash-scanner-card__name">
              Android APK Analysis
            </h3>
            <p className="sc-dash-scanner-card__desc">
              Rule-based static analysis of an uploaded APK (permissions, components, signing, and
              code indicators) in an isolated worker.
            </p>
            <button
              type="button"
              className="sc-dash-scanner-card__btn"
              onClick={() => onNavigate("research", "apk")}
            >
              <span>Analyze APK Binary</span>
              <span aria-hidden="true">→</span>
            </button>
          </article>
        </div>
      </section>

      {/* 4. Recent Activity & Live Threat Intelligence Feed */}
      <section className="sc-dash-section" aria-labelledby="activity-heading">
        <div className="sc-activity-grid">
          {/* Recent Scans Table */}
          <div className="sc-activity-panel">
            <div className="sc-activity-panel__header">
              <h3 id="activity-heading" className="sc-activity-panel__title">
                <ActivityIcon size={18} style={{ color: "var(--sc-color-electric-blue)" }} />
                <span>Recent Package Analyses</span>
              </h3>
              <button
                type="button"
                style={{
                  background: "transparent",
                  border: "none",
                  color: "var(--sc-color-slate-400)",
                  cursor: "pointer",
                  display: "flex",
                  alignItems: "center",
                  gap: "0.35rem",
                  fontSize: "0.75rem",
                }}
                onClick={() => onNavigate("research", "apk")}
              >
                <span>View Full Log</span>
                <span aria-hidden="true">→</span>
              </button>
            </div>

            {isLoadingScans ? (
              <div style={{ padding: "1.5rem", textAlign: "center", color: "var(--sc-color-slate-400)" }}>
                Loading recent telemetry...
              </div>
            ) : recentScans.length > 0 ? (
              <table className="sc-activity-table">
                <thead>
                  <tr>
                    <th>Package / Application</th>
                    <th>SHA-256 Hash</th>
                    <th>Indicator Level</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {recentScans.map((item, index) => {
                    const isHigh = item.indicator_level === "many_indicators";
                    const isModerate = item.indicator_level === "some_indicators";
                    return (
                      <tr key={item.sha256 || index}>
                        <td style={{ fontWeight: 600, color: "#fff" }}>
                          {item.package_name || "Unknown Application"}
                        </td>
                        <td style={{ fontFamily: "var(--sc-font-mono)", fontSize: "0.75rem", color: "var(--sc-color-slate-400)" }}>
                          {item.sha256 ? `${item.sha256.substring(0, 10)}...` : "—"}
                        </td>
                        <td>
                          <span
                            className={`sc-activity-badge ${
                              isHigh
                                ? "sc-activity-badge--threat"
                                : isModerate
                                ? "sc-activity-badge--review"
                                : "sc-activity-badge--clean"
                            }`}
                          >
                            {isHigh ? "High Risk" : isModerate ? "Moderate" : "Clean"}
                          </span>
                        </td>
                        <td style={{ fontSize: "0.75rem", color: "var(--sc-color-slate-400)" }}>
                          {item.analyzed_at ? new Date(item.analyzed_at).toLocaleDateString() : "Just now"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <div style={{ padding: "1.5rem", textAlign: "center", color: "var(--sc-color-slate-400)" }}>
                <p style={{ margin: "0 0 0.5rem", fontSize: "0.875rem" }}>No recent APK analyses found.</p>
                <button
                  type="button"
                  className="button button-quiet"
                  style={{ fontSize: "0.75rem" }}
                  onClick={() => onNavigate("research", "apk")}
                >
                  Run First Analysis
                </button>
              </div>
            )}
          </div>

          {/* Cybersecurity Threat Intelligence Feed */}
          <div className="sc-activity-panel">
            <div className="sc-activity-panel__header">
              <h3 className="sc-activity-panel__title">
                <ShieldAlertIcon size={18} style={{ color: "var(--sc-color-violet-500)" }} />
                <span>Threat Intelligence Brief</span>
              </h3>
            </div>
            <div className="sc-intelligence-tips">
              <div className="sc-intel-tip-card">
                <h4>Linkless Smishing on the Rise</h4>
                <p>
                  Attackers increasingly send callback numbers or urgency prompts without URLs to evade
                  traditional link scanners.
                </p>
              </div>
              <div className="sc-intel-tip-card">
                <h4>Exported Android Components</h4>
                <p>
                  Activities and services marked <code>exported="true"</code> without signature-level
                  permissions create attack surfaces for unauthorized intents.
                </p>
              </div>
              <div className="sc-intel-tip-card">
                <h4>Lookalike Brand Domains</h4>
                <p>
                  Zero-width spaces and subtle character replacements are common indicators detected by
                  the Web Phish classifier.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 5. Awareness Section Integration */}
      <AwarenessSection />

      {/* 6. Cybercrime Reporting Banner */}
      <section
        className="reporting-banner"
        style={{
          background: "linear-gradient(135deg, rgba(14, 22, 38, 0.95), rgba(30, 41, 59, 0.8))",
          border: "1px solid rgba(255, 255, 255, 0.08)",
          borderRadius: "var(--sc-radius-xl)",
          padding: "1.75rem 2rem",
          display: "flex",
          alignItems: "center",
          gap: "1.25rem",
          marginBottom: "2rem",
        }}
        aria-labelledby="dashboard-report-title"
      >
        <div
          className="report-icon"
          style={{
            background: "rgba(6, 182, 212, 0.12)",
            color: "var(--sc-color-cyber-cyan)",
            border: "1px solid rgba(6, 182, 212, 0.25)",
            width: "44px",
            height: "44px",
            borderRadius: "var(--sc-radius-lg)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
          }}
          aria-hidden="true"
        >
          ↗
        </div>
        <div>
          <span className="eyebrow" style={{ color: "var(--sc-color-cyber-cyan)", fontWeight: 700 }}>
            NEED TO TAKE ACTION?
          </span>
          <h2 id="dashboard-report-title" style={{ color: "#ffffff", fontSize: "1.15rem", margin: "0.2rem 0" }}>
            Report cybercrime through official authorities
          </h2>
          <p style={{ color: "var(--sc-color-slate-400)", fontSize: "0.8125rem", margin: 0 }}>
            SignalCheck is an awareness and evaluation tool, not a replacement for official incident response.
          </p>
        </div>
        <a
          className="report-link"
          style={{
            marginLeft: "auto",
            background: "linear-gradient(135deg, #06b6d4, #3b82f6)",
            color: "#ffffff",
            padding: "0.65rem 1.25rem",
            borderRadius: "var(--sc-radius-md)",
            fontWeight: 700,
            textDecoration: "none",
            fontSize: "0.8125rem",
            boxShadow: "0 0 16px rgba(6, 182, 212, 0.3)",
          }}
          href="https://cybercrime.gov.in/"
          target="_blank"
          rel="noreferrer"
        >
          National Cyber Crime Portal ↗
        </a>
      </section>
    </div>
  );
}
