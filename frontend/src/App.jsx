
import { useState, useEffect, useCallback } from "react";
import axios from "axios";

import {
  Shield,
  LayoutDashboard,
  Bell,
  FileSearch,
  Activity,
  Settings,
  Search,
  ChevronDown,
  CircleHelp,
  Clock3,
  Server,
  AlertTriangle,
  CheckCircle2,
  MoreHorizontal,
  Filter,
  RefreshCw,
  Zap,
  Brain,
  X,
  Sparkles
} from "lucide-react";

import "./App.css";

const API_URL = "http://127.0.0.1:8001";

function App() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [analyzing, setAnalyzing] = useState(false);
  const [analysisMessage, setAnalysisMessage] = useState("");
  const [analysisError, setAnalysisError] = useState("");

  // AI investigation states
  const [investigatingId, setInvestigatingId] = useState(null);
  const [investigation, setInvestigation] = useState(null);
  const [investigationAlert, setInvestigationAlert] = useState(null);
  const [investigationError, setInvestigationError] = useState("");

  // Fetch alerts from FastAPI
  const fetchAlerts = useCallback(async () => {
    try {
      const response = await axios.get(`${API_URL}/alerts`);

      setAlerts(response.data);
      setError("");
    } catch (err) {
      console.error("Error fetching alerts:", err);
      setError("Could not connect to TraceOps backend.");
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial fetch and automatic dashboard refresh
  useEffect(() => {
    fetchAlerts();

    const interval = setInterval(() => {
      fetchAlerts();
    }, 10000);

    return () => clearInterval(interval);
  }, [fetchAlerts]);

  // Manually run log analysis
  const runLogAnalysis = async () => {
    try {
      setAnalyzing(true);
      setAnalysisMessage("");
      setAnalysisError("");

      const response = await axios.post(`${API_URL}/analyze-logs`);

      setAnalysisMessage(
        `Analysis complete. ${response.data.new_alerts} new alerts reported by the backend.`
      );

      await fetchAlerts();
    } catch (err) {
      console.error("Log analysis failed:", err);
      setAnalysisError("Log analysis failed. Check the backend.");
    } finally {
      setAnalyzing(false);
    }
  };

  // Investigate an alert using Qwen through FastAPI
  const investigateAlert = async (alert) => {
    try {
      setInvestigatingId(alert.id);
      setInvestigation(null);
      setInvestigationAlert(alert);
      setInvestigationError("");

      const response = await axios.post(
        `${API_URL}/investigate/${alert.id}`,
        {},
        { timeout: 180000 }
      );

      setInvestigation(response.data);
    } catch (err) {
      console.error("AI investigation failed:", err);

      if (err.code === "ECONNABORTED") {
        setInvestigationError(
          "The AI investigation took too long. Check whether Ollama is running."
        );
      } else {
        setInvestigationError(
          err.response?.data?.detail ||
          "AI investigation failed. Check FastAPI and Ollama."
        );
      }
    } finally {
      setInvestigatingId(null);
    }
  };

  // Close investigation panel
  const closeInvestigation = () => {
    setInvestigation(null);
    setInvestigationAlert(null);
    setInvestigationError("");
  };

  // Extract the AI report from the API response
  const getInvestigationReport = () => {
    if (!investigation) return "";

    if (typeof investigation === "string") {
      return investigation;
    }

    return (
      investigation.ai_investigation ||
      investigation.investigation ||
      investigation.result ||
      JSON.stringify(investigation, null, 2)
    );
  };

  // Dashboard statistics
  const totalAlerts = alerts.length;

  const highAlerts = alerts.filter(
    (alert) => alert.severity?.toLowerCase() === "high"
  ).length;

  const mediumAlerts = alerts.filter(
    (alert) => alert.severity?.toLowerCase() === "medium"
  ).length;

  const criticalAlerts = alerts.filter(
    (alert) => alert.severity?.toLowerCase() === "critical"
  ).length;

  return (
    <div className="app">

      {/* SIDEBAR */}
      <aside className="sidebar">

        <div className="brand">
          <div className="brand-icon">
            <Shield size={24} />
          </div>

          <div>
            <h2>TraceOps</h2>
            <span>SECURITY PLATFORM</span>
          </div>
        </div>

        <div className="nav-section">
          <p className="nav-label">MAIN MENU</p>

          <div className="nav-item active">
            <LayoutDashboard size={19} />
            <span>Dashboard</span>
          </div>

          <div className="nav-item">
            <Bell size={19} />
            <span>Security Alerts</span>
            <span className="nav-count">{totalAlerts}</span>
          </div>

          <div className="nav-item">
            <FileSearch size={19} />
            <span>Investigations</span>
          </div>

          <div className="nav-item">
            <Activity size={19} />
            <span>Threat Analytics</span>
          </div>
        </div>

        <div className="sidebar-bottom">

          <div className="nav-item">
            <CircleHelp size={19} />
            <span>Help & Support</span>
          </div>

          <div className="nav-item">
            <Settings size={19} />
            <span>Settings</span>
          </div>

          <div className="profile">
            <div className="avatar">SA</div>

            <div>
              <strong>SOC Analyst</strong>
              <span>Administrator</span>
            </div>

            <MoreHorizontal size={20} />
          </div>

        </div>
      </aside>

      {/* MAIN CONTENT */}
      <main className="main-content">

        {/* TOPBAR */}
        <header className="topbar">

          <div>
            <span className="breadcrumb">Workspace /</span>
            <strong> Dashboard</strong>
          </div>

          <div className="topbar-right">

            <div className="system-status">
              <span className="online-dot"></span>
              All systems operational
            </div>

            <button className="icon-button">
              <Bell size={19} />
            </button>

            <button className="analyst-button">
              SOC Analyst <ChevronDown size={15} />
            </button>

          </div>
        </header>

        {/* DASHBOARD */}
        <section className="dashboard">

          <div className="welcome-section">

            <div>
              <h1>Security Overview</h1>
              <p>Monitor threats and investigate security incidents.</p>
            </div>

            <div className="welcome-actions">

              <button
                className="analysis-button"
                onClick={runLogAnalysis}
                disabled={analyzing}
              >
                <Activity size={16} />
                {analyzing ? "Analyzing..." : "Run Log Analysis"}
              </button>

              <button
                className="refresh-button"
                onClick={fetchAlerts}
              >
                <RefreshCw size={16} />
                Refresh
              </button>

            </div>
          </div>

          {/* MESSAGES */}
          {error && (
            <p className="error-message">{error}</p>
          )}

          {analysisMessage && (
            <p className="analysis-message">{analysisMessage}</p>
          )}

          {analysisError && (
            <p className="error-message">{analysisError}</p>
          )}

          {/* STAT CARDS */}
          <div className="stats-grid">

            <div className="stat-card">
              <div className="stat-top">
                <span>Total Alerts</span>
                <div className="stat-icon blue">
                  <Bell size={20} />
                </div>
              </div>
              <h2>{loading ? "..." : totalAlerts}</h2>
              <p>Stored security alerts</p>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>High Severity</span>
                <div className="stat-icon red">
                  <AlertTriangle size={20} />
                </div>
              </div>
              <h2>{loading ? "..." : highAlerts}</h2>
              <p className="danger-text">High severity alerts</p>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>Medium Severity</span>
                <div className="stat-icon orange">
                  <Search size={20} />
                </div>
              </div>
              <h2>{loading ? "..." : mediumAlerts}</h2>
              <p>Medium severity alerts</p>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                <span>System Status</span>
                <div className="stat-icon green">
                  <CheckCircle2 size={20} />
                </div>
              </div>
              <h2 className="status-heading">Operational</h2>
              <p className="success-text">Monitoring active</p>
            </div>

          </div>

          {/* ALERT TABLE */}
          <div className="content-card">

            <div className="card-header">

              <div>
                <h3>Recent Security Alerts</h3>
                <p>Latest detected security events from SQLite</p>
              </div>

              <div className="card-actions">
                <button className="secondary-button">
                  <Filter size={16} /> Filter
                </button>

                <button
                  className="view-button"
                  onClick={fetchAlerts}
                >
                  <RefreshCw size={15} /> Refresh
                </button>
              </div>

            </div>

            <div className="table-wrapper">

              <table>
                <thead>
                  <tr>
                    <th>ALERT TYPE</th>
                    <th>SOURCE IP</th>
                    <th>SEVERITY</th>
                    <th>TIME DETECTED</th>
                    <th>FAILED ATTEMPTS</th>
                    <th>ACTION</th>
                  </tr>
                </thead>

                <tbody>

                  {loading ? (
                    <tr>
                      <td colSpan="6">Loading alerts...</td>
                    </tr>
                  ) : alerts.length === 0 ? (
                    <tr>
                      <td colSpan="6">No alerts found in database.</td>
                    </tr>
                  ) : (
                    alerts.map((alert) => (

                      <tr key={alert.id}>

                        <td className="alert-name">
                          {alert.alert_type}
                        </td>

                        <td>
                          {alert.source_ip || "Unknown"}
                        </td>

                        <td>
                          <span
                            className={`severity ${alert.severity?.toLowerCase()}`}
                          >
                            {alert.severity}
                          </span>
                        </td>

                        <td className="time-cell">
                          <Clock3 size={14} />
                          {alert.created_at || "Unknown"}
                        </td>

                        <td>
                          {alert.failed_attempts ?? 0}
                        </td>

                        <td>
                          <button
                            className="investigate-button"
                            onClick={() => investigateAlert(alert)}
                            disabled={investigatingId !== null}
                          >
                            {investigatingId === alert.id ? (
                              <>
                                <RefreshCw size={14} className="spin" />
                                Investigating
                              </>
                            ) : (
                              <>
                                <Brain size={15} />
                                Investigate
                              </>
                            )}
                          </button>
                        </td>

                      </tr>
                    ))
                  )}

                </tbody>
              </table>

            </div>
          </div>

          {/* AI INVESTIGATION REPORT */}
          {(investigationAlert || investigationError) && (
            <div className="content-card investigation-card">

              <div className="card-header">

                <div>
                  <div className="investigation-heading">
                    <Sparkles size={20} />
                    <h3>AI Investigation Report</h3>
                  </div>

                  <p>
                    {investigationAlert
                      ? `Alert #${investigationAlert.id}: ${investigationAlert.alert_type}`
                      : "Investigation"}
                  </p>
                </div>

                <button
                  className="close-investigation"
                  onClick={closeInvestigation}
                  aria-label="Close investigation"
                >
                  <X size={19} />
                </button>

              </div>

              {investigatingId !== null && (
                <div className="investigation-loading">
                  <RefreshCw size={22} className="spin" />
                  <div>
                    <strong>Qwen is investigating this alert...</strong>
                    <p>This may take a little time.</p>
                  </div>
                </div>
              )}

              {investigationError && (
                <p className="error-message">
                  {investigationError}
                </p>
              )}

              {investigation && (
                <div className="investigation-report">
                  <pre>{getInvestigationReport()}</pre>

                  <p className="ai-disclaimer">
                    AI-generated analysis. Verify findings against the original
                    security logs before taking action.
                  </p>
                </div>
              )}

            </div>
          )}

          {/* BOTTOM PANELS */}
          <div className="bottom-grid">

            <div className="content-card bottom-card">

              <div className="card-header">
                <div>
                  <h3>Detection Overview</h3>
                  <p>Security detection activity</p>
                </div>
                <Activity size={20} className="muted-icon" />
              </div>

              <div className="detection-item">
                <div className="detection-icon red">
                  <AlertTriangle size={19} />
                </div>
                <div>
                  <strong>High Severity Alerts</strong>
                  <span>Detected by TraceOps</span>
                </div>
                <b>{highAlerts}</b>
              </div>

              <div className="detection-item">
                <div className="detection-icon purple">
                  <Zap size={19} />
                </div>
                <div>
                  <strong>Medium Severity Alerts</strong>
                  <span>Detected by TraceOps</span>
                </div>
                <b>{mediumAlerts}</b>
              </div>

              <div className="detection-item">
                <div className="detection-icon orange">
                  <Shield size={19} />
                </div>
                <div>
                  <strong>Critical Severity Alerts</strong>
                  <span>Detected by TraceOps</span>
                </div>
                <b>{criticalAlerts}</b>
              </div>

              <div className="detection-item">
                <div className="detection-icon orange">
                  <Bell size={19} />
                </div>
                <div>
                  <strong>Total Security Events</strong>
                  <span>Stored in database</span>
                </div>
                <b>{totalAlerts}</b>
              </div>

            </div>

            <div className="content-card bottom-card">

              <div className="card-header">
                <div>
                  <h3>System Monitoring</h3>
                  <p>Platform components</p>
                </div>
                <Server size={20} className="muted-icon" />
              </div>

              <div className="monitor-item">
                <span>FastAPI Backend</span>
                <span className="monitor-status">
                  <span className="online-dot"></span> Online
                </span>
              </div>

              <div className="monitor-item">
                <span>SQLite Database</span>
                <span className="monitor-status">
                  <span className="online-dot"></span> Connected
                </span>
              </div>

              <div className="monitor-item">
                <span>AI Investigation</span>
                <span className="monitor-status">
                  <span className="online-dot"></span> Configured
                </span>
              </div>

            </div>
          </div>

          <footer className="footer">
            TraceOps Security Operations Platform
            <span>Development Preview</span>
          </footer>

        </section>
      </main>
    </div>
  );
}

export default App;
