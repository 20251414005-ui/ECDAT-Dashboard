import React from "react";
import ReactDOM from "react-dom/client";

// --- Switch between dashboard versions here ---
// import EcdatDashboard from "./EcdatDashboard.jsx";       // V1: single static snapshot, team-approved
import EcdatDashboardV2 from "./EcdatDashboardV2.jsx"; // V2: multi-system, live in-browser scanning

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <EcdatDashboardV2 />
  </React.StrictMode>
);
