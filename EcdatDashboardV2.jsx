import React, { useState, useMemo, useRef, useEffect } from "react";
import { createPortal } from "react-dom";
import cytoscape from "cytoscape";
import {
  LayoutDashboard, ShieldAlert, Network, SlidersHorizontal, FileDiff,
  Settings, HelpCircle, LogOut, Search, Bell, ArrowUpRight, RotateCw,
  ChevronDown, X, ArrowRight, UploadCloud, FolderOpen,
} from "lucide-react";
import { GLOSSARY, CATEGORY_GLOSSARY } from "./glossary";
import { runScan, looksLikeBinary, DEFAULT_Z } from "./scanEngine";

/* =========================================================================
   DATA
   -------------------------------------------------------------------------
   This is a real pipeline output (ecdat_result_large.json), pasted in as a
   static snapshot for now. To make this live instead of a snapshot, replace
   this constant with a fetch, e.g.:

     const [data, setData] = useState(null);
     useEffect(() => {
       fetch("/ecdat_result.json").then(r => r.json()).then(setData);
     }, []);

   and swap every `DATA.` reference below for the fetched `data.`
   ========================================================================= */
const DEMO_DATA = {
  "summary": { "total_assets": 6, "urgent_count": 5, "monitor_count": 0, "safe_count": 1, "patches_available": 3, "files_scanned": 15 },
  "cbom": {
    "cbom_version": "0.1", "total_findings": 7, "unique_assets": 6,
    "assets": [
      { "asset_id": "asset::DES", "algorithm": "DES", "category": "symmetric", "risk_classification": "broken",
        "key_sizes_found": [], "occurrence_count": 2,
        "locations": [
          { "file": "payment/gateway.py", "line": 2, "snippet": "from Crypto.Cipher import DES" },
          { "file": "payment/gateway.py", "line": 5, "snippet": "cipher = DES.new(key, DES.MODE_ECB)" }
        ],
        "files_affected": ["payment/gateway.py"],
        "mosca": { "x_data_lifetime_years": 5, "y_migration_time_years": 1, "z_quantum_threat_horizon_years": 8, "x_plus_y": 6, "margin_years": 2, "urgency_band": "urgent" },
        "blast_radius": { "directly_affected_files": ["payment/gateway.py"], "downstream_dependent_files": ["api/order_controller.py", "payment/refund.py"], "blast_radius_count": 3 } },

      { "asset_id": "asset::MD5", "algorithm": "MD5", "category": "hash", "risk_classification": "broken",
        "key_sizes_found": [], "occurrence_count": 1,
        "locations": [{ "file": "auth/login.py", "line": 5, "snippet": "return hashlib.md5(password.encode()).hexdigest()" }],
        "files_affected": ["auth/login.py"],
        "mosca": { "x_data_lifetime_years": 3, "y_migration_time_years": 1, "z_quantum_threat_horizon_years": 8, "x_plus_y": 4, "margin_years": 4, "urgency_band": "urgent" },
        "blast_radius": { "directly_affected_files": ["auth/login.py"], "downstream_dependent_files": ["api/user_controller.py", "app.py", "auth/session.py", "web/middleware.py", "web/routes.py"], "blast_radius_count": 6 } },

      { "asset_id": "asset::SHA-1", "algorithm": "SHA-1", "category": "hash", "risk_classification": "broken",
        "key_sizes_found": [], "occurrence_count": 1,
        "locations": [{ "file": "payment/gateway.py", "line": 9, "snippet": "return hashlib.sha1(data.encode()).hexdigest()" }],
        "files_affected": ["payment/gateway.py"],
        "mosca": { "x_data_lifetime_years": 3, "y_migration_time_years": 1, "z_quantum_threat_horizon_years": 8, "x_plus_y": 4, "margin_years": 4, "urgency_band": "urgent" },
        "blast_radius": { "directly_affected_files": ["payment/gateway.py"], "downstream_dependent_files": ["api/order_controller.py", "payment/refund.py"], "blast_radius_count": 3 } },

      { "asset_id": "asset::Legacy_TLS", "algorithm": "Legacy TLS", "category": "tls", "risk_classification": "broken",
        "key_sizes_found": [], "occurrence_count": 1,
        "locations": [{ "file": "legacy/old_crypto.py", "line": 9, "snippet": "context = ssl.SSLContext(ssl.PROTOCOL_SSLv3)" }],
        "files_affected": ["legacy/old_crypto.py"],
        "mosca": { "x_data_lifetime_years": 5, "y_migration_time_years": 1, "z_quantum_threat_horizon_years": 8, "x_plus_y": 6, "margin_years": 2, "urgency_band": "urgent" },
        "blast_radius": { "directly_affected_files": ["legacy/old_crypto.py"], "downstream_dependent_files": ["legacy/adapter.py"], "blast_radius_count": 2 } },

      { "asset_id": "asset::RSA", "algorithm": "RSA", "category": "asymmetric", "risk_classification": "quantum-vulnerable",
        "key_sizes_found": ["1024"], "occurrence_count": 1,
        "locations": [{ "file": "auth/login.py", "line": 8, "snippet": "return rsa.generate_private_key(public_exponent=65537, key_size=1024)" }],
        "files_affected": ["auth/login.py"],
        "mosca": { "x_data_lifetime_years": 10, "y_migration_time_years": 3, "z_quantum_threat_horizon_years": 8, "x_plus_y": 13, "margin_years": -5, "urgency_band": "urgent" },
        "blast_radius": { "directly_affected_files": ["auth/login.py"], "downstream_dependent_files": ["api/user_controller.py", "app.py", "auth/session.py", "web/middleware.py", "web/routes.py"], "blast_radius_count": 6 } },

      { "asset_id": "asset::SHA-256", "algorithm": "SHA-256", "category": "hash", "risk_classification": "quantum-safe",
        "key_sizes_found": [], "occurrence_count": 1,
        "locations": [{ "file": "core/utils.py", "line": 4, "snippet": "return hashlib.sha256(data.encode()).hexdigest()" }],
        "files_affected": ["core/utils.py"],
        "mosca": { "x_data_lifetime_years": 3, "y_migration_time_years": 0, "z_quantum_threat_horizon_years": 8, "x_plus_y": 3, "margin_years": 5, "urgency_band": "safe" },
        "blast_radius": { "directly_affected_files": ["core/utils.py"], "downstream_dependent_files": ["services/email_service.py", "services/notification.py"], "blast_radius_count": 3 } }
    ]
  },
  "patches": [
    { "file": "auth/login.py", "line": 5, "title": "MD5 hash \u2192 SHA-256", "language": "python",
      "before": "return hashlib.md5(password.encode()).hexdigest()", "after": "hashlib.sha256(data)",
      "explanation": "MD5 is cryptographically broken (collision attacks). SHA-256 is a drop-in replacement for integrity/checksum use cases." },
    { "file": "auth/login.py", "line": 8, "title": "RSA key generation \u2192 hybrid RSA + ML-KEM", "language": "python",
      "before": "return rsa.generate_private_key(public_exponent=65537, key_size=1024)",
      "after": "# Hybrid key exchange: keep RSA for interop, add ML-KEM (Kyber) for quantum resistance\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nimport oqs  # liboqs-python\n\nclassical_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)\nwith oqs.KeyEncapsulation('ML-KEM-768') as kem:\n    pqc_public_key = kem.generate_keypair()\n# Combine both shared secrets (e.g. via KDF) for the session key",
      "explanation": "RSA alone is vulnerable to a future cryptographically relevant quantum computer via Shor's algorithm. A hybrid scheme keeps current interoperability while adding post-quantum protection -- the NIST-recommended migration path." },
    { "file": "payment/gateway.py", "line": 9, "title": "SHA-1 hash \u2192 SHA-256", "language": "python",
      "before": "return hashlib.sha1(data.encode()).hexdigest()", "after": "hashlib.sha256(data)",
      "explanation": "SHA-1 has known practical collision attacks (SHAttered, 2017). Migrate to SHA-256 or SHA-3." }
  ]
};

/* =========================================================================
   THEME (light) -- literal hex everywhere. Deliberately NOT using CSS custom
   properties for anything that needs alpha-suffixing (e.g. `color + "1A"`),
   since `var(--x) + "1A"` produces invalid CSS. Literal hex avoids that bug
   class entirely: "#D6483B" + "1A" = "#D6483B1A", a valid 8-digit hex color.
   ========================================================================= */
const PALETTE = {
  bg: "#F3F5F4",
  panel: "#FFFFFF",
  panelBorder: "#E7EAE8",
  textHi: "#131B17",
  textMid: "#5B6660",
  textDim: "#93A099",
  brand: "#1B7A4B",
  brandDark: "#0E3B26",
  urgent: "#D6483B",
  monitor: "#D98F1E",
  safe: "#1B9A5B",
};

const CATEGORY_COLOR = {
  asymmetric: "#2C6ECB",
  hash: "#7C5CD6",
  symmetric: "#0EA5A4",
  signature: "#D98F1E",
  tls: "#C2447B",
};

const RISK_COLOR = {
  broken: "#D6483B",
  "quantum-vulnerable": "#D98F1E",
  "quantum-weakened": "#E3B341",
  review: "#93A099",
  "quantum-safe": "#1B9A5B",
};

const BAND_COLOR = { urgent: "#D6483B", monitor: "#D98F1E", safe: "#1B9A5B" };
const BAND_RANK = { urgent: 0, monitor: 1, safe: 2 };

/* =========================================================================
   Term -- hover-to-explain wrapper. This is the "hover for definition"
   feature: wrap any label (algorithm name, category, risk band, Mosca
   variable) in <Term term="MD5">MD5</Term> and a definition card appears
   on hover, sourced from glossary.js.
   ========================================================================= */
const TOOLTIP_WIDTH = 260;

function Term({ term, children }) {
  const [pos, setPos] = useState(null); // {top, left} in viewport (fixed) coords, or null when closed
  const ref = useRef(null);
  const def = GLOSSARY[term] || CATEGORY_GLOSSARY[term];
  if (!def) return <>{children ?? term}</>;

  function handleEnter() {
    const rect = ref.current.getBoundingClientRect();
    let left = rect.left + rect.width / 2 - TOOLTIP_WIDTH / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - TOOLTIP_WIDTH - 8));
    const estHeight = 90; // rough estimate, good enough to decide flip direction
    let top = rect.bottom + 8;
    if (top + estHeight > window.innerHeight) top = rect.top - estHeight - 8;
    setPos({ top, left });
  }

  return (
    <span
      ref={ref}
      onMouseEnter={handleEnter}
      onMouseLeave={() => setPos(null)}
      style={{
        position: "relative", cursor: "help",
        borderBottom: `1.5px dotted ${PALETTE.textDim}`,
      }}
    >
      {children ?? term}
      {pos && createPortal(
        <span
          style={{
            position: "fixed", zIndex: 9999, top: pos.top, left: pos.left, width: TOOLTIP_WIDTH,
            background: PALETTE.panel, border: `1px solid ${PALETTE.panelBorder}`,
            borderRadius: 10, padding: "10px 12px",
            boxShadow: "0 8px 24px rgba(19,27,23,0.18)",
            fontSize: 12, lineHeight: 1.5, color: PALETTE.textMid,
            fontWeight: 400, whiteSpace: "normal", textAlign: "left",
            display: "block",
          }}
        >
          <div style={{ fontWeight: 700, color: PALETTE.textHi, marginBottom: 4, fontSize: 12.5 }}>{term}</div>
          {def}
        </span>,
        document.body
      )}
    </span>
  );
}

function Badge({ label, color, term }) {
  const inner = (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: 6,
      padding: "3px 10px", borderRadius: 999, fontSize: 11, fontWeight: 700,
      color, background: color + "1A", border: `1px solid ${color}40`,
      textTransform: "capitalize", whiteSpace: "nowrap",
    }}>
      <span style={{ width: 6, height: 6, borderRadius: 999, background: color, flexShrink: 0 }} />
      {label}
    </span>
  );
  return term ? <Term term={term}>{inner}</Term> : inner;
}

function Card({ children, style }) {
  return (
    <div style={{
      background: PALETTE.panel, border: `1px solid ${PALETTE.panelBorder}`,
      borderRadius: 20, padding: 22, ...style,
    }}>
      {children}
    </div>
  );
}

/* ---------- stat cards ---------- */
function StatHighlight({ label, value, sublabel }) {
  return (
    <div style={{
      background: PALETTE.brandDark, color: "#fff", borderRadius: 20,
      padding: "20px 22px", display: "flex", flexDirection: "column",
      justifyContent: "space-between", minHeight: 150,
    }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <span style={{ fontSize: 13, fontWeight: 600, opacity: 0.85 }}>{label}</span>
        <span style={{
          width: 28, height: 28, borderRadius: 999, background: "rgba(255,255,255,0.16)",
          display: "flex", alignItems: "center", justifyContent: "center",
        }}><ArrowUpRight size={14} /></span>
      </div>
      <div>
        <div style={{ fontSize: 34, fontWeight: 800, lineHeight: 1 }}>{value}</div>
        {sublabel && <div style={{ fontSize: 11, opacity: 0.75, marginTop: 6 }}>{sublabel}</div>}
      </div>
    </div>
  );
}

function StatCard({ label, value, color, sublabel }) {
  return (
    <Card style={{ minHeight: 150, display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <span style={{ fontSize: 13, fontWeight: 600, color: PALETTE.textMid }}>{label}</span>
        <span style={{
          width: 28, height: 28, borderRadius: 999, background: color + "16",
          display: "flex", alignItems: "center", justifyContent: "center", color,
        }}><ArrowUpRight size={14} /></span>
      </div>
      <div>
        <div style={{ fontSize: 34, fontWeight: 800, lineHeight: 1, color: PALETTE.textHi }}>{value}</div>
        {sublabel && <div style={{ fontSize: 11, color: PALETTE.textDim, marginTop: 6 }}>{sublabel}</div>}
      </div>
    </Card>
  );
}

/* ---------- category bar chart (minimal-text visual) ---------- */
function CategoryBars({ assets }) {
  const categories = ["asymmetric", "hash", "symmetric", "signature", "tls"];
  const counts = categories.map((cat) => assets.filter((a) => a.category === cat).length);
  const max = Math.max(1, ...counts);
  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 16, height: 150, paddingTop: 8 }}>
      {categories.map((cat, i) => {
        const count = counts[i];
        const h = count > 0 ? 26 + (count / max) * 84 : 30;
        const color = CATEGORY_COLOR[cat];
        return (
          <div key={cat} style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8, flex: 1 }}>
            <div style={{ fontSize: 11, fontWeight: 700, color: PALETTE.textHi, height: 14 }}>{count > 0 ? count : ""}</div>
            <Term term={cat}>
              <div style={{
                width: 28, height: h, borderRadius: 8,
                background: count > 0
                  ? color
                  : `repeating-linear-gradient(135deg, ${PALETTE.panelBorder}, ${PALETTE.panelBorder} 2px, transparent 2px, transparent 6px)`,
                border: count > 0 ? "none" : `1px solid ${PALETTE.panelBorder}`,
              }} />
            </Term>
            <div style={{ fontSize: 10.5, color: PALETTE.textMid, fontWeight: 600, textTransform: "capitalize" }}>{cat}</div>
          </div>
        );
      })}
    </div>
  );
}

/* ---------- donut progress ring ---------- */
function ProgressRing({ percent, label, color }) {
  const r = 54, cx = 75, cy = 75, c = 2 * Math.PI * r;
  const dash = (percent / 100) * c;
  return (
    <div style={{ position: "relative", width: 150, height: 150, margin: "0 auto" }}>
      <svg width={150} height={150} viewBox="0 0 150 150">
        <circle cx={cx} cy={cy} r={r} fill="none" stroke={PALETTE.panelBorder} strokeWidth={14} />
        <circle
          cx={cx} cy={cy} r={r} fill="none" stroke={color} strokeWidth={14}
          strokeLinecap="round" strokeDasharray={`${dash} ${c - dash}`}
          transform={`rotate(-90 ${cx} ${cy})`}
        />
      </svg>
      <div style={{
        position: "absolute", inset: 0, display: "flex", flexDirection: "column",
        alignItems: "center", justifyContent: "center",
      }}>
        <div style={{ fontSize: 26, fontWeight: 800, color: PALETTE.textHi }}>{percent}%</div>
        <div style={{ fontSize: 10.5, color: PALETTE.textMid, textAlign: "center", maxWidth: 90 }}>{label}</div>
      </div>
    </div>
  );
}

/* ---------- top findings list ---------- */
function TopFindings({ assets }) {
  const sorted = [...assets].sort((a, b) => BAND_RANK[a.mosca.urgency_band] - BAND_RANK[b.mosca.urgency_band]).slice(0, 5);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {sorted.map((a) => (
        <div key={a.asset_id} style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{
            width: 34, height: 34, borderRadius: 10, background: CATEGORY_COLOR[a.category] + "16",
            display: "flex", alignItems: "center", justifyContent: "center",
            color: CATEGORY_COLOR[a.category], fontWeight: 800, fontSize: 11, flexShrink: 0,
          }}>
            {a.algorithm.replace(/[^A-Za-z0-9]/g, "").slice(0, 2).toUpperCase()}
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <Term term={a.algorithm}>
              <div style={{ fontSize: 13, fontWeight: 700, color: PALETTE.textHi }}>{a.algorithm}</div>
            </Term>
            <div style={{ fontSize: 11, color: PALETTE.textDim, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {a.files_affected[0]}{a.files_affected.length > 1 ? ` +${a.files_affected.length - 1} more` : ""}
            </div>
          </div>
          <Badge label={a.mosca.urgency_band} color={BAND_COLOR[a.mosca.urgency_band]} term="urgency band" />
        </div>
      ))}
    </div>
  );
}

/* =========================================================================
   ASSETS TAB
   ========================================================================= */
function AssetsTab({ assets }) {
  const [sortDir, setSortDir] = useState(1);
  const sorted = useMemo(
    () => [...assets].sort((a, b) => sortDir * (BAND_RANK[a.mosca.urgency_band] - BAND_RANK[b.mosca.urgency_band])),
    [assets, sortDir]
  );
  return (
    <Card style={{ padding: 0, overflow: "hidden" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "18px 22px", borderBottom: `1px solid ${PALETTE.panelBorder}` }}>
        <div>
          <div style={{ fontSize: 16, fontWeight: 700, color: PALETTE.textHi }}>Cryptographic Bill of Materials</div>
          <div style={{ fontSize: 12, color: PALETTE.textDim }}>{assets.length} unique assets found across the scanned codebase</div>
        </div>
        <button
          onClick={() => setSortDir((d) => -d)}
          style={{
            display: "flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 600,
            color: PALETTE.textMid, background: PALETTE.bg, border: `1px solid ${PALETTE.panelBorder}`,
            borderRadius: 999, padding: "6px 12px", cursor: "pointer",
          }}
        >
          Sort by urgency <ChevronDown size={13} style={{ transform: sortDir === -1 ? "rotate(180deg)" : "none" }} />
        </button>
      </div>
      <div>
        {sorted.map((a) => (
          <div key={a.asset_id} style={{
            display: "grid", gridTemplateColumns: "1.4fr 1fr 1fr 1fr 1fr", gap: 12,
            padding: "16px 22px", borderBottom: `1px solid ${PALETTE.panelBorder}`, alignItems: "center",
          }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <div style={{
                width: 30, height: 30, borderRadius: 8, background: CATEGORY_COLOR[a.category] + "16",
                display: "flex", alignItems: "center", justifyContent: "center",
                color: CATEGORY_COLOR[a.category], fontWeight: 800, fontSize: 10, flexShrink: 0,
              }}>
                {a.algorithm.replace(/[^A-Za-z0-9]/g, "").slice(0, 2).toUpperCase()}
              </div>
              <div>
                <Term term={a.algorithm}><div style={{ fontSize: 13, fontWeight: 700, color: PALETTE.textHi }}>{a.algorithm}</div></Term>
                <Term term={a.category}><div style={{ fontSize: 11, color: PALETTE.textDim, textTransform: "capitalize" }}>{a.category}</div></Term>
              </div>
            </div>
            <div><Badge label={a.risk_classification} color={RISK_COLOR[a.risk_classification]} term={a.risk_classification} /></div>
            <div><Badge label={a.mosca.urgency_band} color={BAND_COLOR[a.mosca.urgency_band]} term="urgency band" /></div>
            <div style={{ fontSize: 12, color: PALETTE.textMid }}>
              {a.files_affected.length} direct · <Term term="blast radius">{a.blast_radius.blast_radius_count} total</Term>
            </div>
            <div style={{ fontSize: 12, color: PALETTE.textDim, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {a.files_affected[0]}{a.files_affected.length > 1 ? ` +${a.files_affected.length - 1}` : ""}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

/* =========================================================================
   MOSCA TAB
   ========================================================================= */
function computeBand(risk, x, y, z) {
  const margin = z - (x + y);
  if (risk === "broken" || margin < 0) return "urgent";
  if (margin <= 2) return "monitor";
  return "safe";
}

function MoscaRow({ asset }) {
  const isLocked = asset.risk_classification === "broken";
  const [x, setX] = useState(asset.mosca.x_data_lifetime_years);
  const [y, setY] = useState(asset.mosca.y_migration_time_years);
  const [z, setZ] = useState(asset.mosca.z_quantum_threat_horizon_years);
  const band = computeBand(asset.risk_classification, x, y, z);
  const margin = z - (x + y);

  return (
    <Card style={{ display: "grid", gridTemplateColumns: "1.1fr 2fr 0.9fr", gap: 20, alignItems: "center" }}>
      <div>
        <Term term={asset.algorithm}><div style={{ fontSize: 14, fontWeight: 700, color: PALETTE.textHi }}>{asset.algorithm}</div></Term>
        <Term term={asset.category}><div style={{ fontSize: 11, color: PALETTE.textDim, textTransform: "capitalize" }}>{asset.category}</div></Term>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 16, opacity: isLocked ? 0.45 : 1 }}>
        {[
          { key: "X (data lifetime)", val: x, set: setX, max: 20 },
          { key: "Y (migration time)", val: y, set: setY, max: 10 },
          { key: "Z (quantum threat horizon)", val: z, set: setZ, max: 20 },
        ].map((s) => (
          <div key={s.key}>
            <Term term={s.key}>
              <div style={{ fontSize: 10.5, color: PALETTE.textMid, fontWeight: 600, marginBottom: 4 }}>{s.key.split(" ")[0]}</div>
            </Term>
            <input
              type="range" min={0} max={s.max} value={s.val} disabled={isLocked}
              onChange={(e) => s.set(Number(e.target.value))}
              style={{ width: "100%", accentColor: PALETTE.brand }}
            />
            <div style={{ fontSize: 12, fontWeight: 700, color: PALETTE.textHi }}>{s.val}y</div>
          </div>
        ))}
      </div>
      <div style={{ textAlign: "right" }}>
        {isLocked ? (
          <div style={{ fontSize: 10.5, color: PALETTE.urgent, marginBottom: 6, lineHeight: 1.4, maxWidth: 150, marginLeft: "auto" }}>
            Locked: broken today via a classical attack{" \u2014 "}the quantum timeline doesn't apply here.
          </div>
        ) : (
          <div style={{ fontSize: 11, color: PALETTE.textDim, marginBottom: 6 }}>margin: {margin}y</div>
        )}
        <Badge label={band} color={BAND_COLOR[band]} term="urgency band" />
      </div>
    </Card>
  );
}

function MoscaTab({ assets }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <Card style={{ background: PALETTE.brandDark, color: "#fff" }}>
        <div style={{ fontSize: 13, fontWeight: 600, opacity: 0.85, marginBottom: 4 }}>
          <Term term="Mosca's inequality"><span style={{ borderBottomColor: "rgba(255,255,255,0.5)" }}>Mosca's inequality</span></Term>
        </div>
        <div style={{ fontSize: 20, fontWeight: 800 }}>If X + Y &gt; Z, you're already too late to migrate safely.</div>
        <div style={{ fontSize: 12, opacity: 0.75, marginTop: 6 }}>Drag any slider below to see how the urgency verdict changes live.</div>
      </Card>
      {assets.map((a) => <MoscaRow key={a.asset_id} asset={a} />)}
    </div>
  );
}

/* =========================================================================
   PATCHES TAB
   ========================================================================= */
function DiffBlock({ before, after }) {
  const afterLines = after.split("\n");
  return (
    <div style={{ borderRadius: 12, overflow: "hidden", border: `1px solid ${PALETTE.panelBorder}`, fontFamily: "monospace", fontSize: 12.5 }}>
      <div style={{ background: "#FCEAEA", color: "#B42318", padding: "8px 14px", borderBottom: `1px solid ${PALETTE.panelBorder}` }}>
        <span style={{ opacity: 0.6, marginRight: 8 }}>-</span>{before}
      </div>
      {afterLines.map((line, i) => (
        <div key={i} style={{ background: "#E6F4EA", color: "#1B7A4B", padding: "8px 14px", borderTop: i > 0 ? `1px solid #D3E9DA` : "none" }}>
          <span style={{ opacity: 0.6, marginRight: 8 }}>+</span>{line || " "}
        </div>
      ))}
    </div>
  );
}

function PatchesTab({ patches }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {patches.map((p, i) => (
        <Card key={i}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 12 }}>
            <div>
              <div style={{ fontSize: 14, fontWeight: 700, color: PALETTE.textHi }}>{p.title}</div>
              <div style={{ fontSize: 11, color: PALETTE.textDim, marginTop: 2 }}>{p.file}:{p.line}</div>
            </div>
            <Badge label={p.language} color={PALETTE.brand} />
          </div>
          <DiffBlock before={p.before} after={p.after} />
          <div style={{ fontSize: 12, color: PALETTE.textMid, marginTop: 10, lineHeight: 1.5 }}>{p.explanation}</div>
        </Card>
      ))}
    </div>
  );
}

/* =========================================================================
   BLAST RADIUS GRAPH -- dedicated session, real Cytoscape (not hardcoded).
   Built generically from DATA.cbom.assets every render, so it reflects
   whatever the pipeline actually produced -- swap DATA for a fetched JSON
   and this tab updates automatically, no manual re-wiring needed.
   ========================================================================= */
const CATEGORY_SHAPE = {
  asymmetric: "diamond", hash: "hexagon", symmetric: "round-rectangle",
  signature: "triangle", tls: "octagon",
};
const DOWNSTREAM_COLOR = "#2C6ECB";
const RISK_SEVERITY = ["broken", "quantum-vulnerable", "quantum-weakened", "review", "quantum-safe"];

function buildGraphElements(assets) {
  const worstRisk = {}, worstUrgency = {}, primaryCategory = {}, fileAlgorithms = {}, fileBlast = {};
  const direct = new Set(), downstream = new Set();

  assets.forEach((asset) => {
    const risk = asset.risk_classification;
    const urgency = asset.mosca.urgency_band;
    asset.files_affected.forEach((f) => {
      direct.add(f);
      (fileAlgorithms[f] = fileAlgorithms[f] || new Set()).add(asset.algorithm);
      fileBlast[f] = Math.max(fileBlast[f] || 0, asset.blast_radius.blast_radius_count);
      if (!(f in worstRisk) || RISK_SEVERITY.indexOf(risk) < RISK_SEVERITY.indexOf(worstRisk[f])) {
        worstRisk[f] = risk;
        primaryCategory[f] = asset.category;
      }
      if (!(f in worstUrgency) || BAND_RANK[urgency] < BAND_RANK[worstUrgency[f]]) worstUrgency[f] = urgency;
    });
    asset.blast_radius.downstream_dependent_files.forEach((f) => downstream.add(f));
  });
  direct.forEach((f) => downstream.delete(f));
  const allFiles = [...direct, ...downstream];

  const nodes = allFiles.map((f) => {
    const isDirect = direct.has(f);
    const risk = worstRisk[f];
    const urgency = worstUrgency[f] || "n/a";
    const color = isDirect ? RISK_COLOR[risk] : DOWNSTREAM_COLOR;
    const shape = isDirect ? (CATEGORY_SHAPE[primaryCategory[f]] || "ellipse") : "ellipse";
    const impact = fileBlast[f] || 1;
    const isPulse = isDirect && urgency === "urgent";
    return {
      data: {
        id: f, label: f, kind: isDirect ? "direct" : "downstream",
        risk: risk || "n/a", urgency, algorithms: [...(fileAlgorithms[f] || [])].join(", ") || "(none directly)",
        impact, color, shape, size: 26 + Math.min(impact, 10) * 4,
        overlayOpacity: isPulse ? 0.3 : isDirect ? 0.14 : 0,
        overlayPadding: isPulse ? 12 : isDirect ? 7 : 0,
      },
      classes: isPulse ? "pulse" : "",
    };
  });

  const edgeSet = new Set();
  const edges = [];
  assets.forEach((asset) => {
    asset.files_affected.forEach((src) => {
      asset.blast_radius.downstream_dependent_files.forEach((dst) => {
        const id = `${src}->${dst}`;
        if (!edgeSet.has(id)) {
          edgeSet.add(id);
          edges.push({ data: { id, source: src, target: dst } });
        }
      });
    });
  });

  return { nodes, edges };
}

function BlastRadiusGraph({ assets }) {
  const containerRef = useRef(null);
  const cyRef = useRef(null);
  const [selected, setSelected] = useState(null);
  const [hover, setHover] = useState(null); // { x, y, algorithm }

  useEffect(() => {
    if (!containerRef.current) return;
    const { nodes, edges } = buildGraphElements(assets);

    const cy = cytoscape({
      container: containerRef.current,
      elements: { nodes, edges },
      style: [
        { selector: "node", style: {
            "label": "data(label)", "color": PALETTE.textHi, "font-size": 10, "font-weight": 600,
            "text-valign": "bottom", "text-margin-y": 8,
            "background-color": "data(color)", "shape": "data(shape)",
            "width": "data(size)", "height": "data(size)",
            "overlay-color": "data(color)", "overlay-opacity": "data(overlayOpacity)",
            "overlay-padding": "data(overlayPadding)", "overlay-shape": "ellipse",
            "border-width": 2, "border-color": "#FFFFFF",
        } },
        { selector: "edge", style: {
            "width": 2, "line-color": "#C7CEC9", "target-arrow-color": "#C7CEC9",
            "target-arrow-shape": "triangle", "curve-style": "bezier", "opacity": 0.9,
        } },
        { selector: ".faded", style: { "opacity": 0.15 } },
      ],
      layout: { name: "cose", animate: true, animationDuration: 500, padding: 40, nodeRepulsion: 9000, idealEdgeLength: 90, gravity: 0.3 },
    });
    cyRef.current = cy;

    function pulse(node) {
      node.animate(
        { style: { "overlay-opacity": 0.45, "overlay-padding": 16 } },
        { duration: 900, easing: "ease-in-out",
          complete: () => node.animate(
            { style: { "overlay-opacity": 0.2, "overlay-padding": 10 } },
            { duration: 900, easing: "ease-in-out", complete: () => pulse(node) }
          ) }
      );
    }
    cy.nodes(".pulse").forEach(pulse);

    cy.on("mouseover", "node", (evt) => {
      const node = evt.target;
      cy.elements().not(node.closedNeighborhood()).addClass("faded");
      const algo = node.data("algorithms");
      const firstAlgo = algo && algo !== "(none directly)" ? algo.split(",")[0].trim() : null;
      if (!firstAlgo) return;

      // convert cytoscape's container-relative position into real viewport
      // (fixed) coordinates, and place the tooltip clear of the node itself
      // -- not on top of it -- flipping above/below depending on which half
      // of the graph the node sits in.
      const containerRect = containerRef.current.getBoundingClientRect();
      const rp = node.renderedPosition();
      const nodeRadius = (node.numericStyle("width") || 30) / 2;
      const clearance = nodeRadius + 22; // node radius + overlay glow + gap
      const inTopHalf = rp.y < containerRect.height / 2;

      let left = containerRect.left + rp.x - 240 / 2;
      left = Math.max(8, Math.min(left, window.innerWidth - 240 - 8));
      const top = inTopHalf
        ? containerRect.top + rp.y + clearance
        : containerRect.top + rp.y - clearance - 90; // 90 ~= estimated tooltip height

      setHover({ top, left, algorithm: firstAlgo });
    });
    cy.on("mouseout", "node", () => {
      cy.elements().removeClass("faded");
      setHover(null);
    });
    cy.on("tap", "node", (evt) => setSelected(evt.target.data()));

    return () => cy.destroy();
  }, [assets]);

  const hoverDef = hover?.algorithm ? GLOSSARY[hover.algorithm] : null;

  return (
    <Card style={{ padding: 0, overflow: "hidden" }}>
      <div style={{ padding: "18px 22px", borderBottom: `1px solid ${PALETTE.panelBorder}` }}>
        <div style={{ fontSize: 16, fontWeight: 700, color: PALETTE.textHi }}>
          <Term term="blast radius">Blast-Radius Graph</Term>
        </div>
        <div style={{ fontSize: 12, color: PALETTE.textDim, marginTop: 2, lineHeight: 1.5 }}>
          Node size = downstream impact. Shape = crypto category. Glowing nodes are flagged{" "}
          <Term term="urgency band">urgent</Term>. Hover a node for a quick definition, click for full details.
        </div>
      </div>
      <div style={{ position: "relative" }}>
        <div ref={containerRef} style={{ width: "100%", height: 460, background: PALETTE.bg }} />
        {hover && hoverDef && createPortal(
          <div style={{
            position: "fixed", left: hover.left, top: hover.top,
            width: 240, background: PALETTE.panel, border: `1px solid ${PALETTE.panelBorder}`,
            borderRadius: 10, padding: "8px 10px", boxShadow: "0 8px 24px rgba(19,27,23,0.18)",
            fontSize: 11.5, color: PALETTE.textMid, pointerEvents: "none", lineHeight: 1.4, zIndex: 9999,
          }}>
            <div style={{ fontWeight: 700, color: PALETTE.textHi, marginBottom: 3 }}>{hover.algorithm}</div>
            {hoverDef}
          </div>,
          document.body
        )}
      </div>
      {selected && (
        <div style={{ padding: "16px 22px", borderTop: `1px solid ${PALETTE.panelBorder}`, display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 20 }}>
          <div>
            <div style={{ fontSize: 13, fontWeight: 700, color: PALETTE.textHi }}>{selected.label}</div>
            <div style={{ fontSize: 12, color: PALETTE.textMid, marginTop: 4 }}>
              {selected.kind === "direct" ? (
                <>Contains: {selected.algorithms} · <Badge label={selected.risk} color={RISK_COLOR[selected.risk] || DOWNSTREAM_COLOR} term={selected.risk} /></>
              ) : (
                <>Affected only via import of an upstream file</>
              )}
              {" "}· impacts {selected.impact} file(s) total
            </div>
          </div>
          <button onClick={() => setSelected(null)} style={{ background: "none", border: "none", cursor: "pointer", color: PALETTE.textDim }}>
            <X size={16} />
          </button>
        </div>
      )}
    </Card>
  );
}

/* =========================================================================
   OVERVIEW TAB -- minimal text, mostly visual (per Prasad's reference)
   ========================================================================= */
function OverviewTab({ data, goToGraph }) {
  const { summary, cbom } = data;
  const safePct = summary.total_assets > 0 ? Math.round((summary.safe_count / summary.total_assets) * 100) : 100;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 16 }}>
        <StatHighlight label="Total Assets" value={summary.total_assets} sublabel={summary.files_scanned ? `found across ${summary.files_scanned} files scanned` : "crypto artifacts found"} />
        <StatCard label="Urgent" value={summary.urgent_count} color={PALETTE.urgent} sublabel="need action now" />
        <StatCard label="Monitor" value={summary.monitor_count} color={PALETTE.monitor} sublabel="watch closely" />
        <StatCard label="Patches Ready" value={summary.patches_available} color={PALETTE.brand} sublabel="one-click suggestions" />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1.3fr 1fr", gap: 16 }}>
        <Card>
          <div style={{ fontSize: 14, fontWeight: 700, color: PALETTE.textHi, marginBottom: 4 }}>Findings by Category</div>
          <div style={{ fontSize: 11, color: PALETTE.textDim, marginBottom: 6 }}>Hover a bar to see what the category means</div>
          <CategoryBars assets={cbom.assets} />
        </Card>
        <Card>
          <div style={{ fontSize: 14, fontWeight: 700, color: PALETTE.textHi, marginBottom: 14 }}>Migration Progress</div>
          <ProgressRing percent={safePct} label="already quantum-safe" color={PALETTE.brand} />
        </Card>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        <Card>
          <div style={{ fontSize: 14, fontWeight: 700, color: PALETTE.textHi, marginBottom: 14 }}>Top Findings</div>
          <TopFindings assets={cbom.assets} />
        </Card>

        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div
            onClick={goToGraph}
            style={{
              background: PALETTE.brandDark, borderRadius: 20, padding: 22, color: "#fff",
              cursor: "pointer", display: "flex", flexDirection: "column", justifyContent: "space-between",
              minHeight: 130,
            }}
          >
            <div>
              <div style={{ fontSize: 14, fontWeight: 700 }}>Explore the Blast-Radius Graph</div>
              <div style={{ fontSize: 11.5, opacity: 0.75, marginTop: 4, lineHeight: 1.5 }}>
                See exactly which files are affected by each weak algorithm, and how far the risk spreads.
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12.5, fontWeight: 700, marginTop: 10 }}>
              Open graph <ArrowRight size={14} />
            </div>
          </div>

          <Card>
            <div style={{ fontSize: 12, fontWeight: 600, color: PALETTE.textMid, marginBottom: 6 }}>
              <Term term="Z (quantum threat horizon)">Quantum Threat Horizon</Term>
            </div>
            <div style={{ fontSize: 30, fontWeight: 800, color: PALETTE.textHi }}>
              {cbom.assets[0]?.mosca.z_quantum_threat_horizon_years ?? "--"} <span style={{ fontSize: 14, color: PALETTE.textDim, fontWeight: 600 }}>years (assumed)</span>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

/* =========================================================================
   NEW SCAN TAB -- upload a folder, run the real scan engine client-side,
   and turn the result into a new named system in the sidebar.
   ========================================================================= */
function classifyBrowserFile(relPath) {
  const ext = "." + (relPath.split(".").pop() || "").toLowerCase();
  const hasExt = relPath.split("/").pop().includes(".");
  const SOURCE_EXT = new Set([".py", ".java", ".js", ".ts", ".go", ".c", ".cpp", ".cs", ".rb"]);
  const BINARY_EXT = new Set([".so", ".dll", ".dylib", ".exe"]);
  if (SOURCE_EXT.has(ext)) return "text";
  if (BINARY_EXT.has(ext)) return "binary";
  if (!hasExt) return "binary-maybe"; // extensionless -- check magic bytes before deciding
  return "skip";
}

function stripSelectedRootFolder(relPath) {
  // webkitRelativePath includes the picked folder's own name as its first
  // segment (e.g. "samples_large/payment/gateway.py"). The Python tool's
  // os.path.relpath() never includes the scan root's name in its output --
  // strip it here too, so both pipelines produce identical-looking paths
  // and the dashboard doesn't show the selected folder's name in every row.
  const parts = relPath.split("/");
  return parts.length > 1 ? parts.slice(1).join("/") : relPath;
}

async function readUploadedFiles(fileList) {
  const files = [];
  for (const file of fileList) {
    const rawPath = file.webkitRelativePath || file.name;
    const relPath = stripSelectedRootFolder(rawPath);
    const kind = classifyBrowserFile(relPath);
    if (kind === "skip") continue;

    if (kind === "text") {
      const content = await file.text();
      files.push({ path: relPath, kind: "text", content });
    } else {
      // binary or binary-maybe: read bytes, then confirm via magic-byte sniff
      const buffer = await file.arrayBuffer();
      if (kind === "binary" || looksLikeBinary(buffer)) {
        files.push({ path: relPath, kind: "binary", buffer });
      }
    }
  }
  return files;
}

function NewScanTab({ onScanComplete }) {
  const [systemName, setSystemName] = useState("");
  const [fileCount, setFileCount] = useState(0);
  const [status, setStatus] = useState("idle"); // idle | ready | scanning | done | error
  const [lastResult, setLastResult] = useState(null);
  const filesRef = useRef(null);

  function handleFolderSelect(e) {
    const fileList = Array.from(e.target.files || []);
    filesRef.current = fileList;
    setFileCount(fileList.length);
    setStatus(fileList.length > 0 ? "ready" : "idle");
    if (fileList.length > 0 && !systemName) {
      const firstPath = fileList[0].webkitRelativePath || fileList[0].name;
      setSystemName(firstPath.split("/")[0] || "New System");
    }
  }

  async function runTheScan() {
    if (!filesRef.current || filesRef.current.length === 0) return;
    setStatus("scanning");
    try {
      const parsedFiles = await readUploadedFiles(filesRef.current);
      const result = runScan(parsedFiles, { z: DEFAULT_Z });
      setLastResult(result);
      setStatus("done");
      onScanComplete(systemName || "New System", result);
    } catch (err) {
      console.error(err);
      setStatus("error");
    }
  }

  return (
    <Card style={{ maxWidth: 560 }}>
      <div style={{ fontSize: 16, fontWeight: 700, color: PALETTE.textHi, marginBottom: 6 }}>Scan a New System</div>
      <div style={{ fontSize: 12.5, color: PALETTE.textDim, lineHeight: 1.6, marginBottom: 20 }}>
        Select a project folder. This runs the same CBOM + Mosca + blast-radius + patch pipeline
        entirely in your browser -- nothing is uploaded anywhere.
      </div>

      <div style={{ marginBottom: 16 }}>
        <div style={{ fontSize: 11.5, fontWeight: 600, color: PALETTE.textMid, marginBottom: 6 }}>System name</div>
        <input
          value={systemName} onChange={(e) => setSystemName(e.target.value)}
          placeholder="e.g. Payments Service"
          style={{
            width: "100%", padding: "9px 12px", borderRadius: 10, border: `1px solid ${PALETTE.panelBorder}`,
            fontSize: 13, color: PALETTE.textHi, outline: "none",
          }}
        />
      </div>

      <label style={{
        display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
        gap: 8, border: `1.5px dashed ${PALETTE.panelBorder}`, borderRadius: 14, padding: "28px 16px",
        cursor: status === "scanning" ? "not-allowed" : "pointer", background: PALETTE.bg, marginBottom: 16,
        opacity: status === "scanning" ? 0.6 : 1,
      }}>
        <input
          type="file" webkitdirectory="" directory="" multiple disabled={status === "scanning"}
          onChange={handleFolderSelect} style={{ display: "none" }}
        />
        <div style={{ fontSize: 13, fontWeight: 600, color: PALETTE.textHi }}>
          {fileCount > 0 ? `${fileCount} files selected` : "Click to choose a folder"}
        </div>
        <div style={{ fontSize: 11, color: PALETTE.textDim }}>Folder upload, not a single file</div>
      </label>

      <button
        onClick={runTheScan}
        disabled={status === "idle" || status === "scanning"}
        style={{
          width: "100%", display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
          background: status === "idle" ? PALETTE.panelBorder : PALETTE.brand,
          color: status === "idle" ? PALETTE.textDim : "#fff",
          border: "none", borderRadius: 10, padding: "11px 16px", fontSize: 13.5, fontWeight: 700,
          cursor: status === "idle" ? "not-allowed" : "pointer",
        }}
      >
        {status === "scanning" ? "Scanning..." : "Run Scan"}
      </button>

      {status === "done" && lastResult && (
        <div style={{ marginTop: 16, padding: 14, borderRadius: 10, background: PALETTE.brand + "10", fontSize: 12.5, color: PALETTE.textMid }}>
          Scanned <b style={{ color: PALETTE.textHi }}>{lastResult.summary.files_scanned}</b> files, found{" "}
          <b style={{ color: PALETTE.textHi }}>{lastResult.summary.total_assets}</b> crypto assets
          ({lastResult.summary.urgent_count} urgent). Added as a new system in the sidebar -- switching you there now.
        </div>
      )}
      {status === "error" && (
        <div style={{ marginTop: 16, padding: 14, borderRadius: 10, background: "#FCEAEA", fontSize: 12.5, color: "#B42318" }}>
          Something went wrong reading those files. Check the browser console for details.
        </div>
      )}
    </Card>
  );
}

/* =========================================================================
   SHELL -- sidebar + top bar + tab routing
   ========================================================================= */
const TABS = [
  { key: "overview", label: "Dashboard", icon: LayoutDashboard },
  { key: "assets", label: "Assets", icon: ShieldAlert },
  { key: "graph", label: "Blast Radius", icon: Network },
  { key: "mosca", label: "Mosca Panel", icon: SlidersHorizontal },
  { key: "patches", label: "Patches", icon: FileDiff },
  { key: "newscan", label: "New Scan", icon: UploadCloud },
];

function Sidebar({ active, setActive, systems, activeSystemId, setActiveSystemId }) {
  return (
    <div style={{
      width: 220, borderRight: `1px solid ${PALETTE.panelBorder}`, background: PALETTE.panel,
      display: "flex", flexDirection: "column", padding: "22px 16px", flexShrink: 0, overflowY: "auto",
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "0 6px", marginBottom: 28 }}>
        <div style={{
          width: 32, height: 32, borderRadius: 9, background: PALETTE.brand,
          display: "flex", alignItems: "center", justifyContent: "center", color: "#fff", fontWeight: 800, fontSize: 14,
        }}>E</div>
        <span style={{ fontSize: 16, fontWeight: 800, color: PALETTE.textHi }}>ECDAT</span>
      </div>

      <div style={{ fontSize: 10.5, fontWeight: 700, color: PALETTE.textDim, letterSpacing: 0.5, padding: "0 6px", marginBottom: 8 }}>MENU</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 2, marginBottom: 24 }}>
        {TABS.map((t) => {
          const Icon = t.icon;
          const isActive = active === t.key;
          return (
            <button key={t.key} onClick={() => setActive(t.key)} style={{
              display: "flex", alignItems: "center", gap: 10, padding: "10px 12px", borderRadius: 10,
              border: "none", cursor: "pointer", fontSize: 13, fontWeight: 600, textAlign: "left",
              background: isActive ? PALETTE.brand + "14" : "transparent",
              color: isActive ? PALETTE.brand : PALETTE.textMid,
              borderLeft: isActive ? `3px solid ${PALETTE.brand}` : "3px solid transparent",
            }}>
              <Icon size={16} /> {t.label}
            </button>
          );
        })}
      </div>

      <div style={{ fontSize: 10.5, fontWeight: 700, color: PALETTE.textDim, letterSpacing: 0.5, padding: "0 6px", marginBottom: 8 }}>SYSTEMS</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 2, marginBottom: 24 }}>
        {systems.map((s) => {
          const isActive = s.id === activeSystemId;
          return (
            <button key={s.id} onClick={() => setActiveSystemId(s.id)} style={{
              display: "flex", alignItems: "center", gap: 10, padding: "9px 12px", borderRadius: 10,
              border: "none", cursor: "pointer", fontSize: 12.5, fontWeight: 600, textAlign: "left",
              background: isActive ? PALETTE.bg : "transparent",
              color: isActive ? PALETTE.textHi : PALETTE.textDim,
            }}>
              <FolderOpen size={14} style={{ flexShrink: 0 }} />
              <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.name}</span>
              {s.data.summary.urgent_count > 0 && (
                <span style={{
                  fontSize: 10, fontWeight: 700, color: PALETTE.urgent, background: PALETTE.urgent + "16",
                  borderRadius: 999, padding: "1px 6px", flexShrink: 0,
                }}>{s.data.summary.urgent_count}</span>
              )}
            </button>
          );
        })}
      </div>

      <div style={{ fontSize: 10.5, fontWeight: 700, color: PALETTE.textDim, letterSpacing: 0.5, padding: "0 6px", marginBottom: 8 }}>GENERAL</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
        {[{ label: "Settings", icon: Settings }, { label: "Help", icon: HelpCircle }, { label: "Logout", icon: LogOut }].map((t) => (
          <div key={t.label} style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 12px", borderRadius: 10, fontSize: 13, fontWeight: 600, color: PALETTE.textDim }}>
            <t.icon size={16} /> {t.label}
          </div>
        ))}
      </div>
    </div>
  );
}

function TopBar() {
  return (
    <div style={{
      display: "flex", alignItems: "center", justifyContent: "space-between",
      padding: "16px 28px", borderBottom: `1px solid ${PALETTE.panelBorder}`, background: PALETTE.panel,
    }}>
      <div style={{
        display: "flex", alignItems: "center", gap: 8, background: PALETTE.bg, borderRadius: 10,
        padding: "8px 14px", width: 280, color: PALETTE.textDim, fontSize: 13,
      }}>
        <Search size={14} /> Search asset or file...
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
        <button style={{
          display: "flex", alignItems: "center", gap: 6, fontSize: 12.5, fontWeight: 700,
          background: PALETTE.brand, color: "#fff", border: "none", borderRadius: 10, padding: "9px 16px", cursor: "pointer",
        }}><RotateCw size={13} /> Rescan</button>
        <Bell size={17} color={PALETTE.textMid} />
        <div style={{
          width: 34, height: 34, borderRadius: 999, background: PALETTE.brand + "16",
          display: "flex", alignItems: "center", justifyContent: "center", fontWeight: 700, color: PALETTE.brand, fontSize: 13,
        }}>T6</div>
      </div>
    </div>
  );
}

export default function EcdatDashboardV2() {
  const [active, setActive] = useState("overview");
  const [systems, setSystems] = useState([
    { id: "demo", name: "Demo System (15-file sample)", data: DEMO_DATA },
  ]);
  const [activeSystemId, setActiveSystemId] = useState("demo");

  const activeSystem = systems.find((s) => s.id === activeSystemId) || systems[0];

  function handleScanComplete(name, result) {
    const id = `sys-${Date.now()}`;
    setSystems((prev) => [...prev, { id, name, data: result }]);
    setActiveSystemId(id);
    setActive("overview");
  }

  const currentTabLabel = active === "newscan" ? "New Scan" : TABS.find((t) => t.key === active)?.label;

  return (
    <div style={{ display: "flex", height: "100vh", background: PALETTE.bg, fontFamily: "'Segoe UI', -apple-system, sans-serif" }}>
      <Sidebar
        active={active} setActive={setActive}
        systems={systems} activeSystemId={activeSystemId} setActiveSystemId={setActiveSystemId}
      />
      <div style={{ flex: 1, display: "flex", flexDirection: "column", minWidth: 0 }}>
        <TopBar />
        <div style={{ flex: 1, overflowY: "auto", padding: 24 }}>
          <div style={{ marginBottom: 18, display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <div style={{ fontSize: 22, fontWeight: 800, color: PALETTE.textHi }}>{currentTabLabel}</div>
            {active !== "newscan" && (
              <div style={{ fontSize: 12, color: PALETTE.textDim, fontWeight: 600 }}>
                viewing: <span style={{ color: PALETTE.brand }}>{activeSystem.name}</span>
              </div>
            )}
          </div>
          {active === "overview" && <OverviewTab data={activeSystem.data} goToGraph={() => setActive("graph")} />}
          {active === "assets" && <AssetsTab assets={activeSystem.data.cbom.assets} />}
          {active === "graph" && <BlastRadiusGraph assets={activeSystem.data.cbom.assets} />}
          {active === "mosca" && <MoscaTab assets={activeSystem.data.cbom.assets} />}
          {active === "patches" && <PatchesTab patches={activeSystem.data.patches} />}
          {active === "newscan" && <NewScanTab onScanComplete={handleScanComplete} />}
        </div>
      </div>
    </div>
  );
}
