import { useState, useMemo } from "react";

// ── colour tokens (match original navy/teal palette) ─────────────────────────
const T = {
  navy900: "#06141b",
  teal800: "#0b2028",
  panel700: "#102933",
  elevated600: "#173441",
  border500: "#2b4854",
  textPrimary: "#e5eef2",
  textSecondary: "#b7c7cf",
  textMuted: "#80a2ad",
  success: "#57d090",
  info: "#44a0d8",
  warning: "#f6c431",
  risk: "#e57832",
  critical: "#ee5240",
  accentBlue: "#2d7fc3",
};

// ── seed data ─────────────────────────────────────────────────────────────────
const CVE_DATA = [
  { id:"CVE-2024-21762", asset:"FW-EDGE-01", cvss:9.8, epss:0.872, kev:true,  severity:"CRITICAL", status:"Unpatched",   priority:"Critical", published:"2024-02-09" },
  { id:"CVE-2023-44487", asset:"WEB-SRV-02", cvss:7.5, epss:0.681, kev:true,  severity:"HIGH",     status:"In progress", priority:"High",     published:"2023-10-10" },
  { id:"CVE-2024-3400",  asset:"FW-EDGE-01", cvss:10,  epss:0.945, kev:true,  severity:"CRITICAL", status:"Unpatched",   priority:"Critical", published:"2024-04-12" },
  { id:"CVE-2023-20198", asset:"NET-SW-03",  cvss:10,  epss:0.801, kev:true,  severity:"CRITICAL", status:"Unpatched",   priority:"Critical", published:"2023-10-16" },
  { id:"CVE-2024-6387",  asset:"SSH-BASTION",cvss:8.1, epss:0.543, kev:false, severity:"HIGH",     status:"In progress", priority:"High",     published:"2024-07-01" },
  { id:"CVE-2023-34362", asset:"DB-MSSQL-01",cvss:9.8, epss:0.924, kev:true,  severity:"CRITICAL", status:"Patched",     priority:"Critical", published:"2023-06-05" },
  { id:"CVE-2024-1709",  asset:"VPN-GW-01",  cvss:10,  epss:0.891, kev:true,  severity:"CRITICAL", status:"Patched",     priority:"Critical", published:"2024-02-21" },
  { id:"CVE-2023-4966",  asset:"CTX-NS-01",  cvss:9.4, epss:0.763, kev:true,  severity:"CRITICAL", status:"Unpatched",   priority:"Critical", published:"2023-10-10" },
  { id:"CVE-2024-20439", asset:"NET-SW-03",  cvss:9.8, epss:0.412, kev:false, severity:"CRITICAL", status:"Unpatched",   priority:"High",     published:"2024-03-27" },
  { id:"CVE-2023-46805", asset:"VPN-GW-01",  cvss:8.2, epss:0.605, kev:true,  severity:"HIGH",     status:"Patched",     priority:"High",     published:"2024-01-10" },
  { id:"CVE-2024-27198", asset:"BUILD-SRV",  cvss:9.8, epss:0.307, kev:false, severity:"CRITICAL", status:"Unpatched",   priority:"High",     published:"2024-03-04" },
  { id:"CVE-2023-42793", asset:"AD-DC-01",   cvss:9.8, epss:0.751, kev:true,  severity:"CRITICAL", status:"In progress", priority:"Critical", published:"2023-09-19" },
];

const CIS_CONTROLS = [
  {
    id:1, name:"Inventory & Control of Enterprise Assets",
    group:"Basic", score:62, target:85,
    subcontrols:[
      { id:"1.1", name:"Establish & maintain asset inventory",   status:"Implemented",    maturity:3 },
      { id:"1.2", name:"Address unauthorized assets",            status:"Partial",        maturity:2 },
      { id:"1.3", name:"Utilise DHCP logging",                   status:"Not Implemented",maturity:1 },
      { id:"1.4", name:"Use dynamic host config",                status:"Partial",        maturity:2 },
    ]
  },
  {
    id:2, name:"Inventory & Control of Software Assets",
    group:"Basic", score:55, target:80,
    subcontrols:[
      { id:"2.1", name:"Establish & maintain SW inventory",      status:"Implemented",    maturity:3 },
      { id:"2.2", name:"Ensure authorized SW is whitelisted",    status:"Not Implemented",maturity:1 },
      { id:"2.3", name:"Address unauthorized SW",                status:"Partial",        maturity:2 },
    ]
  },
  {
    id:3, name:"Data Protection",
    group:"Basic", score:40, target:75,
    subcontrols:[
      { id:"3.1", name:"Establish & maintain data management",   status:"Partial",        maturity:2 },
      { id:"3.2", name:"Establish & maintain data inventory",    status:"Not Implemented",maturity:1 },
      { id:"3.3", name:"Configure data access control lists",    status:"Partial",        maturity:2 },
      { id:"3.4", name:"Enforce data retention",                 status:"Not Implemented",maturity:1 },
    ]
  },
  {
    id:4, name:"Secure Configuration of Enterprise Assets",
    group:"Basic", score:70, target:90,
    subcontrols:[
      { id:"4.1", name:"Establish secure configuration process", status:"Implemented",    maturity:3 },
      { id:"4.2", name:"Establish & maintain secure config",     status:"Implemented",    maturity:3 },
      { id:"4.3", name:"Configure auto session locking",         status:"Implemented",    maturity:3 },
      { id:"4.4", name:"Implement & manage firewall on servers", status:"Partial",        maturity:2 },
    ]
  },
  {
    id:5, name:"Account Management",
    group:"Basic", score:75, target:90,
    subcontrols:[
      { id:"5.1", name:"Establish & maintain an inventory",      status:"Implemented",    maturity:3 },
      { id:"5.2", name:"Use unique passwords",                   status:"Implemented",    maturity:3 },
      { id:"5.3", name:"Disable dormant accounts",               status:"Partial",        maturity:2 },
      { id:"5.4", name:"Restrict administrator privileges",      status:"Partial",        maturity:2 },
    ]
  },
  {
    id:6, name:"Access Control Management",
    group:"Basic", score:58, target:85,
    subcontrols:[
      { id:"6.1", name:"Establish access granting process",      status:"Implemented",    maturity:3 },
      { id:"6.2", name:"Establish access revoking process",      status:"Partial",        maturity:2 },
      { id:"6.3", name:"Require MFA for externally-exposed apps",status:"Partial",        maturity:2 },
      { id:"6.4", name:"Require MFA for remote network access",  status:"Not Implemented",maturity:1 },
    ]
  },
  {
    id:7, name:"Continuous Vulnerability Management",
    group:"Foundational", score:50, target:80,
    subcontrols:[
      { id:"7.1", name:"Establish & maintain vulnerability mgmt",status:"Partial",        maturity:2 },
      { id:"7.2", name:"Establish & maintain remediation process",status:"Partial",       maturity:2 },
      { id:"7.3", name:"Perform automated OS patch management",  status:"Not Implemented",maturity:1 },
      { id:"7.4", name:"Perform automated app patch management", status:"Not Implemented",maturity:1 },
    ]
  },
  {
    id:8, name:"Audit Log Management",
    group:"Foundational", score:45, target:70,
    subcontrols:[
      { id:"8.1", name:"Establish & maintain audit log mgmt",    status:"Partial",        maturity:2 },
      { id:"8.2", name:"Collect audit logs",                     status:"Partial",        maturity:2 },
      { id:"8.3", name:"Ensure adequate audit log storage",      status:"Not Implemented",maturity:1 },
    ]
  },
  {
    id:9, name:"Email & Web Browser Protections",
    group:"Foundational", score:60, target:75,
    subcontrols:[
      { id:"9.1", name:"Ensure use of DNS filtering services",   status:"Implemented",    maturity:3 },
      { id:"9.2", name:"Use DNS filtering services",             status:"Implemented",    maturity:3 },
      { id:"9.3", name:"Maintain & enforce network-based URL filters",status:"Partial",   maturity:2 },
    ]
  },
  {
    id:10, name:"Malware Defences",
    group:"Foundational", score:80, target:90,
    subcontrols:[
      { id:"10.1", name:"Deploy & maintain anti-malware software",status:"Implemented",   maturity:3 },
      { id:"10.2", name:"Configure automatic anti-malware scans", status:"Implemented",   maturity:3 },
      { id:"10.3", name:"Disable autorun & autoplay for removable media",status:"Implemented",maturity:3 },
    ]
  },
  {
    id:11, name:"Data Recovery",
    group:"Foundational", score:55, target:80,
    subcontrols:[
      { id:"11.1", name:"Establish & maintain data recovery process",status:"Partial",    maturity:2 },
      { id:"11.2", name:"Perform automated backups",              status:"Implemented",   maturity:3 },
      { id:"11.3", name:"Protect recovery data",                  status:"Partial",       maturity:2 },
    ]
  },
  {
    id:12, name:"Network Infrastructure Management",
    group:"Foundational", score:48, target:75,
    subcontrols:[
      { id:"12.1", name:"Ensure network infrastructure up-to-date",status:"Partial",      maturity:2 },
      { id:"12.2", name:"Establish & maintain secure network arch",status:"Not Implemented",maturity:1},
      { id:"12.3", name:"Securely manage network infrastructure", status:"Partial",       maturity:2 },
    ]
  },
];

const NIS2_REQUIREMENTS = [
  { id:"NIS2-1", area:"Risk Management",           status:"Compliant",      progress:90, dueDate:"2024-12-31", owner:"CISO" },
  { id:"NIS2-2", area:"Incident Handling",          status:"Partial",        progress:65, dueDate:"2025-03-31", owner:"SOC Lead" },
  { id:"NIS2-3", area:"Business Continuity",        status:"Partial",        progress:55, dueDate:"2025-06-30", owner:"IT Manager" },
  { id:"NIS2-4", area:"Supply Chain Security",      status:"Non-compliant",  progress:25, dueDate:"2025-09-30", owner:"Procurement" },
  { id:"NIS2-5", area:"Cryptography",               status:"Compliant",      progress:85, dueDate:"2024-12-31", owner:"Security Arch" },
  { id:"NIS2-6", area:"Access Control",             status:"Partial",        progress:60, dueDate:"2025-03-31", owner:"IAM Team" },
  { id:"NIS2-7", area:"Multi-factor Authentication",status:"Non-compliant",  progress:30, dueDate:"2025-01-31", owner:"IAM Team" },
  { id:"NIS2-8", area:"Vulnerability Handling",     status:"Partial",        progress:50, dueDate:"2025-06-30", owner:"CISO" },
];

// ── helpers ───────────────────────────────────────────────────────────────────
const severityColor = s => ({ CRITICAL:T.critical, HIGH:T.risk, MEDIUM:T.warning, LOW:T.info }[s] || T.textMuted);
const statusColor   = s => ({ "Unpatched":T.critical, "In progress":T.warning, "Patched":T.success, "Irrelevant":T.textMuted }[s] || T.textMuted);
const compColor     = s => ({ "Compliant":T.success, "Partial":T.warning, "Non-compliant":T.critical }[s] || T.textMuted);
const maturityLabel = m => (["","Initial","Developing","Defined","Managed","Optimised"][m] || "-");
const maturityColor = m => ([T.textMuted,T.critical,T.risk,T.warning,T.info,T.success][m] || T.textMuted);

// ── sub-components ────────────────────────────────────────────────────────────

function Badge({ label, color }) {
  return (
    <span style={{
      display:"inline-block", padding:"2px 7px", borderRadius:3, fontSize:11, fontWeight:600,
      color, border:`1px solid ${color}33`, background:`${color}18`, letterSpacing:.3,
    }}>{label}</span>
  );
}

function ScoreBar({ value, target }) {
  const pct = Math.min(100, value);
  const color = value >= target ? T.success : value >= target * 0.7 ? T.warning : T.critical;
  return (
    <div style={{ display:"flex", alignItems:"center", gap:8, flex:1 }}>
      <div style={{ flex:1, background:T.border500, borderRadius:3, height:6, position:"relative", overflow:"hidden" }}>
        <div style={{ width:`${pct}%`, height:"100%", background:color, borderRadius:3, transition:"width .4s" }} />
        <div style={{ position:"absolute", top:0, left:`${target}%`, width:2, height:"100%", background:T.textMuted, opacity:.7 }} />
      </div>
      <span style={{ fontSize:12, color, fontWeight:600, minWidth:32 }}>{value}%</span>
    </div>
  );
}

function KpiCard({ label, value, caption, color }) {
  return (
    <div style={{
      background:T.elevated600, border:`1px solid ${T.border500}`, borderRadius:6, padding:"14px 16px",
      borderTop:`2px solid ${color}`,
    }}>
      <div style={{ fontSize:11, color:T.textMuted, textTransform:"uppercase", letterSpacing:.8, marginBottom:6 }}>{label}</div>
      <div style={{ fontSize:28, fontWeight:700, color, lineHeight:1 }}>{value}</div>
      <div style={{ fontSize:11, color:T.textSecondary, marginTop:5 }}>{caption}</div>
    </div>
  );
}

// ── views ─────────────────────────────────────────────────────────────────────

function CvePriorityView() {
  const [selected, setSelected] = useState(CVE_DATA[0].id);
  const [statusFilter, setStatusFilter] = useState("All");

  const visible = CVE_DATA.filter(c => statusFilter === "All" || c.status === statusFilter);
  const top10   = [...visible].sort((a,b) => b.cvss - a.cvss || b.epss - a.epss).slice(0,10);
  const item    = CVE_DATA.find(c => c.id === selected) || CVE_DATA[0];

  const kpis = [
    { label:"Critical",       value: CVE_DATA.filter(c=>c.severity==="CRITICAL").length,   caption:"Requires review",    color:T.critical },
    { label:"KEV Active",     value: CVE_DATA.filter(c=>c.kev && c.status!=="Patched").length, caption:"Known exploited",  color:T.info },
    { label:"Patched",        value: CVE_DATA.filter(c=>c.status==="Patched").length,       caption:"This period",        color:T.success },
    { label:"In Progress",    value: CVE_DATA.filter(c=>c.status==="In progress").length,   caption:"Remediation active", color:T.warning },
  ];

  const sel = s => ({ border:`1px solid ${T.border500}`,borderRadius:4,background:T.elevated600,color:T.textSecondary,padding:"4px 8px",fontSize:12 });

  return (
    <div style={{ display:"flex", gap:16, flexDirection:"column" }}>
      {/* KPIs */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:12 }}>
        {kpis.map(k => <KpiCard key={k.label} {...k} />)}
      </div>

      {/* filter */}
      <div style={{ display:"flex", gap:8, alignItems:"center" }}>
        <span style={{ fontSize:12, color:T.textMuted }}>Status:</span>
        {["All","Unpatched","In progress","Patched"].map(s => (
          <button key={s} onClick={()=>setStatusFilter(s)} style={{
            padding:"3px 10px", borderRadius:4, fontSize:11, cursor:"pointer",
            background: statusFilter===s ? T.accentBlue : "transparent",
            color: statusFilter===s ? "#fff" : T.textSecondary,
            border:`1px solid ${statusFilter===s ? T.accentBlue : T.border500}`,
          }}>{s}</button>
        ))}
        <span style={{ marginLeft:"auto", fontSize:11, color:T.textMuted }}>Showing top {top10.length} of {visible.length}</span>
      </div>

      {/* table + details */}
      <div style={{ display:"grid", gridTemplateColumns:"1fr 300px", gap:14 }}>
        {/* table */}
        <div style={{ background:T.panel700, border:`1px solid ${T.border500}`, borderRadius:6, overflow:"hidden" }}>
          <table style={{ width:"100%", borderCollapse:"collapse", fontSize:12 }}>
            <thead>
              <tr style={{ background:T.elevated600, color:T.textMuted, textAlign:"left" }}>
                {["#","CVE ID","Asset","CVSS","EPSS","KEV","Status"].map(h=>(
                  <th key={h} style={{ padding:"8px 10px", fontWeight:600, fontSize:10, letterSpacing:.6, textTransform:"uppercase", borderBottom:`1px solid ${T.border500}` }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {top10.map((row,i)=>(
                <tr key={row.id} onClick={()=>setSelected(row.id)} style={{
                  cursor:"pointer",
                  background: selected===row.id ? `${T.accentBlue}22` : "transparent",
                  borderLeft: selected===row.id ? `2px solid ${T.accentBlue}` : "2px solid transparent",
                  transition:"background .15s",
                }}>
                  <td style={{ padding:"7px 10px", color:T.textMuted }}>{i+1}</td>
                  <td style={{ padding:"7px 10px", color:T.info, fontFamily:"monospace", fontSize:11 }}>{row.id}</td>
                  <td style={{ padding:"7px 10px", color:T.textSecondary }}>{row.asset}</td>
                  <td style={{ padding:"7px 10px" }}><Badge label={row.cvss} color={severityColor(row.severity)} /></td>
                  <td style={{ padding:"7px 10px" }}><span style={{ color:T.info }}>{row.epss.toFixed(3)}</span></td>
                  <td style={{ padding:"7px 10px" }}><Badge label={row.kev?"Yes":"No"} color={row.kev?T.critical:T.textMuted} /></td>
                  <td style={{ padding:"7px 10px" }}><Badge label={row.status} color={statusColor(row.status)} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* details panel */}
        <div style={{ background:T.panel700, border:`1px solid ${T.border500}`, borderRadius:6, padding:14 }}>
          <div style={{ fontFamily:"monospace", fontSize:13, color:T.info, marginBottom:8 }}>{item.id}</div>
          <div style={{ marginBottom:12 }}>
            <Badge label={item.severity} color={severityColor(item.severity)} />
            {" "}<Badge label={item.status} color={statusColor(item.status)} />
          </div>
          {[
            ["Asset",     item.asset],
            ["CVSS Score",item.cvss],
            ["EPSS",      item.epss.toFixed(3)],
            ["KEV",       item.kev?"Present in CISA KEV":"Not in KEV"],
            ["Published", item.published],
            ["Priority",  item.priority],
          ].map(([k,v])=>(
            <div key={k} style={{ display:"flex", justifyContent:"space-between", padding:"5px 0", borderBottom:`1px solid ${T.border500}20` }}>
              <span style={{ fontSize:11, color:T.textMuted }}>{k}</span>
              <span style={{ fontSize:12, color:T.textSecondary, fontWeight:500 }}>{v}</span>
            </div>
          ))}
          {item.kev && (
            <div style={{ marginTop:12, padding:8, background:`${T.critical}18`, border:`1px solid ${T.critical}44`, borderRadius:4, fontSize:11, color:T.critical }}>
              ⚠ Known Exploited — immediate remediation required
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function CisComplianceView() {
  const [expandedControl, setExpandedControl] = useState(null);
  const [groupFilter, setGroupFilter] = useState("All");

  const groups = ["All","Basic","Foundational","Organizational"];
  const filtered = CIS_CONTROLS.filter(c => groupFilter==="All" || c.group===groupFilter);

  const overall = Math.round(CIS_CONTROLS.reduce((s,c)=>s+c.score,0)/CIS_CONTROLS.length);
  const implemented = CIS_CONTROLS.flatMap(c=>c.subcontrols).filter(s=>s.status==="Implemented").length;
  const total       = CIS_CONTROLS.flatMap(c=>c.subcontrols).length;
  const partial     = CIS_CONTROLS.flatMap(c=>c.subcontrols).filter(s=>s.status==="Partial").length;
  const notImpl     = CIS_CONTROLS.flatMap(c=>c.subcontrols).filter(s=>s.status==="Not Implemented").length;

  return (
    <div style={{ display:"flex", gap:16, flexDirection:"column" }}>
      {/* KPIs */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:12 }}>
        <KpiCard label="Overall Score"      value={`${overall}%`} caption="Avg. across controls"    color={overall>=70?T.success:overall>=50?T.warning:T.critical} />
        <KpiCard label="Implemented"        value={implemented}   caption={`of ${total} sub-controls`} color={T.success} />
        <KpiCard label="Partial"            value={partial}       caption="Needs improvement"       color={T.warning} />
        <KpiCard label="Not Implemented"    value={notImpl}       caption="Gaps to address"         color={T.critical} />
      </div>

      {/* group filter */}
      <div style={{ display:"flex", gap:8, alignItems:"center" }}>
        <span style={{ fontSize:12, color:T.textMuted }}>IG Group:</span>
        {groups.map(g=>(
          <button key={g} onClick={()=>setGroupFilter(g)} style={{
            padding:"3px 10px", borderRadius:4, fontSize:11, cursor:"pointer",
            background: groupFilter===g ? T.accentBlue : "transparent",
            color: groupFilter===g ? "#fff" : T.textSecondary,
            border:`1px solid ${groupFilter===g ? T.accentBlue : T.border500}`,
          }}>{g}</button>
        ))}
      </div>

      {/* controls list */}
      <div style={{ display:"flex", flexDirection:"column", gap:6 }}>
        {filtered.map(ctrl => {
          const open = expandedControl === ctrl.id;
          const scoreColor = ctrl.score >= ctrl.target ? T.success : ctrl.score >= ctrl.target*0.7 ? T.warning : T.critical;
          return (
            <div key={ctrl.id} style={{ background:T.panel700, border:`1px solid ${T.border500}`, borderRadius:6, overflow:"hidden" }}>
              <div
                onClick={()=>setExpandedControl(open?null:ctrl.id)}
                style={{ display:"flex", alignItems:"center", gap:12, padding:"10px 14px", cursor:"pointer",
                  background: open ? `${T.accentBlue}18` : "transparent",
                  borderLeft:`3px solid ${scoreColor}`,
                }}
              >
                <span style={{ width:20, fontSize:11, color:T.textMuted, fontWeight:600 }}>{ctrl.id}</span>
                <span style={{ flex:1, fontSize:13, color:T.textPrimary }}>{ctrl.name}</span>
                <Badge label={ctrl.group} color={ctrl.group==="Basic"?T.info:ctrl.group==="Foundational"?T.warning:T.textMuted} />
                <div style={{ width:180, display:"flex", alignItems:"center", gap:8 }}>
                  <ScoreBar value={ctrl.score} target={ctrl.target} />
                </div>
                <span style={{ fontSize:11, color:T.textMuted, marginLeft:4 }}>Target: {ctrl.target}%</span>
                <span style={{ fontSize:12, color: open?T.accentBlue:T.textMuted, marginLeft:8 }}>{open?"▲":"▼"}</span>
              </div>

              {open && (
                <div style={{ padding:"0 14px 12px 14px" }}>
                  <div style={{ borderTop:`1px solid ${T.border500}`, paddingTop:10, marginBottom:8 }} />
                  <table style={{ width:"100%", borderCollapse:"collapse", fontSize:11 }}>
                    <thead>
                      <tr style={{ color:T.textMuted }}>
                        {["ID","Sub-control","Status","Maturity"].map(h=>(
                          <th key={h} style={{ padding:"4px 8px", textAlign:"left", fontWeight:600, fontSize:10, letterSpacing:.5, textTransform:"uppercase" }}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {ctrl.subcontrols.map(sc=>(
                        <tr key={sc.id} style={{ borderTop:`1px solid ${T.border500}20` }}>
                          <td style={{ padding:"5px 8px", color:T.textMuted, fontFamily:"monospace" }}>{sc.id}</td>
                          <td style={{ padding:"5px 8px", color:T.textSecondary }}>{sc.name}</td>
                          <td style={{ padding:"5px 8px" }}>
                            <Badge label={sc.status}
                              color={sc.status==="Implemented"?T.success:sc.status==="Partial"?T.warning:T.critical} />
                          </td>
                          <td style={{ padding:"5px 8px" }}>
                            <span style={{ color:maturityColor(sc.maturity), fontSize:11, fontWeight:600 }}>
                              L{sc.maturity} {maturityLabel(sc.maturity)}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Nis2View() {
  const compliant  = NIS2_REQUIREMENTS.filter(r=>r.status==="Compliant").length;
  const partial    = NIS2_REQUIREMENTS.filter(r=>r.status==="Partial").length;
  const nonComp    = NIS2_REQUIREMENTS.filter(r=>r.status==="Non-compliant").length;

  return (
    <div style={{ display:"flex", gap:16, flexDirection:"column" }}>
      <div style={{ display:"grid", gridTemplateColumns:"repeat(3,1fr)", gap:12 }}>
        <KpiCard label="Compliant"      value={compliant} caption={`of ${NIS2_REQUIREMENTS.length} requirements`} color={T.success} />
        <KpiCard label="Partial"        value={partial}   caption="Needs improvement"    color={T.warning} />
        <KpiCard label="Non-compliant"  value={nonComp}   caption="Immediate attention"  color={T.critical} />
      </div>

      <div style={{ background:T.panel700, border:`1px solid ${T.border500}`, borderRadius:6, overflow:"hidden" }}>
        <div style={{ padding:"10px 14px", borderBottom:`1px solid ${T.border500}`, fontSize:11, color:T.textMuted, fontWeight:600, letterSpacing:.6, textTransform:"uppercase" }}>
          NIS2 Article 21 — Security Measures
        </div>
        <table style={{ width:"100%", borderCollapse:"collapse", fontSize:12 }}>
          <thead>
            <tr style={{ background:T.elevated600, color:T.textMuted, textAlign:"left" }}>
              {["Requirement Area","Status","Progress","Due Date","Owner"].map(h=>(
                <th key={h} style={{ padding:"8px 12px", fontWeight:600, fontSize:10, letterSpacing:.6, textTransform:"uppercase", borderBottom:`1px solid ${T.border500}` }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {NIS2_REQUIREMENTS.map(req=>(
              <tr key={req.id} style={{ borderTop:`1px solid ${T.border500}20` }}>
                <td style={{ padding:"8px 12px", color:T.textPrimary }}>{req.area}</td>
                <td style={{ padding:"8px 12px" }}><Badge label={req.status} color={compColor(req.status)} /></td>
                <td style={{ padding:"8px 12px", width:180 }}>
                  <div style={{ display:"flex", alignItems:"center", gap:8 }}>
                    <div style={{ flex:1, background:T.border500, borderRadius:3, height:5 }}>
                      <div style={{ width:`${req.progress}%`, height:"100%", background:compColor(req.status), borderRadius:3 }} />
                    </div>
                    <span style={{ fontSize:11, color:T.textMuted, minWidth:28 }}>{req.progress}%</span>
                  </div>
                </td>
                <td style={{ padding:"8px 12px", color:T.textSecondary, fontSize:11 }}>{req.dueDate}</td>
                <td style={{ padding:"8px 12px", color:T.textMuted, fontSize:11 }}>{req.owner}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function OverviewView() {
  const cisOverall = Math.round(CIS_CONTROLS.reduce((s,c)=>s+c.score,0)/CIS_CONTROLS.length);
  const nis2Overall = Math.round(NIS2_REQUIREMENTS.reduce((s,r)=>s+r.progress,0)/NIS2_REQUIREMENTS.length);
  const activeCves = CVE_DATA.filter(c=>c.status!=="Patched").length;
  const kevActive  = CVE_DATA.filter(c=>c.kev && c.status!=="Patched").length;

  const riskItems = [
    { label:"CVE-2024-3400 — FW-EDGE-01 (CVSS 10, KEV)", severity:"CRITICAL" },
    { label:"CVE-2023-20198 — NET-SW-03 (CVSS 10, KEV)", severity:"CRITICAL" },
    { label:"CVE-2023-4966 — CTX-NS-01 (CVSS 9.4, KEV)",  severity:"CRITICAL" },
    { label:"NIS2: Multi-factor Authentication — 30% progress", severity:"HIGH" },
    { label:"NIS2: Supply Chain Security — 25% progress",  severity:"HIGH" },
    { label:"CIS #3 Data Protection — 40% (target 75%)",  severity:"HIGH" },
    { label:"CIS #8 Audit Log Management — 45% (target 70%)", severity:"MEDIUM" },
  ];

  return (
    <div style={{ display:"flex", gap:16, flexDirection:"column" }}>
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:12 }}>
        <KpiCard label="Active CVEs"       value={activeCves}        caption="Unpatched exposure"   color={activeCves>5?T.critical:T.warning} />
        <KpiCard label="KEV Exposure"      value={kevActive}         caption="Known exploited, open" color={T.critical} />
        <KpiCard label="CIS Score"         value={`${cisOverall}%`}  caption="Avg. control maturity" color={cisOverall>=70?T.success:T.warning} />
        <KpiCard label="NIS2 Readiness"    value={`${nis2Overall}%`} caption="Article 21 progress"   color={nis2Overall>=70?T.success:T.warning} />
      </div>

      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:14 }}>
        {/* CIS heat bar */}
        <div style={{ background:T.panel700, border:`1px solid ${T.border500}`, borderRadius:6, padding:14 }}>
          <div style={{ fontSize:11, color:T.textMuted, fontWeight:600, letterSpacing:.7, textTransform:"uppercase", marginBottom:12 }}>CIS Controls — Score vs Target</div>
          <div style={{ display:"flex", flexDirection:"column", gap:7 }}>
            {CIS_CONTROLS.slice(0,8).map(c => (
              <div key={c.id} style={{ display:"flex", alignItems:"center", gap:10 }}>
                <span style={{ width:18, fontSize:10, color:T.textMuted, textAlign:"right" }}>{c.id}</span>
                <span style={{ width:160, fontSize:11, color:T.textSecondary, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>{c.name}</span>
                <ScoreBar value={c.score} target={c.target} />
              </div>
            ))}
          </div>
        </div>

        {/* top risks */}
        <div style={{ background:T.panel700, border:`1px solid ${T.border500}`, borderRadius:6, padding:14 }}>
          <div style={{ fontSize:11, color:T.textMuted, fontWeight:600, letterSpacing:.7, textTransform:"uppercase", marginBottom:12 }}>Top Risk Items</div>
          <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
            {riskItems.map((r,i) => (
              <div key={i} style={{ display:"flex", gap:8, alignItems:"flex-start" }}>
                <div style={{ width:8, height:8, borderRadius:"50%", background:severityColor(r.severity), marginTop:3, flexShrink:0 }} />
                <span style={{ fontSize:12, color:T.textSecondary, lineHeight:1.4 }}>{r.label}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── main shell ────────────────────────────────────────────────────────────────
export default function App() {
  const [view, setView] = useState("overview");

  const navItems = [
    { id:"overview",   label:"Overview" },
    { id:"cve",        label:"CVE Priority" },
    { id:"cis",        label:"CIS Controls" },
    { id:"nis2",       label:"NIS2 Compliance" },
  ];

  const viewTitles = {
    overview: { title:"Situational Overview",      sub:"Combined cyber & compliance picture" },
    cve:      { title:"Prioritised CVEs",           sub:"Sorted by CVSS, EPSS, KEV & asset context" },
    cis:      { title:"CIS Controls Assessment",    sub:"Implementation & maturity across CIS v8 controls" },
    nis2:     { title:"NIS2 Compliance Tracker",    sub:"Article 21 security measure readiness" },
  };

  const now = new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"});

  return (
    <div style={{
      display:"grid", gridTemplateColumns:"160px 1fr",
      minHeight:"100vh",
      background: `radial-gradient(circle at 18% 2%, rgba(45,127,195,.12), transparent 29%), linear-gradient(180deg,#071923 0%,${T.navy900} 62%)`,
      color:T.textPrimary,
      fontFamily:"'IBM Plex Sans','Segoe UI',Arial,sans-serif",
      fontSize:14,
    }}>
      {/* sidebar */}
      <nav style={{
        display:"flex", flexDirection:"column", gap:4, padding:"10px 8px 12px",
        borderRight:`1px solid ${T.border500}`,
        background:`linear-gradient(180deg,rgba(45,127,195,.1),transparent 190px),linear-gradient(180deg,#09202a,#071821)`,
        position:"sticky", top:0, height:"100vh",
      }}>
        <div style={{
          display:"flex", alignItems:"center", gap:7, padding:"0 4px 10px", marginBottom:6,
          borderBottom:`1px solid rgba(43,72,84,.72)`,
        }}>
          <div style={{
            width:18, height:18, borderRadius:"50%", flexShrink:0,
            display:"grid", placeItems:"center",
            border:"1px solid rgba(72,165,255,.56)", background:"rgba(45,127,195,.12)",
            color:"#9bd4ff", fontSize:10,
          }}>⬡</div>
          <div>
            <div style={{ fontSize:11, color:T.textPrimary, fontWeight:700, lineHeight:1.1 }}>Cyber Display</div>
            <div style={{ fontSize:9, color:T.textMuted }}>Situational view</div>
          </div>
        </div>

        {navItems.map(item => (
          <button key={item.id} onClick={()=>setView(item.id)} style={{
            display:"flex", alignItems:"center", gap:10, padding:"0 10px",
            minHeight:32, border:"1px solid transparent", borderRadius:4,
            background: view===item.id ? "rgba(45,127,195,.18)" : "transparent",
            color: view===item.id ? T.textPrimary : T.textSecondary,
            fontSize:11, fontWeight:500, cursor:"pointer", textAlign:"left",
            borderLeft: view===item.id ? `2px solid #48a5ff` : "2px solid transparent",
          }}>
            {item.label}
          </button>
        ))}

        <div style={{ marginTop:"auto", paddingTop:12, borderTop:`1px solid ${T.border500}40` }}>
          <div style={{ display:"flex", alignItems:"center", gap:7, padding:"0 6px" }}>
            <div style={{ width:24, height:24, borderRadius:"50%", background:T.elevated600, display:"grid", placeItems:"center", fontSize:10, color:T.textMuted }}>A</div>
            <div>
              <div style={{ fontSize:10, fontWeight:600, color:T.textPrimary }}>Analyst</div>
              <div style={{ fontSize:9, color:T.textMuted }}>SOC Team</div>
            </div>
          </div>
        </div>
      </nav>

      {/* main workspace */}
      <main style={{ padding:"0 0 40px 0", overflowY:"auto" }}>
        <header style={{
          display:"flex", justifyContent:"space-between", alignItems:"flex-start",
          padding:"20px 24px 16px", borderBottom:`1px solid ${T.border500}40`,
          position:"sticky", top:0, zIndex:10,
          background:`rgba(6,20,27,.92)`, backdropFilter:"blur(4px)",
        }}>
          <div>
            <h1 style={{ margin:0, fontSize:18, fontWeight:600, color:T.textPrimary }}>{viewTitles[view].title}</h1>
            <p style={{ margin:"3px 0 0", fontSize:12, color:T.textMuted }}>{viewTitles[view].sub}</p>
          </div>
          <div style={{ display:"flex", alignItems:"center", gap:10 }}>
            <span style={{ fontSize:11, color:T.textMuted }}>Last updated: {now}</span>
            <button style={{
              padding:"5px 12px", borderRadius:4, border:`1px solid ${T.border500}`,
              background:T.elevated600, color:T.textSecondary, fontSize:11, cursor:"pointer",
            }}>⟳ Refresh</button>
          </div>
        </header>

        <div style={{ padding:"20px 24px" }}>
          {view==="overview" && <OverviewView />}
          {view==="cve"      && <CvePriorityView />}
          {view==="cis"      && <CisComplianceView />}
          {view==="nis2"     && <Nis2View />}
        </div>
      </main>
    </div>
  );
}
