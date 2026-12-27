import React, { useState } from 'react';
import { MalwareSample } from '../types';
import { CheckCircle2, ShieldAlert, Filter, Search, ShieldCheck } from 'lucide-react';

interface DetectionVendorGridProps {
  selectedSample: MalwareSample;
}

export interface SecurityVendor {
  name: string;
  category: 'Major Antivirus' | 'EDR Endpoint' | 'Cloud Sandbox' | 'AI Neural Model' | 'Memory Scanner';
  detected: boolean;
  resultName?: string;
  updateDate: string;
}

export const DetectionVendorGrid: React.FC<DetectionVendorGridProps> = ({ selectedSample }) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [filterCategory, setFilterCategory] = useState<'ALL' | 'MALICIOUS' | 'UNDETECTED'>('ALL');

  // Generating a comprehensive list of security vendors matching VirusTotal
  const generateVendorList = (sample: MalwareSample): SecurityVendor[] => {
    if (!sample) return [];
    const isClean = sample.severity === 'Clean' || sample.threatScore === 0 || sample.detectedVendorsCount === 0;
    const family = sample.detectedFamily;
    const baseVendors: { name: string; category: SecurityVendor['category']; detected: boolean; resultName?: string }[] = [
      { name: 'AegisDeepAI (Neural)', category: 'AI Neural Model', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `DeepNeural.${family}.v4` },
      { name: 'Volatility 3 Memory Engine', category: 'Memory Scanner', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `RAM.Inject.${family}` },
      { name: 'CrowdStrike Falcon', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32.${family}.Falcon` },
      { name: 'Microsoft Defender', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan:Win32/${family}.A!ms` },
      { name: 'Kaspersky', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `HEUR:Trojan.Win32.${family}.gen` },
      { name: 'Bitdefender', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Gen:Variant.Trojan.${family}.1` },
      { name: 'SentinelOne', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Static.AI.${family}` },
      { name: 'Palo Alto Networks', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `WildFire.${family}` },
      { name: 'Sophos Intercept X', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Troj/${family}-Gen` },
      { name: 'Trend Micro', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `TROJ_${family}.SM` },
      { name: 'Malwarebytes', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Malware.${family}` },
      { name: 'Fortinet', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `W32/${family}.A!tr` },
      { name: 'ESET-NOD32', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32/${family}.Gen.A` },
      { name: 'Avast', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32:${family}-[Trj]` },
      { name: 'AVG', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32:${family}-[Trj]` },
      { name: 'Symantec (Broadcom)', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family}` },
      { name: 'McAfee VirusScan', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Artemis!${sample.sha256?.slice(0, 8) || '00000000'}` },
      { name: 'FireEye (Trellix)', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Exploit.Win32.${family}` },
      { name: 'Check Point SandBlast', category: 'Cloud Sandbox', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Heuristic.${family}` },
      { name: 'Cisco Talos', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win.${family}.Talos` },
      { name: 'YARA Signature Engine', category: 'Memory Scanner', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Rule_${family}_MemorySignature` },
      { name: 'AhnLab-V3', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan/Win.${family}` },
      { name: 'F-Secure', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan:W32/${family}` },
      { name: 'GData', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32.Trojan.${family}` },
      { name: 'K7AntiVirus', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Riskware.${family}` },
      { name: 'Sangfor Engine', category: 'Cloud Sandbox', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Malware.Win32.${family}` },
      { name: 'Tencent BG', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32.Trojan.${family}` },
      { name: 'VBA32', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family}` },
      { name: 'Zscaler', category: 'Cloud Sandbox', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32.${family}.Cloud` },
      { name: 'ZoneAlarm', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Heur.${family}` },
      { name: 'Acronis Cyber Protection', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Static.AI.${family}` },
      { name: 'Alibaba Cloud Security', category: 'Cloud Sandbox', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family}` },
      { name: 'Arcabit', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family}` },
      { name: 'Baidu Security', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32.${family}` },
      { name: 'ClamAV Enterprise', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win.Malware.${family}-12984` },
      { name: 'Comodo', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Unclassified.Malware` },
      { name: 'Cybereason', category: 'EDR Endpoint', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win.Execution.${family}` },
      { name: 'DrWeb', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.PBD.${family}` },
      { name: 'Emsisoft', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family} (B)` },
      { name: 'Huorong Security', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan/Win32.${family}` },
      { name: 'Ikarus', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.Win32.${family}` },
      { name: 'Jiangmin', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family}` },
      { name: 'Kingsoft', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Win32.Troj.${family}` },
      { name: 'MAX AI Engine', category: 'AI Neural Model', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `malware (AI score: 98%)` },
      { name: 'NANO-Antivirus', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Marker.Trojan.${family}` },
      { name: 'QuickHeal', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.${family}.S1` },
      { name: 'Rising', category: 'Major Antivirus', detected: !isClean, resultName: isClean ? 'Clean / Undetected' : `Trojan.Win32.${family}` },

      // Clean / Undetected Engines for realistic VirusTotal consensus
      { name: 'Avira Enterprise', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
      { name: 'Google Safe Browsing', category: 'Cloud Sandbox', detected: false, resultName: 'Clean / Safe' },
      { name: 'Gridinsoft', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
      { name: 'Luminate AI Sandbox', category: 'Cloud Sandbox', detected: false, resultName: 'Clean / Safe' },
      { name: 'MicroWorld-eScan', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
      { name: 'SUPERAntiSpyware', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
      { name: 'TACHYON Core', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
      { name: 'Trapmine Sandbox', category: 'Cloud Sandbox', detected: false, resultName: 'Clean / Safe' },
      { name: 'VIPRE Security', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
      { name: 'Xcitium Cloud', category: 'Cloud Sandbox', detected: false, resultName: 'Clean / Safe' },
      { name: 'Zillya!', category: 'Major Antivirus', detected: false, resultName: 'Clean / Safe' },
    ];

    return baseVendors.map(v => ({
      ...v,
      updateDate: '2026-07-28'
    }));
  };

  const vendors = generateVendorList(selectedSample);
  const detectedCount = vendors.filter(v => v.detected).length;
  const cleanCount = vendors.length - detectedCount;

  const filteredVendors = vendors.filter(v => {
    const matchesQuery = v.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (v.resultName && v.resultName.toLowerCase().includes(searchQuery.toLowerCase())) ||
      v.category.toLowerCase().includes(searchQuery.toLowerCase());
    if (filterCategory === 'MALICIOUS') return matchesQuery && v.detected;
    if (filterCategory === 'UNDETECTED') return matchesQuery && !v.detected;
    return matchesQuery;
  });

  return (
    <div className="space-y-4">
      {/* Top Filter & Search Controls */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 bg-slate-900/90 border border-slate-800 p-4 rounded-xl">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search security vendor (e.g. Microsoft Defender, CrowdStrike, Kaspersky)..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-sans placeholder:text-slate-500"
          />
        </div>

        <div className="flex items-center space-x-2 text-xs font-sans">
          <span className="text-slate-400 text-xs flex items-center space-x-1 mr-1 hidden sm:flex">
            <Filter className="w-3.5 h-3.5 text-cyan-400" />
            <span>Filter:</span>
          </span>
          <button
            onClick={() => setFilterCategory('ALL')}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all ${
              filterCategory === 'ALL'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
                : 'bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            All Vendors ({vendors.length})
          </button>
          <button
            onClick={() => setFilterCategory('MALICIOUS')}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all ${
              filterCategory === 'MALICIOUS'
                ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold'
                : 'bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            Threat Detected ({detectedCount})
          </button>
          <button
            onClick={() => setFilterCategory('UNDETECTED')}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all ${
              filterCategory === 'UNDETECTED'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-bold'
                : 'bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            Clean / Safe ({cleanCount})
          </button>
        </div>
      </div>

      {/* Security Vendors Grid (2 columns on desktop) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
        {filteredVendors.map((vendor, index) => (
          <div
            key={index}
            className={`flex items-center justify-between p-3.5 rounded-xl border transition-all ${
              vendor.detected
                ? 'bg-slate-900/90 border-slate-800 hover:border-rose-500/40'
                : 'bg-slate-950/70 border-slate-900 hover:border-slate-800'
            }`}
          >
            <div className="flex items-center space-x-3 overflow-hidden pr-2">
              <div className="space-y-0.5 min-w-[130px] sm:min-w-[160px]">
                <div className="text-slate-200 font-bold text-xs truncate">
                  {vendor.name}
                </div>
                <div className="text-[10px] text-slate-500 font-sans">
                  {vendor.category}
                </div>
              </div>

              {vendor.detected ? (
                <div className="truncate">
                  <span className="inline-block text-rose-300 font-medium font-mono text-[11px] bg-rose-950/60 px-2 py-0.5 rounded border border-rose-900/50 truncate max-w-[200px] sm:max-w-xs">
                    {vendor.resultName}
                  </span>
                </div>
              ) : (
                <span className="text-emerald-400 text-xs font-sans flex items-center space-x-1">
                  <span>Clean / No Threat Found</span>
                </span>
              )}
            </div>

            <div className="flex items-center space-x-2 shrink-0">
              {vendor.detected ? (
                <div className="w-6 h-6 rounded-full bg-rose-950 text-rose-400 flex items-center justify-center border border-rose-800" title="Flagged as Malicious">
                  <ShieldAlert className="w-3.5 h-3.5" />
                </div>
              ) : (
                <div className="w-6 h-6 rounded-full bg-emerald-950 text-emerald-400 flex items-center justify-center border border-emerald-800" title="Clean / Undetected">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                </div>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
