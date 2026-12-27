import React from 'react';
import { MalwareSample } from '../types';
import { 
  ShieldAlert, 
  Activity, 
  Cpu, 
  Zap, 
  Eye, 
  Layers, 
  Terminal, 
  Lock, 
  Server, 
  AlertTriangle,
  ArrowUpRight,
  Sparkles,
  Search
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell, PieChart, Pie } from 'recharts';

interface OverviewDashboardProps {
  samples: MalwareSample[];
  selectedSample: MalwareSample | null;
  onSelectSample: (sample: MalwareSample) => void;
  onNavigate: (tab: string) => void;
}

export const OverviewDashboard: React.FC<OverviewDashboardProps> = ({
  samples,
  selectedSample,
  onSelectSample,
  onNavigate
}) => {
  const familyData = [
    { name: 'Emotet', count: 320, color: '#f43f5e' },
    { name: 'TrickBot', count: 280, color: '#fb923c' },
    { name: 'WannaCry', count: 390, color: '#eab308' },
    { name: 'CobaltStrike', count: 240, color: '#a855f7' },
    { name: 'AgentTesla', count: 180, color: '#06b6d4' },
    { name: 'Ryuk', count: 150, color: '#3b82f6' }
  ];

  if (!selectedSample) {
    return (
      <div className="min-h-[400px] flex flex-col items-center justify-center space-y-4 text-center font-mono py-16 bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl">
        <ShieldAlert className="w-12 h-12 text-slate-500 animate-pulse" />
        <h3 className="text-lg font-bold text-slate-300 tracking-wide">NO ANALYSIS SAMPLE SELECTED</h3>
        <p className="text-xs text-slate-400 max-w-md">Please upload a file or select a sample from the inventory below to inspect memory features and SOC metrics.</p>
        {samples.length > 0 && (
          <button
            onClick={() => onSelectSample(samples[0])}
            className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg transition-all shadow-lg"
          >
            Select Sample ({samples[0].filename})
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Top Hero Banner */}
      <div className="relative overflow-hidden rounded-2xl bg-slate-900 border border-slate-800 p-6 md:p-8 shadow-2xl">
        <div className="absolute -top-24 -right-24 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute -bottom-24 -left-24 w-96 h-96 bg-indigo-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6">
          <div className="max-w-2xl space-y-2">
            <div className="inline-flex items-center space-x-2 px-2.5 py-1 rounded-full bg-cyan-950/80 border border-cyan-500/30 text-cyan-400 text-xs font-mono font-medium">
              <Sparkles className="w-3.5 h-3.5" />
              <span>Hybrid ResNet-18 + LSTM + Attention Framework</span>
            </div>
            <h2 className="text-2xl md:text-3xl font-extrabold text-white tracking-tight font-mono">
              Automated Memory & Network Malware Classification
            </h2>
            <p className="text-slate-400 text-sm leading-relaxed">
              Real-time deep learning feature extraction from Volatility 3 RAM memory dumps, raw bytecode spatial heatmaps, and Wireshark PCAP packet streams with MNC-grade explainability.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              onClick={() => onNavigate('workbench')}
              className="px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold flex items-center space-x-2 transition-all shadow-md"
            >
              <Search className="w-4 h-4 text-cyan-400" />
              <span>Ingest Memory Dump</span>
            </button>
            <button
              onClick={() => onNavigate('neural-studio')}
              className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold flex items-center space-x-2 transition-all shadow-lg shadow-cyan-500/25"
            >
              <Layers className="w-4 h-4" />
              <span>Open Deep Learning Studio</span>
            </button>
          </div>
        </div>
      </div>

      {/* MNC Command Metrics Grid - 3 Focused Key Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 shadow-xl hover:border-cyan-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400">TOTAL SAMPLES ANALYZED</span>
            <div className="p-2 rounded-lg bg-cyan-950 text-cyan-400 border border-cyan-800/50">
              <Server className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-white">1,482 Dumps</div>
            <div className="text-[11px] text-emerald-400 mt-1 flex items-center space-x-1">
              <span>↑ 18.4% this week</span>
              <span className="text-slate-500">(84.2 GB RAM Telemetry)</span>
            </div>
          </div>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 shadow-xl hover:border-emerald-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400">CNN+LSTM MODEL ACCURACY</span>
            <div className="p-2 rounded-lg bg-emerald-950 text-emerald-400 border border-emerald-800/50">
              <Zap className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-emerald-400">99.4% F1-Score</div>
            <div className="text-[11px] text-slate-400 mt-1">
              <span>Cross-validated on 10 Malware Families</span>
            </div>
          </div>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 shadow-xl hover:border-rose-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400">CRITICAL THREATS DETECTED</span>
            <div className="p-2 rounded-lg bg-rose-950 text-rose-400 border border-rose-800/50">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-rose-400">14 Active</div>
            <div className="text-[11px] text-rose-300 mt-1 flex items-center space-x-1">
              <span>Emotet & CobaltStrike Injections</span>
            </div>
          </div>
        </div>
      </div>

      {/* Main Focus: Selected Sample Spotlight & Live Classification */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Active Deep Malware Showcase */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-6">
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <div className="flex items-center space-x-2">
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950 text-rose-400 border border-rose-800">
                  {selectedSample.severity.toUpperCase()} RISK
                </span>
                <span className="text-xs font-mono text-slate-400">ID: {selectedSample.id}</span>
              </div>
              <h3 className="text-xl font-bold text-white font-mono mt-1 flex items-center space-x-2">
                <span>{selectedSample.filename}</span>
              </h3>
            </div>

            {/* Sample Selector Dropdown */}
            <div className="w-full sm:w-auto">
              <select
                value={selectedSample.id}
                onChange={(e) => {
                  const s = samples.find(x => x.id === e.target.value);
                  if (s) onSelectSample(s);
                }}
                className="w-full bg-slate-950 border border-slate-700 text-slate-200 text-xs rounded-lg px-3 py-2 font-mono focus:outline-none focus:border-cyan-500"
              >
                {samples.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.detectedFamily} ({s.filename})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Classification Banner */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 bg-slate-950/80 rounded-xl p-4 border border-slate-800">
            <div className="space-y-1">
              <span className="text-[11px] font-mono text-slate-400">DETECTED MALWARE FAMILY</span>
              <div className="text-2xl font-black font-mono text-cyan-400 tracking-wide flex items-center space-x-2">
                <ShieldAlert className="w-6 h-6 text-rose-500" />
                <span>{selectedSample.detectedFamily}</span>
              </div>
            </div>

            <div className="space-y-1">
              <span className="text-[11px] font-mono text-slate-400">NEURAL MODEL CONFIDENCE</span>
              <div className="text-2xl font-bold font-mono text-emerald-400">
                {(selectedSample.confidence * 100).toFixed(1)}%
              </div>
              <div className="w-full bg-slate-800 rounded-full h-1.5 overflow-hidden">
                <div
                  className="bg-emerald-500 h-full rounded-full transition-all duration-500"
                  style={{ width: `${selectedSample.confidence * 100}%` }}
                />
              </div>
            </div>

            <div className="space-y-1">
              <span className="text-[11px] font-mono text-slate-400">MEMORY INJECTION TARGET</span>
              <div className="text-sm font-semibold font-mono text-amber-300">
                {selectedSample.memoryFeatures[0]?.processName || 'N/A'} (PID: {selectedSample.memoryFeatures[0]?.pid})
              </div>
              <div className="text-[10px] font-mono text-slate-400 truncate">
                {selectedSample.memoryFeatures[0]?.offset}
              </div>
            </div>
          </div>

          {/* Bytecode Spatial Entropy Map Preview */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono font-semibold text-slate-300 flex items-center space-x-2">
                <Eye className="w-3.5 h-3.5 text-cyan-400" />
                <span>MEMORY BYTE CODE SPATIAL ENTROPY HEATMAP (256-BYTE PAGE)</span>
              </span>
              <button
                onClick={() => onNavigate('neural-studio')}
                className="text-xs text-cyan-400 hover:underline font-mono flex items-center space-x-1"
              >
                <span>Full CNN Studio</span>
                <ArrowUpRight className="w-3 h-3" />
              </button>
            </div>

            <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 grid grid-cols-16 gap-1 overflow-x-auto">
              {selectedSample.entropyMap.map((entropy, idx) => {
                // Color scaling based on Shannon entropy
                let bgColor = 'bg-emerald-950/40 text-emerald-400';
                if (entropy > 7.8) bgColor = 'bg-rose-600/90 text-white font-bold animate-pulse';
                else if (entropy > 7.0) bgColor = 'bg-amber-600/80 text-white';
                else if (entropy > 5.0) bgColor = 'bg-blue-900/60 text-blue-200';

                return (
                  <div
                    key={idx}
                    title={`Byte Chunk ${idx}: Entropy ${entropy.toFixed(2)}`}
                    className={`h-6 rounded text-[9px] font-mono flex items-center justify-center cursor-pointer transition-all hover:scale-110 ${bgColor}`}
                  >
                    {entropy > 7.8 ? 'FF' : entropy.toFixed(1)}
                  </div>
                );
              })}
            </div>
            <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono px-1">
              <span>Low Entropy (Executable Code)</span>
              <div className="flex items-center space-x-2">
                <span className="w-3 h-3 rounded bg-blue-900 inline-block" />
                <span>Normal Data</span>
                <span className="w-3 h-3 rounded bg-amber-600 inline-block" />
                <span>Packed/Encrypted</span>
                <span className="w-3 h-3 rounded bg-rose-600 inline-block" />
                <span>Shellcode Payload</span>
              </div>
            </div>
          </div>

          {/* Quick Actions Bar */}
          <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center space-x-2 text-xs font-mono text-slate-400">
              <Lock className="w-3.5 h-3.5 text-cyan-400" />
              <span>MD5: {selectedSample.md5}</span>
            </div>

            <div className="flex items-center space-x-2">
              <button
                onClick={() => onNavigate('volatility')}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs font-mono flex items-center space-x-1.5"
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>Run Volatility 3</span>
              </button>
              <button
                onClick={() => onNavigate('explainability')}
                className="px-3 py-1.5 rounded-lg bg-cyan-950 hover:bg-cyan-900 text-cyan-200 border border-cyan-800 text-xs font-mono flex items-center space-x-1.5"
              >
                <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
                <span>Generate Gemini SOC Report</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right Col: Malware Family Distribution Charts */}
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                <span>FAMILY DISTRIBUTION</span>
              </h3>
              <span className="text-[10px] font-mono text-slate-400">1,482 TOTAL SAMPLES</span>
            </div>

            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={familyData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} />
                  <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#fff', fontSize: '12px' }}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                    {familyData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-800">
              <div className="text-xs font-mono font-semibold text-slate-300">TOP MATCHED MITRE ATT&CK TACTICS</div>
              {selectedSample.mitreTechniques.map((tech) => (
                <div key={tech.id} className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 space-y-1 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-cyan-400">{tech.id}</span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-slate-800 text-slate-300">
                      {tech.tactic}
                    </span>
                  </div>
                  <div className="text-slate-200 font-semibold">{tech.name}</div>
                  <div className="text-[10px] text-slate-400 truncate">{tech.description}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Enterprise Samples Ingestion Inventory Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-4">
          <div>
            <h3 className="text-lg font-bold font-mono text-white flex items-center space-x-2">
              <ShieldAlert className="w-5 h-5 text-cyan-400" />
              <span>INGESTED MALWARE SAMPLES INVENTORY</span>
            </h3>
            <p className="text-xs text-slate-400">Live dataset loaded in memory for deep learning classification benchmarking</p>
          </div>
          <span className="text-xs font-mono px-3 py-1 rounded-full bg-slate-800 text-cyan-300 border border-slate-700">
            {samples.length} Active Benchmarks
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">SAMPLE ID</th>
                <th className="p-3">FILENAME</th>
                <th className="p-3">CLASSIFIED FAMILY</th>
                <th className="p-3">CONFIDENCE</th>
                <th className="p-3">INJECTED PROCESS</th>
                <th className="p-3">SEVERITY</th>
                <th className="p-3 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {samples.map((s) => {
                const isSelected = selectedSample ? s.id === selectedSample.id : false;
                return (
                  <tr
                    key={s.id}
                    className={`hover:bg-slate-800/40 transition-colors ${isSelected ? 'bg-cyan-950/30' : ''}`}
                  >
                    <td className="p-3 font-bold text-slate-300">{s.id}</td>
                    <td className="p-3 text-white font-semibold">{s.filename}</td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 text-cyan-300 border border-cyan-800">
                        {s.detectedFamily}
                      </span>
                    </td>
                    <td className="p-3 text-emerald-400 font-bold">{(s.confidence * 100).toFixed(1)}%</td>
                    <td className="p-3 text-slate-300">{s.memoryFeatures[0]?.processName || 'N/A'}</td>
                    <td className="p-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        s.severity === 'Critical' ? 'bg-rose-950 text-rose-300 border border-rose-800' : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}>
                        {s.severity}
                      </span>
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={() => {
                          onSelectSample(s);
                          onNavigate('workbench');
                        }}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-500 hover:text-slate-950 text-cyan-400 border border-slate-700 transition-all text-[11px]"
                      >
                        Inspect Memory
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
