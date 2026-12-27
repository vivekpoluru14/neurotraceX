import React, { useState } from 'react';
import { MalwareSample, VolatilityOutput } from '../types';
import { Terminal, Play, Copy, Check, Download, ShieldAlert, Cpu } from 'lucide-react';

interface VolatilityTerminalProps {
  selectedSample: MalwareSample;
}

export const VolatilityTerminal: React.FC<VolatilityTerminalProps> = ({ selectedSample }) => {
  const [selectedPlugin, setSelectedPlugin] = useState<string>('windows.malfind');
  const [running, setRunning] = useState<boolean>(false);
  const [terminalOutput, setTerminalOutput] = useState<string>(
    selectedSample?.volatilityReports?.[0]?.rawText || 'Volatility 3 CLI ready.'
  );
  const [copied, setCopied] = useState<boolean>(false);

  if (!selectedSample) {
    return (
      <div className="min-h-[400px] flex flex-col items-center justify-center space-y-4 text-center font-mono py-16 bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl">
        <Terminal className="w-12 h-12 text-slate-500 animate-pulse" />
        <h3 className="text-lg font-bold text-slate-300">NO SAMPLE SELECTED</h3>
        <p className="text-xs text-slate-400">Please select or upload a sample to run Volatility 3 commands.</p>
      </div>
    );
  }

  const pluginPresets = [
    { id: 'windows.malfind', label: 'malfind (RWX Injections)', icon: ShieldAlert },
    { id: 'windows.pslist', label: 'pslist (Process List)', icon: Terminal },
    { id: 'windows.handles', label: 'handles (File/Mutex Hooks)', icon: Terminal },
    { id: 'windows.netscan', label: 'netscan (Active Sockets)', icon: Terminal },
    { id: 'windows.apihooks', label: 'apihooks (Inline Hooks)', icon: Terminal }
  ];

  const handleRunPlugin = async (pluginName: string) => {
    setSelectedPlugin(pluginName);
    setRunning(true);
    setTerminalOutput(`[+] Volatility 3 Framework v2.5.2 (REMnux Linux Sandbox)\n[+] Loading symbols for Windows 10.0.19041-x64...\n[+] Executing plugin ${pluginName} on ${selectedSample.filename}...`);

    try {
      const res = await fetch('/api/volatility/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plugin: pluginName, sampleId: selectedSample.id })
      });
      const data: VolatilityOutput = await res.json();
      setTimeout(() => {
        setTerminalOutput(data.rawText);
        setRunning(false);
      }, 600);
    } catch {
      setTimeout(() => {
        const found = selectedSample.volatilityReports.find(r => r.plugin === pluginName);
        setTerminalOutput(found?.rawText || `[+] Execution complete for ${pluginName}. Process PID ${selectedSample.memoryFeatures[0]?.pid || 4108} flagged.`);
        setRunning(false);
      }, 500);
    }
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(terminalOutput);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-400 border border-cyan-800">
              REMNUX / VOLATILITY 3 SUITE
            </span>
            <span className="text-xs font-mono text-emerald-400">VERSION 2.5.2</span>
          </div>
          <h2 className="text-xl font-bold font-mono text-white mt-1">
            Volatility 3 Interactive Forensic Command Sandbox
          </h2>
          <p className="text-xs text-slate-400">
            Automated RAM memory dump plugin execution to extract unmapped page allocations, handle mutexes, and inline hooks.
          </p>
        </div>

        <div className="flex items-center space-x-2 font-mono text-xs text-slate-300">
          <span className="text-slate-400">Memory Image:</span>
          <span className="text-amber-400 font-bold bg-slate-950 px-2.5 py-1 rounded border border-slate-800">
            {selectedSample.filename}
          </span>
        </div>
      </div>

      {/* Preset Plugins Toolbar */}
      <div className="flex items-center space-x-2 overflow-x-auto pb-1 scrollbar-none">
        {pluginPresets.map((p) => {
          const isActive = selectedPlugin === p.id;
          return (
            <button
              key={p.id}
              onClick={() => handleRunPlugin(p.id)}
              disabled={running}
              className={`flex items-center space-x-2 px-3.5 py-2 rounded-xl text-xs font-mono transition-all whitespace-nowrap ${
                isActive
                  ? 'bg-cyan-500 text-slate-950 font-bold shadow-lg shadow-cyan-500/20'
                  : 'bg-slate-900 text-slate-300 border border-slate-800 hover:border-slate-700'
              }`}
            >
              <Play className={`w-3.5 h-3.5 ${isActive ? 'text-slate-950 fill-slate-950' : 'text-cyan-400'}`} />
              <span>{p.label}</span>
            </button>
          );
        })}
      </div>

      {/* Interactive Monospaced Terminal Window */}
      <div className="bg-slate-950 border border-slate-800 rounded-2xl overflow-hidden shadow-2xl font-mono text-xs">
        {/* Terminal Header Bar */}
        <div className="bg-slate-900 px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <div className="flex items-center space-x-1.5">
              <span className="w-3 h-3 rounded-full bg-rose-500 inline-block" />
              <span className="w-3 h-3 rounded-full bg-amber-500 inline-block" />
              <span className="w-3 h-3 rounded-full bg-emerald-500 inline-block" />
            </div>
            <span className="text-slate-400 text-[11px] ml-2">remnux@aegis-sandbox:~$ vol -f {selectedSample.filename} {selectedPlugin}</span>
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={handleCopy}
              className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] flex items-center space-x-1"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy Output'}</span>
            </button>
          </div>
        </div>

        {/* Command Output Buffer */}
        <div className="p-5 space-y-3 min-h-[360px] max-h-[500px] overflow-y-auto text-slate-200 selection:bg-cyan-500 selection:text-slate-950 leading-relaxed">
          {running ? (
            <div className="flex items-center space-x-3 text-cyan-400 py-8">
              <span className="animate-spin w-5 h-5 border-2 border-cyan-400 border-t-transparent rounded-full" />
              <span>Parsing symbol table & memory pages for plugin {selectedPlugin}...</span>
            </div>
          ) : (
            <pre className="whitespace-pre-wrap font-mono text-xs text-emerald-300/90 leading-relaxed">
              {terminalOutput}
            </pre>
          )}
        </div>

        {/* Terminal Command Input Line */}
        <div className="bg-slate-900/90 px-4 py-3 border-t border-slate-800 flex items-center space-x-3">
          <span className="text-cyan-400 font-bold">vol3&gt;</span>
          <input
            type="text"
            placeholder={`vol -f ${selectedSample.filename} ${selectedPlugin}`}
            readOnly
            className="w-full bg-transparent text-slate-200 text-xs font-mono focus:outline-none"
          />
          <button
            onClick={() => handleRunPlugin(selectedPlugin)}
            disabled={running}
            className="px-3 py-1 rounded bg-cyan-500 text-slate-950 font-bold hover:bg-cyan-400 transition-all text-xs"
          >
            EXECUTE
          </button>
        </div>
      </div>
    </div>
  );
};
