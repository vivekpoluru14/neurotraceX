import React, { useState } from 'react';
import { MalwareSample } from '../types';
import { 
  Upload, 
  FileCheck, 
  ShieldAlert, 
  Search, 
  Cpu, 
  CheckCircle2, 
  FileText, 
  Hash, 
  Flame,
  ArrowRight
} from 'lucide-react';

interface SampleUploadWorkbenchProps {
  samples: MalwareSample[];
  selectedSample: MalwareSample;
  onSelectSample: (sample: MalwareSample) => void;
  onNavigate: (tab: string) => void;
}

export const SampleUploadWorkbench: React.FC<SampleUploadWorkbenchProps> = ({
  samples,
  selectedSample,
  onSelectSample,
  onNavigate
}) => {
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [customFileLoaded, setCustomFileLoaded] = useState<string | null>(null);

  const handleSimulatedUpload = (filename: string) => {
    setUploading(true);
    setUploadProgress(10);

    const interval = setInterval(() => {
      setUploadProgress((prev) => {
        if (prev >= 100) {
          clearInterval(interval);
          setUploading(false);
          setCustomFileLoaded(filename);
          // Auto select a sample to reflect parsed data
          onSelectSample(samples[0]);
          return 100;
        }
        return prev + 22;
      });
    }, 200);
  };

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-400 border border-cyan-800">
              FEATURE EXTRACTION WORKBENCH
            </span>
            <span className="text-xs font-mono text-slate-400">SUPPORTED: .vmem, .raw, .dmp, .pcap, .exe</span>
          </div>
          <h2 className="text-xl font-bold font-mono text-white mt-1">
            Memory Dump & PCAP Telemetry Ingestion Studio
          </h2>
          <p className="text-xs text-slate-400">
            Extract bytecode spatial matrices, Volatility 3 RAM artifacts, and system API sequence flows for Deep Learning prediction.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={() => onNavigate('neural-studio')}
            className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold flex items-center space-x-2 transition-all shadow-lg shadow-cyan-500/25"
          >
            <span>Proceed to CNN/LSTM Studio</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main Grid: Upload Area & Preset Sampler */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Drag and Drop File Target */}
        <div className="lg:col-span-2 space-y-6">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                handleSimulatedUpload(e.dataTransfer.files[0].name);
              }
            }}
            className={`border-2 border-dashed rounded-2xl p-8 text-center transition-all flex flex-col items-center justify-center space-y-4 ${
              dragActive
                ? 'border-cyan-400 bg-cyan-950/40 shadow-2xl shadow-cyan-500/20'
                : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
            }`}
          >
            <div className="w-16 h-16 rounded-2xl bg-cyan-950 border border-cyan-800 flex items-center justify-center text-cyan-400 shadow-xl">
              <Upload className="w-8 h-8 animate-bounce" />
            </div>

            <div className="space-y-1">
              <h3 className="text-base font-bold font-mono text-white">
                Drag & Drop Malware Memory Dump or PCAP Capture
              </h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Or click to browse your local filesystem (.raw, .vmem, .dmp, .pcap). Automated Volatility 3 feature extraction will initialize upon load.
              </p>
            </div>

            <label className="cursor-pointer px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs font-mono font-semibold transition-all">
              <span>Select File from Machine</span>
              <input
                type="file"
                className="hidden"
                accept=".raw,.vmem,.dmp,.pcap,.exe,.bin"
                onChange={(e) => {
                  if (e.target.files && e.target.files[0]) {
                    handleSimulatedUpload(e.target.files[0].name);
                  }
                }}
              />
            </label>

            {uploading && (
              <div className="w-full max-w-md space-y-2 pt-4">
                <div className="flex items-center justify-between text-xs font-mono text-cyan-400">
                  <span>Extracting Volatility 3 Memory Features...</span>
                  <span>{uploadProgress}%</span>
                </div>
                <div className="w-full bg-slate-800 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-cyan-500 h-full rounded-full transition-all duration-300"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              </div>
            )}

            {customFileLoaded && !uploading && (
              <div className="p-3 bg-emerald-950/80 border border-emerald-800 rounded-xl text-emerald-300 text-xs font-mono flex items-center space-x-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Successfully extracted 256-byte spatial matrix and 18 Volatility plugins from: <strong>{customFileLoaded}</strong></span>
              </div>
            )}
          </div>

          {/* Active Memory Byte Hex Inspector */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
                <Hash className="w-4 h-4 text-cyan-400" />
                <span>RAW BYTECODE HEX & ASCII MEMORY INSPECTOR</span>
              </h3>
              <span className="text-[10px] font-mono text-amber-400 bg-amber-950 px-2 py-0.5 rounded border border-amber-800">
                PAGE_EXECUTE_READWRITE (RWX)
              </span>
            </div>

            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 font-mono text-xs overflow-x-auto space-y-2">
              <div className="text-slate-500 text-[11px] border-b border-slate-800 pb-1 flex justify-between">
                <span>OFFSET</span>
                <span>00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</span>
                <span>ASCII</span>
              </div>
              <div className="space-y-1 text-slate-300">
                <div className="flex justify-between items-center hover:bg-slate-900 px-1 rounded">
                  <span className="text-cyan-400 font-bold">0x00007FF7B40A1000</span>
                  <span className="text-emerald-400 font-semibold">4D 5A 90 00 03 00 00 00  04 00 00 00 FF FF 00 00</span>
                  <span className="text-slate-400">MZ..........</span>
                </div>
                <div className="flex justify-between items-center hover:bg-slate-900 px-1 rounded">
                  <span className="text-cyan-400 font-bold">0x00007FF7B40A1010</span>
                  <span className="text-rose-400 font-semibold">E8 00 00 00 00 58 48 83  C0 1B 50 C3 90 90 90 90</span>
                  <span className="text-slate-400">.....XH...P.....</span>
                </div>
                <div className="flex justify-between items-center hover:bg-slate-900 px-1 rounded">
                  <span className="text-cyan-400 font-bold">0x00007FF7B40A1020</span>
                  <span className="text-amber-300">55 48 89 E5 48 83 EC 20  48 8B 05 38 12 00 00 48</span>
                  <span className="text-slate-400">UH..H.. H..8...H</span>
                </div>
                <div className="flex justify-between items-center hover:bg-slate-900 px-1 rounded">
                  <span className="text-cyan-400 font-bold">0x00007FF7B40A1030</span>
                  <span className="text-amber-300">85 C0 74 12 FF D0 48 83  C4 20 5D C3 00 00 00 00</span>
                  <span className="text-slate-400">..t...H.. ].....</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right Col: Preset Malware Family Selector */}
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
                <Flame className="w-4 h-4 text-rose-400" />
                <span>PRE-LOADED MALWARE DUMPS</span>
              </h3>
              <span className="text-[10px] font-mono text-slate-400">REAL SAMPLES</span>
            </div>

            <p className="text-xs text-slate-400">
              Select an MNC-analyzed malware dump to load its extracted memory pages, system calls, and network telemetry:
            </p>

            <div className="space-y-3">
              {samples.map((s) => {
                const isSelected = selectedSample ? s.id === selectedSample.id : false;
                return (
                  <div
                    key={s.id}
                    onClick={() => onSelectSample(s)}
                    className={`p-3.5 rounded-xl border transition-all cursor-pointer space-y-2 ${
                      isSelected
                        ? 'bg-cyan-950/60 border-cyan-500 shadow-lg shadow-cyan-500/10'
                        : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-mono font-bold text-cyan-400">{s.detectedFamily}</span>
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-rose-950 text-rose-300 border border-rose-800">
                        {s.severity}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-200 truncate">{s.filename}</div>
                    <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-800/60">
                      <span>RAM Size: {s.filesize}</span>
                      <span className="text-emerald-400 font-bold">{(s.confidence * 100).toFixed(1)}% Match</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
