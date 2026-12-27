import React, { useState } from 'react';
import { MalwareSample, NeuralLayerActivation } from '../types';
import { ACTIVE_UNKNOWN_CLUSTERS } from '../utils/pipeline/openSetDetection';
import { 
  Layers, 
  Cpu, 
  Zap, 
  Eye, 
  Sparkles, 
  CheckCircle2, 
  Activity, 
  Binary, 
  Radio, 
  Sliders,
  ChevronRight,
  Compass,
  AlertTriangle,
  GitBranch
} from 'lucide-react';

interface DeepLearningStudioProps {
  selectedSample: MalwareSample;
}

export const DeepLearningStudio: React.FC<DeepLearningStudioProps> = ({ selectedSample }) => {
  const [selectedFilter, setSelectedFilter] = useState<'All' | 'MZ Header' | 'Shellcode' | 'Encrypted Block'>('All');
  const [activeLayerIndex, setActiveLayerIndex] = useState<number>(0);

  if (!selectedSample) {
    return (
      <div className="min-h-[400px] flex flex-col items-center justify-center space-y-4 text-center font-mono py-16 bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl">
        <Layers className="w-12 h-12 text-slate-500 animate-pulse" />
        <h3 className="text-lg font-bold text-slate-300">NO SAMPLE SELECTED</h3>
        <p className="text-xs text-slate-400">Please select or upload a sample to view neural layer activations.</p>
      </div>
    );
  }

  const layers: NeuralLayerActivation[] = [
    {
      layerName: 'Input Byte Matrix & API Vector',
      layerType: 'Input',
      shape: '(Batch, 1, 16, 16) + (Batch, 32, 8)',
      parameters: 0,
      description: 'Raw 256-byte spatial RAM page matrix concatenated with 32-step system API sequence tokens.',
      activations: [0.8, 0.9, 0.95, 0.88, 0.72, 0.65, 0.91, 0.84]
    },
    {
      layerName: 'Conv2D Spatial Feature Extractor',
      layerType: 'Conv2D',
      shape: '(Batch, 32, 16, 16)',
      parameters: 320,
      description: '32 parallel 3x3 Convolutional kernels detecting spatial bytecode structures, PE headers, and shellcode trampolines.',
      activations: [0.92, 0.88, 0.96, 0.91, 0.84, 0.79, 0.95, 0.89],
      featureMapLabel: 'Kernel 0: MZ Executable Header Detector'
    },
    {
      layerName: 'ReLU Activation & MaxPool2D',
      layerType: 'MaxPool2D',
      shape: '(Batch, 32, 8, 8)',
      parameters: 0,
      description: 'Non-linear thresholding and spatial downsampling to retain dominant bytecode features.',
      activations: [0.95, 0.91, 0.98, 0.93, 0.88, 0.82, 0.97, 0.91]
    },
    {
      layerName: 'Bi-Directional LSTM (API Sequence)',
      layerType: 'LSTM',
      shape: '(Batch, 32, 256)',
      parameters: 132096,
      description: 'Recurrent hidden states processing time-series system calls (VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread).',
      activations: [0.89, 0.94, 0.97, 0.92, 0.95, 0.88, 0.96, 0.93]
    },
    {
      layerName: 'Cross-Modal Attention Fusion (M, N, T, S)',
      layerType: 'Attention',
      shape: '(Batch, 4, 128)',
      parameters: 65792,
      description: 'Scaled dot-product cross-modal attention combining Memory (M), Network (N), Temporal correlation (T), and Static PE (S) into a 128-d joint embedding.',
      activations: [0.98, 0.95, 0.99, 0.96, 0.92, 0.89, 0.98, 0.94]
    },
    {
      layerName: 'Open-Set Energy & Mahalanobis Gate',
      layerType: 'Softmax',
      shape: '(Batch, 10 + 1 OpenSet)',
      parameters: 2570,
      description: 'Out-Of-Distribution (OOD) energy scorer E(x) & Mahalanobis class distance separating Known Families, Unknown Zero-Days, and Uncertain samples.',
      activations: [0.994, 0.002, 0.000, 0.001, 0.001, 0.000, 0.000, 0.000]
    }
  ];

  const currentLayer = layers[activeLayerIndex];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-400 border border-cyan-800">
              HYBRID CNN + LSTM ARCHITECTURE
            </span>
            <span className="text-xs font-mono text-emerald-400">TENSORFLOW / CUDA 12.2 ACCELERATED</span>
          </div>
          <h2 className="text-xl font-bold font-mono text-white mt-1">
            Spatial-Sequential Deep Learning Feature Studio
          </h2>
          <p className="text-xs text-slate-400">
            Simultaneous spatial 2D bytecode image analysis (CNN) and sequential system call trace modeling (Bi-LSTM + Attention).
          </p>
        </div>

        <div className="flex items-center space-x-3 bg-slate-950 p-2.5 rounded-xl border border-slate-800 font-mono text-xs text-cyan-300">
          <Cpu className="w-4 h-4 text-cyan-400" />
          <span>Active Sample: <strong>{selectedSample.detectedFamily}</strong> ({selectedSample.filename})</span>
        </div>
      </div>

      {/* Main Grid: CNN Spatial Heatmap & LSTM API Flow */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* CNN Spatial Memory Heatmap */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <Binary className="w-4 h-4 text-cyan-400" />
              <span>CNN SPATIAL BYTECODE HEATMAP (16x16 MATRIX)</span>
            </h3>

            {/* Filter Toggle */}
            <div className="flex items-center space-x-1 bg-slate-950 p-1 rounded-lg border border-slate-800 text-[10px] font-mono">
              {(['All', 'MZ Header', 'Shellcode', 'Encrypted Block'] as const).map((filter) => (
                <button
                  key={filter}
                  onClick={() => setSelectedFilter(filter)}
                  className={`px-2 py-1 rounded transition-all ${
                    selectedFilter === filter
                      ? 'bg-cyan-500 text-slate-950 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {filter}
                </button>
              ))}
            </div>
          </div>

          <p className="text-xs text-slate-400">
            Converts raw RAM binary pages into 2D visual structures. Conv2D kernels automatically isolate executable headers, shellcode trampolines, and encrypted blocks regardless of static obfuscation.
          </p>

          {/* 16x16 Interactive Byte Matrix */}
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 grid grid-cols-16 gap-1 aspect-square max-w-md mx-auto">
            {selectedSample.byteHeatmap2D.flatMap((row, rIdx) =>
              row.map((val, cIdx) => {
                let cellColor = 'bg-blue-950/80 text-blue-300 border-blue-900/40';
                if (val > 0.8) cellColor = 'bg-rose-600 text-white font-bold border-rose-400 animate-pulse';
                else if (val > 0.6) cellColor = 'bg-amber-500 text-slate-950 font-semibold border-amber-300';
                else if (val > 0.4) cellColor = 'bg-cyan-600 text-cyan-100 border-cyan-400';

                return (
                  <div
                    key={`${rIdx}-${cIdx}`}
                    title={`Row ${rIdx}, Col ${cIdx} - Byte Value: ${(val * 255).toFixed(0)} (0x${Math.floor(val * 255).toString(16).toUpperCase()})`}
                    className={`rounded border flex items-center justify-center text-[9px] font-mono transition-all hover:scale-125 hover:z-20 cursor-pointer ${cellColor}`}
                  >
                    {Math.floor(val * 255).toString(16).padStart(2, '0').toUpperCase()}
                  </div>
                );
              })
            )}
          </div>

          <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-2 border-t border-slate-800">
            <span className="flex items-center space-x-1">
              <span className="w-2.5 h-2.5 rounded bg-blue-950 inline-block" />
              <span>Null Padding / Data</span>
            </span>
            <span className="flex items-center space-x-1">
              <span className="w-2.5 h-2.5 rounded bg-cyan-600 inline-block" />
              <span>Executable Code</span>
            </span>
            <span className="flex items-center space-x-1">
              <span className="w-2.5 h-2.5 rounded bg-amber-500 inline-block" />
              <span>API Hook JMP</span>
            </span>
            <span className="flex items-center space-x-1">
              <span className="w-2.5 h-2.5 rounded bg-rose-600 inline-block" />
              <span>Shellcode Payload</span>
            </span>
          </div>
        </div>

        {/* LSTM Sequential System Call Flow */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>LSTM TIME-SERIES SYSTEM CALL SEQUENCE</span>
            </h3>
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950 px-2 py-0.5 rounded border border-emerald-800">
              SEQUENCE LEN: {selectedSample.apiCallTrace.length} STEPS
            </span>
          </div>

          <p className="text-xs text-slate-400">
            Bi-directional LSTM processes execution temporal flows. Captures process injection behaviors (e.g., VirtualAllocEx -&gt; WriteProcessMemory -&gt; CreateRemoteThread).
          </p>

          <div className="space-y-3 font-mono text-xs">
            {selectedSample.apiCallTrace.map((call) => (
              <div
                key={call.step}
                className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1.5 hover:border-cyan-500/50 transition-all"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className="w-5 h-5 rounded-full bg-slate-800 text-cyan-400 font-bold flex items-center justify-center text-[10px]">
                      {call.step}
                    </span>
                    <span className="font-bold text-white text-sm">{call.apiName}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] ${
                      call.category === 'Memory' ? 'bg-cyan-950 text-cyan-300' :
                      call.category === 'Process' ? 'bg-rose-950 text-rose-300' :
                      call.category === 'Network' ? 'bg-indigo-950 text-indigo-300' : 'bg-slate-800 text-slate-300'
                    }`}>
                      {call.category}
                    </span>
                  </div>

                  <span className="text-[10px] text-slate-400">+{call.timestampMs}ms</span>
                </div>

                <div className="text-[11px] text-slate-400 truncate pl-7">
                  Args: <span className="text-slate-200">{call.arguments}</span>
                </div>

                <div className="flex items-center justify-between pt-1 pl-7 text-[10px]">
                  <span className="text-slate-500">Return: {call.returnValue}</span>
                  <div className="flex items-center space-x-2">
                    <span className="text-slate-400">Suspicion Weight:</span>
                    <span className={`font-bold ${(call.suspiciousScore > 0.8) ? 'text-rose-400' : 'text-amber-400'}`}>
                      {(call.suspiciousScore * 100).toFixed(0)}%
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Interactive Neural Architecture Explorer */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-4">
          <div>
            <h3 className="text-lg font-bold font-mono text-white flex items-center space-x-2">
              <Layers className="w-5 h-5 text-cyan-400" />
              <span>NEURAL NETWORK ARCHITECTURE INTERACTIVE EXPLORER</span>
            </h3>
            <p className="text-xs text-slate-400">Click any neural layer block to inspect parameters, tensor shapes, and activation weights</p>
          </div>
          <span className="text-xs font-mono px-3 py-1 rounded-full bg-cyan-950 text-cyan-300 border border-cyan-800">
            TOTAL PARAMS: 200,778
          </span>
        </div>

        {/* Pipeline Layer Blocks */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          {layers.map((layer, idx) => {
            const isSelected = idx === activeLayerIndex;
            return (
              <div
                key={layer.layerName}
                onClick={() => setActiveLayerIndex(idx)}
                className={`p-3.5 rounded-xl border transition-all cursor-pointer space-y-2 relative overflow-hidden ${
                  isSelected
                    ? 'bg-cyan-950/80 border-cyan-400 shadow-xl shadow-cyan-500/20 ring-1 ring-cyan-400'
                    : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                  <span>LAYER {idx + 1}</span>
                  <span className="text-cyan-400 font-bold">{layer.layerType}</span>
                </div>
                <div className="text-xs font-bold font-mono text-white leading-tight truncate">{layer.layerName}</div>
                <div className="text-[10px] font-mono text-slate-400 truncate">{layer.shape}</div>

                {isSelected && (
                  <div className="absolute bottom-0 left-0 right-0 h-1 bg-cyan-400" />
                )}
              </div>
            );
          })}
        </div>

        {/* Selected Layer Deep Inspector */}
        <div className="bg-slate-950 p-5 rounded-xl border border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-6 font-mono text-xs">
          <div className="space-y-2 md:col-span-2">
            <div className="flex items-center space-x-2 text-cyan-400 font-bold text-sm">
              <Sliders className="w-4 h-4" />
              <span>{currentLayer.layerName} ({currentLayer.layerType})</span>
            </div>
            <p className="text-slate-300 leading-relaxed font-sans text-xs">{currentLayer.description}</p>

            <div className="pt-2 grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div className="bg-slate-900 p-2.5 rounded-lg border border-slate-800">
                <span className="text-[10px] text-slate-400 block">TENSOR SHAPE</span>
                <span className="text-xs font-bold text-cyan-300">{currentLayer.shape}</span>
              </div>
              <div className="bg-slate-900 p-2.5 rounded-lg border border-slate-800">
                <span className="text-[10px] text-slate-400 block">TRAINABLE PARAMS</span>
                <span className="text-xs font-bold text-emerald-400">{currentLayer.parameters.toLocaleString()}</span>
              </div>
              <div className="bg-slate-900 p-2.5 rounded-lg border border-slate-800">
                <span className="text-[10px] text-slate-400 block">PRECISION</span>
                <span className="text-xs font-bold text-amber-300">FP16 (TensorRT)</span>
              </div>
            </div>
          </div>

          <div className="space-y-3 bg-slate-900 p-4 rounded-xl border border-slate-800">
            <span className="text-xs font-bold text-white block">FEATURE ACTIVATION PROFILE</span>
            <div className="space-y-2">
              {currentLayer.activations.map((val, i) => (
                <div key={i} className="space-y-1">
                  <div className="flex justify-between text-[10px] text-slate-400">
                    <span>Neuron Cluster #{i + 1}</span>
                    <span className="text-cyan-400 font-bold">{(val * 100).toFixed(1)}%</span>
                  </div>
                  <div className="w-full bg-slate-950 rounded-full h-1.5 overflow-hidden">
                    <div
                      className="bg-cyan-400 h-full rounded-full transition-all duration-300"
                      style={{ width: `${val * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Novel Family Density Clustering & Open-Set Zero-Day Tracking */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
            <Compass className="w-4 h-4 text-cyan-400" />
            <span>NOVEL UNKNOWN MALWARE CLUSTERING (HDBSCAN / LATENT EMBEDDINGS)</span>
          </h3>
          <span className="text-[10px] font-mono text-amber-400">ZERO-DAY DISCOVERY</span>
        </div>

        <p className="text-xs text-slate-400">
          When samples fall outside known family distribution boundaries, the Open-Set engine isolates them into distinct discovery clusters rather than forcing a false positive classification.
        </p>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">CLUSTER ID</th>
                <th className="p-3">CLUSTER DESCRIPTIVE IDENTITY</th>
                <th className="p-3">SAMPLES</th>
                <th className="p-3">SILHOUETTE</th>
                <th className="p-3">DOMINANT BEHAVIOR</th>
                <th className="p-3">NEAREST KNOWN</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {ACTIVE_UNKNOWN_CLUSTERS.map((c) => (
                <tr key={c.clusterId} className="hover:bg-slate-800/40">
                  <td className="p-3 text-cyan-400 font-bold">{c.clusterId}</td>
                  <td className="p-3 text-white font-semibold">{c.clusterName}</td>
                  <td className="p-3 text-emerald-400">{c.sampleCount}</td>
                  <td className="p-3 text-cyan-300">{c.silhouetteScore.toFixed(3)}</td>
                  <td className="p-3 text-slate-400">{c.dominantBehavior}</td>
                  <td className="p-3 text-amber-400">{c.closestKnownFamily} ({Math.round(c.similarityToKnown * 100)}%)</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
