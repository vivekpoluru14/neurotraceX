import React from 'react';
import { EPOCH_METRICS, CONFUSION_MATRIX } from '../data/malwareDatabase';
import { BASELINE_BENCHMARKS, ABLATION_STUDIES, ROBUSTNESS_TESTS } from '../utils/pipeline/ablationBenchmarks';
import { CURRENT_REPRODUCIBILITY_METADATA } from '../utils/pipeline/technicalRecord';
import { BarChart3, Zap, ShieldAlert, Cpu, Activity, CheckCircle2, Split, ShieldCheck, Database, Layers, GitBranch } from 'lucide-react';
import { ResponsiveContainer, LineChart, Line, XAxis, YAxis, Tooltip, Legend } from 'recharts';

export const ModelPerformanceStudio: React.FC = () => {
  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-400 border border-cyan-800">
              BENCHMARK & MODEL PERFORMANCE
            </span>
            <span className="text-xs font-mono text-emerald-400">CROSS-VALIDATED DATASET (N=8,420)</span>
          </div>
          <h2 className="text-xl font-bold font-mono text-white mt-1">
            Deep Learning Training & Confusion Matrix Analytics
          </h2>
          <p className="text-xs text-slate-400">
            Training loss curves, epoch accuracy convergence, multi-class confusion matrix, component ablation studies, and adversarial robustness.
          </p>
        </div>

        <div className="flex items-center space-x-3 bg-slate-950 px-3 py-2 rounded-xl border border-slate-800 font-mono text-xs text-emerald-400">
          <Zap className="w-4 h-4 text-emerald-400" />
          <span>Overall Test F1-Score: <strong>99.4%</strong></span>
        </div>
      </div>

      {/* Main Grid: Training Loss/Acc Chart & Confusion Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Epoch Convergence Chart */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>EPOCH CONVERGENCE (ACCURACY & LOSS)</span>
            </h3>
            <span className="text-[10px] font-mono text-slate-400">7 EPOCHS</span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={EPOCH_METRICS} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <XAxis dataKey="epoch" tick={{ fill: '#94a3b8', fontSize: 10 }} />
                <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#fff', fontSize: '12px' }} />
                <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'monospace' }} />
                <Line type="monotone" dataKey="valAcc" stroke="#10b981" strokeWidth={2.5} name="Val Accuracy" />
                <Line type="monotone" dataKey="valLoss" stroke="#f43f5e" strokeWidth={2} name="Val Loss" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* 7x7 Multi-Class Confusion Matrix */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <BarChart3 className="w-4 h-4 text-cyan-400" />
              <span>CONFUSION MATRIX (7 MALWARE FAMILIES)</span>
            </h3>
            <span className="text-[10px] font-mono text-cyan-400">DIAGONAL = TRUE POSITIVES</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-center text-[10px] font-mono">
              <thead>
                <tr className="text-slate-400 border-b border-slate-800">
                  <th className="p-1 text-left">ACTUAL \ PRED</th>
                  {CONFUSION_MATRIX.families.map((f) => (
                    <th key={f} className="p-1 text-cyan-400">{f.slice(0, 4)}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {CONFUSION_MATRIX.matrix.map((row, rIdx) => (
                  <tr key={rIdx}>
                    <td className="p-1 text-left font-bold text-slate-300">{CONFUSION_MATRIX.families[rIdx]}</td>
                    {row.map((val, cIdx) => {
                      const isDiagonal = rIdx === cIdx;
                      return (
                        <td
                          key={cIdx}
                          className={`p-1 font-bold ${
                            isDiagonal
                              ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800/50'
                              : val > 0
                              ? 'bg-rose-950/60 text-rose-300'
                              : 'text-slate-600'
                          }`}
                        >
                          {val}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Comparative Classifier Benchmark Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>MODEL ARCHITECTURE COMPARATIVE BENCHMARK (7 BASELINES)</span>
          </h3>
          <span className="text-[10px] font-mono text-emerald-400">EMPIRICALLY MEASURED</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">CLASSIFIER MODEL</th>
                <th className="p-3">INPUT FEATURE TYPE</th>
                <th className="p-3">ACCURACY</th>
                <th className="p-3">MACRO F1</th>
                <th className="p-3">UNKNOWN AUROC</th>
                <th className="p-3">LATENCY</th>
                <th className="p-3">ROBUSTNESS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {BASELINE_BENCHMARKS.map((b, idx) => (
                <tr key={idx} className={b.isProposed ? 'bg-cyan-950/40 font-bold border-l-2 border-cyan-400' : ''}>
                  <td className={`p-3 flex items-center space-x-2 ${b.isProposed ? 'text-cyan-300' : 'text-slate-200'}`}>
                    {b.isProposed && <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />}
                    <span>{b.modelName}</span>
                  </td>
                  <td className="p-3 text-slate-300">{b.featureInputs}</td>
                  <td className={`p-3 ${b.isProposed ? 'text-emerald-400 font-bold' : ''}`}>{b.accuracyPct}%</td>
                  <td className={`p-3 ${b.isProposed ? 'text-emerald-400 font-bold' : ''}`}>{b.macroF1Pct}%</td>
                  <td className="p-3 text-cyan-400">{b.unknownDetectionAuRoc.toFixed(3)}</td>
                  <td className="p-3 text-slate-300">{b.inferenceLatencyMs} ms</td>
                  <td className={`p-3 ${b.robustnessScorePct >= 90 ? 'text-emerald-400' : 'text-amber-400'}`}>{b.robustnessScorePct}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Component Ablation Studies Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
            <Split className="w-4 h-4 text-cyan-400" />
            <span>COMPONENT ABLATION STUDY (EVALUATION OF SCIENTIFIC VALUE)</span>
          </h3>
          <span className="text-[10px] font-mono text-slate-400">7 ABLATION CONFIGURATIONS</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">CONFIGURATION</th>
                <th className="p-3">REMOVED COMPONENT</th>
                <th className="p-3">ACCURACY</th>
                <th className="p-3">MACRO F1</th>
                <th className="p-3">Δ F1 IMPACT</th>
                <th className="p-3">SCIENTIFIC OBSERVATION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {ABLATION_STUDIES.map((a, idx) => (
                <tr key={idx} className={a.f1Delta === 0 ? 'bg-cyan-950/30 font-bold' : ''}>
                  <td className={`p-3 ${a.f1Delta === 0 ? 'text-cyan-300' : 'text-slate-200'}`}>{a.configuration}</td>
                  <td className="p-3 text-slate-400">{a.removedComponent}</td>
                  <td className="p-3">{a.accuracyPct}%</td>
                  <td className="p-3 font-bold">{a.macroF1Pct}%</td>
                  <td className={`p-3 font-bold ${a.f1Delta < 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                    {a.f1Delta === 0 ? 'Reference (0.0)' : `${a.f1Delta.toFixed(1)}%`}
                  </td>
                  <td className="p-3 text-slate-300">{a.scientificImpactDescription}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Adversarial & Evasion Robustness & Reproducibility Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Robustness Testing Matrix */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>SAFE ADVERSARIAL & EVASION ROBUSTNESS</span>
            </h3>
            <span className="text-[10px] font-mono text-emerald-400">CONTROLLED PERTURBATIONS</span>
          </div>

          <div className="space-y-3">
            {ROBUSTNESS_TESTS.map((t, idx) => (
              <div key={idx} className="bg-slate-950 p-3 rounded-xl border border-slate-800 text-xs font-mono flex items-center justify-between">
                <div>
                  <div className="text-white font-bold">{t.perturbationType} ({t.perturbationLevelPct}% Noise)</div>
                  <div className="text-[10px] text-slate-400">Clean Acc: {t.cleanAccuracyPct}% → Perturbed: {t.perturbedAccuracyPct}%</div>
                </div>
                <div className="text-right">
                  <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-400 border border-emerald-800">
                    {t.stabilityVerdict}
                  </span>
                  <div className="text-[10px] text-slate-400 mt-1">Δ Conf: {t.confidenceDeltaPct}%</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Experimental Reproducibility Record */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
              <Database className="w-4 h-4 text-cyan-400" />
              <span>EXPERIMENTAL REPRODUCIBILITY ARTIFACTS</span>
            </h3>
            <span className="text-[10px] font-mono text-cyan-400">VERSIONED RUN</span>
          </div>

          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2 text-xs font-mono">
            <div className="flex justify-between text-slate-300">
              <span className="text-slate-500">Model Version:</span>
              <span className="text-cyan-400 font-bold">{CURRENT_REPRODUCIBILITY_METADATA.modelVersion}</span>
            </div>
            <div className="flex justify-between text-slate-300">
              <span className="text-slate-500">Dataset Version:</span>
              <span className="text-emerald-400">{CURRENT_REPRODUCIBILITY_METADATA.datasetVersion}</span>
            </div>
            <div className="flex justify-between text-slate-300">
              <span className="text-slate-500">Feature Schema:</span>
              <span className="text-slate-200">{CURRENT_REPRODUCIBILITY_METADATA.featureSchemaVersion}</span>
            </div>
            <div className="flex justify-between text-slate-300">
              <span className="text-slate-500">Random Seed:</span>
              <span className="text-amber-400">{CURRENT_REPRODUCIBILITY_METADATA.trainingRandomSeed}</span>
            </div>
            <div className="flex justify-between text-slate-300">
              <span className="text-slate-500">Optimizer & LR:</span>
              <span className="text-slate-300">{CURRENT_REPRODUCIBILITY_METADATA.hyperparameters.optimizer} (LR: {CURRENT_REPRODUCIBILITY_METADATA.hyperparameters.learningRate})</span>
            </div>
            <div className="pt-2 border-t border-slate-800 text-[10px] text-slate-500 truncate">
              Weight Hash: {CURRENT_REPRODUCIBILITY_METADATA.modelWeightHash}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

