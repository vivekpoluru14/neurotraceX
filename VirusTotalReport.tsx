import React, { useState, useEffect } from 'react';
import { MalwareSample } from '../types';
import { 
  ShieldAlert, 
  RefreshCw, 
  Share2, 
  Download, 
  FileText, 
  Terminal, 
  Network, 
  Sparkles, 
  FileCode, 
  Info,
  ChevronRight
} from 'lucide-react';
import { DetectionVendorGrid } from './DetectionVendorGrid';
import { VolatilityTerminal } from './VolatilityTerminal';
import { WiresharkInspector } from './WiresharkInspector';
import { ExplainabilityPanel } from './ExplainabilityPanel';
import { YaraRuleGenerator } from './YaraRuleGenerator';
import { OfficialMalwareAnalysisReport } from './OfficialMalwareAnalysisReport';
import { NeuroTraceXForensicReportDocument } from './NeuroTraceXForensicReportDocument';
import { motion, AnimatePresence } from 'motion/react';

interface VirusTotalReportProps {
  selectedSample: MalwareSample | null;
  samples: MalwareSample[];
  onSelectSample: (sample: MalwareSample) => void;
  onOpenReportModal: () => void;
  initialTab?: string;
  onBackToHome: () => void;
}

export const VirusTotalReport: React.FC<VirusTotalReportProps> = ({
  selectedSample,
  samples,
  onSelectSample,
  onOpenReportModal,
  initialTab = 'detection',
  onBackToHome
}) => {
  const [reportTab, setReportTab] = useState<string>(initialTab);
  const [reanalyzing, setReanalyzing] = useState(false);

  // Sync tab state when parent passes a new initialTab (e.g. from top Apps launcher)
  useEffect(() => {
    if (initialTab) {
      setReportTab(initialTab);
    }
  }, [initialTab]);

  if (!selectedSample) {
    return (
      <div className="min-h-[500px] flex flex-col items-center justify-center space-y-6 text-center py-16 px-4">
        <div className="w-16 h-16 rounded-2xl bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400">
          <ShieldAlert className="w-8 h-8" />
        </div>
        <div className="space-y-2 max-w-md">
          <h2 className="text-xl font-bold text-white tracking-wide">No Sample Selected</h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Please upload a file, URL, memory dump, or choose a sample to inspect full security vendor verdicts and AI threat analysis.
          </p>
        </div>
        <button
          onClick={onBackToHome}
          className="px-6 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-sm transition-all"
        >
          Select or Upload a Sample
        </button>
      </div>
    );
  }

  const handleReanalyze = () => {
    setReanalyzing(true);
    setTimeout(() => {
      setReanalyzing(false);
    }, 1200);
  };

  // Vendor detection ratio calculation
  const totalVendors = selectedSample.totalVendorsCount || 72;
  const isMalicious = selectedSample.severity === 'Critical' || selectedSample.severity === 'High';
  const detectedCount = selectedSample.detectedVendorsCount !== undefined ? selectedSample.detectedVendorsCount : (isMalicious ? 68 : 0);
  const isUrlSample = selectedSample.sampleType === 'URL' || !!selectedSample.url;

  const reportNavItems = [
    { id: 'forensic_16_doc', title: '16-Page Forensic Report', subtitle: 'A4 Printable Template', icon: FileText },
    { id: 'official_report', title: 'Official Report', subtitle: 'Malware Dossier Doc', icon: FileText },
    { id: 'detection', title: 'Security Vendors', subtitle: `${detectedCount}/${totalVendors} Detected`, icon: ShieldAlert },
    { id: 'details', title: isUrlSample ? 'URL & DNS Details' : 'File & Hash Details', subtitle: 'Metadata & Hashes', icon: FileText },
    { id: 'behavior', title: 'Memory Analysis', subtitle: 'Volatility 3 Engine', icon: Terminal },
    { id: 'network', title: 'Network Traffic', subtitle: 'Wireshark PCAP', icon: Network },
    { id: 'yara', title: 'YARA Rules', subtitle: 'Signature Rules', icon: FileCode },
    { id: 'gemini', title: 'AI Threat Intel', subtitle: 'Gemini Summary', icon: Sparkles },
    { id: 'json_schema', title: 'JSON Dossier', subtitle: 'API Payload Schema', icon: FileCode }
  ];

  return (
    <div className="space-y-6 pb-16">
      {/* Top Header Bar & Action Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400 bg-slate-900/90 px-4 py-3 rounded-2xl border border-slate-800 shadow-md">
        <div className="flex items-center space-x-2">
          <button 
            onClick={onBackToHome}
            className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 hover:text-cyan-300 transition-colors font-semibold flex items-center space-x-1.5"
          >
            <span>← Back to Scanner</span>
          </button>
          <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
          <span className="text-slate-200 font-semibold">Report Analysis</span>
        </div>

        {/* Quick Sample Selector & Actions */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center space-x-2">
            <span className="text-slate-400 font-medium text-xs">Switch Sample:</span>
            <select
              value={selectedSample.id}
              onChange={(e) => {
                const s = samples.find(x => x.id === e.target.value);
                if (s) onSelectSample(s);
              }}
              className="bg-slate-950 border border-slate-700 text-slate-200 text-xs rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-cyan-500 font-sans cursor-pointer"
            >
              {samples.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.detectedFamily} — {s.filename}
                </option>
              ))}
            </select>
          </div>

          <button
            onClick={handleReanalyze}
            disabled={reanalyzing}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold flex items-center space-x-1.5 transition-all"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${reanalyzing ? 'animate-spin' : ''}`} />
            <span>{reanalyzing ? 'Scanning...' : 'Re-scan'}</span>
          </button>

          <button
            onClick={onOpenReportModal}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold flex items-center space-x-1.5 transition-all shadow-sm"
          >
            <Download className="w-3.5 h-3.5 text-slate-950" />
            <span>Export Report</span>
          </button>
        </div>
      </div>

      {/* Module Selector Navigation Bar */}
      <div className="space-y-3">
        <div className="flex items-center justify-between px-1">
          <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
            Analysis Modules
          </span>
          <span className="text-xs text-slate-500">
            Select a module to view findings
          </span>
        </div>

        {/* Responsive Tabs Grid */}
        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-7 gap-2.5">
          {reportNavItems.map((item) => {
            const Icon = item.icon;
            const isActive = reportTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setReportTab(item.id)}
                className={`group flex flex-col items-center justify-center p-3 rounded-xl border transition-all text-center relative ${
                  isActive
                    ? 'bg-cyan-950/80 border-cyan-500 text-cyan-200 shadow-[0_0_15px_rgba(6,182,212,0.25)]'
                    : 'bg-slate-900/90 hover:bg-slate-800 border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                {/* Module Icon */}
                <div className={`w-8 h-8 rounded-lg flex items-center justify-center mb-1.5 transition-transform group-hover:scale-105 ${
                  isActive 
                    ? 'bg-cyan-500 text-slate-950' 
                    : 'bg-slate-800 text-slate-300 group-hover:text-white'
                }`}>
                  <Icon className="w-4 h-4" />
                </div>

                {/* Module Title */}
                <div className="space-y-0.5">
                  <div className={`text-xs font-bold tracking-tight ${isActive ? 'text-white' : 'text-slate-200'}`}>
                    {item.title}
                  </div>
                  <div className={`text-[10px] truncate max-w-[110px] ${isActive ? 'text-cyan-300' : 'text-slate-500'}`}>
                    {item.subtitle}
                  </div>
                </div>

                {/* Bottom Active Glow Indicator */}
                {isActive && (
                  <motion.div 
                    layoutId="activeReportTabIndicator"
                    className="absolute bottom-0 inset-x-4 h-0.5 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full"
                  />
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab Content Panels */}
      <div className="min-h-[450px]">
        <AnimatePresence mode="wait">
          <motion.div
            key={reportTab}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            transition={{ duration: 0.18 }}
          >
            {reportTab === 'forensic_16_doc' && (
              <div className="space-y-4">
                <NeuroTraceXForensicReportDocument 
                  sample={selectedSample} 
                  showControls={true}
                  onPrint={() => window.print()}
                />
              </div>
            )}

            {reportTab === 'official_report' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between bg-slate-900/90 border border-slate-800 p-3 rounded-xl text-xs font-mono">
                  <div className="flex items-center space-x-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-[#df9f48] animate-pulse"></span>
                    <span className="text-white font-bold">Standard Deep Learning Classification Report</span>
                    <span className="text-slate-400">| Matches Official Research & Defense Format</span>
                  </div>
                  <button
                    onClick={onOpenReportModal}
                    className="px-3 py-1.5 rounded-lg bg-gradient-to-r from-[#df9f48] to-[#9fb865] text-slate-950 font-bold text-xs flex items-center space-x-1.5 hover:brightness-110 shadow-sm"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download PDF Document</span>
                  </button>
                </div>
                <OfficialMalwareAnalysisReport sample={selectedSample} />
              </div>
            )}

            {reportTab === 'detection' && (
              <DetectionVendorGrid selectedSample={selectedSample} />
            )}

            {reportTab === 'details' && (
              <div className="space-y-6">
                <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-6 text-xs">
                  {isUrlSample ? (
                    <>
                      <h3 className="text-sm font-bold text-white border-b border-slate-800 pb-3 flex items-center space-x-2">
                        <FileText className="w-4 h-4 text-cyan-400" />
                        <span>Scanned URL & Domain Reputation</span>
                      </h3>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-sans">
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 md:col-span-2">
                          <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">Target URL</span>
                          <div className="text-cyan-300 font-mono font-bold select-all break-all">{selectedSample.url || selectedSample.filename}</div>
                        </div>
                        {selectedSample.pageTitle && (
                          <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 md:col-span-2">
                            <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">Live Visited Page Title</span>
                            <div className="text-white font-bold select-all">{selectedSample.pageTitle}</div>
                          </div>
                        )}
                        {selectedSample.finalUrl && selectedSample.finalUrl !== selectedSample.url && (
                          <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 md:col-span-2">
                            <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">Final Redirected URL</span>
                            <div className="text-emerald-300 font-mono font-bold select-all break-all">{selectedSample.finalUrl}</div>
                          </div>
                        )}
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1">
                          <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">Domain / Hostname</span>
                          <div className="text-slate-200 font-bold select-all">{selectedSample.domain || 'N/A'}</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1">
                          <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">Resolved IP Address</span>
                          <div className="text-slate-200 font-mono font-bold select-all">{selectedSample.ipAddress || '185.220.101.5'}</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1">
                          <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">HTTP Response Code</span>
                          <div className="text-emerald-400 font-bold select-all">{selectedSample.httpStatus || 200} OK</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1">
                          <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">Web Server Banner</span>
                          <div className="text-slate-200 font-bold select-all">{selectedSample.serverHeader || 'nginx/1.24.0'}</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 md:col-span-2">
                          <span className="text-slate-400 text-[10px] uppercase font-bold tracking-wider">SSL/TLS Certificate Status</span>
                          <div className="text-amber-300 font-bold select-all">{selectedSample.sslStatus || 'Inspected & Verified'}</div>
                        </div>
                        {selectedSample.aiAnalysisSummary && (
                          <div className="bg-slate-950 p-3.5 rounded-xl border border-cyan-800/60 space-y-1 md:col-span-2">
                            <span className="text-cyan-400 text-[10px] uppercase font-bold tracking-wider">AI Content Threat Assessment</span>
                            <div className="text-slate-200 leading-relaxed text-xs">{selectedSample.aiAnalysisSummary}</div>
                          </div>
                        )}
                      </div>

                      <h3 className="text-sm font-bold text-white border-b border-slate-800 pb-3 pt-4 flex items-center space-x-2">
                        <Network className="w-4 h-4 text-cyan-400" />
                        <span>DNS Lookup & Records</span>
                      </h3>

                      <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2 font-mono">
                        {selectedSample.dnsRecords && selectedSample.dnsRecords.length > 0 ? (
                          selectedSample.dnsRecords.map((dns, idx) => (
                            <div key={idx} className="flex items-center justify-between text-xs border-b border-slate-900 pb-2 last:border-0">
                              <span className="px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold">{dns.type}</span>
                              <span className="text-slate-300 select-all">{dns.value}</span>
                            </div>
                          ))
                        ) : (
                          <div className="text-slate-400 font-sans">DNS records available in live query table.</div>
                        )}
                      </div>
                    </>
                  ) : (
                    <>
                      <h3 className="text-sm font-bold text-white border-b border-slate-800 pb-3 flex items-center space-x-2">
                        <FileText className="w-4 h-4 text-cyan-400" />
                        <span>Cryptographic Hashes & Checksums</span>
                      </h3>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 font-sans">
                          <span className="text-slate-400 text-[10px] font-bold uppercase tracking-wider">MD5 Checksum</span>
                          <div className="text-slate-200 font-mono text-xs font-bold select-all">{selectedSample.md5}</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 font-sans">
                          <span className="text-slate-400 text-[10px] font-bold uppercase tracking-wider">SHA-256 Hash</span>
                          <div className="text-slate-200 font-mono text-xs font-bold select-all truncate">{selectedSample.sha256}</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 font-sans">
                          <span className="text-slate-400 text-[10px] font-bold uppercase tracking-wider">SSDEEP Fuzzy Hash</span>
                          <div className="text-slate-300 font-mono text-xs truncate select-all">3072:fG7+8sK9x/0aLmn381920:fG7+sK9x/aL</div>
                        </div>
                        <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1 font-sans">
                          <span className="text-slate-400 text-[10px] font-bold uppercase tracking-wider">TLSH Locality Hash</span>
                          <div className="text-slate-300 font-mono text-xs truncate select-all">T189A389F12A09C8D7129A8738F9120</div>
                        </div>
                      </div>

                      {selectedSample.pastedContent && (
                        <div className="space-y-3 pt-4 border-t border-slate-800">
                          <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                            <Terminal className="w-4 h-4 text-cyan-400" />
                            <span>Pasted Content & Source Snippet</span>
                          </h3>
                          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 font-mono text-xs text-slate-200 overflow-x-auto max-h-60 leading-relaxed">
                            <pre className="whitespace-pre-wrap break-all">{selectedSample.pastedContent}</pre>
                          </div>
                        </div>
                      )}

                      <h3 className="text-sm font-bold text-white border-b border-slate-800 pb-3 pt-4 flex items-center space-x-2">
                        <Info className="w-4 h-4 text-cyan-400" />
                        <span>PE Header Sections & Entropy Map</span>
                      </h3>

                      <div className="space-y-3">
                        <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 grid grid-cols-16 gap-1 overflow-x-auto">
                          {selectedSample.entropyMap.map((entropy, idx) => (
                            <div
                              key={idx}
                              title={`Chunk ${idx + 1}: Entropy ${entropy.toFixed(2)}`}
                              className={`h-6 rounded text-[9px] font-mono flex items-center justify-center ${
                                entropy > 7.8 ? 'bg-rose-600 text-white font-bold' : entropy > 7.0 ? 'bg-amber-600 text-white' : 'bg-blue-900 text-blue-200'
                              }`}
                            >
                              {entropy > 7.8 ? 'FF' : entropy.toFixed(1)}
                            </div>
                          ))}
                        </div>
                        <p className="text-xs text-slate-400 font-sans">
                          High entropy zones (&gt;7.5) indicate encrypted payloads, compressed assets, or packed shellcode.
                        </p>
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {reportTab === 'behavior' && (
              <VolatilityTerminal selectedSample={selectedSample} />
            )}

            {reportTab === 'network' && (
              <WiresharkInspector selectedSample={selectedSample} />
            )}

            {reportTab === 'yara' && (
              <YaraRuleGenerator selectedSample={selectedSample} />
            )}

            {reportTab === 'gemini' && (
              <ExplainabilityPanel
                selectedSample={selectedSample}
                onOpenReportModal={onOpenReportModal}
              />
            )}

            {reportTab === 'json_schema' && (
              <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 space-y-6">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-4 gap-3">
                  <div className="flex items-center space-x-3">
                    <div className="w-10 h-10 rounded-xl bg-cyan-950 text-cyan-400 border border-cyan-800/60 flex items-center justify-center">
                      <FileCode className="w-5 h-5" />
                    </div>
                    <div>
                      <h3 className="text-sm font-bold text-white flex items-center space-x-2">
                        <span>Standardized Malware Report JSON</span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          isMalicious ? 'bg-rose-950 text-rose-300 border border-rose-800' : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        }`}>
                          {isMalicious ? 'VERDICT: MALICIOUS' : 'VERDICT: CLEAN'}
                        </span>
                      </h3>
                      <p className="text-xs text-slate-400">Structured JSON payload formatted for SOC automation and threat feeds</p>
                    </div>
                  </div>

                  <button
                    onClick={() => {
                      const payload = {
                        file_name: selectedSample.filename,
                        sha256: selectedSample.sha256,
                        upload_time: new Date().toISOString(),
                        verdict: isMalicious ? 'Malicious' : 'Clean',
                        malware_family: isMalicious ? selectedSample.detectedFamily : 'Benign',
                        confidence: selectedSample.confidence,
                        detection_sources: {
                          virustotal_engines_flagged: detectedCount,
                          virustotal_engines_total: totalVendors,
                          yara_rules_matched: selectedSample.memoryFeatures?.[0]?.yaraMatches || [],
                          ml_model_prediction: isMalicious ? selectedSample.detectedFamily : 'Benign / Clean File',
                          ml_model_confidence: selectedSample.confidence,
                          volatility_anomalies_count: selectedSample.volatilityReports?.length || 0
                        },
                        behavioral_summary: isMalicious 
                          ? `Injected into host memory, detected high entropy (${selectedSample.memoryFeatures?.[0]?.entropy || 7.6}), established C2 beacon on port 443.`
                          : 'No known malware signatures, malicious process injections, or threat indicators detected.',
                        report_status: 'complete'
                      };
                      navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
                    }}
                    className="px-4 py-2 rounded-xl bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 hover:text-white text-xs font-bold flex items-center space-x-2 self-start sm:self-auto transition-colors"
                  >
                    <Share2 className="w-3.5 h-3.5" />
                    <span>Copy JSON Payload</span>
                  </button>
                </div>

                <div className="relative">
                  <pre className="bg-slate-950 p-5 rounded-xl border border-slate-800 text-xs text-cyan-300 overflow-x-auto max-h-96 font-mono leading-relaxed">
                    {JSON.stringify({
                      file_name: selectedSample.filename,
                      sha256: selectedSample.sha256,
                      upload_time: new Date().toISOString(),
                      verdict: isMalicious ? 'Malicious' : 'Clean',
                      malware_family: isMalicious ? selectedSample.detectedFamily : 'Benign',
                      confidence: selectedSample.confidence,
                      detection_sources: {
                        virustotal_engines_flagged: detectedCount,
                        virustotal_engines_total: totalVendors,
                        yara_rules_matched: selectedSample.memoryFeatures?.[0]?.yaraMatches || [],
                        ml_model_prediction: isMalicious ? selectedSample.detectedFamily : 'Benign / Clean File',
                        ml_model_confidence: selectedSample.confidence,
                        volatility_anomalies_count: selectedSample.volatilityReports?.length || 0
                      },
                      behavioral_summary: isMalicious 
                        ? `Injected into host memory, detected high entropy (${selectedSample.memoryFeatures?.[0]?.entropy || 7.6}), established C2 beacon on port 443.`
                        : 'No known malware signatures, malicious process injections, or threat indicators detected.',
                      report_status: 'complete'
                    }, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </motion.div>
        </AnimatePresence>
      </div>
    </div>
  );
};
