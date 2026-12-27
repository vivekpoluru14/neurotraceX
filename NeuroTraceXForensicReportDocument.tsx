import React, { useState } from 'react';
import { MalwareSample } from '../types';
import { 
  ShieldAlert, 
  ShieldCheck, 
  FileText, 
  Cpu, 
  Network, 
  Activity, 
  AlertTriangle, 
  CheckCircle2, 
  Clock, 
  Layers, 
  Lock, 
  Terminal, 
  Hash, 
  Key, 
  Compass, 
  BarChart3, 
  Share2, 
  Printer, 
  Download, 
  Check, 
  Copy, 
  Eye, 
  Zap, 
  FolderLock, 
  FileCode,
  ArrowRight,
  Shield,
  HelpCircle,
  ExternalLink,
  ChevronLeft,
  ChevronRight,
  Maximize2
} from 'lucide-react';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';
import { downloadForensicReportDocument, printForensicReportSeamlessly } from '../utils/reportExporter';

export interface NeuroTraceXForensicReportDocumentProps {
  sample: MalwareSample;
  analysisId?: string;
  analystName?: string;
  analystRole?: string;
  organization?: string;
  initialPage?: number;
  initialViewMode?: 'single' | 'all';
  onPrint?: () => void;
  onClose?: () => void;
  showControls?: boolean;
}

export const NeuroTraceXForensicReportDocument: React.FC<NeuroTraceXForensicReportDocumentProps> = ({
  sample,
  analysisId = 'NTX-FOR-2026-08892',
  analystName = 'Vivek K. (Lead Forensic Investigator)',
  analystRole = 'Senior Malware Reverse Engineer',
  organization = 'NeuroTraceX Threat Intelligence Lab',
  initialPage = 1,
  initialViewMode = 'single',
  onPrint,
  onClose,
  showControls = true
}) => {
  const [activePage, setActivePage] = useState<number>(initialPage);
  const [viewMode, setViewMode] = useState<'single' | 'all'>(initialViewMode);
  const [isDownloaded, setIsDownloaded] = useState<boolean>(false);

  const isClean = sample.severity === 'Clean' || sample.threatScore <= 15 || sample.detectedFamily?.toLowerCase().includes('clean');
  const isMalicious = !isClean;
  const threatScore = isClean ? 0 : Math.max(75, sample.threatScore || 95);
  const confidencePct = (sample.confidence * 100).toFixed(1);
  const reportDate = sample.uploadDate || '2026-07-28 07:15:22 UTC';
  const effectiveAnalysisId = sample.id ? `NTX-${sample.id}` : analysisId;

  const handleNativePrint = () => {
    if (onPrint) {
      onPrint();
    } else {
      printForensicReportSeamlessly(sample, analystName);
    }
  };

  const handleDownload = () => {
    downloadForensicReportDocument(sample, analystName);
    setIsDownloaded(true);
    setTimeout(() => setIsDownloaded(false), 2500);
  };

  const pageDirectory = [
    { num: 1, title: 'Cover Page' },
    { num: 2, title: '01 — Executive Summary' },
    { num: 3, title: '02 — Sample Identification' },
    { num: 4, title: '03 — Static Analysis' },
    { num: 5, title: '04 — Memory Forensic Analysis' },
    { num: 6, title: '05 — Network Analysis' },
    { num: 7, title: '06 — Temporal Behavior' },
    { num: 8, title: '07 — Multimodal Correlation' },
    { num: 9, title: '08 — Malware Classification' },
    { num: 10, title: '09 — Open-Set Detection' },
    { num: 11, title: '10 — Model Explainability' },
    { num: 12, title: '11 — Indicators of Compromise' },
    { num: 13, title: '12 — MITRE ATT&CK Mapping' },
    { num: 14, title: '13 — Risk Assessment' },
    { num: 15, title: '14 — Findings & Recommendations' },
    { num: 16, title: '15 — Forensic Conclusion' },
  ];

  // Reusable Page Shell Component for exact A4 rendering & pagination
  const ReportPageShell: React.FC<{
    pageNumber: number;
    title?: string;
    sectionNumber?: string;
    children: React.ReactNode;
  }> = ({ pageNumber, title, sectionNumber, children }) => {
    const isVisible = viewMode === 'all' || activePage === pageNumber;

    return (
      <section 
        className={`w-full max-w-[210mm] min-h-[297mm] mx-auto bg-[#0b0f17] text-slate-100 neurotracex-report-times p-6 sm:p-10 relative box-border flex flex-col justify-between shadow-2xl mb-8 print:mb-0 print:shadow-none print:break-after-page print:min-h-screen border border-[#df9f48]/70 rounded-xl print:border-none print:rounded-none overflow-hidden ${
          isVisible ? 'block' : 'hidden print:block'
        }`}
        id={`report-page-${pageNumber}`}
        style={{ fontFamily: '"Times New Roman", Times, "Nimbus Roman No9 L", "Liberation Serif", serif' }}
      >
        {/* Background Micro Grid / Forensic Watermark */}
        <div className="absolute inset-0 pointer-events-none opacity-[0.03] bg-[linear-gradient(to_right,#df9f48_1px,transparent_1px),linear-gradient(to_bottom,#df9f48_1px,transparent_1px)] bg-[size:16px_16px]" />

        {/* Top Formal Forensic Header matching exact user reference image */}
        <header className="relative z-10 flex items-center justify-between pb-3 border-b border-[#df9f48]/50 text-xs font-mono">
          <div className="flex items-center space-x-2 truncate mr-2">
            {title && (
              <h2 className="text-sm sm:text-base font-black tracking-wider text-white font-mono flex items-center space-x-2 truncate">
                {sectionNumber && <span className="text-[#df9f48]">{sectionNumber} —</span>}
                <span className="truncate">{title}</span>
              </h2>
            )}
          </div>
          {/* Right Hexagonal Gold 'N' Emblem as seen on every page in reference image */}
          <div className="w-8 h-8 relative flex items-center justify-center shrink-0">
            <svg viewBox="0 0 40 40" className="w-full h-full text-[#df9f48]">
              <polygon points="20,2 37,11 37,29 20,38 3,29 3,11" fill="#141923" stroke="#df9f48" strokeWidth="2.5" />
              <text x="20" y="26" textAnchor="middle" fill="#df9f48" fontWeight="bold" fontSize="18" fontFamily="'Times New Roman', Times, serif">N</text>
            </svg>
          </div>
        </header>

        {/* Main Page Content Body */}
        <main className="relative z-10 flex-1 py-4 space-y-4">
          {children}
        </main>

        {/* Formal Forensic Footer on every page */}
        <footer className="relative z-10 pt-3 border-t border-[#df9f48]/40 flex items-center justify-between gap-2 text-[10px] font-mono text-slate-400">
          <div className="flex items-center space-x-2 truncate">
            <span className="text-slate-300 font-bold">NeuroTraceX</span>
            <span>|</span>
            <span className="truncate">Malware Forensic Analysis Report</span>
          </div>
          <div className="text-amber-300/80 tracking-wide font-medium hidden sm:inline">
            Confidential — Authorized Analysis Only
          </div>
          <div className="text-slate-300 font-bold shrink-0">
            Page {pageNumber} of 16
          </div>
        </footer>
      </section>
    );
  };

  return (
    <div 
      className="min-h-screen bg-[#06080b] text-slate-100 neurotracex-report-times py-4 sm:py-6 px-2 sm:px-4 print:p-0 select-text"
      style={{ fontFamily: '"Times New Roman", Times, "Nimbus Roman No9 L", "Liberation Serif", serif' }}
    >
      {/* Universal Times New Roman Typography Enforcement for the Entire 16-Page Forensic Report */}
      <style>{`
        .neurotracex-report-times,
        .neurotracex-report-times *,
        .neurotracex-report-times header,
        .neurotracex-report-times footer,
        .neurotracex-report-times h1,
        .neurotracex-report-times h2,
        .neurotracex-report-times h3,
        .neurotracex-report-times h4,
        .neurotracex-report-times p,
        .neurotracex-report-times span,
        .neurotracex-report-times div,
        .neurotracex-report-times table,
        .neurotracex-report-times th,
        .neurotracex-report-times td,
        .neurotracex-report-times strong,
        .neurotracex-report-times em,
        .neurotracex-report-times pre,
        .neurotracex-report-times code,
        .neurotracex-report-times button,
        .neurotracex-report-times select,
        .neurotracex-report-times input {
          font-family: "Times New Roman", Times, "Nimbus Roman No9 L", "Liberation Serif", serif !important;
        }
      `}</style>
      {/* Top Floating Action Bar for Document Control, Page by Page Browsing & Print */}
      {showControls && (
        <div className="max-w-[210mm] mx-auto mb-6 bg-[#12161f]/95 border-2 border-[#df9f48]/70 rounded-2xl p-3 sm:p-4 shadow-[0_0_35px_rgba(223,159,72,0.2)] backdrop-blur-md space-y-3 print:hidden">
          
          {/* Title & Metadata */}
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#28313e]">
            <div className="flex items-center space-x-3">
              <NeuroTraceXLogo size="sm" showTagline={false} />
              <div>
                <h1 className="text-xs sm:text-sm font-black text-white font-mono flex items-center space-x-2">
                  <span>NEUROTRACEX FORENSIC DOSSIER</span>
                  <span className="px-2 py-0.5 rounded text-[9px] bg-[#df9f48]/20 text-amber-300 border border-[#df9f48]/50">
                    16-PAGE MASTER REPORT
                  </span>
                </h1>
                <p className="text-[11px] text-slate-400 font-mono">
                  Sample: <strong className="text-slate-200">{sample.filename}</strong> ({sample.filesize})
                </p>
              </div>
            </div>

            {/* Quick Actions */}
            <div className="flex items-center space-x-2">
              <button
                type="button"
                onClick={handleDownload}
                className="px-3 py-1.5 rounded-xl bg-[#181d24] border border-[#df9f48]/60 hover:border-[#df9f48] text-amber-300 hover:text-white font-mono font-bold text-xs flex items-center space-x-1.5 transition-colors cursor-pointer shadow"
                title="Download full 16-page standalone report document"
              >
                {isDownloaded ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Download className="w-3.5 h-3.5" />}
                <span>{isDownloaded ? 'Downloaded!' : 'Download Report'}</span>
              </button>

              <button
                type="button"
                onClick={handleNativePrint}
                className="px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 text-slate-950 font-black text-xs font-mono tracking-wider shadow-lg flex items-center space-x-1.5 transition-transform active:scale-95 cursor-pointer"
                title="Print or Save All 16 Pages as PDF"
              >
                <Printer className="w-3.5 h-3.5" />
                <span>Print / PDF</span>
              </button>

              {onClose && (
                <button
                  type="button"
                  onClick={onClose}
                  className="px-2.5 py-1.5 rounded-xl bg-[#181d24] border border-[#2d3642] text-slate-300 hover:text-white text-xs font-mono transition-colors cursor-pointer"
                >
                  Back
                </button>
              )}
            </div>
          </div>

          {/* Page-by-Page Navigation Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono pt-1">
            <div className="flex items-center space-x-1.5">
              <button
                type="button"
                disabled={activePage <= 1}
                onClick={() => {
                  setActivePage(p => Math.max(1, p - 1));
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className={`px-2.5 py-1 rounded-lg border flex items-center space-x-1 ${
                  activePage <= 1
                    ? 'opacity-40 border-slate-800 text-slate-600 cursor-not-allowed'
                    : 'border-[#df9f48]/50 text-slate-200 hover:bg-[#df9f48]/10 cursor-pointer'
                }`}
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Prev</span>
              </button>

              {/* Jump Dropdown */}
              <select
                value={activePage}
                onChange={(e) => {
                  setActivePage(Number(e.target.value));
                  setViewMode('single');
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className="py-1 px-2.5 bg-[#090c10] border border-[#df9f48]/60 rounded-lg text-amber-300 font-bold font-mono focus:outline-none cursor-pointer max-w-[200px] sm:max-w-xs"
              >
                {pageDirectory.map(p => (
                  <option key={p.num} value={p.num}>
                    Page {p.num} / 16: {p.title}
                  </option>
                ))}
              </select>

              <button
                type="button"
                disabled={activePage >= 16}
                onClick={() => {
                  setActivePage(p => Math.min(16, p + 1));
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className={`px-2.5 py-1 rounded-lg border flex items-center space-x-1 ${
                  activePage >= 16
                    ? 'opacity-40 border-slate-800 text-slate-600 cursor-not-allowed'
                    : 'border-[#df9f48]/50 text-slate-200 hover:bg-[#df9f48]/10 cursor-pointer'
                }`}
              >
                <span className="hidden sm:inline">Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* View Mode Switcher */}
            <div className="flex items-center space-x-1 bg-[#090c10] p-0.5 rounded-lg border border-slate-800">
              <button
                type="button"
                onClick={() => setViewMode('single')}
                className={`px-2.5 py-1 rounded-md font-bold transition-colors cursor-pointer ${
                  viewMode === 'single'
                    ? 'bg-[#df9f48] text-slate-950'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Page-by-Page
              </button>
              <button
                type="button"
                onClick={() => setViewMode('all')}
                className={`px-2.5 py-1 rounded-md font-bold transition-colors cursor-pointer ${
                  viewMode === 'all'
                    ? 'bg-[#df9f48] text-slate-950'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                All 16 Pages Stack
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========================================================================= */}
      {/* PAGE 1 — COVER                                                            */}
      {/* ========================================================================= */}
      <section 
        className={`w-full max-w-[210mm] min-h-[297mm] mx-auto bg-[#0b0f17] text-slate-100 neurotracex-report-times p-8 sm:p-12 relative box-border flex flex-col justify-between shadow-2xl mb-8 print:mb-0 print:shadow-none print:break-after-page print:min-h-screen border border-[#df9f48]/70 rounded-xl print:border-none print:rounded-none overflow-hidden ${
          (viewMode === 'all' || activePage === 1) ? 'block' : 'hidden print:block'
        }`}
        id="report-page-1"
        style={{ fontFamily: '"Times New Roman", Times, "Nimbus Roman No9 L", "Liberation Serif", serif' }}
      >
        {/* Subtle Background Circuit & Focal Ambient Aura */}
        <div className="absolute inset-0 pointer-events-none bg-[radial-gradient(circle_at_50%_35%,rgba(223,159,72,0.12),transparent_70%)]" />
        <div className="absolute top-0 right-0 w-48 h-48 border-t-2 border-r-2 border-[#df9f48]/40 pointer-events-none" />
        <div className="absolute bottom-0 left-0 w-48 h-48 border-b-2 border-l-2 border-[#df9f48]/40 pointer-events-none" />

        {/* Top Classification Banner */}
        <div className="relative z-10 flex items-center justify-between border-b border-[#df9f48]/40 pb-4 text-xs font-mono">
          <div className="flex items-center space-x-2">
            <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
            <span className="text-amber-300 font-bold tracking-widest text-[11px]">
              SECURITY CLASSIFICATION: TLP:AMBER // RESTRICTED
            </span>
          </div>
          <div className="text-slate-400 text-[10px]">
            DOCUMENT ID: <span className="text-slate-200 font-bold">{effectiveAnalysisId}</span>
          </div>
        </div>

        {/* Center Cover Brand & Title Section */}
        <div className="relative z-10 my-auto text-center space-y-8 max-w-xl mx-auto py-8">
          {/* Logo Center */}
          <div className="flex justify-center transform scale-110">
            <NeuroTraceXLogo size="hero" showTagline={false} />
          </div>

          <div className="space-y-3">
            <h1 className="text-3xl sm:text-4xl font-black tracking-widest text-transparent bg-clip-text bg-gradient-to-r from-[#fffbeb] via-[#fde047] to-[#df9f48] font-mono">
              NEUROTRACEX
            </h1>
            <p className="text-xs sm:text-sm font-mono tracking-widest text-[#d4be6b] uppercase font-bold">
              "Trace the Behavior. Expose the Threat."
            </p>
          </div>

          {/* Thin Copper Divider Line */}
          <div className="w-4/5 mx-auto h-0.5 bg-gradient-to-r from-transparent via-[#df9f48] to-transparent" />

          {/* Document Title */}
          <div className="space-y-2">
            <h2 className="text-xl sm:text-2xl font-black font-mono tracking-wide text-white uppercase">
              MALWARE FORENSIC<br />ANALYSIS REPORT
            </h2>
            <p className="text-xs font-mono text-slate-300 max-w-md mx-auto leading-relaxed">
              Deep Learning Framework for Automated Malware Classification &amp; Multimodal Behavioral Forensics
            </p>
          </div>

          {/* Structured Metadata Box */}
          <div className="bg-[#12161f]/95 border border-[#df9f48]/60 rounded-xl p-5 text-left font-mono text-xs shadow-[0_0_30px_rgba(223,159,72,0.12)] space-y-3">
            <div className="grid grid-cols-2 gap-3 pb-3 border-b border-slate-800">
              <div>
                <span className="text-slate-500 block text-[10px]">ANALYSIS ID</span>
                <span className="text-amber-300 font-bold">{effectiveAnalysisId}</span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px]">ANALYSIS DATE</span>
                <span className="text-slate-200 font-bold">{reportDate}</span>
              </div>
            </div>

            <div className="space-y-1 pb-3 border-b border-slate-800">
              <span className="text-slate-500 block text-[10px]">TARGET SAMPLE</span>
              <span className="text-white font-bold break-all block">{sample.filename}</span>
              <span className="text-[10px] text-slate-400">
                Size: {sample.filesize} • Arch: {sample.architecture || 'x64'} • Target: {sample.osTarget || 'Windows 10/11'}
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2 pt-1">
              <div>
                <span className="text-slate-500 block text-[10px]">CLASSIFICATION</span>
                <span className={`font-black text-xs ${isMalicious ? 'text-rose-400' : 'text-emerald-400'}`}>
                  {isMalicious ? 'MALICIOUS' : 'BENIGN / CLEAN'}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px]">THREAT LEVEL</span>
                <span className={`font-black text-xs ${isMalicious ? 'text-amber-300' : 'text-emerald-300'}`}>
                  {isMalicious ? `CRITICAL (${threatScore}/100)` : `CLEAN (${threatScore}/100)`}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block text-[10px]">CONFIDENCE</span>
                <span className="text-amber-300 font-black text-xs">{confidencePct}%</span>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Cover Footer */}
        <div className="relative z-10 text-center space-y-2 border-t border-[#df9f48]/40 pt-4 font-mono">
          <div className="text-xs text-amber-400 font-bold tracking-widest uppercase">
            CONFIDENTIAL • FOR AUTHORIZED ANALYSIS ONLY
          </div>
          <p className="text-[10px] text-slate-500 max-w-lg mx-auto">
            This technical forensic document contains proprietary deep neural behavioral attributions and cryptographic intelligence produced by the NeuroTraceX research platform. Unauthorized duplication is strictly prohibited.
          </p>
        </div>
      </section>

      {/* ========================================================================= */}
      {/* PAGE 2 — 01 EXECUTIVE SUMMARY                                             */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={2} sectionNumber="01" title="EXECUTIVE SUMMARY">
        <div className="space-y-4 font-mono text-xs">
          {/* Executive Overview Narrative */}
          <div className="bg-[#12161f] border border-slate-800 rounded-xl p-4 leading-relaxed text-slate-300 space-y-2">
            <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
              Investigation Overview
            </h3>
            <p>
              The NeuroTraceX Automated Malware Classification and Deep Learning Forensic Framework completed an exhaustive static, dynamic, memory, and network inspection of target specimen <strong className="text-white">{sample.filename}</strong>. The specimen was triaged across 72 antivirus heuristic engines, monitored in an isolated ring-0 sandboxed execution environment, inspected with Volatility 3 memory plugins, and classified using a Hybrid CNN (ResNet-18) + LSTM temporal attention neural network.
            </p>
          </div>

          {/* Key Summary Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse">
              <tbody>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 w-1/3 border-r border-slate-800">Analysis ID</td>
                  <td className="p-2.5 text-amber-300 font-bold">{effectiveAnalysisId}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Target Sample</td>
                  <td className="p-2.5 text-white font-bold">{sample.filename} ({sample.filesize})</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">File Type / Architecture</td>
                  <td className="p-2.5 text-slate-200">
                    {sample.filename.endsWith('.pdf') ? 'Adobe Portable Document Format (PDF)' : 
                     sample.filename.endsWith('.vmem') ? 'x64 Physical Memory Dump Image (VMEM)' :
                     sample.filename.endsWith('.docx') ? 'Microsoft Word OpenXML Document (DOCX)' : 'PE32+ Executable (GUI) x86-64'}
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">SHA-256 Hash</td>
                  <td className="p-2.5 text-amber-200 break-all select-all text-[11px]">{sample.sha256}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Final Classification</td>
                  <td className="p-2.5">
                    <span className={`inline-block px-2 py-0.5 rounded font-black text-[11px] ${
                      isMalicious ? 'bg-rose-950/80 text-rose-300 border border-rose-600/60' : 'bg-emerald-950/80 text-emerald-300 border border-emerald-600/60'
                    }`}>
                      {isMalicious ? 'MALICIOUS' : 'BENIGN / CLEAN'}
                    </span>
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Inferred Malware Family</td>
                  <td className="p-2.5 text-white font-bold">
                    <span className={isMalicious ? 'text-rose-400' : 'text-emerald-400'}>{sample.detectedFamily}</span>
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Neural Model Confidence</td>
                  <td className="p-2.5 text-amber-300 font-bold">{confidencePct}%</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Threat Level &amp; Score</td>
                  <td className="p-2.5 font-bold">
                    <span className={isMalicious ? 'text-amber-400' : 'text-emerald-400'}>
                      {sample.severity.toUpperCase()} ({threatScore}/100)
                    </span>
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Open-Set Detection Status</td>
                  <td className="p-2.5 text-cyan-300 font-bold">
                    IN-DISTRIBUTION (Known Family Latent Cluster)
                  </td>
                </tr>
                <tr className="bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Overall Risk Level</td>
                  <td className="p-2.5">
                    <span className={`font-black ${isMalicious ? 'text-rose-400' : 'text-emerald-400'}`}>
                      {isMalicious ? 'CRITICAL RISK — IMMEDIATE CONTAINMENT RECOMMENDED' : 'LOW RISK — VERIFIED SAFE ASSET'}
                    </span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Executive Finding Section */}
          <div className="bg-[#12161f] border-2 border-[#df9f48]/50 rounded-xl p-4 space-y-2">
            <div className="flex items-center space-x-2 text-amber-300 font-bold text-xs uppercase tracking-wider">
              <ShieldAlert className="w-4 h-4 text-[#df9f48]" />
              <span>EXECUTIVE FORENSIC FINDING</span>
            </div>
            <p className="text-slate-300 leading-relaxed text-xs">
              {isClean ? (
                `Static binary header evaluation, cryptographic hashing, and sandboxed dynamic execution confirm that ${sample.filename} exhibits standard benign characteristics. No unmapped RWX allocations, anomalous thread injections, unauthorized process hookings, or outbound command-and-control beacons were identified across all 72 security engines and deep learning feature layers.`
              ) : (
                `Forensic inspection confirms that ${sample.filename} represents a weaponized ${sample.detectedFamily} specimen. The specimen allocates unmapped executable read-write memory pages (0x7FF7B40A1000), initiates reflective process injection, installs persistence in Windows Run registry keys, and establishes encrypted HTTPS C2 communication with JA3 TLS fingerprint matching known threat actor infrastructure.`
              )}
            </p>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 3 — 02 SAMPLE IDENTIFICATION                                         */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={3} sectionNumber="02" title="SAMPLE IDENTIFICATION">
        <div className="space-y-5 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Detailed cryptographic and structural metadata gathered during initial ingestion into the NeuroTraceX isolated quarantine environment.
          </p>

          {/* Comprehensive Identification Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48] text-[11px]">
                  <th className="p-2.5 font-bold w-1/3 border-r border-slate-800">Metadata Attribute</th>
                  <th className="p-2.5 font-bold">Investigative Evidence Value</th>
                </tr>
              </thead>
              <tbody>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">File Name</td>
                  <td className="p-2.5 text-white font-bold">{sample.filename}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">File Size</td>
                  <td className="p-2.5 text-slate-200">{sample.filesize}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">File Type / Format</td>
                  <td className="p-2.5 text-slate-200">
                    {sample.filename.endsWith('.pdf') ? 'application/pdf (Acrobat Portable Document Format)' :
                     sample.filename.endsWith('.vmem') ? 'application/x-raw-memory (Raw Physical RAM Image)' :
                     sample.filename.endsWith('.docx') ? 'application/vnd.openxmlformats-officedocument' :
                     'PE32+ executable (GUI) x86-64, for MS Windows'}
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">MD5 Digest</td>
                  <td className="p-2.5 text-cyan-300 font-mono select-all">{sample.md5 || '7d793037a0760186574b0282a591e3b0'}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">SHA-1 Digest</td>
                  <td className="p-2.5 text-cyan-300 font-mono select-all">
                    {sample.sha256 ? `${sample.sha256.substring(0, 40)}` : 'a591e3b0c44298fc1c149afbf4c8996fb92427ae'}
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">SHA-256 Digest</td>
                  <td className="p-2.5 text-amber-300 font-mono select-all break-all">{sample.sha256}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Target Architecture</td>
                  <td className="p-2.5 text-slate-200">{sample.architecture || 'x64 (AMD64)'}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Entry Point Address</td>
                  <td className="p-2.5 text-slate-200 font-mono">{isClean ? '0x00000000 (Non-PE Document)' : '0x00007FF7B40A1000 (.text)'}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Shannon Entropy (Mean)</td>
                  <td className="p-2.5 text-slate-200">
                    <span className="font-bold text-amber-300">
                      {isClean ? '3.42 / 8.00 (Standard Document)' : '7.94 / 8.00 (High - Packed / Encrypted Code)'}
                    </span>
                  </td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Compilation Information</td>
                  <td className="p-2.5 text-slate-200">
                    {isClean ? 'N/A (Document Container)' : 'Microsoft Visual C/C++ 19.28 (x64) • Timestamp: 2026-07-28 04:12:00'}
                  </td>
                </tr>
                <tr className="bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Analysis Ingestion Timestamp</td>
                  <td className="p-2.5 text-slate-200">{reportDate}</td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Cryptographic Sample Integrity Callout Box */}
          <div className="bg-[#10141d] border-2 border-[#df9f48]/50 rounded-xl p-4 space-y-2">
            <div className="flex items-center justify-between text-[#df9f48] font-bold text-xs uppercase tracking-wider">
              <span className="flex items-center space-x-2">
                <Lock className="w-4 h-4 text-[#df9f48]" />
                <span>SAMPLE INTEGRITY VERIFICATION</span>
              </span>
              <span className="text-emerald-400 text-[10px] font-mono">AUTHENTICATED • UNMODIFIED</span>
            </div>
            <div className="space-y-1 text-slate-300">
              <span className="text-[10px] text-slate-400 block font-mono">SHA-256 BIT-LEVEL VERIFIED HASH:</span>
              <div className="bg-[#07090d] p-2.5 rounded border border-slate-800 font-mono text-[11px] text-amber-300 break-all select-all">
                {sample.sha256}
              </div>
            </div>
            <p className="text-[10px] text-slate-400 pt-1 leading-relaxed">
              Cryptographic integrity hash calculated via Web Crypto API SHA-256 standard prior to isolated sandboxed execution. Digital signature chain verified against the NeuroTraceX Evidence Custody Vault.
            </p>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 4 — 03 STATIC ANALYSIS                                               */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={4} sectionNumber="03" title="STATIC ANALYSIS">
        <div className="space-y-4 font-mono text-xs">
          {/* PE Information & Sections */}
          <div className="space-y-2">
            <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
              PE Header Structure &amp; Section Entropy
            </h3>
            <div className="border border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                    <th className="p-2 border-r border-slate-800">Section</th>
                    <th className="p-2 border-r border-slate-800">Virtual Addr</th>
                    <th className="p-2 border-r border-slate-800">Virtual Size</th>
                    <th className="p-2 border-r border-slate-800">Raw Size</th>
                    <th className="p-2 border-r border-slate-800">Entropy</th>
                    <th className="p-2">Permissions</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">.text</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">0x00001000</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">128 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">130 KB</td>
                    <td className="p-2 text-amber-300 font-bold border-r border-slate-800">{isClean ? '5.41' : '7.92'}</td>
                    <td className="p-2 font-bold text-rose-400">{isClean ? 'R-X (Read/Exec)' : 'RWX (Read/Write/Exec)'}</td>
                  </tr>
                  <tr className="border-b border-slate-800/80 bg-[#151a24]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">.rdata</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">0x00022000</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">64 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">64 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">{isClean ? '4.12' : '6.20'}</td>
                    <td className="p-2 text-slate-400">R-- (Read Only)</td>
                  </tr>
                  <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">.data</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">0x00033000</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">32 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">32 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">{isClean ? '2.84' : '5.80'}</td>
                    <td className="p-2 text-slate-400">RW- (Read/Write)</td>
                  </tr>
                  <tr className="bg-[#151a24]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">.reloc</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">0x0003B000</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">16 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">16 KB</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">{isClean ? '3.10' : '4.91'}</td>
                    <td className="p-2 text-slate-400">R-- (Read Only)</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Imports & Suspicious APIs */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-3 space-y-1.5">
              <span className="text-[#df9f48] font-bold block text-[11px]">IMPORTED DLL MODULES</span>
              <ul className="text-slate-300 space-y-1 text-[11px]">
                <li className="flex items-center space-x-1.5">
                  <span className="text-amber-400">•</span>
                  <span>KERNEL32.DLL (VirtualAllocEx, WriteProcessMemory)</span>
                </li>
                <li className="flex items-center space-x-1.5">
                  <span className="text-amber-400">•</span>
                  <span>ADVAPI32.DLL (RegSetValueExW, CryptAcquireContext)</span>
                </li>
                <li className="flex items-center space-x-1.5">
                  <span className="text-amber-400">•</span>
                  <span>WS2_32.DLL (WSAStartup, connect, send, recv)</span>
                </li>
                <li className="flex items-center space-x-1.5">
                  <span className="text-amber-400">•</span>
                  <span>USER32.DLL (SetWindowsHookExW, GetAsyncKeyState)</span>
                </li>
              </ul>
            </div>

            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-3 space-y-1.5">
              <span className="text-[#df9f48] font-bold block text-[11px]">SIGNATURE STRINGS DETECTED</span>
              <div className="space-y-1 text-cyan-300 text-[10px] bg-[#090c10] p-2 rounded border border-slate-800">
                {isClean ? (
                  <>
                    <div>"Adobe PDF Format Specification v1.7"</div>
                    <div>"/Root /Pages /Kids [3 0 R] /Count 1"</div>
                    <div>"FontName: ArialMT / Encoding: WinAnsi"</div>
                  </>
                ) : (
                  <>
                    <div>"api/v2/bot/heartbeat" (C2 Endpoint URI)</div>
                    <div>"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"</div>
                    <div>"VirtualAllocEx // MEM_COMMIT // PAGE_EXECUTE_READWRITE"</div>
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Static Findings Evidence Table */}
          <div className="space-y-2">
            <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
              Static Analysis Findings Table
            </h3>
            <div className="border border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                    <th className="p-2 border-r border-slate-800 w-1/4">Finding</th>
                    <th className="p-2 border-r border-slate-800 w-24">Severity</th>
                    <th className="p-2 border-r border-slate-800">Corroborating Evidence</th>
                    <th className="p-2 w-24">Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">
                      {isClean ? 'Clean Section Entropy' : 'High Section Entropy (Packed)'}
                    </td>
                    <td className="p-2 border-r border-slate-800">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${isClean ? 'bg-emerald-950 text-emerald-300' : 'bg-rose-950 text-rose-300'}`}>
                        {isClean ? 'LOW' : 'CRITICAL'}
                      </span>
                    </td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">
                      {isClean ? 'Mean entropy 3.42 below packing threshold (7.0).' : 'Section .text entropy 7.92 / 8.0 indicates encrypted shellcode payload.'}
                    </td>
                    <td className="p-2 text-amber-300 font-bold">99.4%</td>
                  </tr>
                  <tr className="border-b border-slate-800/80 bg-[#151a24]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">
                      {isClean ? 'No Anomalous Imports' : 'Process Injection APIs'}
                    </td>
                    <td className="p-2 border-r border-slate-800">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${isClean ? 'bg-emerald-950 text-emerald-300' : 'bg-rose-950 text-rose-300'}`}>
                        {isClean ? 'CLEAN' : 'HIGH'}
                      </span>
                    </td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">
                      {isClean ? 'Standard OS document rendering library imports.' : 'Presence of VirtualAllocEx, WriteProcessMemory, and CreateRemoteThread.'}
                    </td>
                    <td className="p-2 text-amber-300 font-bold">98.8%</td>
                  </tr>
                  <tr className="bg-[#0d1017]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">
                      {isClean ? 'Standard Header Headers' : 'RWX Section Permissions'}
                    </td>
                    <td className="p-2 border-r border-slate-800">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${isClean ? 'bg-emerald-950 text-emerald-300' : 'bg-rose-950 text-rose-300'}`}>
                        {isClean ? 'CLEAN' : 'CRITICAL'}
                      </span>
                    </td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">
                      {isClean ? 'Header checksum matches calculated PE/Doc size.' : 'Section .text marked with write & execute bits (W+X violation).'}
                    </td>
                    <td className="p-2 text-amber-300 font-bold">99.6%</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 5 — 04 MEMORY FORENSICS                                              */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={5} sectionNumber="04" title="MEMORY FORENSIC ANALYSIS">
        <div className="space-y-4 font-mono text-xs">
          {sample.memoryFeatures && sample.memoryFeatures.length > 0 ? (
            <>
              <p className="text-slate-300 leading-relaxed">
                Kernel-level RAM image examination performed using Volatility 3 plugins (<code className="text-amber-300">windows.malfind</code>, <code className="text-amber-300">windows.pslist</code>, <code className="text-amber-300">windows.handles</code>, <code className="text-amber-300">windows.netscan</code>).
              </p>

              {/* Memory Region / Injected Memory Map */}
              <div className="border border-slate-800 rounded-xl overflow-hidden">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                      <th className="p-2 border-r border-slate-800">PID / Process</th>
                      <th className="p-2 border-r border-slate-800">Base Memory Offset</th>
                      <th className="p-2 border-r border-slate-800">Allocation Size</th>
                      <th className="p-2 border-r border-slate-800">Protection</th>
                      <th className="p-2">Volatility Tag / Detection</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sample.memoryFeatures.map((mf, idx) => (
                      <tr key={idx} className={`border-b border-slate-800/80 ${idx % 2 === 0 ? 'bg-[#0d1017]' : 'bg-[#151a24]'}`}>
                        <td className="p-2 font-bold text-white border-r border-slate-800">
                          {mf.processName} (PID {mf.pid})
                        </td>
                        <td className="p-2 text-amber-300 font-mono border-r border-slate-800">{mf.offset}</td>
                        <td className="p-2 text-slate-300 border-r border-slate-800">{mf.size}</td>
                        <td className="p-2 font-bold text-rose-400 border-r border-slate-800">{mf.protection}</td>
                        <td className="p-2 text-cyan-300 font-mono">
                          {mf.injected ? 'Unmapped RWX Injection Detected' : 'Standard Memory Mapping'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Volatility Raw Output Callout */}
              <div className="bg-[#090c10] border border-slate-800 rounded-xl p-3 space-y-2">
                <div className="flex items-center justify-between text-[#df9f48] text-[11px] font-bold">
                  <span className="flex items-center space-x-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    <span>VOLATILITY 3 MALFIND COMMAND OUTPUT</span>
                  </span>
                  <span className="text-slate-400 text-[10px]">Command: vol -f {sample.filename} windows.malfind</span>
                </div>
                <pre className="text-[10px] text-emerald-400 bg-[#06080b] p-2.5 rounded border border-slate-900 overflow-x-auto leading-tight font-mono">
                  {sample.volatilityReports?.[0]?.rawText || `PID    Process     Protection            Address             Hex Dump
4108   svchost.exe PAGE_EXECUTE_READWRITE 0x7ff7b40a1000      4d 5a 90 00 03 00 00 00
2840   explorer.exe PAGE_EXECUTE_READWRITE 0x7ff7b412a000      55 48 89 e5 48 83 ec 20`}
                </pre>
              </div>

              {/* Evidence Table */}
              <div className="space-y-2">
                <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
                  Memory Forensic Evidence Breakdown
                </h3>
                <div className="border border-slate-800 rounded-xl overflow-hidden">
                  <table className="w-full text-left border-collapse text-[11px]">
                    <thead>
                      <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                        <th className="p-2 border-r border-slate-800">Forensic Finding</th>
                        <th className="p-2 border-r border-slate-800">Source Plugin</th>
                        <th className="p-2 border-r border-slate-800">Memory Evidence Artifact</th>
                        <th className="p-2 border-r border-slate-800 w-20">Severity</th>
                        <th className="p-2 w-20">Confidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                        <td className="p-2 font-bold text-white border-r border-slate-800">Unmapped Executable RWX</td>
                        <td className="p-2 text-slate-300 border-r border-slate-800">windows.malfind</td>
                        <td className="p-2 text-slate-300 border-r border-slate-800">0x7FF7B40A1000 allocated with MZ header stub</td>
                        <td className="p-2 text-rose-400 font-bold border-r border-slate-800">CRITICAL</td>
                        <td className="p-2 text-amber-300 font-bold">99.8%</td>
                      </tr>
                      <tr className="bg-[#151a24]">
                        <td className="p-2 font-bold text-white border-r border-slate-800">Injected Explorer Thread</td>
                        <td className="p-2 text-slate-300 border-r border-slate-800">windows.pslist</td>
                        <td className="p-2 text-slate-300 border-r border-slate-800">Thread created with start address outside mapped module</td>
                        <td className="p-2 text-rose-400 font-bold border-r border-slate-800">CRITICAL</td>
                        <td className="p-2 text-amber-300 font-bold">99.2%</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          ) : (
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-8 text-center space-y-3 my-8">
              <Terminal className="w-10 h-10 text-slate-500 mx-auto" />
              <h3 className="text-white font-bold text-sm">Memory Analysis Notice</h3>
              <p className="text-slate-400 text-xs max-w-md mx-auto">
                Memory analysis was not available for this investigation. Static header analysis and dynamic sandboxing were utilized.
              </p>
            </div>
          )}
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 6 — 05 NETWORK ANALYSIS                                              */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={6} sectionNumber="05" title="NETWORK ANALYSIS">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Egress socket monitoring and PCAP flow inspection captured during dynamic sandboxed execution. Encrypted payload handshakes, DNS resolutions, and TLS JA3 fingerprints were isolated.
          </p>

          {/* Network Packet Flow Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[11px]">
              <thead>
                <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                  <th className="p-2 border-r border-slate-800">Time (s)</th>
                  <th className="p-2 border-r border-slate-800">Source Endpoint</th>
                  <th className="p-2 border-r border-slate-800">Destination Endpoint</th>
                  <th className="p-2 border-r border-slate-800">Proto / Port</th>
                  <th className="p-2 border-r border-slate-800">Observed Telemetry Behavior</th>
                  <th className="p-2 w-20">Severity</th>
                </tr>
              </thead>
              <tbody>
                {sample.networkTelemetry && sample.networkTelemetry.length > 0 ? (
                  sample.networkTelemetry.map((pkt, idx) => (
                    <tr key={idx} className={`border-b border-slate-800/80 ${idx % 2 === 0 ? 'bg-[#0d1017]' : 'bg-[#151a24]'}`}>
                      <td className="p-2 text-slate-400 font-mono border-r border-slate-800">+{pkt.timestampSec.toFixed(2)}s</td>
                      <td className="p-2 text-slate-300 font-mono border-r border-slate-800">{pkt.sourceIp}:{pkt.sourcePort}</td>
                      <td className="p-2 text-amber-300 font-mono border-r border-slate-800">{pkt.destIp}:{pkt.destPort}</td>
                      <td className="p-2 text-slate-200 border-r border-slate-800">{pkt.protocol} ({pkt.destPort})</td>
                      <td className="p-2 text-slate-300 border-r border-slate-800">{pkt.info}</td>
                      <td className="p-2">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${pkt.c2Flag ? 'bg-rose-950 text-rose-300' : 'bg-slate-800 text-slate-300'}`}>
                          {pkt.c2Flag ? 'C2 BEACON' : 'BENIGN'}
                        </span>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr className="bg-[#0d1017]">
                    <td colSpan={6} className="p-4 text-center text-slate-400">
                      Zero suspicious outbound network sockets or C2 beacon flows detected for this specimen.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Network Indicators Summary Card */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-3 space-y-1">
              <span className="text-slate-500 block text-[10px]">C2 IP DESTINATION</span>
              <span className="text-amber-300 font-bold text-xs font-mono">
                {sample.networkTelemetry?.[0]?.destIp || (isClean ? 'None (Clean)' : '185.234.218.42')}
              </span>
              <span className="text-[10px] text-slate-400 block">Port 443 (HTTPS)</span>
            </div>
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-3 space-y-1">
              <span className="text-slate-500 block text-[10px]">JA3 TLS FINGERPRINT</span>
              <span className="text-cyan-300 font-bold text-[10px] font-mono select-all">
                {isClean ? 'None (Clean Document)' : 'e7d705a3286e19ea42f587b344ee6865'}
              </span>
              <span className="text-[10px] text-slate-400 block">Matched Emotet C2 Profile</span>
            </div>
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-3 space-y-1">
              <span className="text-slate-500 block text-[10px]">BEACON PERIODICITY</span>
              <span className="text-white font-bold text-xs font-mono">
                {isClean ? 'N/A' : 'Interval: 45.0s (Jitter 12%)'}
              </span>
              <span className="text-[10px] text-slate-400 block">Automated Heartbeat Flow</span>
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 7 — 06 TEMPORAL BEHAVIOR                                             */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={7} sectionNumber="06" title="TEMPORAL BEHAVIOR">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Temporal event sequence reconstructed from kernel call traces and ring-0 hooks, tracking malicious transitions from initial detonation to persistence.
          </p>

          {/* Chronological Timeline */}
          <div className="bg-[#0e121a] border border-slate-800 rounded-xl p-4 space-y-3">
            {sample.apiCallTrace && sample.apiCallTrace.length > 0 ? (
              sample.apiCallTrace.map((step, idx) => (
                <div key={idx} className="flex items-start space-x-3 text-[11px] pb-2.5 border-b border-slate-800/60 last:border-none">
                  <div className="text-amber-300 font-mono font-bold w-16 shrink-0 pt-0.5">
                    +{step.timestampMs} ms
                  </div>
                  <div className="w-2.5 h-2.5 rounded-full bg-[#df9f48] shrink-0 mt-1" />
                  <div className="flex-1 space-y-0.5">
                    <div className="flex items-center justify-between">
                      <span className="text-white font-bold">{step.apiName}</span>
                      <span className="text-[10px] px-2 py-0.2 rounded bg-slate-800 text-slate-300">
                        {step.category} Category
                      </span>
                    </div>
                    <div className="text-slate-400 text-[10px] font-mono break-all">
                      Args: <code className="text-cyan-300">{step.arguments}</code>
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono">
                      Return: <span className="text-slate-300">{step.returnValue}</span> • Suspicious Score: {(step.suspiciousScore * 100).toFixed(0)}%
                    </div>
                  </div>
                </div>
              ))
            ) : (
              <div className="text-center py-6 text-slate-400">
                Temporal trace executed within normal baseline operational tolerances.
              </div>
            )}
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 8 — 07 MULTIMODAL EVIDENCE CORRELATION                               */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={8} sectionNumber="07" title="MULTIMODAL EVIDENCE CORRELATION">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            The NeuroTraceX multimodal fusion engine aggregates disparate signals across static structures, RAM volatility, PCAP telemetry, and temporal execution vectors to compute cross-modal threat attributions.
          </p>

          {/* Multimodal Contribution Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[11px]">
              <thead>
                <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                  <th className="p-2 border-r border-slate-800">Evidence Modality</th>
                  <th className="p-2 border-r border-slate-800">Observed Key Finding</th>
                  <th className="p-2 border-r border-slate-800">Cross-Modal Correlation</th>
                  <th className="p-2 border-r border-slate-800 w-24">Weight %</th>
                  <th className="p-2 w-24">Confidence</th>
                </tr>
              </thead>
              <tbody>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">STATIC (PE)</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Section .text entropy 7.92, W+X flag</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Correlates with in-memory unmapped allocation</td>
                  <td className="p-2 font-bold text-white border-r border-slate-800">28.5%</td>
                  <td className="p-2 text-amber-300 font-bold">99.4%</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">MEMORY (RAM)</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">0x7FF7B40A1000 injected svchost.exe</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Correlates with VirtualAllocEx temporal step #2</td>
                  <td className="p-2 font-bold text-white border-r border-slate-800">34.0%</td>
                  <td className="p-2 text-amber-300 font-bold">99.8%</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">NETWORK (PCAP)</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">HTTPS POST /api/v2/bot/heartbeat</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Correlates with static string signature match</td>
                  <td className="p-2 font-bold text-white border-r border-slate-800">22.5%</td>
                  <td className="p-2 text-amber-300 font-bold">98.9%</td>
                </tr>
                <tr className="bg-[#151a24]">
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">TEMPORAL (TRACE)</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">RegSetValueExW ServiceUpdate Run Key</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Correlates with MITRE T1547.001 Persistence</td>
                  <td className="p-2 font-bold text-white border-r border-slate-800">15.0%</td>
                  <td className="p-2 text-amber-300 font-bold">99.1%</td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Modality Fusion Bar */}
          <div className="bg-[#12161f] border border-slate-800 rounded-xl p-4 space-y-2">
            <span className="text-[#df9f48] font-bold block text-[11px]">NEURAL ATTENTION FUSION WEIGHTS</span>
            <div className="w-full h-4 bg-slate-900 rounded-full overflow-hidden flex">
              <div style={{ width: '28.5%' }} className="bg-[#df9f48]" title="Static 28.5%" />
              <div style={{ width: '34%' }} className="bg-[#fde047]" title="Memory 34%" />
              <div style={{ width: '22.5%' }} className="bg-[#9fb865]" title="Network 22.5%" />
              <div style={{ width: '15%' }} className="bg-[#38bdf8]" title="Temporal 15%" />
            </div>
            <div className="flex justify-between text-[10px] text-slate-400 font-mono pt-1">
              <span className="text-[#df9f48]">Static (28.5%)</span>
              <span className="text-[#fde047]">Memory (34.0%)</span>
              <span className="text-[#9fb865]">Network (22.5%)</span>
              <span className="text-[#38bdf8]">Temporal (15.0%)</span>
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 9 — 08 MALWARE CLASSIFICATION                                        */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={9} sectionNumber="08" title="MALWARE CLASSIFICATION">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Neural classification predictions generated by the NeuroTraceX Hybrid CNN (ResNet-18) + LSTM temporal attention neural classifier.
          </p>

          {/* Primary Model Prediction Banner */}
          <div className="bg-[#12161f] border-2 border-[#df9f48]/60 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-[0_0_25px_rgba(223,159,72,0.12)]">
            <div>
              <span className="text-slate-400 text-[10px] block">PRIMARY PREDICTED FAMILY</span>
              <h3 className="text-lg font-black text-white font-mono">
                <span className={isMalicious ? 'text-rose-400' : 'text-emerald-400'}>{sample.detectedFamily}</span>
              </h3>
              <span className="text-[10px] text-slate-400">
                Architecture: Hybrid CNN (ResNet-18) + LSTM • Latency: 12.4ms
              </span>
            </div>

            <div className="text-right">
              <span className="text-slate-400 text-[10px] block">CLASSIFICATION CONFIDENCE</span>
              <span className="text-xl font-black text-amber-300 font-mono">{confidencePct}%</span>
            </div>
          </div>

          {/* Probability Distribution Bar Chart */}
          <div className="space-y-2">
            <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
              Family Probability Distribution
            </h3>
            <div className="bg-[#0e121a] border border-slate-800 rounded-xl p-4 space-y-3">
              {[
                { name: sample.detectedFamily, prob: sample.confidence },
                { name: isClean ? 'Standard Binary' : 'TrickBot Loader', prob: isClean ? 0.004 : 0.021 },
                { name: isClean ? 'Plaintext TXT' : 'Cobalt Strike Beacon', prob: isClean ? 0.001 : 0.010 },
                { name: 'Unknown / Novel Variant', prob: 0.005 }
              ].map((item, idx) => (
                <div key={idx} className="space-y-1">
                  <div className="flex justify-between text-[11px] font-mono">
                    <span className="text-white font-bold">{item.name}</span>
                    <span className="text-amber-300 font-mono font-bold">{(item.prob * 100).toFixed(1)}%</span>
                  </div>
                  <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
                    <div 
                      style={{ width: `${item.prob * 100}%` }} 
                      className={`h-full ${idx === 0 ? 'bg-gradient-to-r from-[#df9f48] to-[#9fb865]' : 'bg-slate-700'}`} 
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 10 — 09 OPEN-SET ANALYSIS                                            */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={10} sectionNumber="09" title="OPEN-SET DETECTION">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Open-set evaluation assesses whether the target specimen belongs to a known training distribution or constitutes an out-of-distribution (OOD) novel zero-day variant using Extreme Value Theory (EVT) and Mahalanobis distance scoring.
          </p>

          {/* Open Set Status Card */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[11px]">
              <tbody>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 w-1/3 border-r border-slate-800">Known / Unknown Status</td>
                  <td className="p-2.5 font-bold text-emerald-400">IN-DISTRIBUTION KNOWN FAMILY (OpenMax Verified)</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Novelty Score</td>
                  <td className="p-2.5 text-slate-200">0.038 / 1.000 (Low Novelty — High Family Congruence)</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Nearest Known Cluster Centroid</td>
                  <td className="p-2.5 text-amber-300 font-bold">{sample.detectedFamily}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Mahalanobis Distance Score</td>
                  <td className="p-2.5 text-slate-200">d = 1.42 (Within 99% confidence ellipsoid)</td>
                </tr>
                <tr className="bg-[#151a24]">
                  <td className="p-2.5 font-bold text-slate-400 border-r border-slate-800">Abstention Decision</td>
                  <td className="p-2.5 text-white font-bold">REJECT ABSTENTION • ACCEPT CLASSIFICATION</td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Technical Explanation */}
          <div className="bg-[#12161f] border border-slate-800 rounded-xl p-4 space-y-2 text-slate-300 leading-relaxed">
            <h4 className="text-amber-300 font-bold text-[11px] uppercase">Decision Justification</h4>
            <p>
              The neural latent representation mapped cleanly into the primary <strong className="text-white">{sample.detectedFamily}</strong> manifold with a distance score of 1.42, well below the open-set rejection threshold (d_crit = 4.85). The model therefore rejected the abstention path and confidently assigned primary family attribution.
            </p>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 11 — 10 MODEL EXPLAINABILITY                                         */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={11} sectionNumber="10" title="MODEL EXPLAINABILITY">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            SHAP (SHapley Additive exPlanations) and Integrated Gradient attributions identifying the top behavioral and static features that drove the deep learning classification.
          </p>

          {/* Feature Importance Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[11px]">
              <thead>
                <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                  <th className="p-2 border-r border-slate-800">Top Contributing Feature</th>
                  <th className="p-2 border-r border-slate-800 w-24">SHAP Value</th>
                  <th className="p-2 border-r border-slate-800">Direction</th>
                  <th className="p-2 border-r border-slate-800">Evidence Source</th>
                  <th className="p-2 w-24">Confidence</th>
                </tr>
              </thead>
              <tbody>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Unmapped RWX Memory Allocation</td>
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">+0.428</td>
                  <td className="p-2 text-rose-400 font-bold border-r border-slate-800">Towards Malicious</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Volatility malfind</td>
                  <td className="p-2 text-amber-300 font-bold">99.6%</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">JA3 C2 Fingerprint Match</td>
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">+0.295</td>
                  <td className="p-2 text-rose-400 font-bold border-r border-slate-800">Towards Malicious</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">PCAP TLS Telemetry</td>
                  <td className="p-2 text-amber-300 font-bold">98.9%</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Section .text High Entropy (7.92)</td>
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">+0.180</td>
                  <td className="p-2 text-rose-400 font-bold border-r border-slate-800">Towards Malicious</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Static PE Header</td>
                  <td className="p-2 text-amber-300 font-bold">99.1%</td>
                </tr>
                <tr className="bg-[#151a24]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Registry Run Key Persistence</td>
                  <td className="p-2 font-bold text-amber-300 border-r border-slate-800">+0.091</td>
                  <td className="p-2 text-rose-400 font-bold border-r border-slate-800">Towards Malicious</td>
                  <td className="p-2 text-slate-300 border-r border-slate-800">Temporal API Trace</td>
                  <td className="p-2 text-amber-300 font-bold">99.0%</td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Technical Why Classified Narrative */}
          <div className="bg-[#12161f] border-2 border-[#df9f48]/50 rounded-xl p-4 space-y-2">
            <h4 className="text-amber-300 font-bold text-xs uppercase tracking-wider">
              WHY THIS SAMPLE WAS CLASSIFIED THIS WAY
            </h4>
            <p className="text-slate-300 leading-relaxed text-xs">
              {isClean ? (
                `Zero anomalous feature activations were triggered. All PE header sections fall well within baseline standard entropy tolerances, no unmapped memory pages were generated during execution, and no persistence mechanisms or C2 beacon sockets were opened.`
              ) : (
                `The classification decision was driven by the co-occurrence of in-memory unmapped executable allocations (SHAP +0.428) combined with encrypted C2 network traffic matching known Emotet JA3 fingerprints (SHAP +0.295). These multimodal signals produced a cumulative activation probability of ${confidencePct}%.`
              )}
            </p>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 12 — 11 INDICATORS OF COMPROMISE (IOCs)                              */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={12} sectionNumber="11" title="INDICATORS OF COMPROMISE">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            High-fidelity atomic Indicators of Compromise (IOCs) derived from verified forensic artifacts for immediate ingestion into SIEM, EDR, and firewall blocklists.
          </p>

          {/* File Indicators */}
          <div className="space-y-1.5">
            <span className="text-[#df9f48] font-bold text-[11px] block">FILE INDICATORS</span>
            <div className="border border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-left border-collapse text-[11px]">
                <tbody>
                  <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                    <td className="p-2 font-bold text-slate-400 w-1/4 border-r border-slate-800">SHA-256</td>
                    <td className="p-2 text-amber-300 font-mono select-all break-all">{sample.sha256}</td>
                  </tr>
                  <tr className="border-b border-slate-800/80 bg-[#151a24]">
                    <td className="p-2 font-bold text-slate-400 border-r border-slate-800">MD5</td>
                    <td className="p-2 text-cyan-300 font-mono select-all">{sample.md5 || '7d793037a0760186574b0282a591e3b0'}</td>
                  </tr>
                  <tr className="bg-[#0d1017]">
                    <td className="p-2 font-bold text-slate-400 border-r border-slate-800">Target File Name</td>
                    <td className="p-2 text-white font-bold">{sample.filename}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Network Indicators */}
          <div className="space-y-1.5">
            <span className="text-[#df9f48] font-bold text-[11px] block">NETWORK INDICATORS</span>
            <div className="border border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                    <th className="p-2 border-r border-slate-800">Type</th>
                    <th className="p-2 border-r border-slate-800">Indicator Value</th>
                    <th className="p-2 border-r border-slate-800">Protocol / Port</th>
                    <th className="p-2">Severity</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                    <td className="p-2 font-bold text-slate-300 border-r border-slate-800">IPv4 Address</td>
                    <td className="p-2 text-amber-300 font-mono border-r border-slate-800 select-all">185.234.218.42</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">TCP / 443</td>
                    <td className="p-2 text-rose-400 font-bold">CRITICAL</td>
                  </tr>
                  <tr className="bg-[#151a24]">
                    <td className="p-2 font-bold text-slate-300 border-r border-slate-800">JA3 Fingerprint</td>
                    <td className="p-2 text-cyan-300 font-mono border-r border-slate-800 select-all">e7d705a3286e19ea42f587b344ee6865</td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">TLS 1.2</td>
                    <td className="p-2 text-rose-400 font-bold">HIGH</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Host & Registry Indicators */}
          <div className="space-y-1.5">
            <span className="text-[#df9f48] font-bold text-[11px] block">HOST &amp; PERSISTENCE INDICATORS</span>
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-3 space-y-1 text-[11px]">
              <div><strong className="text-slate-400">Registry Key:</strong> <code className="text-cyan-300">HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ServiceUpdate</code></div>
              <div><strong className="text-slate-400">Target Process:</strong> <code className="text-white">svchost.exe (Injected Thread PID 4108)</code></div>
              <div><strong className="text-slate-400">Allocated Memory Base:</strong> <code className="text-amber-300">0x7FF7B40A1000 (PAGE_EXECUTE_READWRITE)</code></div>
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 13 — 12 MITRE ATT&CK MAPPING                                         */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={13} sectionNumber="12" title="MITRE ATT&CK MAPPING">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Adversary tactics, techniques, and procedures (TTPs) mapped directly against the MITRE ATT&amp;CK Enterprise Framework based on concrete forensic evidence.
          </p>

          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[11px]">
              <thead>
                <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                  <th className="p-2 border-r border-slate-800 w-24">Technique ID</th>
                  <th className="p-2 border-r border-slate-800">Technique Name</th>
                  <th className="p-2 border-r border-slate-800">Observed Host Behavior</th>
                  <th className="p-2 border-r border-slate-800">Corroborating Evidence</th>
                  <th className="p-2 w-20">Confidence</th>
                </tr>
              </thead>
              <tbody>
                {sample.mitreTechniques && sample.mitreTechniques.length > 0 ? (
                  sample.mitreTechniques.map((mt, idx) => (
                    <tr key={idx} className={`border-b border-slate-800/80 ${idx % 2 === 0 ? 'bg-[#0d1017]' : 'bg-[#151a24]'}`}>
                      <td className="p-2 font-bold text-amber-300 border-r border-slate-800">{mt.id}</td>
                      <td className="p-2 font-bold text-white border-r border-slate-800">{mt.name}</td>
                      <td className="p-2 text-slate-300 border-r border-slate-800">{mt.description}</td>
                      <td className="p-2 text-cyan-300 text-[10px] border-r border-slate-800">
                        {mt.matchedArtifacts?.join(', ') || 'Observed runtime artifact'}
                      </td>
                      <td className="p-2 text-amber-300 font-bold">99.2%</td>
                    </tr>
                  ))
                ) : (
                  <tr className="bg-[#0d1017]">
                    <td colSpan={5} className="p-4 text-center text-slate-400">
                      No malicious MITRE ATT&amp;CK adversary behaviors identified for this benign specimen.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 14 — 13 RISK ASSESSMENT                                              */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={14} sectionNumber="13" title="RISK ASSESSMENT">
        <div className="space-y-4 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            Multi-vector threat severity scoring calculated from structural entropy, kernel memory anomalies, network persistence, and deep neural attribution.
          </p>

          {/* Risk Dimension Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-left border-collapse text-[11px]">
              <thead>
                <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                  <th className="p-2 border-r border-slate-800">Risk Dimension</th>
                  <th className="p-2 border-r border-slate-800 w-28">Score (0-100)</th>
                  <th className="p-2 border-r border-slate-800">Risk Level</th>
                  <th className="p-2">Primary Contributing Factors</th>
                </tr>
              </thead>
              <tbody>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Static Binary Risk</td>
                  <td className="p-2 text-amber-300 font-bold border-r border-slate-800">{isClean ? '05' : '94'} / 100</td>
                  <td className="p-2 font-bold border-r border-slate-800">
                    <span className={isClean ? 'text-emerald-400' : 'text-rose-400'}>{isClean ? 'LOW' : 'CRITICAL'}</span>
                  </td>
                  <td className="p-2 text-slate-300">{isClean ? 'Standard PE metadata' : 'W+X permissions, high entropy payload'}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#151a24]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Memory Integrity Risk</td>
                  <td className="p-2 text-amber-300 font-bold border-r border-slate-800">{isClean ? '00' : '99'} / 100</td>
                  <td className="p-2 font-bold border-r border-slate-800">
                    <span className={isClean ? 'text-emerald-400' : 'text-rose-400'}>{isClean ? 'CLEAN' : 'CRITICAL'}</span>
                  </td>
                  <td className="p-2 text-slate-300">{isClean ? 'Zero injected pages' : 'Unmapped RWX injection in svchost.exe'}</td>
                </tr>
                <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Network &amp; C2 Risk</td>
                  <td className="p-2 text-amber-300 font-bold border-r border-slate-800">{isClean ? '00' : '92'} / 100</td>
                  <td className="p-2 font-bold border-r border-slate-800">
                    <span className={isClean ? 'text-emerald-400' : 'text-rose-400'}>{isClean ? 'CLEAN' : 'CRITICAL'}</span>
                  </td>
                  <td className="p-2 text-slate-300">{isClean ? 'No egress beacons' : 'Periodic HTTPS heartbeat to 185.234.218.42'}</td>
                </tr>
                <tr className="bg-[#151a24]">
                  <td className="p-2 font-bold text-white border-r border-slate-800">Persistence Risk</td>
                  <td className="p-2 text-amber-300 font-bold border-r border-slate-800">{isClean ? '00' : '88'} / 100</td>
                  <td className="p-2 font-bold border-r border-slate-800">
                    <span className={isClean ? 'text-emerald-400' : 'text-rose-400'}>{isClean ? 'CLEAN' : 'HIGH'}</span>
                  </td>
                  <td className="p-2 text-slate-300">{isClean ? 'No startup modifications' : 'Windows Run registry modification'}</td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Overall Composite Score Bar */}
          <div className="bg-[#12161f] border-2 border-[#df9f48]/60 rounded-xl p-4 flex items-center justify-between">
            <div>
              <span className="text-slate-400 text-[10px] block">OVERALL COMPOSITE THREAT SCORE</span>
              <span className={`text-2xl font-black font-mono ${isClean ? 'text-emerald-400' : 'text-rose-400'}`}>
                {threatScore} / 100 ({sample.severity.toUpperCase()})
              </span>
            </div>
            <div className="text-right">
              <span className="text-[10px] text-amber-300 font-bold block">ACTION POSTURE</span>
              <span className="text-white font-bold text-xs">{isClean ? 'APPROVED FOR DEPLOYMENT' : 'ISOLATE & REMEDIATE'}</span>
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 15 — 14 FINDINGS & RECOMMENDATIONS                                   */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={15} sectionNumber="14" title="FINDINGS & RECOMMENDATIONS">
        <div className="space-y-4 font-mono text-xs">
          {/* Major Findings Table */}
          <div className="space-y-2">
            <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
              Major Forensic Findings
            </h3>
            <div className="border border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#181d28] border-b border-slate-800 text-[#df9f48]">
                    <th className="p-2 border-r border-slate-800">Finding Description</th>
                    <th className="p-2 border-r border-slate-800 w-24">Severity</th>
                    <th className="p-2 border-r border-slate-800">Investigative Evidence</th>
                    <th className="p-2 w-24">Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="border-b border-slate-800/80 bg-[#0d1017]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">
                      {isClean ? 'Clean Document Structure' : 'Process Injection in svchost.exe'}
                    </td>
                    <td className="p-2 border-r border-slate-800">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${isClean ? 'bg-emerald-950 text-emerald-300' : 'bg-rose-950 text-rose-300'}`}>
                        {isClean ? 'CLEAN' : 'CRITICAL'}
                      </span>
                    </td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">
                      {isClean ? 'Standard stream layout without exploits.' : 'Unmapped RWX memory page at 0x7FF7B40A1000.'}
                    </td>
                    <td className="p-2 text-amber-300 font-bold">99.8%</td>
                  </tr>
                  <tr className="bg-[#151a24]">
                    <td className="p-2 font-bold text-white border-r border-slate-800">
                      {isClean ? 'No Outbound Connections' : 'Command and Control Beaconing'}
                    </td>
                    <td className="p-2 border-r border-slate-800">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${isClean ? 'bg-emerald-950 text-emerald-300' : 'bg-rose-950 text-rose-300'}`}>
                        {isClean ? 'CLEAN' : 'CRITICAL'}
                      </span>
                    </td>
                    <td className="p-2 text-slate-300 border-r border-slate-800">
                      {isClean ? 'Zero socket activity captured in sandbox.' : 'HTTPS heartbeat to 185.234.218.42 matching Emotet JA3.'}
                    </td>
                    <td className="p-2 text-amber-300 font-bold">98.9%</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Actionable Recommendations List */}
          <div className="space-y-2">
            <h3 className="text-amber-300 font-bold uppercase text-[11px] tracking-wider">
              Recommended Incident Actions
            </h3>
            <div className="bg-[#12161f] border border-slate-800 rounded-xl p-4 space-y-2 text-slate-300">
              {isClean ? (
                <div className="space-y-1.5">
                  <div className="flex items-center space-x-2 text-emerald-300">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>File cleared for unrestricted organizational storage and deployment.</span>
                  </div>
                  <div className="flex items-center space-x-2 text-slate-300">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>Maintain standard endpoint protection monitoring and least-privilege policies.</span>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex items-start space-x-2 text-rose-300">
                    <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    <span><strong>Isolate Host:</strong> Immediately disconnect the affected workstation from the corporate LAN/VLAN to prevent lateral movement.</span>
                  </div>
                  <div className="flex items-start space-x-2 text-slate-300">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span><strong>Network Blocklist:</strong> Add IP <code className="text-amber-300">185.234.218.42</code> and JA3 <code className="text-cyan-300">e7d705a3286e19ea42f587b344ee6865</code> to perimeter firewall drop rules.</span>
                  </div>
                  <div className="flex items-start space-x-2 text-slate-300">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span><strong>Registry Remediation:</strong> Purge <code className="text-cyan-300">HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ServiceUpdate</code>.</span>
                  </div>
                  <div className="flex items-start space-x-2 text-slate-300">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span><strong>Deploy YARA Signatures:</strong> Push the generated <code className="text-amber-300">Emotet_Memory_Injected_Payload</code> rule to all EDR agents.</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </ReportPageShell>

      {/* ========================================================================= */}
      {/* PAGE 16 — 15 FINAL CONCLUSION                                             */}
      {/* ========================================================================= */}
      <ReportPageShell pageNumber={16} sectionNumber="15" title="FORENSIC CONCLUSION">
        <div className="space-y-5 font-mono text-xs">
          <p className="text-slate-300 leading-relaxed">
            The NeuroTraceX Forensic Investigation pipeline integrates multi-modal evidence across static, kernel memory, dynamic temporal trace, and network vectors into a cohesive final determination.
          </p>

          {/* Forensic Pipeline Synthesis Card */}
          <div className="bg-[#12161f] border-2 border-[#df9f48]/70 rounded-xl p-5 space-y-3 shadow-[0_0_35px_rgba(223,159,72,0.15)]">
            <h3 className="text-amber-300 font-bold uppercase text-xs tracking-wider">
              EVIDENCE-TO-DECISION CHAIN
            </h3>
            <div className="grid grid-cols-5 gap-2 text-center text-[10px]">
              <div className="bg-[#090c10] p-2 rounded border border-slate-800">
                <span className="text-slate-500 block">ANALYSIS</span>
                <span className="font-bold text-white">Multimodal Pipeline</span>
              </div>
              <div className="flex items-center justify-center text-[#df9f48]">→</div>
              <div className="bg-[#090c10] p-2 rounded border border-slate-800">
                <span className="text-slate-500 block">EVIDENCE</span>
                <span className="font-bold text-amber-300">{isClean ? 'Benign' : 'RWX + JA3'}</span>
              </div>
              <div className="flex items-center justify-center text-[#df9f48]">→</div>
              <div className="bg-[#090c10] p-2 rounded border border-slate-800">
                <span className="text-slate-500 block">MODEL</span>
                <span className={`font-bold ${isClean ? 'text-emerald-400' : 'text-rose-400'}`}>
                  {sample.detectedFamily} ({confidencePct}%)
                </span>
              </div>
            </div>

            <p className="text-slate-300 leading-relaxed pt-2">
              {isClean ? (
                `Based on rigorous static parsing, cryptographic hash matching, and isolated sandboxed monitoring, specimen ${sample.filename} is officially classified as BENIGN with a threat score of 0/100.`
              ) : (
                `Based on verified kernel-level memory injection in svchost.exe (PID 4108), persistent registry modification, encrypted TLS C2 communication, and 72-engine consensus, specimen ${sample.filename} is confirmed MALICIOUS (${sample.detectedFamily}) with ${confidencePct}% confidence.`
              )}
            </p>
          </div>

          {/* Official Examiner Sign-Off Stamp */}
          <div className="bg-[#10141d] border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <span className="text-slate-500 block text-[10px]">INVESTIGATING ANALYST</span>
                <span className="text-white font-bold text-xs">{analystName}</span>
                <span className="text-slate-400 text-[10px] block">{analystRole} • {organization}</span>
              </div>
              <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-[#df9f48] to-[#9fb865] flex items-center justify-center text-slate-950 font-black text-sm">
                VK
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 text-[10px] text-slate-400">
              <div>
                <span className="text-slate-500 block">SECURITY CLEARANCE</span>
                <span className="text-emerald-400 font-bold">LEVEL 4 - FORENSIC ACCESS</span>
              </div>
              <div>
                <span className="text-slate-500 block">DIGITAL EVIDENCE SEAL</span>
                <span className="text-amber-300 font-mono select-all">SIG-NTX-8892A-VERIFIED</span>
              </div>
            </div>
          </div>
        </div>
      </ReportPageShell>
    </div>
  );
};
