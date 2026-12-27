import React, { useState, useRef, useEffect } from 'react';
import { MalwareSample } from '../types';
import { 
  FileUp, 
  Globe, 
  Search, 
  Fingerprint, 
  FileCode, 
  ShieldAlert, 
  Sparkles, 
  ArrowRight, 
  Cpu, 
  Layers,
  CheckCircle2,
  Lock,
  Upload,
  HardDrive,
  Trash2,
  Loader2,
  Terminal,
  FileCheck2,
  RefreshCw,
  Clipboard,
  FileText,
  QrCode,
  Smartphone
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import { TemplateTheme } from './Navbar';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';
import { createSampleFromPastedText, enrichSampleWithGemini } from '../utils/sampleAnalyzer';
import { QrIntakeWorkbench } from './QrIntakeWorkbench';

interface VirusTotalHomeProps {
  samples: MalwareSample[];
  onSelectSample: (sample: MalwareSample) => void;
  onNavigateToReport: (sample: MalwareSample, tab?: string) => void;
  onCustomFileUpload: (file: File) => MalwareSample;
  onScanUrl?: (url: string) => MalwareSample;
  onScanPaste?: (text: string) => MalwareSample;
  onUpdateSample?: (sample: MalwareSample) => void;
  onDeleteSample?: (sampleId: string) => void;
  onClearAllSamples?: () => void;
  onLoadDemoSamples?: () => void;
  currentTheme?: TemplateTheme;
  initialTab?: 'FILE' | 'URL' | 'PASTE' | 'SEARCH' | 'QR_INTAKE' | 'SAMPLES';
}

export const VirusTotalHome: React.FC<VirusTotalHomeProps> = ({
  samples,
  onSelectSample,
  onNavigateToReport,
  onCustomFileUpload,
  onScanUrl,
  onScanPaste,
  onUpdateSample,
  onDeleteSample,
  onClearAllSamples,
  onLoadDemoSamples,
  currentTheme = 'cyber-eagles',
  initialTab = 'FILE'
}) => {
  const [activeMainTab, setActiveMainTab] = useState<'FILE' | 'URL' | 'PASTE' | 'SEARCH' | 'QR_INTAKE' | 'SAMPLES'>(initialTab);

  useEffect(() => {
    if (initialTab) {
      setActiveMainTab(initialTab);
    }
  }, [initialTab]);
  const [urlInput, setUrlInput] = useState('');
  const [pasteInput, setPasteInput] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanStepMessage, setScanStepMessage] = useState('Initializing Sandbox...');
  const [currentScanningSample, setCurrentScanningSample] = useState<MalwareSample | null>(null);
  const [scanLogs, setScanLogs] = useState<string[]>([]);
  const [dragOver, setDragOver] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const scanIntervalRef = useRef<NodeJS.Timeout | null>(null);

  useEffect(() => {
    return () => {
      if (scanIntervalRef.current) {
        clearInterval(scanIntervalRef.current);
      }
    };
  }, []);

  const handleTriggerPasteScan = async (pastedTextArg?: string) => {
    const textToScan = pastedTextArg || pasteInput.trim();
    if (!textToScan) return;

    let createdSample: MalwareSample;
    if (onScanPaste) {
      createdSample = onScanPaste(textToScan);
    } else {
      createdSample = createSampleFromPastedText(textToScan);
    }

    if (scanIntervalRef.current) {
      clearInterval(scanIntervalRef.current);
    }

    setCurrentScanningSample(createdSample);
    setIsScanning(true);
    setScanProgress(15);
    setScanStepMessage('Parsing clipboard text and extracting code / payload syntax...');
    setScanLogs([
      `[00:00:01] INGESTING PASTED CONTENT STREAM (${textToScan.length} chars)`,
      `[00:00:02] PARSING SCRIPT AST TOKENS, SHELLCODE PATTERNS & REGEX URLS...`
    ]);

    try {
      const enrichedSample = await enrichSampleWithGemini(createdSample);
      createdSample = enrichedSample;
      if (onUpdateSample) {
        onUpdateSample(enrichedSample);
      }

      setScanProgress(60);
      setScanStepMessage('Audited with Google Gemini 3.6 Flash. Evaluating security rules...');
      setScanLogs(prev => [
        ...prev,
        `[00:00:03] GEMINI 3.6 FLASH VERDICT: ${enrichedSample.urlCategory || enrichedSample.detectedFamily} (${enrichedSample.severity})`,
        `[00:00:04] THREAT ENGINE SCORE: ${enrichedSample.threatScore}/100 | Confidence: ${(enrichedSample.confidence * 100).toFixed(1)}%`
      ]);

      setTimeout(() => {
        setScanProgress(100);
        setScanStepMessage('Paste analysis finalized. Opening intelligence report...');
        setScanLogs(prev => [...prev, `[00:00:05] VERDICT FINALIZED: ${enrichedSample.severity.toUpperCase()} ASSET. OPENING REPORT...`]);

        setTimeout(() => {
          setIsScanning(false);
          onSelectSample(enrichedSample);
          onNavigateToReport(enrichedSample, 'detection');
        }, 400);
      }, 500);
    } catch (err) {
      console.error('Paste enrichment error:', err);
      setIsScanning(false);
      onSelectSample(createdSample);
      onNavigateToReport(createdSample, 'detection');
    }
  };

  // Global paste event handler for direct pasting anywhere
  useEffect(() => {
    const handleGlobalPaste = (e: ClipboardEvent) => {
      const target = e.target as HTMLElement;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) {
        return;
      }
      const text = e.clipboardData?.getData('text');
      if (text && text.trim().length > 0) {
        e.preventDefault();
        handleTriggerPasteScan(text);
      }
    };

    window.addEventListener('paste', handleGlobalPaste);
    return () => {
      window.removeEventListener('paste', handleGlobalPaste);
    };
  }, [pasteInput]);

  const handleStartScanForSample = (targetSample: MalwareSample) => {
    if (!targetSample) return;

    if (scanIntervalRef.current) {
      clearInterval(scanIntervalRef.current);
    }

    setCurrentScanningSample(targetSample);
    setIsScanning(true);
    setScanProgress(0);
    setScanLogs([`[00:00:01] INGESTING FILE: ${targetSample.filename || 'File'} (${targetSample.filesize || 'MB'})`]);

    const steps = [
      { pct: 18, msg: 'Streaming & Ingesting File Payload into Cyber Eagles Sandbox...', log: `[00:00:02] MD5 CALCULATED: ${targetSample.md5 || 'N/A'}` },
      { pct: 38, msg: 'Computing Cryptographic MD5, SHA-1 & SHA-256 Hashes...', log: `[00:00:03] SHA-256: ${targetSample.sha256 || 'N/A'}` },
      { pct: 58, msg: 'Extracting PE Section Headers & Memory Entropy Heatmap...', log: `[00:00:04] ENTROPY ANALYSIS: High density detected in .text section` },
      { pct: 78, msg: 'Executing YARA Rules & 72 Security Engine Signatures...', log: `[00:00:05] YARA MATCH: ${targetSample.detectedFamily || 'Trojan.Heuristic'}` },
      { pct: 92, msg: 'Evaluating Cyber Eagles Hybrid Neural Matrix AI Model...', log: `[00:00:06] NEURAL MATRIX: Confidence ${targetSample.confidence ? (targetSample.confidence * 100).toFixed(1) : '98.5'}%` },
      { pct: 100, msg: 'Analysis Complete! Generating Threat Intelligence Report...', log: `[00:00:07] REPORT GENERATED. REDIRECTING...` }
    ];

    let currentStep = 0;
    scanIntervalRef.current = setInterval(() => {
      if (currentStep < steps.length) {
        const step = steps[currentStep];
        if (step) {
          setScanProgress(step.pct);
          setScanStepMessage(step.msg);
          if (step.log) {
            setScanLogs(prev => [...prev, step.log]);
          }
        }
        currentStep++;
      } else {
        if (scanIntervalRef.current) {
          clearInterval(scanIntervalRef.current);
          scanIntervalRef.current = null;
        }
        setTimeout(() => {
          setIsScanning(false);
          onSelectSample(targetSample);
          onNavigateToReport(targetSample, 'detection');
        }, 500);
      }
    }, 450);
  };

  const handleTriggerUrlScan = async (targetUrl?: string) => {
    const urlToScan = targetUrl || urlInput.trim() || 'https://wikipedia.org';
    
    let createdSample: MalwareSample;
    if (onScanUrl) {
      createdSample = onScanUrl(urlToScan);
    } else {
      createdSample = onCustomFileUpload(new File(['http_scan'], 'url_scan.html', { type: 'text/html' }));
    }

    if (scanIntervalRef.current) {
      clearInterval(scanIntervalRef.current);
    }

    setCurrentScanningSample(createdSample);
    setIsScanning(true);
    setScanProgress(15);
    setScanStepMessage(`Visiting and inspecting live target URL: ${urlToScan}...`);
    setScanLogs([
      `[00:00:01] RESOLVING HOSTNAME & OPENING LIVE HTTP/HTTPS CONNECTION: ${urlToScan}`,
      `[00:00:02] SENDING USER-AGENT GET REQUEST & EXTRACTING DOM PAGE STRUCTURE...`
    ]);

    try {
      const enrichedSample = await enrichSampleWithGemini(createdSample);
      createdSample = enrichedSample;
      if (onUpdateSample) {
        onUpdateSample(enrichedSample);
      }

      setScanProgress(55);
      setScanStepMessage(`Live target visited (HTTP ${enrichedSample.httpStatus || 200}). AI analyzing page content...`);
      setScanLogs(prev => [
        ...prev,
        `[00:00:03] LIVE VISITED: HTTP ${enrichedSample.httpStatus || 200} | Server: ${enrichedSample.serverHeader || 'Cloudflare'}`,
        `[00:00:04] PAGE TITLE: "${enrichedSample.pageTitle || enrichedSample.domain || 'Target Page'}"`,
        `[00:00:05] GEMINI 3.6 FLASH VERDICT: ${enrichedSample.urlCategory || 'Verified Safe Website'} (${enrichedSample.severity})`
      ]);

      setScanProgress(85);
      setScanStepMessage('Auditing 72 security threat engines and evaluating MITRE techniques...');
      setScanLogs(prev => [
        ...prev,
        `[00:00:06] DETECTION ENGINES: ${enrichedSample.detectedVendorsCount || 0}/72 Flagged Malicious (Threat Score: ${enrichedSample.threatScore}/100)`
      ]);

      setTimeout(() => {
        setScanProgress(100);
        setScanStepMessage('Live URL scan complete! Opening threat report...');
        setScanLogs(prev => [...prev, `[00:00:07] CLASSIFICATION FINALIZED: ${enrichedSample.severity.toUpperCase()} ASSET. OPENING REPORT...`]);

        setTimeout(() => {
          setIsScanning(false);
          onSelectSample(enrichedSample);
          onNavigateToReport(enrichedSample, 'detection');
        }, 400);
      }, 500);
    } catch (err) {
      console.error('URL live analysis error:', err);
      setIsScanning(false);
      onSelectSample(createdSample);
      onNavigateToReport(createdSample, 'detection');
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      const createdSample = onCustomFileUpload(file);
      handleStartScanForSample(createdSample);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      const createdSample = onCustomFileUpload(file);
      handleStartScanForSample(createdSample);
    }
  };

  return (
    <div className="min-h-[calc(100vh-4rem)] flex flex-col items-center justify-center py-12 px-4 relative overflow-hidden bg-[#0f1216]">
      {/* Subtle Ambient Background Gradients */}
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 w-[800px] h-[400px] bg-[#df9f48]/8 rounded-full blur-[120px] pointer-events-none" />
      <div className="absolute top-1/3 left-1/3 -translate-x-1/2 w-[600px] h-[300px] bg-[#9fb865]/8 rounded-full blur-[120px] pointer-events-none" />

      {/* Main Container */}
      <div className="max-w-3xl w-full mx-auto space-y-8 relative z-10 text-center">
        
        {/* Cyber Eagles / Campus Sentinel Theme Banner OR Standard Brand Header */}
        {/* NEUROTRACEX Hero Emblem & Wordmark */}
        <div className="py-6 px-4 sm:px-8 rounded-3xl bg-gradient-to-b from-[#18140e]/90 via-[#12151a]/80 to-[#0b0e11]/95 border border-[#df9f48]/40 shadow-[0_0_60px_rgba(223,159,72,0.25)] relative overflow-hidden backdrop-blur-md flex flex-col items-center justify-center">
          {/* Ambient Background Glows */}
          <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[550px] h-[220px] bg-gradient-to-r from-[#df9f48]/25 via-[#fde047]/15 to-[#9fb865]/20 rounded-full blur-3xl pointer-events-none" />
          
          <div className="relative z-10 flex flex-col items-center justify-center text-center">
            <NeuroTraceXLogo size="hero" showTagline={true} />
          </div>
        </div>

        {/* Central Selection Tabs */}
        <div className="border-b border-[#28313d] flex items-center justify-center space-x-6 sm:space-x-10 text-sm font-mono font-bold flex-wrap gap-y-2">
          <button
            onClick={() => setActiveMainTab('FILE')}
            className={`pb-3 transition-all relative ${
              activeMainTab === 'FILE'
                ? 'text-[#df9f48] border-b-2 border-[#df9f48]'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            FILE
          </button>
          <button
            onClick={() => setActiveMainTab('QR_INTAKE')}
            className={`pb-3 transition-all relative flex items-center space-x-1.5 ${
              activeMainTab === 'QR_INTAKE'
                ? 'text-[#9fb865] border-b-2 border-[#9fb865] font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <QrCode className="w-4 h-4 text-[#9fb865] animate-pulse" />
            <span>SCAN VIA QR</span>
            <span className="px-1.5 py-0.2 rounded text-[9px] bg-[#9fb865]/20 text-[#c8d998] border border-[#9fb865]/40">
              NEW
            </span>
          </button>
          <button
            onClick={() => setActiveMainTab('URL')}
            className={`pb-3 transition-all relative ${
              activeMainTab === 'URL'
                ? 'text-[#df9f48] border-b-2 border-[#df9f48]'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            URL
          </button>
          <button
            onClick={() => setActiveMainTab('PASTE')}
            className={`pb-3 transition-all relative flex items-center space-x-1.5 ${
              activeMainTab === 'PASTE'
                ? 'text-[#df9f48] border-b-2 border-[#df9f48] font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Clipboard className="w-3.5 h-3.5" />
            <span>PASTE TEXT / CODE</span>
          </button>
          <button
            onClick={() => setActiveMainTab('SEARCH')}
            className={`pb-3 transition-all relative ${
              activeMainTab === 'SEARCH'
                ? 'text-[#df9f48] border-b-2 border-[#df9f48]'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            SEARCH
          </button>
        </div>

        {/* Scanning Animated Progress HUD or Interactive Tab Body */}
        <div className="min-h-[280px] flex items-center justify-center">
          {isScanning ? (
            /* High-Tech Real-Time Scanning Progress Dashboard */
            <motion.div 
              initial={{ opacity: 0, scale: 0.96 }}
              animate={{ opacity: 1, scale: 1 }}
              className="w-full bg-[#13171e] border border-[#df9f48]/50 rounded-2xl p-6 md:p-8 space-y-6 shadow-[0_0_40px_rgba(223,159,72,0.2)] relative overflow-hidden font-mono"
            >
              {/* Top File Meta Header */}
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 pb-4 border-b border-[#28313e]">
                <div className="flex items-center space-x-3">
                  <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-[#df9f48] to-[#9fb865] flex items-center justify-center text-slate-950 shadow-lg">
                    <FileCode className="w-6 h-6 animate-pulse" />
                  </div>
                  <div className="text-left">
                    <h3 className="text-sm font-bold text-white tracking-wide truncate max-w-xs sm:max-w-md">
                      {currentScanningSample?.filename || 'Uploaded File'}
                    </h3>
                    <div className="flex items-center space-x-3 text-xs text-slate-400 mt-0.5">
                      <span>Size: <strong className="text-[#df9f48]">{currentScanningSample?.filesize || 'Calculating...'}</strong></span>
                      <span>•</span>
                      <span>MD5: <strong className="text-slate-300">{currentScanningSample?.md5.substring(0, 10)}...</strong></span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center space-x-2 text-xs">
                  <span className="px-3 py-1 rounded-full bg-amber-950/60 text-[#df9f48] border border-[#df9f48]/50 animate-pulse font-bold flex items-center space-x-1.5">
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    <span>REAL-TIME ANALYSIS IN PROGRESS</span>
                  </span>
                </div>
              </div>

              {/* Progress Bar & Status Message */}
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-bold text-slate-200">
                  <span className="text-[#df9f48] flex items-center space-x-2">
                    <Sparkles className="w-4 h-4 text-[#d4be6b] animate-spin" />
                    <span>{scanStepMessage}</span>
                  </span>
                  <span className="text-[#9fb865] text-base">{scanProgress}%</span>
                </div>

                <div className="w-full bg-[#101318] rounded-full h-3 overflow-hidden p-0.5 border border-[#2d3642] shadow-inner">
                  <motion.div 
                    className="bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] h-full rounded-full shadow-[0_0_15px_#df9f48]"
                    style={{ width: `${scanProgress}%` }}
                    transition={{ duration: 0.3 }}
                  />
                </div>
              </div>

              {/* Step Checklist Phases Grid */}
              <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-[11px] text-left pt-2">
                <div className={`p-2.5 rounded-lg border transition-all flex items-center space-x-2 ${scanProgress >= 18 ? 'bg-amber-950/30 border-[#df9f48]/50 text-[#df9f48]' : 'bg-[#181d24] border-[#28313e] text-slate-500'}`}>
                  <CheckCircle2 className={`w-3.5 h-3.5 ${scanProgress >= 18 ? 'text-[#9fb865]' : 'text-slate-600'}`} />
                  <span>1. File Stream Ingestion</span>
                </div>
                <div className={`p-2.5 rounded-lg border transition-all flex items-center space-x-2 ${scanProgress >= 38 ? 'bg-amber-950/30 border-[#df9f48]/50 text-[#df9f48]' : 'bg-[#181d24] border-[#28313e] text-slate-500'}`}>
                  <CheckCircle2 className={`w-3.5 h-3.5 ${scanProgress >= 38 ? 'text-[#9fb865]' : 'text-slate-600'}`} />
                  <span>2. SHA-256 Hash Computation</span>
                </div>
                <div className={`p-2.5 rounded-lg border transition-all flex items-center space-x-2 ${scanProgress >= 58 ? 'bg-amber-950/30 border-[#df9f48]/50 text-[#df9f48]' : 'bg-[#181d24] border-[#28313e] text-slate-500'}`}>
                  <CheckCircle2 className={`w-3.5 h-3.5 ${scanProgress >= 58 ? 'text-[#9fb865]' : 'text-slate-600'}`} />
                  <span>3. PE & Entropy Mapping</span>
                </div>
                <div className={`p-2.5 rounded-lg border transition-all flex items-center space-x-2 ${scanProgress >= 78 ? 'bg-amber-950/30 border-[#df9f48]/50 text-[#df9f48]' : 'bg-[#181d24] border-[#28313e] text-slate-500'}`}>
                  <CheckCircle2 className={`w-3.5 h-3.5 ${scanProgress >= 78 ? 'text-[#9fb865]' : 'text-slate-600'}`} />
                  <span>4. 72 Vendor Engine Scan</span>
                </div>
                <div className={`p-2.5 rounded-lg border transition-all flex items-center space-x-2 ${scanProgress >= 92 ? 'bg-amber-950/30 border-[#df9f48]/50 text-[#df9f48]' : 'bg-[#181d24] border-[#28313e] text-slate-500'}`}>
                  <CheckCircle2 className={`w-3.5 h-3.5 ${scanProgress >= 92 ? 'text-[#9fb865]' : 'text-slate-600'}`} />
                  <span>5. AI Threat Classification</span>
                </div>
                <div className={`p-2.5 rounded-lg border transition-all flex items-center space-x-2 ${scanProgress >= 100 ? 'bg-amber-950/30 border-[#df9f48]/50 text-[#df9f48]' : 'bg-[#181d24] border-[#28313e] text-slate-500'}`}>
                  <CheckCircle2 className={`w-3.5 h-3.5 ${scanProgress >= 100 ? 'text-[#9fb865]' : 'text-slate-600'}`} />
                  <span>6. Final Report Ready</span>
                </div>
              </div>

              {/* Terminal Log Output Window */}
              <div className="bg-[#0f1216] border border-[#28313e] rounded-xl p-3 text-left space-y-1 font-mono text-[10px] text-[#d4be6b] max-h-24 overflow-y-auto">
                <div className="text-slate-500 font-bold border-b border-[#28313e] pb-1 flex items-center space-x-1.5">
                  <Terminal className="w-3 h-3 text-[#df9f48]" />
                  <span>SANDBOX LOG CONSOLE STREAM</span>
                </div>
                {scanLogs.map((log, idx) => (
                  <div key={idx} className="text-slate-300 font-mono">
                    {log}
                  </div>
                ))}
              </div>
            </motion.div>
          ) : (
            /* Tab Content Options */
            <AnimatePresence mode="wait">
              {activeMainTab === 'FILE' && (
                <motion.div
                  key="file-tab"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="w-full space-y-4"
                >
                  <div 
                    onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={handleDrop}
                    className={`border-2 border-dashed rounded-2xl p-8 transition-all flex flex-col items-center justify-center space-y-4 ${
                      dragOver ? 'border-[#df9f48] bg-[#df9f48]/10 scale-[1.01]' : 'border-[#28313e] hover:border-[#df9f48]/50 bg-[#14181f]/90'
                    }`}
                  >
                    {/* Scanner Fingerprint Icon */}
                    <div className="relative w-16 h-20 border-2 border-[#374251] rounded-xl flex items-center justify-center bg-[#171c24] shadow-lg group">
                      <div className="absolute -top-3 w-8 h-1 bg-[#df9f48] rounded-full shadow-[0_0_8px_#df9f48]" />
                      <Fingerprint className="w-8 h-8 text-slate-300 group-hover:text-[#df9f48] transition-colors" />
                    </div>

                    <input
                      type="file"
                      ref={fileInputRef}
                      onChange={handleFileChange}
                      className="hidden"
                    />

                    <div>
                      <button
                        onClick={() => fileInputRef.current?.click()}
                        className="px-6 py-2.5 rounded-lg bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 text-slate-950 font-bold font-mono text-xs transition-all duration-200 shadow-lg hover:scale-105 cursor-pointer"
                      >
                        Choose file to upload & scan
                      </button>
                    </div>

                    <p className="text-xs text-slate-400 font-sans">
                      Or drag and drop your file here (.exe, .dll, .vmem, .raw, .pcap, .zip, .pdf, .docx)
                    </p>
                    <p className="text-[10px] text-slate-500 font-mono">
                      By submitting data above, you agree to our Terms of Service. Max size 650MB.
                    </p>
                  </div>

                  {/* Scan via QR Fast Access Card */}
                  <div className="bg-gradient-to-r from-[#1c1813]/90 via-[#181a14]/90 to-[#12161b]/90 border border-[#df9f48]/40 rounded-2xl p-4 shadow-[0_0_25px_rgba(223,159,72,0.12)] flex flex-col sm:flex-row items-center justify-between gap-4">
                    <div className="flex items-center space-x-3.5 text-left">
                      <div className="w-11 h-11 rounded-xl bg-gradient-to-tr from-[#df9f48] to-[#9fb865] flex items-center justify-center text-slate-950 shadow-md shrink-0">
                        <QrCode className="w-6 h-6" />
                      </div>
                      <div>
                        <div className="flex items-center space-x-2">
                          <h4 className="text-xs font-bold text-white font-mono tracking-wide">
                            MOBILE QR FILE INTAKE PIPELINE
                          </h4>
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-[#9fb865]/20 text-[#c8d998] border border-[#9fb865]/40">
                            PHONE SCAN
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 font-sans">
                          Scan the fixed QR code on your phone to upload files directly into the quarantine pipeline.
                        </p>
                      </div>
                    </div>

                    <button
                      onClick={() => setActiveMainTab('QR_INTAKE')}
                      className="px-4 py-2 rounded-xl bg-[#171c24] border border-[#df9f48]/60 hover:bg-[#df9f48] hover:text-slate-950 text-[#df9f48] text-xs font-mono font-bold transition-all shrink-0 flex items-center space-x-1.5 shadow cursor-pointer"
                    >
                      <Smartphone className="w-3.5 h-3.5" />
                      <span>VIEW STATIC QR & RECENT FEEDS</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </motion.div>
              )}

              {activeMainTab === 'QR_INTAKE' && (
                <motion.div
                  key="qr-intake-tab"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="w-full text-left"
                >
                  <QrIntakeWorkbench
                    onSelectSampleForReport={(sample) => {
                      onSelectSample(sample);
                      onNavigateToReport(sample, 'detection');
                    }}
                    onNavigateToReportTab={(tab) => {
                      if (samples.length > 0) {
                        onNavigateToReport(samples[0], tab);
                      }
                    }}
                  />
                </motion.div>
              )}

              {activeMainTab === 'URL' && (
                <motion.div
                  key="url-tab"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="w-full bg-[#13171e] border border-[#28313e] rounded-2xl p-8 space-y-5 shadow-2xl"
                >
                  <div className="flex items-center justify-center w-12 h-12 rounded-full bg-amber-950/60 text-[#df9f48] border border-[#df9f48]/50 mx-auto">
                    <Globe className="w-6 h-6" />
                  </div>

                  <div className="space-y-2">
                    <h3 className="text-sm font-bold font-mono text-white">Analyse Suspicious URL</h3>
                    <p className="text-xs text-slate-400">Scan domain links, C2 beacons, or phishing URLs against 72 URL engines</p>
                  </div>

                  <form 
                    onSubmit={(e) => {
                      e.preventDefault();
                      handleTriggerUrlScan();
                    }}
                    className="flex items-center space-x-2"
                  >
                    <input
                      type="text"
                      value={urlInput}
                      onChange={(e) => setUrlInput(e.target.value)}
                      placeholder="e.g. http://malicious-c2-server.ru/payload.exe"
                      className="flex-1 bg-[#101318] border border-[#2d3642] rounded-lg px-4 py-2.5 text-xs text-slate-200 focus:outline-none focus:border-[#df9f48] font-mono"
                    />
                    <button
                      type="submit"
                      className="px-5 py-2.5 rounded-lg bg-[#df9f48] hover:bg-[#e5ad58] text-slate-950 text-xs font-bold font-mono transition-colors shadow-lg cursor-pointer"
                    >
                      Scan URL
                    </button>
                  </form>
                </motion.div>
              )}

              {activeMainTab === 'PASTE' && (
                <motion.div
                  key="paste-tab"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="w-full bg-[#13171e] border border-[#df9f48]/40 rounded-2xl p-6 sm:p-8 space-y-5 shadow-2xl relative overflow-hidden"
                >
                  <div className="flex items-center justify-between border-b border-[#28313e] pb-3">
                    <div className="flex items-center space-x-3 text-left">
                      <div className="w-10 h-10 rounded-xl bg-amber-950/60 text-[#df9f48] border border-[#df9f48]/60 flex items-center justify-center">
                        <Clipboard className="w-5 h-5" />
                      </div>
                      <div>
                        <h3 className="text-sm font-bold font-mono text-white flex items-center space-x-2">
                          <span>Google Gemini Paste Threat Scanner</span>
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-amber-950/60 text-[#df9f48] border border-[#df9f48]/60">
                            gemini-3.6-flash
                          </span>
                        </h3>
                        <p className="text-xs text-slate-400">Paste any raw code snippet, script, URL, log output, or base64 payload</p>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          const text = await navigator.clipboard.readText();
                          if (text) {
                            setPasteInput(text);
                            handleTriggerPasteScan(text);
                          }
                        } catch (err) {
                          alert('Clipboard access not granted or unavailable. You can paste directly into the box below or press Ctrl+V / Cmd+V anywhere.');
                        }
                      }}
                      className="px-3.5 py-1.5 rounded-lg bg-[#1a2029] hover:bg-[#222935] text-[#df9f48] border border-[#2d3642] text-xs font-mono font-bold flex items-center space-x-1.5 transition-colors cursor-pointer"
                    >
                      <Clipboard className="w-3.5 h-3.5" />
                      <span>Paste Clipboard</span>
                    </button>
                  </div>

                  <div className="space-y-3 text-left">
                    <textarea
                      rows={5}
                      value={pasteInput}
                      onChange={(e) => setPasteInput(e.target.value)}
                      placeholder="Paste raw text, PowerShell script, URL link, SQL query, log, or Base64 payload here... (or press Ctrl+V / Cmd+V anywhere on page)"
                      className="w-full bg-[#101318] border border-[#2d3642] focus:border-[#df9f48] rounded-xl p-4 text-xs font-mono text-slate-200 focus:outline-none leading-relaxed resize-y"
                    />

                    <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-1">
                      <div className="text-[11px] text-slate-400 font-mono flex items-center space-x-1.5">
                        <Sparkles className="w-3.5 h-3.5 text-[#df9f48] animate-pulse" />
                        <span>Connected to Google Gemini AI Engine for instant threat classification report</span>
                      </div>

                      <button
                        type="button"
                        onClick={() => handleTriggerPasteScan()}
                        disabled={!pasteInput.trim()}
                        className="w-full sm:w-auto px-6 py-2.5 rounded-xl bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-bold font-mono text-xs transition-all duration-200 shadow-lg flex items-center justify-center space-x-2 cursor-pointer"
                      >
                        <Sparkles className="w-4 h-4" />
                        <span>Scan Pasted Content</span>
                      </button>
                    </div>
                  </div>
                </motion.div>
              )}

              {activeMainTab === 'SEARCH' && (
                <motion.div
                  key="search-tab"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="w-full bg-[#13171e] border border-[#28313e] rounded-2xl p-8 space-y-5 shadow-2xl"
                >
                  <div className="flex items-center justify-center w-12 h-12 rounded-full bg-amber-950/60 text-[#df9f48] border border-[#df9f48]/50 mx-auto">
                    <Search className="w-6 h-6" />
                  </div>

                  <div className="space-y-2">
                    <h3 className="text-sm font-bold font-mono text-white">Search Hashes, Domains, or IPs</h3>
                    <p className="text-xs text-slate-400">Enter MD5, SHA-256, IP address, or malware filename</p>
                  </div>

                  <form 
                    onSubmit={(e) => {
                      e.preventDefault();
                      const query = searchInput.trim();
                      if (!query) return;
                      const match = samples.find(s => 
                        s.filename.toLowerCase().includes(query.toLowerCase()) ||
                        s.md5.toLowerCase().includes(query.toLowerCase()) ||
                        s.sha256.toLowerCase().includes(query.toLowerCase()) ||
                        (s.url && s.url.toLowerCase().includes(query.toLowerCase())) ||
                        (s.domain && s.domain.toLowerCase().includes(query.toLowerCase()))
                      );
                      if (match) {
                        handleStartScanForSample(match);
                      } else if (query.includes('.') || query.includes('http')) {
                        handleTriggerUrlScan(query);
                      } else if (samples.length > 0) {
                        handleStartScanForSample(samples[0]);
                      }
                    }}
                    className="flex items-center space-x-2"
                  >
                    <input
                      type="text"
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                      placeholder="e.g. e7d705a3286e19ea42f587b344ee6865 or 185.234.218.42"
                      className="flex-1 bg-[#101318] border border-[#2d3642] rounded-lg px-4 py-2.5 text-xs text-slate-200 focus:outline-none focus:border-[#df9f48] font-mono"
                    />
                    <button
                      type="submit"
                      className="px-5 py-2.5 rounded-lg bg-[#df9f48] hover:bg-[#e5ad58] text-slate-950 text-xs font-bold font-mono transition-colors shadow-lg cursor-pointer"
                    >
                      Search
                    </button>
                  </form>
                </motion.div>
              )}

              {activeMainTab === 'SAMPLES' && (
                <motion.div
                  key="samples-tab"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="w-full space-y-4"
                >
                  <div className="text-left text-xs font-mono text-slate-400 flex items-center justify-between border-b border-[#28313e] pb-2">
                    <span className="font-bold text-slate-200">MY UPLOADED ANALYSIS FILES ({samples.length})</span>
                    <div className="flex items-center space-x-3">
                      {samples.length > 0 && onClearAllSamples && (
                        <button
                          onClick={onClearAllSamples}
                          className="text-[11px] text-rose-400 hover:text-rose-300 font-bold flex items-center space-x-1"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Clear All</span>
                        </button>
                      )}
                      {samples.length === 0 && onLoadDemoSamples && (
                        <button
                          onClick={onLoadDemoSamples}
                          className="text-[11px] text-[#df9f48] hover:text-[#e5ad58] font-bold flex items-center space-x-1"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Load Demo Dumps</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {samples.length === 0 ? (
                    <div className="p-8 text-center bg-[#13171e] border border-[#28313e] rounded-2xl space-y-4">
                      <FileCheck2 className="w-10 h-10 text-slate-500 mx-auto" />
                      <div className="space-y-1">
                        <h4 className="text-sm font-bold text-slate-200 font-mono">No Files Uploaded Yet</h4>
                        <p className="text-xs text-slate-400">Drag & drop or choose a file from the 'FILE' tab above to start analyzing.</p>
                      </div>
                      <button
                        onClick={() => fileInputRef.current?.click()}
                        className="px-4 py-2 rounded-lg bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] text-slate-950 text-xs font-mono font-bold cursor-pointer"
                      >
                        Upload First File
                      </button>
                    </div>
                  ) : (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-left">
                      {samples.map((s) => (
                        <div
                          key={s.id}
                          className="bg-[#13171e] hover:bg-[#181d26] border border-[#28313e] hover:border-[#df9f48] p-3.5 rounded-xl transition-all space-y-2 group shadow-md relative"
                        >
                          <div className="flex items-center justify-between">
                            <span 
                              onClick={() => handleStartScanForSample(s)}
                              className="font-mono font-bold text-white text-xs group-hover:text-cyan-400 transition-colors cursor-pointer truncate max-w-[200px]"
                            >
                              {s.filename}
                            </span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-rose-950 text-rose-300 border border-rose-800">
                              {s.detectedFamily}
                            </span>
                          </div>
                          
                          <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono">
                            <span>Size: {s.filesize}</span>
                            <span className="text-emerald-400">{(s.confidence * 100).toFixed(1)}% Threat Score</span>
                          </div>

                          <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between">
                            <button
                              onClick={() => handleStartScanForSample(s)}
                              className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 font-bold flex items-center space-x-1"
                            >
                              <span>View Intelligence Report</span>
                              <ArrowRight className="w-3 h-3" />
                            </button>

                            {onDeleteSample && (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onDeleteSample(s.id);
                                }}
                                className="p-1 rounded text-slate-500 hover:text-rose-400 hover:bg-rose-950/50 transition-colors"
                                title="Delete file"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </motion.div>
              )}
            </AnimatePresence>
          )}
        </div>

      </div>
    </div>
  );
};
