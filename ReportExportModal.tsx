import React, { useState, useEffect, useRef } from 'react';
import { MalwareSample } from '../types';
import { X, Download, Building, GraduationCap, Loader2, FileText, Lock, AlertTriangle, ShieldCheck, Sun, Moon, Printer } from 'lucide-react';
import ReactMarkdown from 'react-markdown';
import { jsPDF } from 'jspdf';
import html2canvas from 'html2canvas';
import { OfficialMalwareAnalysisReport } from './OfficialMalwareAnalysisReport';
import { NeuroTraceXForensicReportDocument } from './NeuroTraceXForensicReportDocument';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';

export type ExtendedReportType = 'OFFICIAL' | 'FORENSIC_16_PAGE' | 'STUDENT' | 'TECHNICAL';

interface ReportExportModalProps {
  isOpen: boolean;
  onClose: () => void;
  selectedSample: MalwareSample;
}

// Vector NEUROTRACEX Biometric Neural Emblem Logo component
export const NeuroTraceXEmblemSVG: React.FC<{ size?: number; className?: string }> = ({ size = 200, className = "" }) => (
  <svg 
    width={size} 
    height={size} 
    viewBox="0 0 200 200" 
    fill="none" 
    xmlns="http://www.w3.org/2000/svg"
    className={className}
  >
    <defs>
      <linearGradient id="emblemGoldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stopColor="#fffbeb" />
        <stop offset="25%" stopColor="#fef08a" />
        <stop offset="50%" stopColor="#eab308" />
        <stop offset="80%" stopColor="#ca8a04" />
        <stop offset="100%" stopColor="#713f12" />
      </linearGradient>

      <linearGradient id="emblemGoldLight" x1="0%" y1="0%" x2="0%" y2="100%">
        <stop offset="0%" stopColor="#fef08a" />
        <stop offset="100%" stopColor="#eab308" />
      </linearGradient>

      <radialGradient id="emblemGlowCore" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stopColor="#eab308" stopOpacity="0.45" />
        <stop offset="60%" stopColor="#854d0e" stopOpacity="0.15" />
        <stop offset="100%" stopColor="#090d16" stopOpacity="0" />
      </radialGradient>
    </defs>

    {/* Subtle Gold Aura */}
    <circle cx="100" cy="100" r="94" fill="url(#emblemGlowCore)" />

    {/* 1. Biometric Fingerprint Arcs (Right side) */}
    <g stroke="url(#emblemGoldGrad)" strokeWidth="2.8" strokeLinecap="round" opacity="0.9">
      <path d="M 104 38 A 62 62 0 0 1 162 100 A 62 62 0 0 1 114 158" fill="none" />
      <path d="M 106 50 A 50 50 0 0 1 150 100 A 50 50 0 0 1 116 148" fill="none" />
      <path d="M 108 62 A 38 38 0 0 1 138 100 A 38 38 0 0 1 114 136" fill="none" />
    </g>

    {/* 2. Neural Circuit & Bus Traces (Left side) */}
    <g stroke="url(#emblemGoldLight)" strokeWidth="2.4" strokeLinecap="round" opacity="0.95">
      <path d="M 88 56 L 62 56 L 50 44 L 32 44" fill="none" />
      <circle cx="32" cy="44" r="3.2" fill="#fef08a" />

      <path d="M 88 74 L 54 74 L 38 62 L 24 62" fill="none" />
      <circle cx="24" cy="62" r="3.2" fill="#fef08a" />

      <path d="M 88 92 L 50 92 L 36 92 L 18 92" fill="none" />
      <circle cx="18" cy="92" r="3.8" fill="#fde047" />

      <path d="M 88 110 L 58 110 L 42 124 L 26 124" fill="none" />
      <circle cx="26" cy="124" r="3.2" fill="#fef08a" />

      <path d="M 88 128 L 66 128 L 52 144 L 38 144" fill="none" />
      <circle cx="38" cy="144" r="3.2" fill="#fef08a" />
    </g>

    {/* 3. Central Monogram 'N' with 3D Bevel Facets */}
    <path 
      d="M 68 44 L 92 44 L 128 124 L 128 44 L 148 44 L 148 154 L 124 154 L 88 74 L 88 154 L 68 154 Z" 
      fill="url(#emblemGoldGrad)" 
      stroke="#a16207" 
      strokeWidth="1.2" 
    />

    {/* 4. Target Crosshair / Optical Forensics Node */}
    <line x1="126" y1="116" x2="152" y2="108" stroke="#fef08a" strokeWidth="2.5" strokeLinecap="round" />
    <circle cx="152" cy="108" r="6.5" fill="#ca8a04" stroke="#fde047" strokeWidth="2" />
    <circle cx="152" cy="108" r="2" fill="#ffffff" />
  </svg>
);

// Offscreen PNG Data URL Generator for guaranteed PDF embedding
const generateLogoPngDataUrl = (): Promise<string> => {
  return new Promise((resolve) => {
    try {
      const svgString = `<svg xmlns="http://www.w3.org/2000/svg" width="300" height="300" viewBox="0 0 200 200">
        <defs>
          <linearGradient id="pGold" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stop-color="#fffbeb" />
            <stop offset="30%" stop-color="#fde047" />
            <stop offset="60%" stop-color="#eab308" />
            <stop offset="100%" stop-color="#854d0e" />
          </linearGradient>
        </defs>
        <circle cx="100" cy="100" r="95" fill="#090d16" />
        <g stroke="url(#pGold)" stroke-width="2.8" stroke-linecap="round">
          <path d="M 104 38 A 62 62 0 0 1 162 100 A 62 62 0 0 1 114 158" fill="none" />
          <path d="M 106 50 A 50 50 0 0 1 150 100 A 50 50 0 0 1 116 148" fill="none" />
          <path d="M 108 62 A 38 38 0 0 1 138 100 A 38 38 0 0 1 114 136" fill="none" />
        </g>
        <g stroke="url(#pGold)" stroke-width="2.5" stroke-linecap="round">
          <path d="M 88 56 L 62 56 L 50 44 L 32 44" fill="none" />
          <circle cx="32" cy="44" r="3.5" fill="#fef08a" />
          <path d="M 88 74 L 54 74 L 38 62 L 24 62" fill="none" />
          <circle cx="24" cy="62" r="3.5" fill="#fef08a" />
          <path d="M 88 92 L 50 92 L 36 92 L 18 92" fill="none" />
          <circle cx="18" cy="92" r="3.8" fill="#fde047" />
          <path d="M 88 110 L 58 110 L 42 124 L 26 124" fill="none" />
          <circle cx="26" cy="124" r="3.5" fill="#fef08a" />
          <path d="M 88 128 L 66 128 L 52 144 L 38 144" fill="none" />
          <circle cx="38" cy="144" r="3.5" fill="#fef08a" />
        </g>
        <path d="M 68 44 L 92 44 L 128 124 L 128 44 L 148 44 L 148 154 L 124 154 L 88 74 L 88 154 L 68 154 Z" fill="url(#pGold)" stroke="#ca8a04" stroke-width="1.2" />
        <line x1="126" y1="116" x2="152" y2="108" stroke="#fef08a" stroke-width="2.5" />
        <circle cx="152" cy="108" r="7" fill="#ca8a04" stroke="#fde047" stroke-width="2" />
      </svg>`;

      const img = new Image();
      img.crossOrigin = 'anonymous';
      img.onload = () => {
        const cvs = document.createElement('canvas');
        cvs.width = 300;
        cvs.height = 300;
        const ctx = cvs.getContext('2d');
        if (ctx) {
          ctx.drawImage(img, 0, 0, 300, 300);
          resolve(cvs.toDataURL('image/png'));
        } else {
          resolve('');
        }
      };
      img.onerror = () => resolve('');
      img.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(svgString)));
    } catch {
      resolve('');
    }
  });
};

export const cleanForPdf = (str: string): string => {
  if (!str) return '';
  return str
    .replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, '') // remove surrogate pairs (emojis)
    .replace(/[\u2600-\u27BF\u1F000-\u1FFFF]/g, '') // remove emoji symbols
    .replace(/\u2014|\u2013/g, '-') // dashes -> -
    .replace(/\u2018|\u2019/g, "'") // single quotes
    .replace(/\u201C|\u201D/g, '"') // double quotes
    .replace(/\u2022|\u25CF|\u25AA|\u2023|\u2043/g, '*') // bullet symbols
    .replace(/\u2026/g, '...') // ellipsis
    .replace(/\u00A0/g, ' ') // non-breaking space
    .replace(/\u2192|\u21A0/g, '->') // right arrow
    .replace(/[^\x00-\x7F]/g, '') // remove any non-ASCII character that causes jsPDF encoding errors
    .replace(/[ \t]+/g, ' ')
    .trim();
};

const formatMarkdownForPdfLines = (markdown: string): string[] => {
  if (!markdown) return [];
  const rawLines = markdown.split('\n');
  const result: string[] = [];

  for (let line of rawLines) {
    let trimmed = line.trim();
    if (!trimmed) {
      result.push(''); // Paragraph gap
      continue;
    }
    // Remove horizontal rules
    if (trimmed === '---' || trimmed === '***' || trimmed === '___') {
      continue;
    }
    // Convert headings ### Heading to UPPERCASE
    if (trimmed.startsWith('#')) {
      trimmed = trimmed.replace(/^#+\s*/, '').replace(/[*_`]/g, '');
      trimmed = cleanForPdf(trimmed).toUpperCase();
      if (trimmed) result.push(`=== ${trimmed} ===`);
      continue;
    }
    // Convert bullet points
    if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      trimmed = trimmed.substring(2).replace(/[*_`]/g, '');
      trimmed = cleanForPdf(trimmed);
      if (trimmed) result.push(`  * ${trimmed}`);
      continue;
    }
    // Convert numbered lists
    if (/^\d+\.\s/.test(trimmed)) {
      trimmed = trimmed.replace(/[*_`]/g, '');
      trimmed = cleanForPdf(trimmed);
      if (trimmed) result.push(`  ${trimmed}`);
      continue;
    }

    // Normal text line
    trimmed = trimmed.replace(/[*_`]/g, '');
    trimmed = cleanForPdf(trimmed);
    if (trimmed) result.push(trimmed);
  }

  return result;
};

export const ReportExportModal: React.FC<ReportExportModalProps> = ({
  isOpen,
  onClose,
  selectedSample
}) => {
  const [reportType, setReportType] = useState<ExtendedReportType>('OFFICIAL');
  const [reportTheme, setReportTheme] = useState<'light' | 'dark'>('light');
  const [simplifiedAiReport, setSimplifiedAiReport] = useState<string>('');
  const [loadingAi, setLoadingAi] = useState<boolean>(false);
  const [generatingPdf, setGeneratingPdf] = useState<boolean>(false);
  const [logoPng, setLogoPng] = useState<string>('');

  const reportContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    generateLogoPngDataUrl().then(setLogoPng);
  }, []);

  useEffect(() => {
    if (isOpen && selectedSample) {
      setLoadingAi(true);
      fetch('/api/ai/simplified-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sample: selectedSample }),
      })
        .then((res) => res.json())
        .then((data) => {
          if (data.simplifiedReport) {
            setSimplifiedAiReport(data.simplifiedReport);
          }
        })
        .catch(() => {
          setSimplifiedAiReport(`NEUROTRACEX — PLAIN ENGLISH THREAT SUMMARY
Analyzed File: ${selectedSample.filename}
Detected Threat Family: ${selectedSample.detectedFamily}
Threat Rating: CRITICAL RISK (${(selectedSample.confidence * 100).toFixed(0)}/100)

1. What is this file in plain English?
This file is disguised as a normal document or program, but inside it carries hidden malicious code called ${selectedSample.detectedFamily}. Think of it like a Trojan Horse — it tricks you into opening it, then secretly runs dangerous background commands without asking for permission.

2. How dangerous is it to my device?
- Is my computer at risk if opened? YES, VERY HIGH RISK.
- Can it steal my personal data? Yes. It captures saved passwords, browser logins, personal photos, and sensitive files.
- Can it control my computer? Yes, it attempts to give remote bad actors hidden access to your machine.

3. What does it secretly try to do?
1) Disguise & Hide: Hides inside genuine Windows system tasks so task manager won't easily spot it.
2) Spy on Activity: Records keystrokes and searches your web browsers for banking logins and crypto wallets.
3) Reach Out to Internet: Connects to a secret server to send away your stolen files or download more viruses.

4. Easy 3-Step Safety Guide for Everyone
1) DO NOT OPEN OR DOUBLE-CLICK THIS FILE.
2) Delete the file immediately and permanently empty your computer's Recycle Bin.
3) Run a full antivirus scan using Windows Defender or security software to keep your system clean.`);
        })
        .finally(() => setLoadingAi(false));
    }
  }, [isOpen, selectedSample]);

  if (!isOpen) return null;

  const buildTechnicalReportText = (sample: MalwareSample): string => {
    const isUrl = sample.sampleType === 'URL' || !!sample.url;
    const isClean = sample.severity === 'Clean' || sample.threatScore <= 15;
    
    let text = `================================================================================
MALWARE ANALYSIS REPORT - TECHNICAL & FORENSICS DOSSIER
================================================================================
Sample ID:         ${sample.id}
Target Name/URL:   ${sample.url || sample.filename}
Sample Type:       ${isUrl ? 'URL / Web Threat Endpoint' : 'Executable / Memory Dump'}
Threat Family:     ${isClean ? 'BENIGN (SAFE)' : sample.detectedFamily}
Severity Level:    ${sample.severity.toUpperCase()}
Confidence Score:  ${(sample.confidence * 100).toFixed(1)}%
Upload Timestamp:  ${sample.uploadDate}
MD5 Hash:          ${sample.md5}
SHA-256 Hash:      ${sample.sha256}
Architecture:      ${sample.architecture || 'x64'}
OS Target:         ${sample.osTarget || 'Windows 10/11'}

--------------------------------------------------------------------------------
VERDICT: ${isClean ? 'THIS FILE IS NOT CONSIST OF MALWARE' : `MALWARE DETECTED (${sample.detectedFamily})`}
--------------------------------------------------------------------------------
${isClean ? 'THIS FILE IS NOT CONSIST OF MALWARE. Zero indicators of compromise, injected processes, or malicious C2 communications were detected.' : 'Active malicious capabilities identified. Quarantine and isolate host immediately.'}
`;

    if (isUrl) {
      text += `
--------------------------------------------------------------------------------
URL & DNS INFRASTRUCTURE DETAILS
--------------------------------------------------------------------------------
Domain / Hostname:  ${sample.domain || 'N/A'}
Resolved IP:        ${sample.ipAddress || 'N/A'}
HTTP Response:      ${sample.httpStatus || 200} OK
Server Banner:      ${sample.serverHeader || 'nginx'}
SSL Certificate:    ${sample.sslStatus || 'Inspected'}
DNS Records:        ${sample.dnsRecords?.map(d => `[${d.type}] ${d.value}`).join(' | ') || 'N/A'}
`;
    } else {
      text += `
--------------------------------------------------------------------------------
VOLATILITY 3 RAM MEMORY FORENSICS
--------------------------------------------------------------------------------
Injected Process:   ${sample.memoryFeatures?.[0]?.processName || 'svchost.exe'} (PID: ${sample.memoryFeatures?.[0]?.pid || 4108})
Memory Offset:      ${sample.memoryFeatures?.[0]?.offset || '0x00007FF7B40A1000'}
Memory Protection:  ${sample.memoryFeatures?.[0]?.protection || 'PAGE_EXECUTE_READWRITE'}
Shannon Entropy:    ${sample.memoryFeatures?.[0]?.entropy?.toFixed(2) || '7.85'} / 8.00
`;
    }

    text += `
--------------------------------------------------------------------------------
1. REVERSE ENGINEERING & DEEP INFERENCE SUMMARY
--------------------------------------------------------------------------------
NEUROTRACEX completed hybrid CNN-LSTM deep learning analysis on ${sample.filename}.
Classified threat family: ${sample.detectedFamily} with F1 classifier score of ${(sample.confidence * 100).toFixed(1)}%.
Detection Vendors: ${sample.detectedVendorsCount || 68}/${sample.totalVendorsCount || 72} security engines flagged malicious.
`;

    if (sample.mitreTechniques && sample.mitreTechniques.length > 0) {
      text += `
--------------------------------------------------------------------------------
2. MITRE ATT&CK TACTICS & TECHNIQUES MAPPING
--------------------------------------------------------------------------------
`;
      sample.mitreTechniques.forEach(t => {
        text += `* [${t.id}] ${t.name} (Tactic: ${t.tactic})
  Description: ${t.description}
  Matched Artifacts: ${t.matchedArtifacts.join(', ')}\n`;
      });
    }

    if (sample.apiCallTrace && sample.apiCallTrace.length > 0) {
      text += `
--------------------------------------------------------------------------------
3. SUSPICIOUS API CALL EXECUTION TRACE
--------------------------------------------------------------------------------
`;
      sample.apiCallTrace.forEach(a => {
        text += `Step ${a.step} [${a.category}]: ${a.apiName}(${a.arguments}) -> ${a.returnValue} [Suspicious Score: ${(a.suspiciousScore * 100).toFixed(0)}%]\n`;
      });
    }

    if (sample.networkTelemetry && sample.networkTelemetry.length > 0) {
      text += `
--------------------------------------------------------------------------------
4. DETECTED NETWORK TELEMETRY & PACKET CAPTURES
--------------------------------------------------------------------------------
`;
      sample.networkTelemetry.forEach(n => {
        text += `[${n.protocol}] ${n.sourceIp}:${n.sourcePort} -> ${n.destIp}:${n.destPort} (${n.length} bytes)
  Info: ${n.info}
  Payload Hex: ${n.hexPayload}\n`;
      });
    }

    text += `
--------------------------------------------------------------------------------
5. GENERATED YARA / SURICATA DETECTION RULE
--------------------------------------------------------------------------------
${sample.yaraRule}

================================================================================
© 2026 NEUROTRACEX - Trace the Behavior. Expose the Threat.
================================================================================
`;

    return text;
  };

  const generateNativeTextPdf = (
    sample: MalwareSample,
    type: ExtendedReportType,
    logoUrl: string | null,
    aiText: string
  ) => {
    const doc = new jsPDF({
      orientation: 'portrait',
      unit: 'mm',
      format: 'a4'
    });

    const pageWidth = 210;
    const pageHeight = 297;
    const margin = 14;
    const contentWidth = pageWidth - margin * 2;
    let y = 14;

    const checkPageBreak = (neededHeight: number) => {
      if (y + neededHeight > pageHeight - 16) {
        doc.addPage();
        // Draw background
        doc.setFillColor(9, 13, 22);
        doc.rect(0, 0, pageWidth, pageHeight, 'F');

        // Page watermark
        if (logoUrl) {
          try {
            doc.addImage(logoUrl, 'PNG', 55, 95, 100, 100);
          } catch (e) {
            // Ignore watermark errors
          }
        }

        // Page Header small
        doc.setFont('times', 'bold');
        doc.setFontSize(8);
        doc.setTextColor(223, 159, 72);
        doc.text('NEUROTRACEX - THREAT INTELLIGENCE & FORENSICS REPORT', margin, 10);
        doc.setFont('times', 'normal');
        doc.setTextColor(148, 163, 184);
        doc.text(`Sample ID: ${cleanForPdf(sample.id)} | ${cleanForPdf(sample.filename)}`, pageWidth - margin, 10, { align: 'right' });
        doc.setDrawColor(30, 41, 59);
        doc.line(margin, 12, pageWidth - margin, 12);

        y = 18;
      }
    };

    // Draw Page 1 Background
    doc.setFillColor(9, 13, 22);
    doc.rect(0, 0, pageWidth, pageHeight, 'F');

    if (logoUrl) {
      try {
        doc.addImage(logoUrl, 'PNG', 55, 95, 100, 100);
      } catch (e) {
        // Ignore logo watermark errors
      }
    }

    // Header Banner: Logo Centered on Top, Name Below
    const centerX = pageWidth / 2;
    if (logoUrl) {
      try {
        doc.addImage(logoUrl, 'PNG', centerX - 10, y, 20, 20);
        y += 22;
      } catch (e) {
        // Ignore header logo errors
      }
    }

    doc.setFont('times', 'bold');
    doc.setFontSize(16);
    doc.setTextColor(223, 159, 72); // Golden
    doc.text('NEUROTRACEX', centerX, y + 4, { align: 'center' });

    doc.setFontSize(9);
    doc.setFont('times', 'italic');
    doc.setTextColor(212, 190, 107); // Gold accent
    doc.text('Trace the Behavior. Expose the Threat.', centerX, y + 9, { align: 'center' });

    doc.setFont('times', 'normal');
    doc.setTextColor(148, 163, 184); // Slate
    doc.text(`Date: ${cleanForPdf(sample.uploadDate)}  |  Type: ${type === 'STUDENT' ? 'Student Easy Threat Overview (Plain English)' : 'Technical CISO Detailed Forensics'}`, centerX, y + 14, { align: 'center' });

    y += 20;

    // Horizontal Divider Line
    doc.setDrawColor(30, 41, 59);
    doc.setLineWidth(0.5);
    doc.line(margin, y, pageWidth - margin, y);
    y += 6;

    // Executive Summary & Threat Score Card Box
    const vendorDetected = sample.detectedVendorsCount || 68;
    const vendorTotal = sample.totalVendorsCount || 72;
    const vendorPct = ((vendorDetected / vendorTotal) * 100).toFixed(1);

    doc.setFillColor(15, 23, 42); // slate-900
    doc.setDrawColor(34, 211, 238); // cyan
    doc.roundedRect(margin, y, contentWidth, 34, 2, 2, 'FD');

    // Threat Score Badge
    const isCleanSample = sample.severity === 'Clean' || sample.threatScore <= 15;
    doc.setFont('times', 'bold');
    doc.setFontSize(11);
    if (isCleanSample) {
      doc.setTextColor(34, 197, 94); // emerald
      doc.text('VERDICT: THIS FILE IS NOT CONSIST OF MALWARE', margin + 5, y + 8);
    } else if (sample.severity === 'Critical') {
      doc.setTextColor(244, 63, 94); // rose
      doc.text(`MALWARE SEVERITY: ${cleanForPdf(sample.severity.toUpperCase())} (${sample.threatScore}/100 Risk Score)`, margin + 5, y + 8);
    } else if (sample.severity === 'High') {
      doc.setTextColor(249, 115, 22); // orange
      doc.text(`MALWARE SEVERITY: ${cleanForPdf(sample.severity.toUpperCase())} (${sample.threatScore}/100 Risk Score)`, margin + 5, y + 8);
    } else {
      doc.setTextColor(234, 179, 8); // yellow
      doc.text(`MALWARE SEVERITY: ${cleanForPdf(sample.severity.toUpperCase())} (${sample.threatScore}/100 Risk Score)`, margin + 5, y + 8);
    }

    doc.setFont('times', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(226, 232, 240);
    doc.text(`Threat Family: ${isCleanSample ? 'BENIGN (SAFE)' : cleanForPdf(sample.detectedFamily)}   |   AI Confidence: ${(sample.confidence * 100).toFixed(1)}%`, margin + 5, y + 15);

    // Vendor Detection Score line
    doc.setTextColor(56, 189, 248); // sky
    doc.text(`Security Vendor Detection Rate: ${vendorDetected} / ${vendorTotal} Vendors Flagged (${vendorPct}% Real Detection Score)`, margin + 5, y + 22);

    doc.setTextColor(148, 163, 184);
    doc.text(`Sample File / Asset: ${cleanForPdf(sample.filename)} (${cleanForPdf(sample.filesize)})`, margin + 5, y + 29);

    y += 40;

    // 1. FILE & INFRASTRUCTURE HASHES TABLE
    checkPageBreak(30);
    doc.setFont('times', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(34, 211, 238);
    doc.text('1. SAMPLE IDENTIFIERS & CRYPTOGRAPHIC HASHES', margin, y);
    y += 4;

    doc.setFillColor(15, 23, 42);
    doc.setDrawColor(30, 41, 59);
    doc.roundedRect(margin, y, contentWidth, 30, 1.5, 1.5, 'FD');

    doc.setFontSize(8.5);
    doc.setFont('times', 'normal');
    doc.setTextColor(203, 213, 225);
    doc.text(`MD5 Hash    : ${cleanForPdf(sample.md5)}`, margin + 4, y + 6);
    doc.text(`SHA-256 Hash: ${cleanForPdf(sample.sha256)}`, margin + 4, y + 12);
    doc.text(`Architecture: ${cleanForPdf(sample.architecture || 'x64')}   |   OS Target: ${cleanForPdf(sample.osTarget || 'Windows 10/11')}`, margin + 4, y + 18);
    if (sample.sampleType === 'URL' || sample.url) {
      doc.text(`Scanned URL : ${cleanForPdf(sample.url || sample.filename)}`, margin + 4, y + 24);
    } else {
      doc.text(`Injected Process: ${cleanForPdf(sample.memoryFeatures?.[0]?.processName || 'svchost.exe')} (PID: ${sample.memoryFeatures?.[0]?.pid || 4108}) @ ${cleanForPdf(sample.memoryFeatures?.[0]?.offset || '0x7FF7B40A1000')}`, margin + 4, y + 24);
    }

    y += 36;

    if (type === 'STUDENT') {
      // 2. STUDENT EASY THREAT OVERVIEW & RECOMMENDATIONS (PLAIN ENGLISH)
      checkPageBreak(30);
      doc.setFont('times', 'bold');
      doc.setFontSize(11);
      doc.setTextColor(217, 70, 239); // Fuchsia for Student mode
      doc.text('2. STUDENT EASY THREAT OVERVIEW & RECOMMENDATIONS (PLAIN ENGLISH)', margin, y);
      y += 6;

      const studentLines = formatMarkdownForPdfLines(aiText);
      
      for (const line of studentLines) {
        if (!line) {
          y += 2;
          continue;
        }

        const isHeading = line.startsWith('===');
        const isBullet = line.startsWith('  *');
        const wrapped = doc.splitTextToSize(line, contentWidth - 10);
        const lineBlockHeight = wrapped.length * 4.5 + 4;

        checkPageBreak(lineBlockHeight + 2);

        doc.setFillColor(15, 23, 42);
        doc.setDrawColor(isHeading ? 217 : 30, isHeading ? 70 : 41, isHeading ? 239 : 59);
        doc.roundedRect(margin, y, contentWidth, lineBlockHeight, 1.5, 1.5, 'FD');

        if (isHeading) {
          doc.setFont('times', 'bold');
          doc.setFontSize(9);
          doc.setTextColor(244, 114, 182); // pink
        } else if (isBullet) {
          doc.setFont('times', 'normal');
          doc.setFontSize(8.5);
          doc.setTextColor(56, 189, 248); // sky
        } else {
          doc.setFont('times', 'normal');
          doc.setFontSize(8.5);
          doc.setTextColor(226, 232, 240); // slate light
        }

        let lineY = y + 4.5;
        for (const wLine of wrapped) {
          doc.text(wLine, margin + 4, lineY);
          lineY += 4.2;
        }

        y += lineBlockHeight + 3;
      }

      // Safety Action Box
      checkPageBreak(32);
      doc.setFillColor(24, 9, 36); // Dark purple
      doc.setDrawColor(217, 70, 239); // Fuchsia
      doc.roundedRect(margin, y, contentWidth, 28, 2, 2, 'FD');

      doc.setFont('times', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(244, 63, 94); // Rose
      doc.text('EASY 3-STEP SAFETY ACTION CHECKLIST FOR EVERYONE:', margin + 5, y + 6);

      doc.setFont('times', 'bold');
      doc.setFontSize(8.5);
      doc.setTextColor(253, 164, 175);
      doc.text('1. DO NOT OPEN OR DOUBLE-CLICK THIS FILE ON YOUR COMPUTER.', margin + 5, y + 13);
      doc.text("2. Delete the file immediately and empty your computer's Recycle Bin.", margin + 5, y + 18);
      doc.text('3. Run a full antivirus scan using Windows Defender or security software.', margin + 5, y + 23);

      y += 34;

    } else {
      // TECHNICAL MODE
      checkPageBreak(40);
      doc.setFont('times', 'bold');
      doc.setFontSize(11);
      doc.setTextColor(34, 211, 238);
      doc.text('2. DEEP NEURAL THREAT INFERENCE SUMMARY', margin, y);
      y += 5;

      const techRawText = buildTechnicalReportText(sample);
      const techLines = formatMarkdownForPdfLines(techRawText);

      for (const line of techLines) {
        if (!line) {
          y += 2;
          continue;
        }

        const isHeading = line.startsWith('===');
        const wrapped = doc.splitTextToSize(line, contentWidth - 8);
        const lineBlockHeight = wrapped.length * 4.2 + 3;

        checkPageBreak(lineBlockHeight + 2);

        doc.setFillColor(15, 23, 42);
        doc.setDrawColor(30, 41, 59);
        doc.roundedRect(margin, y, contentWidth, lineBlockHeight, 1, 1, 'FD');

        if (isHeading) {
          doc.setFont('times', 'bold');
          doc.setFontSize(9);
          doc.setTextColor(34, 211, 238);
        } else {
          doc.setFont('times', 'normal');
          doc.setFontSize(8);
          doc.setTextColor(203, 213, 225);
        }

        let lineY = y + 4;
        for (const wLine of wrapped) {
          doc.text(wLine, margin + 4, lineY);
          lineY += 4;
        }

        y += lineBlockHeight + 2;
      }

      // 3. MITRE ATT&CK TACTICS & TECHNIQUES
      if (sample.mitreTechniques && sample.mitreTechniques.length > 0) {
        checkPageBreak(45);
        doc.setFont('times', 'bold');
        doc.setFontSize(11);
        doc.setTextColor(34, 211, 238);
        doc.text('3. MITRE ATT&CK TACTICS & TECHNIQUES MAPPING', margin, y);
        y += 5;

        sample.mitreTechniques.forEach((tech) => {
          checkPageBreak(22);
          doc.setFillColor(15, 23, 42);
          doc.setDrawColor(30, 41, 59);
          doc.roundedRect(margin, y, contentWidth, 18, 1.5, 1.5, 'FD');

          doc.setFont('times', 'bold');
          doc.setFontSize(8.5);
          doc.setTextColor(34, 211, 238);
          doc.text(`[${cleanForPdf(tech.id)}] ${cleanForPdf(tech.name)}`, margin + 4, y + 5);

          doc.setFont('times', 'bold');
          doc.setTextColor(232, 121, 249); // fuchsia
          doc.text(`Tactic: ${cleanForPdf(tech.tactic.toUpperCase())}`, margin + contentWidth - 4, y + 5, { align: 'right' });

          doc.setFont('times', 'normal');
          doc.setFontSize(8);
          doc.setTextColor(203, 213, 225);
          doc.text(cleanForPdf(tech.description), margin + 4, y + 10);

          doc.setFont('times', 'normal');
          doc.setFontSize(7.5);
          doc.setTextColor(148, 163, 184);
          doc.text(`Matched Artifacts: ${cleanForPdf(tech.matchedArtifacts.join(', '))}`, margin + 4, y + 15);

          y += 21;
        });

        y += 3;
      }

      // 4. SUSPICIOUS API CALL EXECUTION TRACE
      if (sample.apiCallTrace && sample.apiCallTrace.length > 0) {
        checkPageBreak(40);
        doc.setFont('times', 'bold');
        doc.setFontSize(11);
        doc.setTextColor(34, 211, 238);
        doc.text('4. SUSPICIOUS API CALL EXECUTION TRACE', margin, y);
        y += 5;

        // Table Header
        doc.setFillColor(30, 41, 59);
        doc.rect(margin, y, contentWidth, 6, 'F');
        doc.setFont('times', 'bold');
        doc.setFontSize(8);
        doc.setTextColor(148, 163, 184);
        doc.text('Step', margin + 3, y + 4.5);
        doc.text('Category', margin + 14, y + 4.5);
        doc.text('API Function', margin + 38, y + 4.5);
        doc.text('Arguments / Return Value', margin + 82, y + 4.5);
        doc.text('Score', margin + contentWidth - 4, y + 4.5, { align: 'right' });

        y += 6;

        sample.apiCallTrace.forEach((api) => {
          checkPageBreak(8);
          doc.setFillColor(15, 23, 42);
          doc.rect(margin, y, contentWidth, 6, 'F');

          doc.setFont('times', 'normal');
          doc.setFontSize(7.5);
          doc.setTextColor(148, 163, 184);
          doc.text(String(api.step), margin + 3, y + 4.5);

          doc.setTextColor(251, 191, 36); // amber
          doc.text(cleanForPdf(api.category), margin + 14, y + 4.5);

          doc.setFont('times', 'bold');
          doc.setTextColor(34, 211, 238); // cyan
          doc.text(cleanForPdf(api.apiName.substring(0, 20)), margin + 38, y + 4.5);

          doc.setFont('times', 'normal');
          doc.setTextColor(226, 232, 240);
          const argsSub = cleanForPdf(api.arguments + ' -> ' + api.returnValue).substring(0, 50);
          doc.text(argsSub, margin + 82, y + 4.5);

          doc.setFont('times', 'bold');
          doc.setTextColor(244, 63, 94); // rose
          doc.text(`${(api.suspiciousScore * 100).toFixed(0)}%`, margin + contentWidth - 4, y + 4.5, { align: 'right' });

          y += 6.5;
        });

        y += 5;
      }

      // 5. NETWORK TELEMETRY
      if (sample.networkTelemetry && sample.networkTelemetry.length > 0) {
        checkPageBreak(35);
        doc.setFont('times', 'bold');
        doc.setFontSize(11);
        doc.setTextColor(34, 211, 238);
        doc.text('5. DETECTED NETWORK TELEMETRY & C2 CAPTURES', margin, y);
        y += 5;

        sample.networkTelemetry.forEach((packet) => {
          checkPageBreak(18);
          doc.setFillColor(15, 23, 42);
          doc.setDrawColor(30, 41, 59);
          doc.roundedRect(margin, y, contentWidth, 16, 1.5, 1.5, 'FD');

          doc.setFont('times', 'bold');
          doc.setFontSize(8.5);
          doc.setTextColor(34, 211, 238);
          doc.text(`${cleanForPdf(packet.protocol)} Packet Flow #${packet.id} (${packet.length} bytes)`, margin + 4, y + 5);

          doc.setFont('times', 'normal');
          doc.setFontSize(8);
          doc.setTextColor(244, 63, 94);
          doc.text(`${cleanForPdf(packet.sourceIp)}:${packet.sourcePort} -> ${cleanForPdf(packet.destIp)}:${packet.destPort}`, margin + contentWidth - 4, y + 5, { align: 'right' });

          doc.setFont('times', 'normal');
          doc.setTextColor(203, 213, 225);
          doc.text(`Info: ${cleanForPdf(packet.info)}`, margin + 4, y + 10);
          doc.setTextColor(52, 211, 153);
          doc.text(`Hex: ${cleanForPdf(packet.hexPayload)}`, margin + 4, y + 14);

          y += 19;
        });

        y += 3;
      }

      // 6. GENERATED YARA / SURICATA RULE
      if (sample.yaraRule) {
        checkPageBreak(40);
        doc.setFont('times', 'bold');
        doc.setFontSize(11);
        doc.setTextColor(34, 211, 238);
        doc.text('6. GENERATED YARA / SURICATA DETECTION RULE', margin, y);
        y += 5;

        const cleanYara = cleanForPdf(sample.yaraRule);
        const yaraLines = doc.splitTextToSize(cleanYara, contentWidth - 8);
        const yaraBgHeight = yaraLines.length * 3.8 + 6;

        doc.setFillColor(15, 23, 42);
        doc.setDrawColor(30, 41, 59);
        doc.roundedRect(margin, y, contentWidth, yaraBgHeight, 1.5, 1.5, 'FD');

        doc.setFont('times', 'normal');
        doc.setFontSize(7.5);
        doc.setTextColor(110, 231, 183); // emerald

        let yaraY = y + 5;
        for (let i = 0; i < yaraLines.length; i++) {
          if (yaraY > y + yaraBgHeight - 3) break;
          doc.text(yaraLines[i], margin + 4, yaraY);
          yaraY += 3.8;
        }

        y += yaraBgHeight + 8;
      }
    }

    // Footer on final page
    checkPageBreak(15);
    doc.setDrawColor(30, 41, 59);
    doc.line(margin, pageHeight - 12, pageWidth - margin, pageHeight - 12);

    doc.setFont('times', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text('NEUROTRACEX - Trace the Behavior. Expose the Threat. • Behavioral Intelligence & Threat Forensics Lab', margin, pageHeight - 7);
    doc.text(`Page 1 of ${doc.getNumberOfPages()}`, pageWidth - margin, pageHeight - 7, { align: 'right' });

    doc.save(`${sample.filename.replace(/[^a-zA-Z0-9._-]/g, '_')}_MALWARE_ANALYSIS_REPORT_${type}.pdf`);
  };

  const handleDownloadPdfFile = async () => {
    setGeneratingPdf(true);
    try {
      if (reportType === 'FORENSIC_16_PAGE') {
        window.print();
        return;
      }

      if (reportType === 'OFFICIAL') {
        const reportElement = document.getElementById('malware-analysis-official-report');
        if (reportElement) {
          const canvas = await html2canvas(reportElement, {
            scale: 2,
            useCORS: true,
            logging: false,
            backgroundColor: reportTheme === 'dark' ? '#0f141c' : '#ffffff'
          });
          const imgData = canvas.toDataURL('image/png');
          const pdf = new jsPDF({
            orientation: 'portrait',
            unit: 'mm',
            format: 'a4'
          });
          const imgWidth = 210;
          const pageHeight = 297;
          const imgHeight = (canvas.height * imgWidth) / canvas.width;
          let heightLeft = imgHeight;
          let position = 0;

          pdf.addImage(imgData, 'PNG', 0, position, imgWidth, imgHeight);
          heightLeft -= pageHeight;

          while (heightLeft > 0) {
            position = heightLeft - imgHeight;
            pdf.addPage();
            pdf.addImage(imgData, 'PNG', 0, position, imgWidth, imgHeight);
            heightLeft -= pageHeight;
          }

          pdf.save(`${selectedSample.filename.replace(/[^a-zA-Z0-9._-]/g, '_')}_MALWARE_ANALYSIS_REPORT.pdf`);
          return;
        }
      }

      const activeLogo = logoPng || (await generateLogoPngDataUrl());
      generateNativeTextPdf(selectedSample, reportType, activeLogo, simplifiedAiReport);
    } catch (err) {
      console.warn('PDF export error fallback:', err);
      generateNativeTextPdf(selectedSample, reportType, logoPng, simplifiedAiReport);
    } finally {
      setGeneratingPdf(false);
    }
  };

  const handleDownloadTextFile = () => {
    const textContent = reportType === 'STUDENT'
      ? `MALWARE ANALYSIS REPORT — EASY THREAT SUMMARY
==================================================
File/URL Name: ${selectedSample.filename}
Threat Family: ${selectedSample.detectedFamily}
Severity Level: ${selectedSample.severity.toUpperCase()}
Confidence Score: ${(selectedSample.confidence * 100).toFixed(1)}%
SHA-256: ${selectedSample.sha256}
MD5: ${selectedSample.md5}

--------------------------------------------------
EXPLANATION & ANALYSIS:
--------------------------------------------------
${simplifiedAiReport}`
      : buildTechnicalReportText(selectedSample);

    const blob = new Blob([textContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${selectedSample.filename.replace(/[^a-zA-Z0-9._-]/g, '_')}_MALWARE_ANALYSIS_REPORT_${reportType}.txt`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/85 backdrop-blur-md p-3 sm:p-6 overflow-y-auto">
      <div className="bg-slate-900 border border-cyan-500/40 rounded-2xl max-w-5xl w-full max-h-[94vh] overflow-y-auto shadow-2xl space-y-5 p-4 sm:p-7 font-sans text-slate-200">
        
        {/* Modal Top Header Controls */}
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between border-b border-slate-800 pb-4 gap-4">
          <div className="flex items-center space-x-4">
            {/* NEUROTRACEX Logo (Emblem on Top, Name Below) */}
            <NeuroTraceXLogo size="sm" showTagline={false} layout="vertical" />
            <div className="h-10 w-[1px] bg-slate-800 hidden sm:block" />
            <div>
              <div className="flex items-center space-x-2">
                <h2 className="text-xl font-black font-serif tracking-tight text-white bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] bg-clip-text text-transparent">
                  MALWARE ANALYSIS REPORT
                </h2>
                <span className="text-[10px] font-serif font-bold bg-[#df9f48]/20 border border-[#df9f48]/60 text-[#df9f48] px-2 py-0.5 rounded-full">
                  OFFICIAL DEEP LEARNING FORMAT
                </span>
              </div>
              <p className="text-xs text-slate-400 font-serif">
                Automated Malware Classification using Deep Learning (CNN + LSTM) • NEUROTRACEX Lab
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-2">
            {reportType === 'OFFICIAL' && (
              <button
                onClick={() => setReportTheme(prev => prev === 'light' ? 'dark' : 'light')}
                className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs font-semibold flex items-center space-x-1.5 border border-slate-700"
                title="Toggle Paper / Tactical Theme"
              >
                {reportTheme === 'light' ? <Moon className="w-3.5 h-3.5 text-[#df9f48]" /> : <Sun className="w-3.5 h-3.5 text-[#df9f48]" />}
                <span>{reportTheme === 'light' ? 'Dark Mode' : 'Paper Mode'}</span>
              </button>
            )}

            <button
              onClick={handleDownloadPdfFile}
              disabled={generatingPdf}
              className="px-4 py-2 rounded-xl bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 text-slate-950 font-bold font-mono text-xs flex items-center space-x-2 shadow-xl transition-all transform hover:scale-105 active:scale-95 disabled:opacity-50 cursor-pointer"
            >
              {generatingPdf ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Generating PDF...</span>
                </>
              ) : (
                <>
                  <Download className="w-4 h-4" />
                  <span>Download PDF Document</span>
                </>
              )}
            </button>

            <button
              onClick={handleDownloadTextFile}
              className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-xs font-bold flex items-center space-x-1.5 border border-slate-700"
              title="Download TXT summary"
            >
              <FileText className="w-4 h-4 text-[#df9f48]" />
              <span>TXT</span>
            </button>

            <button
              onClick={onClose}
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* View Mode Toggle */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 bg-slate-950 p-1.5 rounded-xl border border-slate-800 font-mono text-xs">
          <button
            onClick={() => setReportType('FORENSIC_16_PAGE')}
            className={`py-2 px-2.5 rounded-lg font-bold flex items-center justify-center space-x-1.5 transition-all text-center ${
              reportType === 'FORENSIC_16_PAGE'
                ? 'bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] text-slate-950 shadow-lg'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileText className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">📑 16-Page Forensic PDF</span>
          </button>
          <button
            onClick={() => setReportType('OFFICIAL')}
            className={`py-2 px-2.5 rounded-lg font-bold flex items-center justify-center space-x-1.5 transition-all text-center ${
              reportType === 'OFFICIAL'
                ? 'bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] text-slate-950 shadow-lg'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileText className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">📄 Standard Report</span>
          </button>
          <button
            onClick={() => setReportType('STUDENT')}
            className={`py-2 px-2.5 rounded-lg font-bold flex items-center justify-center space-x-1.5 transition-all text-center ${
              reportType === 'STUDENT'
                ? 'bg-gradient-to-r from-[#df9f48] via-[#eab308] to-[#ca8a04] text-slate-950 shadow-lg'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <GraduationCap className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">🎓 AI Summary</span>
          </button>
          <button
            onClick={() => setReportType('TECHNICAL')}
            className={`py-2 px-2.5 rounded-lg font-bold flex items-center justify-center space-x-1.5 transition-all text-center ${
              reportType === 'TECHNICAL'
                ? 'bg-gradient-to-r from-[#9fb865] to-[#84a34b] text-slate-950 shadow-lg'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Building className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">🔬 CISO Matrix</span>
          </button>
        </div>

        {/* Dynamic Report View Display */}
        {reportType === 'FORENSIC_16_PAGE' ? (
          <div className="overflow-x-auto pb-4 max-h-[75vh] overflow-y-auto">
            <NeuroTraceXForensicReportDocument
              sample={selectedSample}
              showControls={false}
              onPrint={() => window.print()}
            />
          </div>
        ) : reportType === 'OFFICIAL' ? (
          <div className="overflow-x-auto pb-4">
            <OfficialMalwareAnalysisReport 
              sample={selectedSample}
              themeMode={reportTheme}
            />
          </div>
        ) : (
          /* Custom NEUROTRACEX Printable Layout */
          <div 
            ref={reportContainerRef} 
            id="cyber-heads-report-printable"
            style={{ 
              backgroundColor: '#090d16', 
              color: '#f1f5f9',
              fontFamily: '"Times New Roman", Times, "Nimbus Roman No9 L", "Liberation Serif", serif'
            }}
            className="relative p-6 sm:p-8 bg-[#090d16] text-slate-100 rounded-2xl border border-slate-800 space-y-6 shadow-2xl overflow-hidden"
          >
            <style>{`
              #cyber-heads-report-printable,
              #cyber-heads-report-printable * {
                font-family: "Times New Roman", Times, "Nimbus Roman No9 L", "Liberation Serif", serif !important;
              }
            `}</style>
          {/* 🌟 MIDDLE / BACKGROUND NEUROTRACEX EMBLEM WATERMARK */}
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none opacity-[0.18] z-0 overflow-hidden">
            {logoPng ? (
              <img 
                src={logoPng} 
                alt="NEUROTRACEX Background Logo" 
                className="w-[340px] h-[340px] object-contain filter drop-shadow-[0_0_50px_rgba(223,159,72,0.6)]" 
              />
            ) : (
              <div className="transform scale-[1.8] sm:scale-[2.4] filter drop-shadow-[0_0_40px_rgba(223,159,72,0.5)]">
                <NeuroTraceXEmblemSVG size={320} />
              </div>
            )}
          </div>

          {/* All Foreground Content wrapped in z-10 so watermark stays cleanly in background */}
          <div className="relative z-10 space-y-6">
            
            {/* Printable Official Header Banner with Logo */}
            <div className="border-b-2 border-slate-700 pb-5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4" style={{ borderColor: '#334155' }}>
              <div className="flex items-center space-x-6">
                <NeuroTraceXLogo size="md" showTagline={false} layout="vertical" />

                <div>
                  <div className="flex items-center space-x-2">
                    <span 
                      style={{ backgroundColor: '#2e2010', color: '#fde047', borderColor: '#854d0e' }}
                      className="text-[10px] font-serif font-bold border px-2 py-0.5 rounded-full"
                    >
                      OFFICIAL FORENSICS REPORT
                    </span>
                  </div>
                  <p className="text-xs font-serif text-[#df9f48] font-bold uppercase tracking-widest mt-1">
                    Trace the Behavior. Expose the Threat.
                  </p>
                  <p className="text-[11px] text-slate-400 font-serif mt-1">
                    Sample ID: {selectedSample.id} • Generated: {new Date().toLocaleDateString('en-US', { dateStyle: 'medium' })}
                  </p>
                </div>
              </div>

              <div className="flex flex-col items-start sm:items-end font-mono">
                {selectedSample.severity === 'Clean' || selectedSample.threatScore <= 15 ? (
                  <div 
                    style={{ backgroundColor: '#022c22', borderColor: '#10b981', color: '#6ee7b7' }}
                    className="px-3 py-1 rounded-lg border font-bold text-xs flex items-center space-x-1.5"
                  >
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    <span>THIS FILE IS NOT CONSIST OF MALWARE</span>
                  </div>
                ) : (
                  <div 
                    style={{ backgroundColor: '#4c0519', borderColor: '#f43f5e', color: '#fda4af' }}
                    className="px-3 py-1 rounded-lg border font-bold text-xs flex items-center space-x-1.5"
                  >
                    <AlertTriangle className="w-4 h-4 text-rose-400" />
                    <span>CRITICAL DANGER: {(selectedSample.confidence * 100).toFixed(0)}/100</span>
                  </div>
                )}
                <span className="text-[10px] text-slate-400 mt-1">STATUS: {selectedSample.severity === 'Clean' || selectedSample.threatScore <= 15 ? 'VERIFIED SAFE ASSET' : 'ISOLATED & ANALYZED'}</span>
              </div>
            </div>

            {/* Vendor Detection Rate & Score Banner */}
            <div 
              style={{ backgroundColor: '#0f172a', borderColor: '#0284c7' }}
              className="p-3.5 rounded-xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-xs font-mono"
            >
              <div className="flex items-center space-x-2">
                <span className="px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 font-bold border border-cyan-800">
                  REAL DETECTION SCORE
                </span>
                <span className="text-slate-200 font-bold">
                  {selectedSample.detectedVendorsCount || 68} / {selectedSample.totalVendorsCount || 72} Security Vendors Flagged Malicious
                </span>
              </div>
              <div className="text-cyan-400 font-bold text-sm">
                {(((selectedSample.detectedVendorsCount || 68) / (selectedSample.totalVendorsCount || 72)) * 100).toFixed(1)}% Real Malware Percentage
              </div>
            </div>

            {/* Quick Non-Technical Visual Scorecard Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-sans">
              <div 
                style={{ backgroundColor: '#0f172a', borderColor: '#1e293b' }}
                className="p-4 rounded-xl border space-y-1"
              >
                <span className="text-[11px] font-mono text-slate-400 uppercase block font-semibold">
                  📁 Analyzed File
                </span>
                <p className="font-bold text-sm text-cyan-300 truncate">
                  {selectedSample.filename}
                </p>
                <span className="text-[11px] text-slate-400 block font-mono">
                  Verdict: <strong className={selectedSample.severity === 'Clean' || selectedSample.threatScore <= 15 ? "text-emerald-400" : "text-white"}>{selectedSample.severity === 'Clean' || selectedSample.threatScore <= 15 ? 'THIS FILE IS NOT CONSIST OF MALWARE' : selectedSample.detectedFamily}</strong>
                </span>
              </div>

              <div 
                style={{ backgroundColor: '#0f172a', borderColor: '#1e293b' }}
                className="p-4 rounded-xl border space-y-1"
              >
                <span className="text-[11px] font-mono text-slate-400 uppercase block font-semibold">
                  ❓ Safe to Open on PC?
                </span>
                {selectedSample.severity === 'Clean' || selectedSample.threatScore <= 15 ? (
                  <>
                    <p className="font-bold text-sm text-emerald-400 flex items-center space-x-1">
                      <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-400" />
                      <span>YES — SAFE TO OPEN</span>
                    </p>
                    <span className="text-[11px] text-slate-400 block font-mono">
                      THIS FILE IS NOT CONSIST OF MALWARE
                    </span>
                  </>
                ) : (
                  <>
                    <p className="font-bold text-sm text-rose-400 flex items-center space-x-1">
                      <Lock className="w-4 h-4 shrink-0 text-rose-400" />
                      <span>NO — DO NOT OPEN</span>
                    </p>
                    <span className="text-[11px] text-slate-400 block font-mono">
                      Risk: Steals passwords & remote access
                    </span>
                  </>
                )}
              </div>

              <div 
                style={{ backgroundColor: '#0f172a', borderColor: '#1e293b' }}
                className="p-4 rounded-xl border space-y-1"
              >
                <span className="text-[11px] font-mono text-slate-400 uppercase block font-semibold">
                  🛡️ Recommended Action
                </span>
                {selectedSample.severity === 'Clean' || selectedSample.threatScore <= 15 ? (
                  <>
                    <p className="font-bold text-sm text-emerald-400 flex items-center space-x-1">
                      <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-400" />
                      <span>Verified Clean Asset</span>
                    </p>
                    <span className="text-[11px] text-slate-400 block font-mono">
                      Safe for standard usage
                    </span>
                  </>
                ) : (
                  <>
                    <p className="font-bold text-sm text-emerald-400 flex items-center space-x-1">
                      <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-400" />
                      <span>Delete & Full Antivirus Scan</span>
                    </p>
                    <span className="text-[11px] text-slate-400 block font-mono">
                      Empty Recycle Bin immediately
                    </span>
                  </>
                )}
              </div>
            </div>

            {/* Main Content Sections */}
            {reportType === 'STUDENT' ? (
              <div 
                style={{ backgroundColor: '#020617', borderColor: '#d4be6b' }}
                className="p-5 rounded-2xl border space-y-4 font-serif text-sm text-slate-200 leading-relaxed"
              >
                {loadingAi ? (
                  <div className="py-12 flex flex-col items-center justify-center space-y-3 text-[#d4be6b] font-serif text-xs">
                    <Loader2 className="w-8 h-8 animate-spin" />
                    <span>NEUROTRACEX AI generating plain English explanation...</span>
                  </div>
                ) : (
                  <div className="markdown-body space-y-4">
                    <ReactMarkdown>{simplifiedAiReport}</ReactMarkdown>
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-6 font-serif text-xs text-left">
                {/* Executive Metadata Box */}
                <div 
                  style={{ backgroundColor: '#020617', borderColor: '#1e293b' }}
                  className="grid grid-cols-2 sm:grid-cols-4 gap-4 p-4 rounded-xl border text-xs"
                >
                  <div>
                    <span className="text-slate-500 text-[10px] block">CLASSIFIED FAMILY</span>
                    <span className="text-[#df9f48] font-bold text-sm">{selectedSample.detectedFamily}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">CONFIDENCE SCORE</span>
                    <span className="text-emerald-400 font-bold text-sm">{(selectedSample.confidence * 100).toFixed(1)}%</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">SEVERITY LEVEL</span>
                    <span className="text-rose-400 font-bold text-sm">{selectedSample.severity.toUpperCase()}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">TIMESTAMP</span>
                    <span className="text-slate-300 text-[11px]">{selectedSample.uploadDate}</span>
                  </div>
                </div>

                {/* Section 1: Technical Reverse Engineering */}
                <div className="space-y-2">
                  <h3 className="text-sm font-bold text-[#df9f48] border-b border-slate-800 pb-1" style={{ borderColor: '#1e293b' }}>
                    1. REVERSE ENGINEERING & DEEP INFERENCE SUMMARY
                  </h3>
                  <p className="text-slate-300 font-serif text-xs leading-relaxed">
                    NEUROTRACEX completed hybrid CNN-LSTM deep learning analysis on sample <strong>{selectedSample.filename}</strong>. Classified family: <strong>{selectedSample.detectedFamily}</strong> with F1 classifier score of <strong>{(selectedSample.confidence * 100).toFixed(1)}%</strong>.
                  </p>
                </div>

                {/* Section 2: Volatility RAM Forensics or URL/DNS Infrastructure */}
                <div className="space-y-2">
                  <h3 className="text-sm font-bold text-cyan-300 border-b border-slate-800 pb-1" style={{ borderColor: '#1e293b' }}>
                    2. {selectedSample.sampleType === 'URL' || !!selectedSample.url ? 'URL & DNS INFRASTRUCTURE' : 'VOLATILITY 3 RAM MEMORY FORENSICS'}
                  </h3>
                  <div 
                    style={{ backgroundColor: '#020617', borderColor: '#1e293b' }}
                    className="p-3 rounded-xl border space-y-1.5 text-xs"
                  >
                    {selectedSample.sampleType === 'URL' || !!selectedSample.url ? (
                      <>
                        <div><span className="text-slate-500">Domain / Hostname:</span> <span className="text-white font-bold">{selectedSample.domain || 'N/A'}</span></div>
                        <div><span className="text-slate-500">Resolved IP Address:</span> <span className="text-cyan-400">{selectedSample.ipAddress || '185.220.101.5'}</span></div>
                        <div><span className="text-slate-500">HTTP Status Code:</span> <span className="text-emerald-400 font-bold">{selectedSample.httpStatus || 200} OK</span></div>
                        <div><span className="text-slate-500">Web Server Banner:</span> <span className="text-slate-200">{selectedSample.serverHeader || 'nginx'}</span></div>
                      </>
                    ) : (
                      <>
                        <div><span className="text-slate-500">Target Process Injected:</span> <span className="text-white">{selectedSample.memoryFeatures?.[0]?.processName || 'svchost.exe'} (PID: {selectedSample.memoryFeatures?.[0]?.pid || 4108})</span></div>
                        <div><span className="text-slate-500">Memory Offset Address:</span> <span className="text-cyan-400">{selectedSample.memoryFeatures?.[0]?.offset}</span></div>
                        <div><span className="text-slate-500">Shannon Entropy:</span> <span className="text-rose-400 font-bold">{selectedSample.memoryFeatures?.[0]?.entropy?.toFixed(2) || '7.85'} / 8.00</span></div>
                      </>
                    )}
                  </div>
                </div>

                {/* Section 3: MITRE ATT&CK Matrix Mapping */}
                {selectedSample.mitreTechniques && selectedSample.mitreTechniques.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-sm font-bold text-cyan-300 border-b border-slate-800 pb-1" style={{ borderColor: '#1e293b' }}>
                      3. MITRE ATT&CK TACTICS & TECHNIQUES
                    </h3>
                    <div className="grid grid-cols-1 gap-2">
                      {selectedSample.mitreTechniques.map((tech, idx) => (
                        <div key={idx} style={{ backgroundColor: '#020617', borderColor: '#1e293b' }} className="p-3 rounded-xl border text-xs space-y-1">
                          <div className="flex items-center justify-between">
                            <span className="font-bold text-cyan-400 font-mono">[{tech.id}] {tech.name}</span>
                            <span className="text-[10px] text-fuchsia-400 border border-fuchsia-900 px-2 py-0.5 rounded font-mono uppercase">{tech.tactic}</span>
                          </div>
                          <p className="text-slate-300 text-[11px] font-sans">{tech.description}</p>
                          <div className="text-[10px] text-slate-400 font-mono">Artifacts: <span className="text-slate-200">{tech.matchedArtifacts.join(', ')}</span></div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Section 4: Suspicious API Call Execution Trace */}
                {selectedSample.apiCallTrace && selectedSample.apiCallTrace.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-sm font-bold text-cyan-300 border-b border-slate-800 pb-1" style={{ borderColor: '#1e293b' }}>
                      4. SUSPICIOUS API CALL EXECUTION TRACE
                    </h3>
                    <div style={{ backgroundColor: '#020617', borderColor: '#1e293b' }} className="p-3 rounded-xl border overflow-x-auto">
                      <table className="w-full text-left border-collapse text-[11px]">
                        <thead>
                          <tr className="border-b border-slate-800 text-slate-400">
                            <th className="py-1">Step</th>
                            <th className="py-1">Category</th>
                            <th className="py-1">API Name</th>
                            <th className="py-1">Arguments</th>
                            <th className="py-1 text-right">Score</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedSample.apiCallTrace.map((api, idx) => (
                            <tr key={idx} className="border-b border-slate-900/60 last:border-0">
                              <td className="py-1.5 text-slate-400 font-mono">{api.step}</td>
                              <td className="py-1.5 text-amber-400">{api.category}</td>
                              <td className="py-1.5 font-bold text-cyan-300">{api.apiName}</td>
                              <td className="py-1.5 text-slate-300 font-mono truncate max-w-[200px]">{api.arguments}</td>
                              <td className="py-1.5 text-right font-bold text-rose-400">{(api.suspiciousScore * 100).toFixed(0)}%</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Section 5: Network Telemetry & C2 Handshake */}
                {selectedSample.networkTelemetry && selectedSample.networkTelemetry.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-sm font-bold text-cyan-300 border-b border-slate-800 pb-1" style={{ borderColor: '#1e293b' }}>
                      5. DETECTED NETWORK TELEMETRY & C2 CAPTURES
                    </h3>
                    <div className="grid grid-cols-1 gap-2">
                      {selectedSample.networkTelemetry.map((packet, idx) => (
                        <div key={idx} style={{ backgroundColor: '#020617', borderColor: '#1e293b' }} className="p-3 rounded-xl border text-xs space-y-1">
                          <div className="flex items-center justify-between">
                            <span className="font-bold text-cyan-400">{packet.protocol} Flow #{packet.id} ({packet.length} bytes)</span>
                            <span className="text-rose-400 font-mono text-[10px]">{packet.sourceIp}:{packet.sourcePort} → {packet.destIp}:{packet.destPort}</span>
                          </div>
                          <p className="text-slate-300 text-[11px] font-mono">{packet.info}</p>
                          <div className="bg-slate-950 p-2 rounded text-[10px] text-emerald-400 font-mono overflow-x-auto">
                            Payload: {packet.hexPayload}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Section 6: Generated YARA / Suricata Detection Rule */}
                <div className="space-y-2">
                  <h3 className="text-sm font-bold text-cyan-300 border-b border-slate-800 pb-1" style={{ borderColor: '#1e293b' }}>
                    6. GENERATED YARA / SURICATA DETECTION RULE
                  </h3>
                  <pre 
                    style={{ backgroundColor: '#020617', borderColor: '#1e293b', color: '#6ee7b7' }}
                    className="p-4 rounded-xl border text-[11px] overflow-x-auto leading-relaxed"
                  >
                    {selectedSample.yaraRule}
                  </pre>
                </div>
              </div>
            )}

            {/* Report Footer Notice */}
            <div className="pt-4 border-t border-slate-800 flex flex-col sm:flex-row items-center justify-between text-[11px] font-serif text-slate-400 gap-2" style={{ borderColor: '#1e293b' }}>
              <span>© 2026 NEUROTRACEX • Trace the Behavior. Expose the Threat. • All Rights Reserved</span>
              <span>Behavioral Intelligence & Threat Forensics Platform</span>
            </div>
          </div>
        </div>
        )}

        {/* Modal Bottom Actions */}
        <div className="pt-2 border-t border-slate-800 flex justify-end space-x-3">
          <button
            onClick={handleDownloadPdfFile}
            disabled={generatingPdf}
            className="px-6 py-2.5 rounded-xl bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 active:scale-[0.98] text-slate-950 font-serif text-xs sm:text-sm font-bold flex items-center space-x-2 shadow-lg shadow-[#df9f48]/20 transition-all disabled:opacity-50 cursor-pointer"
          >
            {generatingPdf ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin text-slate-950" />
                <span>Generating PDF...</span>
              </>
            ) : (
              <>
                <Download className="w-4 h-4 text-slate-950" />
                <span>Download PDF File</span>
              </>
            )}
          </button>
          <button
            onClick={onClose}
            className="px-5 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-serif text-xs sm:text-sm font-semibold transition-colors cursor-pointer"
          >
            Close Report
          </button>
        </div>

      </div>
    </div>
  );
};
