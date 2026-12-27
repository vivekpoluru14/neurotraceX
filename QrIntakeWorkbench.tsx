import React, { useState, useEffect } from 'react';
import QRCode from 'qrcode';
import { 
  QrCode, 
  Smartphone, 
  RefreshCw, 
  ExternalLink, 
  ShieldCheck, 
  Zap,
  Lock,
  ArrowRight,
  Radio,
  Sparkles,
  CheckCircle2
} from 'lucide-react';
import { MalwareSample, UserAccount } from '../types';
import { MobileIntakeUpload } from './MobileIntakeUpload';

interface QrIntakeWorkbenchProps {
  onSelectSampleForReport?: (sample: MalwareSample) => void;
  onNavigateToReportTab?: (tab: string) => void;
  currentUser?: UserAccount | null;
}

export const QrIntakeWorkbench: React.FC<QrIntakeWorkbenchProps> = ({
  onSelectSampleForReport,
  currentUser
}) => {
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [targetUrl, setTargetUrl] = useState<string>('');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [showMobileSimulator, setShowMobileSimulator] = useState(false);

  // Generate permanent static QR code using the public shared endpoint
  const generateStaticQrCode = async () => {
    try {
      const origin = window.location.origin;
      // Convert development session URL (ais-dev-...) to public preview URL (ais-pre-...)
      // so any mobile phone or external device scanning the QR code can access it without a 403 error
      const publicOrigin = origin.includes('ais-dev-') 
        ? origin.replace('ais-dev-', 'ais-pre-')
        : origin;

      const userEmail = currentUser?.email || 'vivek426761@gmail.com';
      const permanentTargetUrl = `${publicOrigin}/?intake=1&email=${encodeURIComponent(userEmail)}`;
      setTargetUrl(permanentTargetUrl);

      const dataUrl = await QRCode.toDataURL(permanentTargetUrl, {
        errorCorrectionLevel: 'H',
        margin: 2,
        width: 380,
        color: {
          dark: '#080114',
          light: '#ffffff'
        }
      });
      setQrDataUrl(dataUrl);
    } catch (err) {
      console.error('Local QR gen error:', err);
    }
  };

  useEffect(() => {
    generateStaticQrCode();
  }, [currentUser]);

  const handleManualRefresh = async () => {
    setIsRefreshing(true);
    await generateStaticQrCode();
    setTimeout(() => setIsRefreshing(false), 400);
  };

  return (
    <div className="space-y-6 pb-8 max-w-4xl mx-auto">
      {/* Header Banner */}
      <div className="bg-gradient-to-r from-[#1c1813]/90 via-[#181a14]/90 to-[#12161b]/90 border border-[#df9f48]/40 rounded-2xl p-5 shadow-[0_0_30px_rgba(223,159,72,0.15)] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center space-x-3.5">
          <div className="w-12 h-12 rounded-2xl bg-gradient-to-tr from-[#df9f48] via-[#d4be6b] to-[#9fb865] flex items-center justify-center text-slate-950 shadow-lg shrink-0">
            <QrCode className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center space-x-2 flex-wrap gap-y-1">
              <h2 className="text-base sm:text-lg font-black tracking-wide text-transparent bg-clip-text bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] font-mono">
                DEVICE FILE TRANSFER & QR INTAKE
              </h2>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-[#9fb865]/20 text-[#c8d998] border border-[#9fb865]/40 font-bold">
                STATIC PERMANENT QR
              </span>
            </div>
            <p className="text-xs text-slate-400 font-sans mt-0.5">
              Scan from any phone or device to transfer and stream files for automated sandbox malware analysis.
            </p>
          </div>
        </div>

        <div className="flex items-center space-x-2 shrink-0">
          <button
            onClick={() => setShowMobileSimulator(true)}
            className="px-4 py-2 rounded-xl bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 text-slate-950 font-bold text-xs tracking-wider font-mono shadow-md flex items-center space-x-1.5 transition-transform hover:scale-105 cursor-pointer"
          >
            <Smartphone className="w-4 h-4" />
            <span>OPEN DEVICE SIMULATOR</span>
          </button>

          <button
            onClick={handleManualRefresh}
            className={`p-2 rounded-xl bg-[#14181f] border border-[#2d3642] text-slate-300 hover:text-white hover:border-[#df9f48] transition-colors cursor-pointer ${
              isRefreshing ? 'animate-spin text-[#df9f48]' : ''
            }`}
            title="Refresh Recent Feeds"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main QR Code & Connection Card */}
      <div className="bg-[#14181f]/95 border border-[#df9f48]/40 rounded-2xl p-6 sm:p-8 shadow-[0_0_25px_rgba(223,159,72,0.15)] flex flex-col items-center text-center space-y-6">
        
        <div className="flex flex-col sm:flex-row items-center justify-between w-full border-b border-[#28313e] pb-3 gap-2">
          <span className="text-xs font-bold text-slate-300 font-mono flex items-center space-x-1.5">
            <Radio className="w-4 h-4 text-[#9fb865] animate-pulse" />
            <span>UNIVERSAL QR SCANNER • ANY SMARTPHONE OR BROWSER</span>
          </span>
          <div className="flex items-center space-x-2">
            <span className="text-[10px] text-[#df9f48] bg-amber-950/40 px-2 py-0.5 rounded border border-[#df9f48]/40 font-mono flex items-center space-x-1">
              <CheckCircle2 className="w-3 h-3 text-[#df9f48]" />
              <span>LIVE QR MATRIX</span>
            </span>
            <span className="text-[10px] text-[#9fb865] bg-emerald-950/40 px-2.5 py-0.5 rounded border border-[#9fb865]/40 font-mono flex items-center space-x-1">
              <Lock className="w-3 h-3" />
              <span>MEMORY SANDBOX</span>
            </span>
          </div>
        </div>

        {/* Rendered QR Code */}
        <div className="relative group p-4 bg-white rounded-2xl shadow-2xl border-4 border-[#df9f48]/40 transition-transform duration-300 hover:scale-[1.02]">
          {qrDataUrl ? (
            <img 
              src={qrDataUrl} 
              alt="Cyber Eagles Permanent File Intake QR Code" 
              className="w-64 h-64 sm:w-72 sm:h-72 object-contain rounded-xl"
            />
          ) : (
            <div className="w-64 h-64 sm:w-72 sm:h-72 bg-[#0f1216] flex flex-col items-center justify-center space-y-2 rounded-xl text-[#df9f48] font-mono text-xs">
              <RefreshCw className="w-8 h-8 animate-spin text-[#df9f48]" />
              <span>INITIALIZING PERMANENT QR CODE...</span>
            </div>
          )}

          {/* Holographic scanner crosshairs */}
          <div className="absolute inset-2 pointer-events-none border border-[#df9f48]/30 rounded-xl flex items-center justify-center">
            <div className="w-full h-0.5 bg-gradient-to-r from-transparent via-[#df9f48] to-transparent absolute top-1/2 -translate-y-1/2 opacity-70 animate-pulse" />
          </div>
        </div>

        {/* Workflow Instructions */}
        <div className="w-full max-w-lg bg-[#181d24]/80 border border-[#28313e] rounded-xl p-4 text-left space-y-2.5 text-xs font-mono">
          <span className="text-[#df9f48] font-bold text-[11px] block">
            HOW DIRECT DEVICE INTAKE &amp; FILE TRANSFER WORKS:
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] text-slate-300">
            <div className="flex items-start space-x-2">
              <span className="text-[#df9f48] font-bold">1.</span>
              <span>Scan QR code with any mobile device or camera</span>
            </div>
            <div className="flex items-start space-x-2">
              <span className="text-[#df9f48] font-bold">2.</span>
              <span>Directly grant <strong>File Transfer Permission</strong> (Editable Email)</span>
            </div>
            <div className="flex items-start space-x-2">
              <span className="text-[#9fb865] font-bold">3.</span>
              <span>Access local system files <strong>irrespective of size</strong> (0MB - 2GB+)</span>
            </div>
            <div className="flex items-start space-x-2">
              <span className="text-[#9fb865] font-bold">4.</span>
              <span>Scan with 72 AV engines &amp; <strong>Export Report (PDF / JSON)</strong></span>
            </div>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="w-full max-w-lg grid grid-cols-2 gap-3 pt-1">
          <button
            onClick={() => setShowMobileSimulator(true)}
            className="py-2.5 px-4 rounded-xl bg-gradient-to-r from-[#df9f48] via-[#d4be6b] to-[#9fb865] hover:brightness-110 text-slate-950 font-bold text-xs tracking-wide font-mono flex items-center justify-center space-x-2 shadow cursor-pointer"
          >
            <Smartphone className="w-4 h-4" />
            <span>TEST MOBILE TRANSFER</span>
          </button>

          <a
            href={targetUrl || '/?intake=1'}
            target="_blank"
            rel="noreferrer"
            className="py-2.5 px-4 rounded-xl bg-[#181d24] border border-[#2d3642] hover:border-[#df9f48] text-slate-200 font-mono text-xs flex items-center justify-center space-x-2 transition-colors cursor-pointer"
          >
            <span>OPEN DEVICE PORTAL</span>
            <ExternalLink className="w-3.5 h-3.5 text-[#df9f48]" />
          </a>
        </div>
      </div>

      {/* Interactive Mobile Phone Simulator View */}
      {showMobileSimulator && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-2 sm:p-4 animate-in fade-in duration-200">
          <div className="relative bg-[#0f1216] border-2 border-[#df9f48]/50 rounded-3xl w-full max-w-md max-h-[94vh] flex flex-col overflow-hidden shadow-[0_0_50px_rgba(223,159,72,0.3)]">
            
            {/* Phone Speaker Notch Header */}
            <div className="bg-[#0b0e11] py-2.5 px-4 flex items-center justify-between border-b border-[#28313e]">
              <div className="flex items-center space-x-2">
                <span className="w-2 h-2 rounded-full bg-[#9fb865]" />
                <span className="text-[10px] font-mono text-slate-400">MOBILE DEVICE SIMULATION</span>
              </div>
              <div className="w-16 h-3 bg-[#1e242c] rounded-full" />
              <button
                onClick={() => setShowMobileSimulator(false)}
                className="text-xs font-mono text-slate-400 hover:text-white px-2 py-0.5 rounded bg-[#181d24] border border-[#2d3642] cursor-pointer"
              >
                CLOSE [X]
              </button>
            </div>

            {/* Simulated Phone Content Body */}
            <div className="overflow-y-auto flex-1 p-2 bg-[#0f1216]">
              <MobileIntakeUpload
                currentUser={currentUser}
                onBackToDashboard={() => setShowMobileSimulator(false)}
                onViewFullReport={(sample) => {
                  setShowMobileSimulator(false);
                  if (onSelectSampleForReport) {
                    onSelectSampleForReport(sample);
                  }
                }}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
