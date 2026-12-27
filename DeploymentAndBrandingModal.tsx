import React, { useState } from 'react';
import {
  X,
  Rocket,
  Smartphone,
  Upload,
  Globe,
  Check,
  Copy,
  ExternalLink,
  Shield,
  Layers,
  Sparkles,
  Download,
  Terminal,
  HelpCircle,
  FileCode,
  Image as ImageIcon
} from 'lucide-react';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';
import { PWAInstallButton } from './PWAInstallButton';

interface DeploymentAndBrandingModalProps {
  isOpen: boolean;
  onClose: () => void;
  currentUser?: {
    fullName: string;
    email: string;
    organization?: string;
  } | null;
  customLogoUrl?: string | null;
  customBrandName?: string;
  onUpdateBranding?: (brandName: string, logoUrl: string | null) => void;
}

export const DeploymentAndBrandingModal: React.FC<DeploymentAndBrandingModalProps> = ({
  isOpen,
  onClose,
  currentUser,
  customLogoUrl,
  customBrandName = 'NEUROTRACEX',
  onUpdateBranding,
}) => {
  const [activeTab, setActiveTab] = useState<'deployment' | 'branding' | 'mobile'>('deployment');
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  // Branding fields
  const [brandName, setBrandName] = useState(customBrandName);
  const [logoPreview, setLogoPreview] = useState<string | null>(customLogoUrl || null);
  const [saveSuccess, setSaveSuccess] = useState(false);

  if (!isOpen) return null;

  const currentOrigin = typeof window !== 'undefined' ? window.location.origin : 'https://ais-pre-3yqoypqybni672cu4ryzrz-487987268790.asia-southeast1.run.app';
  const liveUrl = currentOrigin.includes('localhost')
    ? 'https://ais-pre-3yqoypqybni672cu4ryzrz-487987268790.asia-southeast1.run.app'
    : currentOrigin;

  const handleCopyUrl = () => {
    navigator.clipboard.writeText(liveUrl);
    setCopiedUrl(true);
    setTimeout(() => setCopiedUrl(false), 2500);
  };

  const handleLogoUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      const reader = new FileReader();
      reader.onload = (ev) => {
        const result = ev.target?.result as string;
        setLogoPreview(result);
      };
      reader.readAsDataURL(file);
    }
  };

  const handleSaveBranding = () => {
    if (onUpdateBranding) {
      onUpdateBranding(brandName.trim() || 'NEUROTRACEX', logoPreview);
    }
    setSaveSuccess(true);
    setTimeout(() => setSaveSuccess(false), 3000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-200">
      <div className="w-full max-w-4xl max-h-[90vh] flex flex-col bg-[#080c14] border border-amber-500/30 rounded-2xl shadow-2xl overflow-hidden">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-[#0c121e]">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center">
              <Rocket className="w-5 h-5 text-amber-400" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-100 font-sans flex items-center gap-2">
                Live Deployment, Branding &amp; Mobile App
                <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/30 text-emerald-400">
                  READY
                </span>
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                Deploy live on the web &bull; Customize your brand &amp; logo &bull; Run as a mobile app
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800/60 transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tab Navigation */}
        <div className="flex border-b border-slate-800 bg-[#080c14] px-6">
          <button
            onClick={() => setActiveTab('deployment')}
            className={`flex items-center gap-2 py-3 px-4 text-xs font-mono font-semibold border-b-2 transition cursor-pointer ${
              activeTab === 'deployment'
                ? 'border-amber-400 text-amber-300 bg-amber-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Globe className="w-4 h-4" />
            <span>1. Live Deployment</span>
          </button>

          <button
            onClick={() => setActiveTab('branding')}
            className={`flex items-center gap-2 py-3 px-4 text-xs font-mono font-semibold border-b-2 transition cursor-pointer ${
              activeTab === 'branding'
                ? 'border-amber-400 text-amber-300 bg-amber-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Sparkles className="w-4 h-4" />
            <span>2. Custom Logo &amp; Name</span>
          </button>

          <button
            onClick={() => setActiveTab('mobile')}
            className={`flex items-center gap-2 py-3 px-4 text-xs font-mono font-semibold border-b-2 transition cursor-pointer ${
              activeTab === 'mobile'
                ? 'border-amber-400 text-amber-300 bg-amber-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Smartphone className="w-4 h-4" />
            <span>3. Mobile App (PWA &amp; APK)</span>
          </button>
        </div>

        {/* Tab Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6 text-slate-300 text-sm">
          {/* TAB 1: DEPLOYMENT */}
          {activeTab === 'deployment' && (
            <div className="space-y-6">
              {/* Live URL Box */}
              <div className="p-4 bg-[#0d1424] border border-amber-500/30 rounded-xl space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono uppercase tracking-wider text-amber-400 font-bold flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5" /> Your Current Live URL
                  </span>
                  <span className="text-[10px] font-mono text-emerald-400 flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" /> Active &amp; Online
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    readOnly
                    value={liveUrl}
                    className="flex-1 px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-amber-200 select-all"
                  />
                  <button
                    onClick={handleCopyUrl}
                    className="inline-flex items-center gap-1.5 px-3 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-mono font-bold text-xs rounded-lg transition cursor-pointer"
                  >
                    {copiedUrl ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedUrl ? 'Copied!' : 'Copy'}</span>
                  </button>
                  <a
                    href={liveUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-xs rounded-lg transition"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Open</span>
                  </a>
                </div>
                <p className="text-[11px] text-slate-400">
                  Anyone with this link can access the platform live, log in or create an analyst account, upload files, and perform deep forensic scans.
                </p>
              </div>

              {/* 3 Deployment Methods */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Option A */}
                <div className="p-4 bg-[#0a0f1c] border border-slate-800 rounded-xl space-y-2.5">
                  <div className="flex items-center gap-2 text-slate-200 font-bold text-sm">
                    <span className="w-5 h-5 rounded-full bg-blue-500/20 text-blue-400 text-xs flex items-center justify-center font-mono">
                      A
                    </span>
                    One-Click Deploy via Google AI Studio
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    In the top-right header of Google AI Studio:
                  </p>
                  <ul className="text-xs text-slate-300 space-y-1.5 list-disc list-inside">
                    <li>Click the <strong>Share</strong> button to generate a public preview link.</li>
                    <li>Click <strong>Deploy</strong> to launch straight to production on <strong>Google Cloud Run</strong>.</li>
                    <li>No manual server configuration or Docker setup required.</li>
                  </ul>
                </div>

                {/* Option B */}
                <div className="p-4 bg-[#0a0f1c] border border-slate-800 rounded-xl space-y-2.5">
                  <div className="flex items-center gap-2 text-slate-200 font-bold text-sm">
                    <span className="w-5 h-5 rounded-full bg-amber-500/20 text-amber-400 text-xs flex items-center justify-center font-mono">
                      B
                    </span>
                    Export to GitHub / Custom VPS
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    To deploy to your own company domain or server:
                  </p>
                  <ul className="text-xs text-slate-300 space-y-1.5 list-disc list-inside">
                    <li>Open <strong>Settings &rarr; Export to GitHub</strong> or <strong>Download ZIP</strong>.</li>
                    <li>The app runs standard <code className="text-amber-300">npm run build</code> and <code className="text-amber-300">npm start</code>.</li>
                    <li>Deployable to Docker, AWS, Render, Railway, DigitalOcean, or Vercel.</li>
                  </ul>
                </div>
              </div>

              {/* Production build command reference */}
              <div className="p-4 bg-slate-950/80 border border-slate-800/80 rounded-xl font-mono text-xs space-y-2">
                <div className="flex items-center justify-between text-slate-400">
                  <span className="flex items-center gap-2">
                    <Terminal className="w-3.5 h-3.5 text-amber-400" />
                    Production Launch Commands
                  </span>
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText('npm run build && npm start');
                      setCopiedCmd(true);
                      setTimeout(() => setCopiedCmd(false), 2000);
                    }}
                    className="text-[11px] text-slate-400 hover:text-amber-300 flex items-center gap-1"
                  >
                    {copiedCmd ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <div className="p-2.5 bg-[#05070a] rounded-lg text-amber-300 select-all border border-slate-800">
                  npm run build &amp;&amp; npm start
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: BRANDING */}
          {activeTab === 'branding' && (
            <div className="space-y-6">
              <div className="p-4 bg-[#0a0f1c] border border-amber-500/20 rounded-xl space-y-4">
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-center justify-center">
                    <Sparkles className="w-4 h-4 text-amber-400" />
                  </div>
                  <div>
                    <h3 className="font-bold text-slate-200 text-sm">Personalize Your Name &amp; Brand Logo</h3>
                    <p className="text-xs text-slate-400">
                      Customize how the platform represents you and your cybersecurity command.
                    </p>
                  </div>
                </div>

                {/* Name Input */}
                <div className="space-y-1.5">
                  <label className="block text-xs font-mono text-slate-300 font-medium">
                    Application / Brand Name
                  </label>
                  <input
                    type="text"
                    value={brandName}
                    onChange={(e) => setBrandName(e.target.value)}
                    placeholder="e.g. NEUROTRACEX by Vivek"
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-100 font-sans focus:border-amber-400 focus:outline-none"
                  />
                  <p className="text-[11px] text-slate-500">
                    This updates the main heading, reports, PDF certificates, and browser title.
                  </p>
                </div>

                {/* Custom Logo Upload */}
                <div className="space-y-2">
                  <label className="block text-xs font-mono text-slate-300 font-medium">
                    Upload Custom Logo (PNG / JPG / SVG)
                  </label>
                  <div className="flex items-center gap-4">
                    <div className="w-16 h-16 rounded-xl bg-slate-950 border border-slate-700 flex items-center justify-center overflow-hidden shrink-0">
                      {logoPreview ? (
                        <img src={logoPreview} alt="Brand Logo Preview" className="w-full h-full object-contain p-1" />
                      ) : (
                        <NeuroTraceXLogo size="sm" variant="icon" />
                      )}
                    </div>
                    <div className="flex-1 space-y-2">
                      <label className="inline-flex items-center gap-2 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg cursor-pointer transition">
                        <Upload className="w-3.5 h-3.5 text-amber-400" />
                        <span>Choose File...</span>
                        <input
                          type="file"
                          accept="image/*"
                          onChange={handleLogoUpload}
                          className="hidden"
                        />
                      </label>
                      {logoPreview && (
                        <button
                          type="button"
                          onClick={() => setLogoPreview(null)}
                          className="ml-2 text-xs text-rose-400 hover:underline cursor-pointer"
                        >
                          Reset to Golden Emblem
                        </button>
                      )}
                      <p className="text-[11px] text-slate-500">
                        Square or transparent PNG recommended (min 192x192px).
                      </p>
                    </div>
                  </div>
                </div>

                {/* Save Button */}
                <div className="pt-3 border-t border-slate-800 flex items-center justify-between">
                  <button
                    type="button"
                    onClick={handleSaveBranding}
                    className="inline-flex items-center gap-2 px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs uppercase tracking-wider rounded-lg transition cursor-pointer"
                  >
                    <Check className="w-4 h-4" />
                    <span>Apply Brand Settings</span>
                  </button>
                  {saveSuccess && (
                    <span className="text-xs text-emerald-400 font-mono animate-in fade-in">
                      Branding updated &amp; saved!
                    </span>
                  )}
                </div>
              </div>

              {/* Preview Card */}
              <div className="p-4 bg-[#060910] border border-slate-800 rounded-xl space-y-3">
                <span className="text-xs font-mono uppercase text-slate-500 font-bold">
                  Live Preview in Header &amp; Documents:
                </span>
                <div className="p-3 bg-[#0d1424] border border-slate-800 rounded-lg flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    {logoPreview ? (
                      <img src={logoPreview} alt="Logo" className="w-9 h-9 object-contain rounded-lg" />
                    ) : (
                      <NeuroTraceXLogo size="sm" variant="icon" />
                    )}
                    <div>
                      <div className="font-bold font-serif text-slate-100 text-sm">
                        {brandName || 'NEUROTRACEX'}
                      </div>
                      <div className="text-[10px] text-amber-400 font-mono">
                        Analyst: {currentUser?.fullName || 'Vivek'} &bull; Level 4 Access
                      </div>
                    </div>
                  </div>
                  <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-500/30">
                    LIVE
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: MOBILE APP */}
          {activeTab === 'mobile' && (
            <div className="space-y-6">
              {/* Quick Install Banner */}
              <div className="p-5 bg-gradient-to-r from-[#0c1424] to-[#121c32] border border-amber-500/30 rounded-xl space-y-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-xl bg-amber-500/20 border border-amber-500/40 flex items-center justify-center">
                      <Smartphone className="w-6 h-6 text-amber-400" />
                    </div>
                    <div>
                      <h3 className="font-bold text-slate-100 text-sm">Progressive Web App (PWA) Ready</h3>
                      <p className="text-xs text-slate-400">
                        Installs directly onto Android, iPhone, iPad, macOS, and Windows with a native app icon.
                      </p>
                    </div>
                  </div>
                  <PWAInstallButton variant="full" />
                </div>
              </div>

              {/* Instructions for Android & iOS */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Android Flow */}
                <div className="p-4 bg-[#0a0f1c] border border-slate-800 rounded-xl space-y-3">
                  <div className="flex items-center gap-2 text-slate-200 font-bold text-sm">
                    <span className="w-6 h-6 rounded-lg bg-emerald-500/20 text-emerald-400 text-xs flex items-center justify-center font-mono">
                      🤖
                    </span>
                    Android (Chrome / Samsung Internet)
                  </div>
                  <ol className="text-xs text-slate-300 space-y-2 list-decimal list-inside leading-relaxed">
                    <li>Open your live URL in <strong>Google Chrome</strong> on your phone.</li>
                    <li>Tap the <strong>Install App</strong> button or the 3 dots in the top right.</li>
                    <li>Tap <strong>Add to Home Screen / Install</strong>.</li>
                    <li>The app appears on your Android app drawer with the golden emblem icon!</li>
                  </ol>
                </div>

                {/* iOS Flow */}
                <div className="p-4 bg-[#0a0f1c] border border-slate-800 rounded-xl space-y-3">
                  <div className="flex items-center gap-2 text-slate-200 font-bold text-sm">
                    <span className="w-6 h-6 rounded-lg bg-slate-700/40 text-slate-200 text-xs flex items-center justify-center font-mono">
                      🍎
                    </span>
                    iPhone / iPad (Safari)
                  </div>
                  <ol className="text-xs text-slate-300 space-y-2 list-decimal list-inside leading-relaxed">
                    <li>Open your live URL in <strong>Safari</strong> on your iPhone or iPad.</li>
                    <li>Tap the <strong>Share</strong> button (box with arrow pointing up).</li>
                    <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
                    <li>Tap <strong>Add</strong> in the top right. It runs full-screen without browser UI!</li>
                  </ol>
                </div>
              </div>

              {/* Converting into Android APK */}
              <div className="p-4 bg-[#080d1a] border border-amber-500/20 rounded-xl space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Download className="w-4 h-4 text-amber-400" />
                    <h4 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">
                      Need a Standalone Android .APK or Play Store Package?
                    </h4>
                  </div>
                  <a
                    href="https://www.pwabuilder.com"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-xs text-amber-400 hover:underline font-mono"
                  >
                    <span>PWABuilder.com</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Because your app now includes a certified <strong>Web App Manifest</strong> and <strong>Service Worker</strong>, you can turn it into an installable Android <code className="text-amber-300">.apk</code> or Google Play Store bundle with <strong>PWABuilder</strong>:
                </p>
                <div className="p-3 bg-slate-950 rounded-lg text-xs space-y-2 text-slate-300 font-mono">
                  <div className="flex items-center gap-2 text-amber-300 font-semibold">
                    <span>1.</span> Go to <strong>pwabuilder.com</strong>
                  </div>
                  <div className="flex items-center gap-2 text-slate-400">
                    <span>2.</span> Enter your live URL: <code className="text-amber-200">{liveUrl}</code>
                  </div>
                  <div className="flex items-center gap-2 text-emerald-400">
                    <span>3.</span> Click <strong>&quot;Package for Stores&quot; &rarr; Android</strong> to generate your signed APK or AAB!
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="flex items-center justify-between px-6 py-3.5 border-t border-slate-800 bg-[#0c121e]">
          <div className="text-[11px] font-mono text-slate-500">
            NeuroTraceX Live Deployment Architecture &bull; PWA Certified
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-xs rounded-lg transition cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
