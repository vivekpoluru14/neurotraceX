import React, { useState } from 'react';
import { Download, Smartphone, Apple, Check, X, Sparkles, ExternalLink, Shield } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

interface PWAInstallButtonProps {
  className?: string;
  variant?: 'compact' | 'full' | 'banner';
  onOpenDeployGuide?: () => void;
}

export const PWAInstallButton: React.FC<PWAInstallButtonProps> = ({
  className = '',
  variant = 'compact',
  onOpenDeployGuide,
}) => {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showIOSModal, setShowIOSModal] = useState(false);
  const [installedNotification, setInstalledNotification] = useState(false);

  const handleInstallClick = async () => {
    if (isInstallable) {
      const success = await install();
      if (success) {
        setInstalledNotification(true);
        setTimeout(() => setInstalledNotification(false), 5000);
      }
    } else if (isIOS) {
      setShowIOSModal(true);
    } else if (onOpenDeployGuide) {
      onOpenDeployGuide();
    }
  };

  if (isInstalled && !installedNotification) {
    return (
      <div className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-950/40 border border-emerald-500/30 text-emerald-400 text-xs font-mono ${className}`}>
        <Check className="w-3.5 h-3.5" />
        <span className="hidden sm:inline">Installed as Mobile App</span>
        <span className="sm:hidden">App Active</span>
      </div>
    );
  }

  return (
    <>
      <button
        id="btn-pwa-install"
        type="button"
        onClick={handleInstallClick}
        className={`inline-flex items-center gap-2 px-3 py-1.5 bg-gradient-to-r from-amber-500/20 via-yellow-500/20 to-amber-500/20 hover:from-amber-500/30 hover:to-yellow-500/30 border border-amber-500/40 hover:border-amber-400 text-amber-300 text-xs font-mono font-semibold rounded-lg shadow-sm hover:shadow-amber-500/20 transition-all cursor-pointer ${className}`}
        title="Install NEUROTRACEX as a native Mobile or Desktop Application"
      >
        <Smartphone className="w-3.5 h-3.5 text-amber-400 animate-pulse" />
        <span className="font-bold tracking-wide">
          {variant === 'full' ? 'Install Mobile / Desktop App' : 'Mobile App'}
        </span>
        <Download className="w-3 h-3 text-amber-400/80" />
      </button>

      {/* iOS Safari Guided Installation Modal */}
      {showIOSModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-in fade-in duration-200">
          <div className="w-full max-w-md bg-[#0b0f17] border border-amber-500/30 rounded-2xl p-6 shadow-2xl relative text-left">
            <button
              onClick={() => setShowIOSModal(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-3 mb-4">
              <div className="w-10 h-10 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center">
                <Apple className="w-5 h-5 text-amber-400" />
              </div>
              <div>
                <h3 className="text-base font-bold text-slate-100 font-sans">Install on iPhone / iPad</h3>
                <p className="text-xs text-slate-400 font-mono">Safari Web App Installation</p>
              </div>
            </div>

            <div className="space-y-3 my-4 text-xs font-sans text-slate-300">
              <div className="flex items-start gap-3 p-3 bg-slate-900/80 border border-slate-800 rounded-xl">
                <div className="w-6 h-6 rounded-full bg-amber-500/20 text-amber-400 font-bold flex items-center justify-center shrink-0">
                  1
                </div>
                <div>
                  <p className="font-semibold text-slate-200">Tap the Share Button</p>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Tap the iOS Safari <strong>Share</strong> icon (the square with the arrow pointing up) in your browser bar.
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3 p-3 bg-slate-900/80 border border-slate-800 rounded-xl">
                <div className="w-6 h-6 rounded-full bg-amber-500/20 text-amber-400 font-bold flex items-center justify-center shrink-0">
                  2
                </div>
                <div>
                  <p className="font-semibold text-slate-200">Select &quot;Add to Home Screen&quot;</p>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Scroll down and tap <strong>Add to Home Screen</strong>, then tap <strong>Add</strong> in the top right.
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3 p-3 bg-emerald-950/30 border border-emerald-500/20 rounded-xl">
                <div className="w-6 h-6 rounded-full bg-emerald-500/20 text-emerald-400 font-bold flex items-center justify-center shrink-0">
                  ✓
                </div>
                <div>
                  <p className="font-semibold text-emerald-300">Native Fullscreen App</p>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    NEUROTRACEX will launch from your home screen with the golden emblem icon, with zero browser address bars!
                  </p>
                </div>
              </div>
            </div>

            <button
              onClick={() => setShowIOSModal(false)}
              className="w-full py-2.5 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs uppercase tracking-wider rounded-xl transition"
            >
              Got It
            </button>
          </div>
        </div>
      )}
    </>
  );
};
