import React, { useState } from 'react';
import { 
  ShieldAlert, 
  Cpu, 
  Terminal, 
  Network, 
  Activity, 
  FileCode, 
  Sparkles, 
  BarChart3, 
  Download,
  Flame,
  Layers,
  Palette,
  LayoutGrid,
  Check
} from 'lucide-react';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';

export type TemplateTheme = 'war-room' | 'cyber-eagles' | 'matrix' | 'executive';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  selectedSampleId: string;
  onOpenReportModal: () => void;
  systemStatus: string;
  currentTheme: TemplateTheme;
  onChangeTheme: (theme: TemplateTheme) => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  setActiveTab,
  selectedSampleId,
  onOpenReportModal,
  systemStatus,
  currentTheme,
  onChangeTheme
}) => {
  const [themeDropdownOpen, setThemeDropdownOpen] = useState(false);

  const navItems = [
    { id: 'dashboard', label: 'Overview Dashboard', icon: Activity },
    { id: 'workbench', label: 'Sample Workbench', icon: Flame },
    { id: 'neural-studio', label: 'Deep Learning CNN/LSTM', icon: Layers },
    { id: 'volatility', label: 'Volatility 3 CLI', icon: Terminal },
    { id: 'wireshark', label: 'Wireshark Telemetry', icon: Network },
    { id: 'explainability', label: 'SHAP & Gemini AI', icon: Sparkles },
    { id: 'yara', label: 'YARA Engine', icon: FileCode },
    { id: 'benchmarks', label: 'Model Metrics', icon: BarChart3 }
  ];

  const themes: { id: TemplateTheme; name: string; badgeBg: string; border: string; desc: string }[] = [
    { 
      id: 'cyber-eagles', 
      name: 'Campus Sentinel Gold & Olive', 
      badgeBg: 'bg-[#df9f48]', 
      border: 'border-[#df9f48]',
      desc: 'Tactical campus defense palette with warm gold, bronze & olive accents' 
    },
    { 
      id: 'war-room', 
      name: 'Tactical Dark', 
      badgeBg: 'bg-[#9fb865]', 
      border: 'border-[#9fb865]',
      desc: 'Deep charcoal canvas with military olive & muted amber telemetry' 
    },
    { 
      id: 'executive', 
      name: 'Executive SOC', 
      badgeBg: 'bg-[#df9f48]', 
      border: 'border-[#df9f48]',
      desc: 'High-contrast clean executive layout with vivid threat indicators' 
    }
  ];

  return (
    <header className="sticky top-0 z-50 bg-slate-950/90 backdrop-blur-md border-b border-cyan-500/20 shadow-2xl shadow-cyan-950/40">
      {/* Top Telemetry Ticker */}
      <div className="bg-slate-900/90 border-b border-slate-800/80 px-4 py-1 flex flex-wrap items-center justify-between text-[11px] text-slate-400 font-mono">
        <div className="flex items-center space-x-4">
          <span className="flex items-center space-x-1.5 text-cyan-400 font-semibold">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-cyan-500"></span>
            </span>
            <span>AEGIS-NET ENGINE v4.2</span>
          </span>
          <span className="text-slate-600">|</span>
          <span className="flex items-center space-x-1 text-emerald-400">
            <Cpu className="w-3 h-3 text-emerald-400" />
            <span>GPU: {systemStatus}</span>
          </span>
          <span className="text-slate-600">|</span>
          <span className="hidden sm:inline text-slate-300">
            Active Sample: <span className="text-amber-400 font-semibold">{selectedSampleId}</span>
          </span>
        </div>
        <div className="flex items-center space-x-3 text-slate-400">
          <span className="bg-cyan-950/80 text-cyan-300 px-2 py-0.5 rounded border border-cyan-800/50">
            INFERENCE: 2.1ms
          </span>
          <span className="hidden md:inline bg-emerald-950/80 text-emerald-300 px-2 py-0.5 rounded border border-emerald-800/50">
            VOLATILITY 3 v2.5.2
          </span>
        </div>
      </div>

      {/* Main Navbar */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between py-2 sm:h-20">
          {/* NEUROTRACEX Logo & Title: Emblem Above, Name Below */}
          <div className="flex items-center cursor-pointer" onClick={() => setActiveTab('dashboard')}>
            <NeuroTraceXLogo size="sm" showTagline={false} layout="vertical" />
          </div>

          {/* Template Style Selector & Export Report Actions */}
          <div className="flex items-center space-x-3">
            {/* Template Selector Dropdown */}
            <div className="relative">
              <button
                onClick={() => setThemeDropdownOpen(!themeDropdownOpen)}
                className="flex items-center space-x-2 px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 hover:border-cyan-500 text-xs font-mono text-slate-200 transition-all shadow-md"
              >
                <Palette className="w-3.5 h-3.5 text-cyan-400" />
                <span className="hidden sm:inline">Template: <strong>{themes.find(t => t.id === currentTheme)?.name}</strong></span>
                <span className="sm:hidden">Template</span>
              </button>

              {themeDropdownOpen && (
                <div className="absolute right-0 mt-2 w-72 bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl z-50 p-3 space-y-2 font-mono text-xs">
                  <div className="text-[11px] font-bold text-slate-400 border-b border-slate-800 pb-2 flex items-center justify-between">
                    <span>SELECT UI TEMPLATE DESIGN</span>
                    <span className="text-cyan-400">3 PRESETS</span>
                  </div>

                  {themes.map((t) => {
                    const isSelected = currentTheme === t.id;
                    return (
                      <div
                        key={t.id}
                        onClick={() => {
                          onChangeTheme(t.id);
                          setThemeDropdownOpen(false);
                        }}
                        className={`p-2.5 rounded-xl border transition-all cursor-pointer space-y-1 ${
                          isSelected
                            ? 'bg-cyan-950/80 border-cyan-400 shadow-md ring-1 ring-cyan-400/50'
                            : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between font-bold text-white">
                          <span className="flex items-center space-x-2">
                            <span className={`w-2.5 h-2.5 rounded-full ${t.badgeBg}`} />
                            <span>{t.name}</span>
                          </span>
                          {isSelected && <Check className="w-3.5 h-3.5 text-cyan-400" />}
                        </div>
                        <p className="text-[10px] text-slate-400 font-sans leading-tight">{t.desc}</p>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Export Report Action */}
            <button
              onClick={onOpenReportModal}
              className="flex items-center space-x-2 px-3.5 py-2 rounded-xl bg-gradient-to-r from-cyan-500 via-blue-600 to-indigo-600 text-white text-xs font-semibold shadow-lg shadow-cyan-500/25 hover:shadow-cyan-500/40 hover:scale-[1.02] transition-all duration-200 border border-cyan-400/30"
            >
              <Download className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Export CISO Threat Report</span>
              <span className="sm:hidden">Report</span>
            </button>
          </div>
        </div>

        {/* Navigation Tabs Bar */}
        <div className="flex items-center space-x-1 overflow-x-auto scrollbar-none py-2 border-t border-slate-800/60">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-all duration-150 ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40 shadow-inner shadow-cyan-500/10 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>
    </header>
  );
};
