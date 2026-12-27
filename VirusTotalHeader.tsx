import React, { useState } from 'react';
import { 
  Search, 
  Upload, 
  MessageSquare, 
  HelpCircle, 
  Palette,
  Grid,
  ShieldAlert,
  Terminal,
  Network,
  Sparkles,
  FileCode,
  Home,
  FileText,
  QrCode,
  Smartphone,
  ShieldCheck,
  HardDrive,
  X
} from 'lucide-react';
import { TemplateTheme } from './Navbar';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';
import { UserAccount } from '../types';
import { UserCheck, LogOut, ShieldCheck as ShieldCheckIcon, Rocket } from 'lucide-react';

interface VirusTotalHeaderProps {
  onSearch: (query: string) => void;
  onOpenUpload: () => void;
  onGoHome: () => void;
  currentTheme: TemplateTheme;
  onChangeTheme: (theme: TemplateTheme) => void;
  activeTab: string;
  samplesCount?: number;
  onNavigateSubTopic?: (topicId: string, mainView?: 'HOME' | 'REPORT' | 'QR_INTAKE' | 'MOBILE_SIMULATOR' | 'SAMPLES') => void;
  currentUser?: UserAccount | null;
  onLogout?: () => void;
  onOpenAuth?: () => void;
  customBrandName?: string;
  customLogoUrl?: string | null;
  onOpenDeployGuide?: () => void;
}

export const VirusTotalHeader: React.FC<VirusTotalHeaderProps> = ({
  onSearch,
  onOpenUpload,
  onGoHome,
  currentTheme,
  onChangeTheme,
  activeTab,
  samplesCount = 0,
  onNavigateSubTopic,
  currentUser,
  onLogout,
  onOpenAuth,
  customBrandName = 'NEUROTRACEX',
  customLogoUrl,
  onOpenDeployGuide,
}) => {
  const [searchInput, setSearchInput] = useState('');
  const [themeDropdown, setThemeDropdown] = useState(false);
  const [appsLauncherOpen, setAppsLauncherOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && searchInput.trim()) {
      onSearch(searchInput.trim());
    }
  };

  const appModules = [
    {
      id: 'HOME',
      name: 'Scanner',
      desc: 'File, Hash, IP & URL Intelligence',
      icon: Home,
      color: 'from-amber-600 to-[#df9f48]',
      badge: 'Main',
      view: 'HOME' as const
    },
    {
      id: 'SAMPLES',
      name: 'Uploaded Files',
      desc: 'Analysis Repository & Dumps',
      icon: HardDrive,
      color: 'from-[#df9f48] to-[#9fb865]',
      badge: `${samplesCount} Files`,
      view: 'SAMPLES' as const
    },
    {
      id: 'QR_INTAKE',
      name: 'QR Intake',
      desc: 'Cross-Device QR Stream & Intake',
      icon: QrCode,
      color: 'from-[#d4be6b] to-[#9fb865]',
      badge: 'Mobile Stream',
      view: 'QR_INTAKE' as const
    },
    {
      id: 'REPORT',
      name: 'Analysis Report',
      desc: 'Full Forensic Threat Dossier',
      icon: FileText,
      color: 'from-[#df9f48] to-[#c9852f]',
      badge: 'Dossier',
      view: 'REPORT' as const
    },
    {
      id: 'detection',
      name: 'Security Vendors',
      desc: '72 Antivirus Engines Verdicts',
      icon: ShieldAlert,
      color: 'from-rose-600 to-amber-600',
      badge: '72 Engines',
      view: 'REPORT' as const
    },
    {
      id: 'MOBILE_SIMULATOR',
      name: 'Mobile Upload',
      desc: 'Interactive Mobile Upload Portal',
      icon: Smartphone,
      color: 'from-amber-600 to-[#9fb865]',
      badge: 'Device UI',
      view: 'MOBILE_SIMULATOR' as const
    },
    {
      id: 'behavior',
      name: 'Memory Forensics',
      desc: 'Volatility 3 RAM Process Inspection',
      icon: Terminal,
      color: 'from-[#9fb865] to-emerald-600',
      badge: 'Memory',
      view: 'REPORT' as const
    },
    {
      id: 'network',
      name: 'Network Traffic',
      desc: 'Wireshark PCAP Packet Telemetry',
      icon: Network,
      color: 'from-[#df9f48] to-[#9fb865]',
      badge: 'Network',
      view: 'REPORT' as const
    },
    {
      id: 'yara',
      name: 'YARA Rules',
      desc: 'Signature Rules & Threat Matcher',
      icon: FileCode,
      color: 'from-amber-500 to-[#d4be6b]',
      badge: 'Rules',
      view: 'REPORT' as const
    },
    {
      id: 'gemini',
      name: 'AI Threat Intel',
      desc: 'Gemini Attack Vector Summary',
      icon: Sparkles,
      color: 'from-[#df9f48] to-[#9fb865]',
      badge: 'AI Intel',
      view: 'REPORT' as const
    }
  ];

  return (
    <header className="sticky top-0 z-50 bg-[#101317] border-b border-[#262d36] shadow-2xl">
      <div className="max-w-[1400px] mx-auto px-4 py-2 sm:h-20 flex items-center justify-between gap-4">
        
        {/* Left: Logo & Brand Name */}
        <div className="flex items-center space-x-4 sm:space-x-6">
          <div 
            onClick={onGoHome}
            className="flex items-center cursor-pointer group"
          >
            {customLogoUrl ? (
              <div className="flex items-center gap-2.5">
                <img src={customLogoUrl} alt="Logo" className="w-8 h-8 object-contain rounded-lg border border-amber-500/30 p-0.5 bg-slate-950" />
                <div className="flex flex-col">
                  <span className="font-serif font-black text-xs sm:text-sm tracking-wider uppercase text-transparent bg-clip-text bg-gradient-to-r from-[#fffbeb] via-[#fde047] to-[#d97706]">
                    {customBrandName}
                  </span>
                  <span className="text-[8px] font-mono text-amber-400/80 tracking-widest uppercase">Deep Learning Threat Suite</span>
                </div>
              </div>
            ) : (
              <NeuroTraceXLogo size="sm" showTagline={false} layout="vertical" />
            )}
          </div>

          {/* Top Search Bar (exact replica) */}
          <div className="hidden lg:flex items-center relative min-w-[320px] lg:min-w-[420px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="URL, IP address, domain or file hash"
              className="w-full bg-[#181d24] hover:bg-[#1e242c] focus:bg-[#1e242c] border border-[#2d3642] focus:border-[#df9f48] rounded-lg pl-9 pr-24 py-1.5 text-xs text-slate-200 placeholder-slate-400 focus:outline-none transition-all font-sans"
            />
            {searchInput && (
              <button
                onClick={() => onSearch(searchInput)}
                className="absolute right-1.5 top-1/2 -translate-y-1/2 px-2.5 py-1 rounded bg-[#df9f48] hover:bg-[#e5ad58] text-slate-950 text-[11px] font-bold font-mono transition-colors shadow-md"
              >
                Search
              </button>
            )}
          </div>
        </div>

        {/* Right Header Navigation Controls */}
        <div className="flex items-center space-x-3 text-slate-300">
          
          {/* Google-Apps 9-Dots Grid Launcher Button */}
          <div className="relative">
            <button
              onClick={() => {
                setAppsLauncherOpen(!appsLauncherOpen);
                setThemeDropdown(false);
              }}
              title="Google-Apps Style Cyber Launcher"
              className={`p-2.5 rounded-xl border transition-all flex items-center space-x-1.5 ${
                appsLauncherOpen 
                  ? 'bg-amber-950/60 text-[#df9f48] border-[#df9f48] shadow-[0_0_15px_rgba(223,159,72,0.4)]' 
                  : 'bg-[#181d24] border-[#2d3642] hover:bg-[#222932] text-slate-300 hover:text-[#df9f48]'
              }`}
            >
              <Grid className="w-4 h-4 text-[#df9f48]" />
              <span className="hidden sm:inline text-xs font-mono font-bold">APPS</span>
            </button>

            {/* Google Apps Launcher Overlay Grid Dropdown */}
            {appsLauncherOpen && (
              <>
                <div 
                  className="fixed inset-0 z-40" 
                  onClick={() => setAppsLauncherOpen(false)} 
                />
                <div className="absolute right-0 mt-3 w-80 sm:w-96 max-w-[calc(100vw-24px)] bg-[#14181f] border border-[#df9f48]/50 rounded-2xl shadow-[0_10px_40px_rgba(0,0,0,0.85)] p-4 z-50 font-mono text-xs backdrop-blur-xl">
                  <div className="flex items-center justify-between border-b border-[#2d3642] pb-2.5 mb-3">
                    <div className="flex items-center space-x-2">
                      <Grid className="w-4 h-4 text-[#df9f48]" />
                      <span className="font-bold text-white tracking-wider text-xs">CYBER EAGLES APP LAUNCHER</span>
                    </div>
                    <button 
                      onClick={() => setAppsLauncherOpen(false)}
                      className="p-1 hover:bg-[#222932] rounded text-slate-400 hover:text-white cursor-pointer"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>

                  {/* Google Workspace Style 3-column App Icon Grid */}
                  <div className="grid grid-cols-3 gap-2.5 max-h-[75vh] overflow-y-auto pr-1">
                    {appModules.map((app) => {
                      const Icon = app.icon;
                      return (
                        <button
                          key={app.id}
                          onClick={() => {
                            if (onNavigateSubTopic) {
                              onNavigateSubTopic(app.id, app.view);
                            }
                            setAppsLauncherOpen(false);
                          }}
                          className="group flex flex-col items-center justify-center p-3 rounded-xl bg-[#1a2029] hover:bg-[#222935] border border-[#28313e] hover:border-[#df9f48]/60 transition-all hover:scale-105 text-center relative overflow-hidden cursor-pointer"
                        >
                          <div className={`w-10 h-10 rounded-xl bg-gradient-to-br ${app.color} flex items-center justify-center text-white shadow-lg mb-2 group-hover:scale-110 transition-transform`}>
                            <Icon className="w-5 h-5 drop-shadow" />
                          </div>
                          <span className="font-bold text-slate-200 group-hover:text-[#df9f48] text-[11px] leading-tight truncate w-full">
                            {app.name}
                          </span>
                          <span className="text-[9px] text-slate-400 mt-0.5 truncate w-full">
                            {app.badge}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </>
            )}
          </div>

          <button
            onClick={onOpenUpload}
            title="Upload suspicious file"
            className="p-2 rounded-lg hover:bg-[#222932] text-slate-300 hover:text-white transition-colors"
          >
            <Upload className="w-4 h-4" />
          </button>

          {/* Theme Dropdown Toggle */}
          <div className="relative">
            <button
              onClick={() => {
                setThemeDropdown(!themeDropdown);
                setAppsLauncherOpen(false);
              }}
              title="Change visual theme"
              className="p-2 rounded-lg hover:bg-[#222932] text-slate-300 hover:text-[#df9f48] transition-colors"
            >
              <Palette className="w-4 h-4" />
            </button>

            {themeDropdown && (
              <>
                <div 
                  className="fixed inset-0 z-40" 
                  onClick={() => setThemeDropdown(false)} 
                />
                <div className="absolute right-0 mt-2 w-56 bg-[#161c24] border border-[#2d3642] rounded-xl shadow-2xl p-2 z-50 text-xs font-mono">
                  <div className="px-2 py-1 text-[10px] text-slate-400 border-b border-[#262d36] mb-1">
                    UI THEMES
                  </div>
                  <button
                    onClick={() => { onChangeTheme('cyber-eagles'); setThemeDropdown(false); }}
                    className={`w-full text-left px-2.5 py-1.5 rounded flex items-center justify-between ${currentTheme === 'cyber-eagles' ? 'bg-amber-950/60 text-[#df9f48] font-bold border border-[#df9f48]/50' : 'hover:bg-[#222932] text-slate-300'}`}
                  >
                    <span className="flex items-center space-x-2">
                      <span className="w-2 h-2 rounded-full bg-[#df9f48] animate-pulse" />
                      <span>Campus Sentinel</span>
                    </span>
                  </button>
                  <button
                    onClick={() => { onChangeTheme('war-room'); setThemeDropdown(false); }}
                    className={`w-full text-left px-2.5 py-1.5 rounded flex items-center justify-between ${currentTheme === 'war-room' ? 'bg-[#222932] text-[#9fb865] font-bold' : 'hover:bg-[#222932] text-slate-300'}`}
                  >
                    <span>Tactical Dark</span>
                  </button>
                </div>
              </>
            )}
          </div>

          {/* User Account / Analyst Session Menu */}
          <div className="relative">
            {currentUser ? (
              <button
                onClick={() => {
                  setUserMenuOpen(!userMenuOpen);
                  setThemeDropdown(false);
                  setAppsLauncherOpen(false);
                }}
                className="flex items-center space-x-2 pl-2 pr-2.5 py-1 rounded-xl bg-[#171d27] border border-[#2b3648] hover:border-[#df9f48]/60 transition-all cursor-pointer"
                title={`${currentUser.fullName} (${currentUser.role})`}
              >
                <div className="w-6 h-6 rounded-lg bg-gradient-to-br from-[#df9f48] to-[#ca8a04] flex items-center justify-center text-slate-950 font-mono font-black text-[11px] shadow-sm">
                  {currentUser.avatarInitials || 'AN'}
                </div>
                <div className="hidden md:flex flex-col text-left">
                  <span className="text-xs font-bold text-slate-200 leading-none">
                    {currentUser.fullName}
                  </span>
                  <span className="text-[9px] font-mono text-[#fde047] leading-tight">
                    {currentUser.clearanceLevel?.split(' - ')[0] || 'AUTHORIZED'}
                  </span>
                </div>
              </button>
            ) : (
              <button
                onClick={onOpenAuth}
                className="px-3 py-1.5 rounded-lg bg-[#df9f48] hover:bg-[#ca8a04] text-slate-950 font-mono font-bold text-xs flex items-center space-x-1.5 transition-all shadow-md cursor-pointer"
              >
                <UserCheck className="w-3.5 h-3.5" />
                <span>SIGN IN</span>
              </button>
            )}

            {/* User Session Dropdown */}
            {userMenuOpen && currentUser && (
              <>
                <div 
                  className="fixed inset-0 z-40" 
                  onClick={() => setUserMenuOpen(false)} 
                />
                <div className="absolute right-0 mt-2 w-72 bg-[#141922] border border-[#2e3b4e] rounded-xl shadow-[0_10px_40px_rgba(0,0,0,0.85)] p-3 z-50 text-xs font-mono backdrop-blur-xl">
                  {/* User Profile Header */}
                  <div className="border-b border-[#242e3e] pb-3 mb-2.5">
                    <div className="flex items-center space-x-2.5">
                      <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-[#df9f48] to-[#ca8a04] flex items-center justify-center text-slate-950 font-bold text-sm">
                        {currentUser.avatarInitials || 'AN'}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="font-bold text-slate-100 truncate text-sm">
                          {currentUser.fullName}
                        </div>
                        <div className="text-[11px] text-slate-400 truncate">
                          {currentUser.email}
                        </div>
                      </div>
                    </div>

                    <div className="mt-2.5 px-2 py-1 bg-[#10141c] border border-[#232c3c] rounded text-[10px] text-slate-300 flex items-center justify-between">
                      <span className="text-[#df9f48] font-bold">{currentUser.role}</span>
                      <span className="text-emerald-400 flex items-center gap-1">
                        <ShieldCheckIcon className="w-3 h-3" /> Verified Gmail
                      </span>
                    </div>
                  </div>

                  {/* Security Clearance */}
                  <div className="px-1.5 py-1 text-[10px] text-slate-400 space-y-1 mb-2">
                    <div className="flex justify-between">
                      <span>Clearance:</span>
                      <strong className="text-slate-200">{currentUser.clearanceLevel}</strong>
                    </div>
                    <div className="flex justify-between">
                      <span>Organization:</span>
                      <strong className="text-slate-200">{currentUser.organization}</strong>
                    </div>
                  </div>

                  {/* Deploy & Branding Guide */}
                  {onOpenDeployGuide && (
                    <button
                      onClick={() => {
                        setUserMenuOpen(false);
                        onOpenDeployGuide();
                      }}
                      className="w-full mb-2 px-3 py-2 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 hover:border-amber-500/50 rounded-lg text-amber-300 font-bold text-xs flex items-center space-x-2 transition-colors cursor-pointer font-mono"
                    >
                      <Rocket className="w-3.5 h-3.5 text-amber-400" />
                      <span>DEPLOY LIVE &amp; MOBILE APP</span>
                    </button>
                  )}

                  {/* Logout Button */}
                  <button
                    onClick={() => {
                      setUserMenuOpen(false);
                      if (onLogout) onLogout();
                    }}
                    className="w-full mt-1 px-3 py-2 bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500/40 hover:border-rose-500 rounded-lg text-rose-300 font-bold flex items-center justify-center space-x-2 transition-colors cursor-pointer"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    <span>TERMINATE SECURE SESSION</span>
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </header>
  );
};

