import React, { useState, useEffect } from 'react';
import { INITIAL_SAMPLES } from './data/malwareDatabase';
import { MalwareSample, UserAccount } from './types';
import { createSampleFromFile, createSampleFromUrl, createSampleFromPastedText } from './utils/sampleAnalyzer';
import { VirusTotalHeader } from './components/VirusTotalHeader';
import { VirusTotalHome } from './components/VirusTotalHome';
import { VirusTotalReport } from './components/VirusTotalReport';
import { TemplateTheme } from './components/Navbar';
import { MobileIntakeUpload } from './components/MobileIntakeUpload';
import { QrIntakeWorkbench } from './components/QrIntakeWorkbench';
import { ReportExportModal } from './components/ReportExportModal';
import { AuthenticationPage } from './components/AuthenticationPage';
import { DeploymentAndBrandingModal } from './components/DeploymentAndBrandingModal';
import { Smartphone } from 'lucide-react';

export default function App() {
  const [samples, setSamples] = useState<MalwareSample[]>(INITIAL_SAMPLES);
  const [selectedSample, setSelectedSample] = useState<MalwareSample | null>(INITIAL_SAMPLES[0] || null);
  const [currentView, setCurrentView] = useState<'HOME' | 'REPORT' | 'QR_INTAKE' | 'MOBILE_SIMULATOR' | 'AUTH'>('HOME');
  const [homeTab, setHomeTab] = useState<'FILE' | 'URL' | 'PASTE' | 'SEARCH' | 'QR_INTAKE' | 'SAMPLES'>('FILE');
  const [reportSubTab, setReportSubTab] = useState<string>('detection');
  const [reportModalOpen, setReportModalOpen] = useState<boolean>(false);
  const [templateTheme, setTemplateTheme] = useState<TemplateTheme>('cyber-eagles');
  const [mobileSessionId, setMobileSessionId] = useState<string>('');

  // Live Deployment & Custom Branding State
  const [deployModalOpen, setDeployModalOpen] = useState<boolean>(false);
  const [customBrandName, setCustomBrandName] = useState<string>(() => {
    return localStorage.getItem('ntx_brand_name') || 'NEUROTRACEX';
  });
  const [customLogoUrl, setCustomLogoUrl] = useState<string | null>(() => {
    return localStorage.getItem('ntx_logo_url') || null;
  });

  const handleUpdateBranding = (name: string, logo: string | null) => {
    setCustomBrandName(name);
    localStorage.setItem('ntx_brand_name', name);
    document.title = `${name} - Deep Learning Malware Classification Suite`;
    if (logo) {
      setCustomLogoUrl(logo);
      try {
        localStorage.setItem('ntx_logo_url', logo);
      } catch (e) {
        console.warn('Custom logo storage error', e);
      }
    } else {
      setCustomLogoUrl(null);
      localStorage.removeItem('ntx_logo_url');
    }
  };

  // Authentication State
  const [currentUser, setCurrentUser] = useState<UserAccount | null>(null);
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [isAuthLoading, setIsAuthLoading] = useState<boolean>(true);

  // Check stored session token on mount
  useEffect(() => {
    const checkSavedSession = async () => {
      const storedToken = localStorage.getItem('ntx_session_token');
      if (!storedToken) {
        setIsAuthLoading(false);
        return;
      }

      try {
        const res = await fetch('/api/auth/session', {
          headers: {
            'Authorization': `Bearer ${storedToken}`
          }
        });
        if (res.ok) {
          const data = await res.json();
          if (data.authenticated && data.user) {
            setCurrentUser(data.user);
            setAuthToken(storedToken);
          } else {
            localStorage.removeItem('ntx_session_token');
          }
        } else {
          localStorage.removeItem('ntx_session_token');
        }
      } catch (e) {
        console.warn('Auth session check error:', e);
      } finally {
        setIsAuthLoading(false);
      }
    };

    checkSavedSession();
  }, []);

  const handleAuthenticated = (user: UserAccount, token: string) => {
    setCurrentUser(user);
    setAuthToken(token);
    localStorage.setItem('ntx_session_token', token);
    setCurrentView('HOME');
  };

  const handleLogout = async () => {
    if (authToken) {
      try {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${authToken}`
          }
        });
      } catch (e) {
        console.warn('Logout API error:', e);
      }
    }
    localStorage.removeItem('ntx_session_token');
    setCurrentUser(null);
    setAuthToken(null);
  };

  // Detect QR scan URL paths e.g. /intake/upload/:sessionId or query params ?intake=1&sid=...
  useEffect(() => {
    const path = window.location.pathname;
    const search = window.location.search;
    const urlParams = new URLSearchParams(search);
    const hasIntakeParam = urlParams.get('intake') === '1' || search.includes('intake');
    const sidParam = urlParams.get('sid') || urlParams.get('sessionId');
    const sampleIdParam = urlParams.get('sample_id') || urlParams.get('sampleId');

    if (sampleIdParam) {
      const match = samples.find(s => s.id === sampleIdParam || s.sha256.startsWith(sampleIdParam));
      if (match) {
        setSelectedSample(match);
      }
      setReportSubTab('official_report');
      setCurrentView('REPORT');
    } else if (hasIntakeParam || path.includes('/intake') || path.includes('/intake-mobile')) {
      let sid = sidParam;
      if (!sid && path.includes('/intake/upload/')) {
        sid = path.split('/intake/upload/')[1]?.split('/')[0]?.split('?')[0];
      }
      setMobileSessionId(sid || `SES-${Math.random().toString(36).substring(2, 8).toUpperCase()}`);
      setCurrentView('MOBILE_SIMULATOR');
    }
  }, []);

  const themeWrapperClasses = {
    'cyber-eagles': 'bg-cyber-eagles-grid text-slate-100 selection:bg-[#df9f48] selection:text-slate-950',
    'war-room': 'bg-[#0f1216] text-slate-100 selection:bg-[#df9f48] selection:text-slate-950',
    'matrix': 'bg-[#0b0e11] text-amber-100 selection:bg-[#df9f48] selection:text-black',
    'executive': 'bg-[#14171c] text-slate-100 selection:bg-[#9fb865] selection:text-black'
  };

  const handleCustomFileUpload = (file: File): MalwareSample => {
    const newSample = createSampleFromFile(file);
    setSamples(prev => [newSample, ...prev]);
    setSelectedSample(newSample);
    return newSample;
  };

  const handleScanUrl = (url: string): MalwareSample => {
    const newSample = createSampleFromUrl(url);
    setSamples(prev => [newSample, ...prev]);
    setSelectedSample(newSample);
    return newSample;
  };

  const handleScanPaste = (text: string): MalwareSample => {
    const newSample = createSampleFromPastedText(text);
    setSamples(prev => [newSample, ...prev]);
    setSelectedSample(newSample);
    return newSample;
  };

  const handleUpdateSample = (updated: MalwareSample) => {
    setSamples(prev => prev.map(s => s.id === updated.id ? updated : s));
    if (selectedSample?.id === updated.id) {
      setSelectedSample(updated);
    }
  };

  const handleDeleteSample = (sampleId: string) => {
    setSamples(prev => {
      const next = prev.filter(s => s.id !== sampleId);
      if (selectedSample?.id === sampleId) {
        setSelectedSample(next[0] || null);
      }
      return next;
    });
  };

  const handleClearAllSamples = () => {
    setSamples([]);
    setSelectedSample(null);
  };

  const handleLoadDemoSamples = () => {
    setSamples(INITIAL_SAMPLES);
    setSelectedSample(INITIAL_SAMPLES[0]);
  };

  const handleHeaderSearch = (query: string) => {
    // Search samples or create new lookup result
    const found = samples.find(s => 
      s.filename.toLowerCase().includes(query.toLowerCase()) ||
      s.sha256.toLowerCase().includes(query.toLowerCase()) ||
      s.md5.toLowerCase().includes(query.toLowerCase()) ||
      s.detectedFamily.toLowerCase().includes(query.toLowerCase())
    );

    if (found) {
      setSelectedSample(found);
      setCurrentView('REPORT');
    } else {
      // Pick active sample and transition
      setCurrentView('REPORT');
    }
  };

  const handleNavigateSubTopic = (topicId: string, mainView?: 'HOME' | 'REPORT' | 'QR_INTAKE' | 'MOBILE_SIMULATOR' | 'SAMPLES') => {
    if (mainView === 'SAMPLES' || topicId === 'SAMPLES') {
      setHomeTab('SAMPLES');
      setCurrentView('HOME');
    } else if (mainView === 'HOME') {
      setHomeTab('FILE');
      setCurrentView('HOME');
    } else if (mainView === 'QR_INTAKE') {
      setCurrentView('QR_INTAKE');
    } else if (mainView === 'MOBILE_SIMULATOR') {
      setMobileSessionId(`SES-${Math.random().toString(36).substring(2, 8).toUpperCase()}`);
      setCurrentView('MOBILE_SIMULATOR');
    } else {
      setReportSubTab(topicId);
      setCurrentView('REPORT');
    }
  };

  // If session is checking
  if (isAuthLoading) {
    return (
      <div className="min-h-screen bg-[#07090c] text-slate-100 flex flex-col items-center justify-center font-mono">
        <div className="w-10 h-10 border-2 border-[#df9f48] border-t-transparent rounded-full animate-spin mb-4" />
        <div className="text-xs text-slate-400 tracking-widest uppercase">
          INITIALIZING NEUROTRACEX ZERO-TRUST GATEWAY...
        </div>
      </div>
    );
  }

  // If user is not authenticated, allow MOBILE_SIMULATOR (QR scan landing) to display its device-level biometric/password unlock
  if (!currentUser && currentView !== 'MOBILE_SIMULATOR') {
    return (
      <>
        <AuthenticationPage
          onAuthenticated={handleAuthenticated}
          onOpenDeployGuide={() => setDeployModalOpen(true)}
        />
        <DeploymentAndBrandingModal
          isOpen={deployModalOpen}
          onClose={() => setDeployModalOpen(false)}
          currentUser={currentUser}
          customBrandName={customBrandName}
          customLogoUrl={customLogoUrl}
          onUpdateBranding={handleUpdateBranding}
        />
      </>
    );
  }

  // Standalone QR Scanned Device View (Mobile Screen)
  if (currentView === 'MOBILE_SIMULATOR') {
    return (
      <div className={`min-h-screen flex flex-col font-sans transition-colors duration-300 ${themeWrapperClasses[templateTheme]}`}>
        <main className="flex-1 max-w-4xl w-full mx-auto px-3 sm:px-4 py-4">
          <MobileIntakeUpload
            sessionId={mobileSessionId}
            currentUser={currentUser}
            onAuthenticated={handleAuthenticated}
            onBackToDashboard={() => setCurrentView('HOME')}
            onViewFullReport={(sample) => {
              setSamples(prev => [sample, ...prev]);
              setSelectedSample(sample);
              setCurrentView('REPORT');
              setReportSubTab('detection');
            }}
          />
        </main>
      </div>
    );
  }

  return (
    <div className={`min-h-screen flex flex-col font-sans transition-colors duration-300 ${themeWrapperClasses[templateTheme]}`}>
      {/* VirusTotal Header */}
      <VirusTotalHeader
        onSearch={handleHeaderSearch}
        onOpenUpload={() => { setHomeTab('FILE'); setCurrentView('HOME'); }}
        onGoHome={() => { setHomeTab('FILE'); setCurrentView('HOME'); }}
        currentTheme={templateTheme}
        onChangeTheme={setTemplateTheme}
        activeTab={currentView}
        samplesCount={samples.length}
        onNavigateSubTopic={handleNavigateSubTopic}
        currentUser={currentUser}
        onLogout={handleLogout}
        onOpenAuth={() => setCurrentUser(null)}
        customBrandName={customBrandName}
        customLogoUrl={customLogoUrl}
        onOpenDeployGuide={() => setDeployModalOpen(true)}
      />

      {/* Main Container View Switcher */}
      <main className="flex-1 max-w-[1400px] w-full mx-auto px-4 sm:px-6 lg:px-8 pt-6">
        {currentView === 'HOME' && (
          <VirusTotalHome
            samples={samples}
            onSelectSample={(s) => setSelectedSample(s)}
            onNavigateToReport={(s, subTab) => {
              setSelectedSample(s);
              if (subTab) setReportSubTab(subTab);
              setCurrentView('REPORT');
            }}
            onCustomFileUpload={handleCustomFileUpload}
            onScanUrl={handleScanUrl}
            onScanPaste={handleScanPaste}
            onUpdateSample={handleUpdateSample}
            onDeleteSample={handleDeleteSample}
            onClearAllSamples={handleClearAllSamples}
            onLoadDemoSamples={handleLoadDemoSamples}
            currentTheme={templateTheme}
            initialTab={homeTab}
          />
        )}

        {currentView === 'QR_INTAKE' && (
          <div className="space-y-6">
            <QrIntakeWorkbench
              currentUser={currentUser}
              onSelectSampleForReport={(sample) => {
                setSelectedSample(sample);
                setCurrentView('REPORT');
                setReportSubTab('detection');
              }}
              onNavigateToReportTab={(tab) => {
                if (samples.length > 0) {
                  setSelectedSample(samples[0]);
                  setReportSubTab(tab);
                  setCurrentView('REPORT');
                }
              }}
            />
          </div>
        )}

        {currentView === 'REPORT' && (
          <VirusTotalReport
            selectedSample={selectedSample}
            samples={samples}
            onSelectSample={setSelectedSample}
            onOpenReportModal={() => setReportModalOpen(true)}
            initialTab={reportSubTab}
            onBackToHome={() => setCurrentView('HOME')}
          />
        )}
      </main>

      {/* CISO Threat Report Export Modal */}
      <ReportExportModal
        isOpen={reportModalOpen}
        onClose={() => setReportModalOpen(false)}
        selectedSample={selectedSample}
      />

      {/* Live Deployment, Custom Branding & Mobile App Modal */}
      <DeploymentAndBrandingModal
        isOpen={deployModalOpen}
        onClose={() => setDeployModalOpen(false)}
        currentUser={currentUser}
        customBrandName={customBrandName}
        customLogoUrl={customLogoUrl}
        onUpdateBranding={handleUpdateBranding}
      />
    </div>
  );
}
