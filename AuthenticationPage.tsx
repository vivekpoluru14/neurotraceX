import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { 
  Shield, 
  Lock, 
  Mail, 
  User, 
  Eye, 
  EyeOff, 
  CheckCircle2, 
  AlertTriangle, 
  ArrowRight, 
  KeyRound, 
  RefreshCw, 
  ArrowLeft,
  Check,
  X,
  Inbox,
  Info,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  ShieldAlert,
  AlertOctagon,
  Clock,
  RotateCcw
} from 'lucide-react';
import { NeuroTraceXLogo } from './NeuroTraceXLogo';
import { UserAccount, AuthMode } from '../types';

interface AuthenticationPageProps {
  onAuthenticated: (user: UserAccount, token: string) => void;
  onOpenDeployGuide?: () => void;
}

interface DeliveryStatus {
  sent: boolean;
  reason?: string;
  sender?: string;
  errorMessage?: string;
  recipient?: string;
}

interface IntrusionAlertInfo {
  detected: boolean;
  failedAttempts: number;
  locked: boolean;
  lockedUntil?: number;
  remainingMinutes?: number;
  emailSent: boolean;
  recipient?: string;
  resetUrl?: string;
}

// Strict Gmail Validator enforcing Google Gmail syntax & 6-30 username length:
export const validateGmail = (input: string): { valid: boolean; error?: string } => {
  if (!input || typeof input !== 'string') {
    return { valid: false, error: 'Gmail address is required.' };
  }
  const normalized = input.trim().toLowerCase();
  if (!normalized.endsWith('@gmail.com')) {
    return { valid: false, error: 'Only @gmail.com accounts are permitted.' };
  }
  const username = normalized.slice(0, -10);
  if (username.length < 6) {
    return { valid: false, error: `Gmail username must be at least 6 characters (e.g. username@gmail.com).` };
  }
  if (username.length > 30) {
    return { valid: false, error: `Gmail username cannot exceed 30 characters.` };
  }
  if (!/^[a-z0-9.]+$/.test(username)) {
    return { valid: false, error: 'Gmail username can only contain letters (a-z), numbers (0-9), and dots (.).' };
  }
  if (username.startsWith('.') || username.endsWith('.')) {
    return { valid: false, error: 'Gmail username cannot start or end with a dot.' };
  }
  if (username.includes('..')) {
    return { valid: false, error: 'Gmail username cannot contain consecutive dots (..).' };
  }
  return { valid: true };
};

export const AuthenticationPage: React.FC<AuthenticationPageProps> = ({
  onAuthenticated,
  onOpenDeployGuide
}) => {
  const [authMode, setAuthMode] = useState<AuthMode>('LOGIN');

  // Form Fields - Login
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [showLoginPassword, setShowLoginPassword] = useState(false);

  // Form Fields - Register
  const [regFullName, setRegFullName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [regConfirmPassword, setRegConfirmPassword] = useState('');
  const [showRegPassword, setShowRegPassword] = useState(false);
  const [showRegConfirmPassword, setShowRegConfirmPassword] = useState(false);

  // Form Fields - Forgot Password & Reset
  const [forgotEmail, setForgotEmail] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);

  // Status & Telemetry
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorAction, setErrorAction] = useState<{ label: string; onClick: () => void } | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [actionLink, setActionLink] = useState<{ url: string; label: string } | null>(null);
  const [deliveryStatus, setDeliveryStatus] = useState<DeliveryStatus | null>(null);
  const [showAppPasswordGuide, setShowAppPasswordGuide] = useState(false);
  const [intrusionAlert, setIntrusionAlert] = useState<IntrusionAlertInfo | null>(null);
  const [failedAttemptsCount, setFailedAttemptsCount] = useState<number>(0);

  // Auto-detect reset_password in URL params on load
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlResetToken = params.get('reset_password');

    if (urlResetToken) {
      setResetToken(urlResetToken);
      setAuthMode('RESET_PASSWORD');
    }
  }, []);

  const isGmail = (email: string): boolean => {
    return validateGmail(email).valid;
  };

  // Password strength calculation
  const getPasswordStrength = (pass: string) => {
    let score = 0;
    if (pass.length >= 8) score++;
    if (/[A-Z]/.test(pass)) score++;
    if (/[a-z]/.test(pass)) score++;
    if (/[0-9]/.test(pass)) score++;
    if (/[^A-Za-z0-9]/.test(pass)) score++;

    let label = 'Too Short';
    let color = 'bg-slate-700';
    let textCol = 'text-slate-500';
    let barWidth = '10%';

    if (pass.length >= 8) {
      if (score <= 2) {
        label = 'Weak';
        color = 'bg-rose-500';
        textCol = 'text-rose-400';
        barWidth = '33%';
      } else if (score <= 4) {
        label = 'Moderate';
        color = 'bg-amber-500';
        textCol = 'text-amber-400';
        barWidth = '66%';
      } else {
        label = 'Strong';
        color = 'bg-emerald-400';
        textCol = 'text-emerald-400';
        barWidth = '100%';
      }
    }

    return { score, label, color, textCol, barWidth };
  };

  const regPassStrength = getPasswordStrength(regPassword);

  // Tab switcher
  const handleTabSwitch = (mode: AuthMode) => {
    setAuthMode(mode);
    setErrorMessage(null);
    setErrorAction(null);
    setSuccessMessage(null);
    setActionLink(null);
    setDeliveryStatus(null);
    setShowAppPasswordGuide(false);
  };

  // Handlers
  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setErrorAction(null);
    setSuccessMessage(null);

    const email = loginEmail.trim().toLowerCase();
    if (!email) {
      setErrorMessage('Please enter your Gmail address.');
      return;
    }
    const validation = validateGmail(email);
    if (!validation.valid) {
      setErrorMessage(validation.error || 'Access is restricted to valid @gmail.com accounts.');
      return;
    }
    if (!loginPassword) {
      setErrorMessage('Please enter your password.');
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password: loginPassword }),
      });

      const data = await res.json();

      if (res.ok && data.success && data.user && data.token) {
        setIntrusionAlert(null);
        setFailedAttemptsCount(0);
        onAuthenticated(data.user, data.token);
      } else {
        if (data.notRegistered || res.status === 404) {
          setErrorMessage(data.error || 'No account found with this Gmail address. Please switch to Register to create your account.');
          setErrorAction({
            label: 'Register This Gmail Account',
            onClick: () => {
              setRegEmail(email);
              handleTabSwitch('REGISTER');
            },
          });
        } else if (data.intrusionDetected || res.status === 423) {
          const alertState: IntrusionAlertInfo = {
            detected: true,
            failedAttempts: data.failedAttempts || 5,
            locked: true,
            lockedUntil: data.lockedUntil,
            remainingMinutes: data.remainingMinutes || 15,
            emailSent: Boolean(data.alertEmailSent || data.deliveryStatus?.sent),
            recipient: email,
            resetUrl: data.resetUrl,
          };
          setIntrusionAlert(alertState);
          setFailedAttemptsCount(data.failedAttempts || 5);
          setErrorMessage(data.error || 'Intrusion detection triggered. Account temporarily locked.');
          if (data.resetUrl) {
            setActionLink({ url: data.resetUrl, label: 'Unlock Account via Recovery Link' });
          }
        } else {
          if (data.failedAttempts !== undefined) {
            setFailedAttemptsCount(data.failedAttempts);
          }
          setErrorMessage(data.error || 'Invalid password. If you forgot your password, please use the Forgot Password option.');
          setErrorAction({
            label: 'Forgot Password?',
            onClick: () => {
              setForgotEmail(email);
              handleTabSwitch('FORGOT_PASSWORD');
            },
          });
        }
      }
    } catch (err) {
      setErrorMessage('Authentication server unreachable. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleTriggerTestIntrusion = async () => {
    const targetEmail = (loginEmail || 'vivek426761@gmail.com').trim().toLowerCase();
    const validation = validateGmail(targetEmail);
    if (!validation.valid) {
      setErrorMessage('Please enter a valid Gmail address to test intrusion alert.');
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    setSuccessMessage(null);

    try {
      const res = await fetch('/api/auth/test-intrusion-alert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: targetEmail }),
      });
      const data = await res.json();
      if (res.ok && data.success) {
        const alertState: IntrusionAlertInfo = {
          detected: true,
          failedAttempts: 5,
          locked: true,
          lockedUntil: data.lockedUntil,
          remainingMinutes: data.remainingMinutes || 15,
          emailSent: Boolean(data.alertEmailSent || data.deliveryStatus?.sent),
          recipient: targetEmail,
          resetUrl: data.resetUrl,
        };
        setIntrusionAlert(alertState);
        setFailedAttemptsCount(5);
        setSuccessMessage(`⚠️ ALERT: Intrusion Detection triggered! Security email dispatched to ${targetEmail}. Check your inbox!`);
        if (data.resetUrl) {
          setActionLink({ url: data.resetUrl, label: 'Unlock Account via Recovery Link' });
        }
      } else {
        setErrorMessage(data.error || 'Failed to dispatch test intrusion alert email.');
      }
    } catch {
      setErrorMessage('Authentication server unreachable.');
    } finally {
      setLoading(false);
    }
  };

  const handleClearLockout = () => {
    setIntrusionAlert(null);
    setFailedAttemptsCount(0);
    setErrorMessage(null);
    setSuccessMessage('Lockout cleared. You may now attempt authentication.');
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSuccessMessage(null);

    const fullName = regFullName.trim();
    const email = regEmail.trim().toLowerCase();

    if (!fullName) {
      setErrorMessage('Please enter your full name.');
      return;
    }
    const validation = validateGmail(email);
    if (!validation.valid) {
      setErrorMessage(validation.error || 'Only valid @gmail.com accounts are permitted.');
      return;
    }
    if (regPassword.length < 8) {
      setErrorMessage('Password must be at least 8 characters long.');
      return;
    }
    if (regPassword !== regConfirmPassword) {
      setErrorMessage('Passwords do not match.');
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName,
          email,
          password: regPassword,
          confirmPassword: regConfirmPassword,
        }),
      });

      const data = await res.json();

      if (res.ok && data.success && data.user && data.token) {
        // Direct instant login upon registration!
        onAuthenticated(data.user, data.token);
      } else {
        if (data.alreadyRegistered || res.status === 409) {
          setErrorMessage(data.error || 'An account with this Gmail address is already registered. Please log in or use Forgot Password.');
          setErrorAction({
            label: 'Switch to Login',
            onClick: () => {
              setLoginEmail(email);
              handleTabSwitch('LOGIN');
            },
          });
        } else {
          setErrorMessage(data.error || 'Registration failed. Please check your information.');
        }
      }
    } catch (err) {
      setErrorMessage('Failed to connect to registration service.');
    } finally {
      setLoading(false);
    }
  };

  const handleClearAllData = async () => {
    if (!window.confirm('Wipe all dump and registered accounts to begin completely fresh?')) {
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    setErrorAction(null);
    try {
      const res = await fetch('/api/admin/clear-all-data', { method: 'POST' });
      const data = await res.json();
      if (res.ok && data.success) {
        localStorage.removeItem('ntx_session_token');
        setLoginEmail('');
        setLoginPassword('');
        setRegFullName('');
        setRegEmail('');
        setRegPassword('');
        setRegConfirmPassword('');
        setIntrusionAlert(null);
        setFailedAttemptsCount(0);
        setSuccessMessage('All dump data cleared successfully. System has begun freshly! You can now register your account.');
      } else {
        setErrorMessage(data.error || 'Failed to wipe data.');
      }
    } catch {
      setErrorMessage('Failed to connect to server.');
    } finally {
      setLoading(false);
    }
  };

  const handleForgotPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSuccessMessage(null);
    setActionLink(null);
    setDeliveryStatus(null);
    setShowAppPasswordGuide(false);

    const email = forgotEmail.trim().toLowerCase();
    if (!email || !isGmail(email)) {
      setErrorMessage('Please enter a valid Gmail address (@gmail.com).');
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });

      const data = await res.json();
      if (res.ok) {
        setDeliveryStatus(data.deliveryStatus || null);
        if (data.emailSent) {
          setSuccessMessage(`Password reset email dispatched! We have sent a secure link to ${email}. Please check your Gmail inbox and spam folder.`);
          setActionLink(null);
        } else {
          setSuccessMessage(data.message || 'Password reset link generated securely.');
          if (data.resetUrl) {
            setActionLink({
              url: data.resetUrl,
              label: 'Proceed to Reset Password Now'
            });
          }
        }
      } else {
        setErrorMessage(data.error || 'Unable to process reset request.');
      }
    } catch (e) {
      setErrorMessage('Password recovery service unreachable.');
    } finally {
      setLoading(false);
    }
  };

  const handleResetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSuccessMessage(null);

    if (!resetToken.trim()) {
      setErrorMessage('Reset token is missing. Please use the link sent to your email.');
      return;
    }
    if (newPassword.length < 8) {
      setErrorMessage('Password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setErrorMessage('Passwords do not match.');
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/auth/reset-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: resetToken.trim(),
          newPassword,
          confirmPassword: confirmNewPassword,
        }),
      });

      const data = await res.json();
      if (res.ok && data.success) {
        setSuccessMessage('Your password has been successfully updated! You can now log in.');
        setAuthMode('LOGIN');
        setNewPassword('');
        setConfirmNewPassword('');
        setResetToken('');
        const newUrl = window.location.pathname;
        window.history.replaceState({}, document.title, newUrl);
      } else {
        setErrorMessage(data.error || 'Password reset link is invalid or expired.');
      }
    } catch (e) {
      setErrorMessage('Failed to reset password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full bg-[#05070a] text-slate-100 flex flex-col items-center justify-center p-4 sm:p-6 md:p-8 relative overflow-hidden select-none">
      {/* Subtle Matrix/Hex Grid Glow Background */}
      <div className="absolute inset-0 bg-[linear-gradient(to_right,#1f29370f_1px,transparent_1px),linear-gradient(to_bottom,#1f29370f_1px,transparent_1px)] bg-[size:32px_32px] pointer-events-none" />
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[350px] bg-yellow-500/5 rounded-full blur-[140px] pointer-events-none" />
      <div className="absolute bottom-10 right-10 w-[400px] h-[300px] bg-amber-600/5 rounded-full blur-[120px] pointer-events-none" />

      {/* Main Authentication Card */}
      <div className="w-full max-w-[460px] z-10 relative">
        {/* Top Branding Section */}
        <div className="text-center mb-6 flex flex-col items-center">
          <div className="mb-3 transform hover:scale-105 transition-transform duration-300">
            <NeuroTraceXLogo size="lg" variant="icon" />
          </div>

          <h1 className="text-2xl sm:text-3xl font-black tracking-[0.2em] text-transparent bg-clip-text bg-gradient-to-r from-amber-200 via-yellow-400 to-amber-500 font-mono">
            NEUROTRACEX
          </h1>
          
          <p className="text-[11px] sm:text-xs font-mono uppercase tracking-[0.18em] text-yellow-500/80 mt-1">
            "Trace the Behavior. Expose the Threat."
          </p>

          <p className="text-[10px] text-slate-500 font-mono tracking-wider mt-1 uppercase max-w-[340px]">
            Deep Learning Framework for Automated Malware Classification
          </p>
        </div>

        {/* Card Box */}
        <div className="bg-[#0b0e14]/90 backdrop-blur-xl border border-yellow-500/20 rounded-2xl p-6 sm:p-8 shadow-[0_20px_50px_rgba(0,0,0,0.8),0_0_30px_rgba(234,179,8,0.05)] relative">
          {/* Top Gold Accent Line */}
          <div className="absolute top-0 left-8 right-8 h-[2px] bg-gradient-to-r from-transparent via-yellow-400/60 to-transparent" />

          {/* Dual Tabs: Sign In / Register (Only when not in forgot/reset flow) */}
          {(authMode === 'LOGIN' || authMode === 'REGISTER') && (
            <div className="flex border-b border-slate-800/80 mb-6 relative">
              <button
                type="button"
                onClick={() => handleTabSwitch('LOGIN')}
                className={`flex-1 py-3 text-xs sm:text-sm font-semibold tracking-wider transition-all relative font-mono uppercase ${
                  authMode === 'LOGIN'
                    ? 'text-yellow-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Sign In
                {authMode === 'LOGIN' && (
                  <motion.div
                    layoutId="authTabUnderline"
                    className="absolute bottom-0 left-0 right-0 h-[2px] bg-yellow-400 shadow-[0_0_8px_rgba(250,204,21,0.6)]"
                  />
                )}
              </button>

              <button
                type="button"
                onClick={() => handleTabSwitch('REGISTER')}
                className={`flex-1 py-3 text-xs sm:text-sm font-semibold tracking-wider transition-all relative font-mono uppercase ${
                  authMode === 'REGISTER'
                    ? 'text-yellow-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Register
                {authMode === 'REGISTER' && (
                  <motion.div
                    layoutId="authTabUnderline"
                    className="absolute bottom-0 left-0 right-0 h-[2px] bg-yellow-400 shadow-[0_0_8px_rgba(250,204,21,0.6)]"
                  />
                )}
              </button>
            </div>
          )}

          {/* Feedback Banners */}
          <AnimatePresence mode="wait">
            {errorMessage && (
              <motion.div
                initial={{ opacity: 0, y: -6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                className="mb-5 p-3.5 bg-rose-950/40 border border-rose-500/30 rounded-lg text-rose-300 text-xs flex items-start gap-2.5 leading-relaxed"
              >
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div className="flex-1">
                  <span>{errorMessage}</span>
                  {errorAction && (
                    <div className="mt-2.5 pt-2 border-t border-rose-500/20">
                      <button
                        type="button"
                        onClick={errorAction.onClick}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-yellow-400 hover:bg-yellow-300 text-slate-950 text-[11px] font-mono font-bold uppercase rounded shadow transition-all active:scale-95 cursor-pointer"
                      >
                        <span>{errorAction.label}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  )}
                </div>
              </motion.div>
            )}

            {successMessage && (
              <motion.div
                initial={{ opacity: 0, y: -6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                className="mb-5 p-3.5 bg-emerald-950/40 border border-emerald-500/30 rounded-lg text-emerald-300 text-xs flex items-start gap-2.5 leading-relaxed"
              >
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <div className="flex-1">
                  <span>{successMessage}</span>
                  {actionLink && (
                    <div className="mt-2.5 pt-2 border-t border-emerald-500/20">
                      <button
                        type="button"
                        onClick={() => {
                          try {
                            const parsedUrl = new URL(actionLink.url, window.location.origin);
                            const token = parsedUrl.searchParams.get('reset_password');
                            if (token) {
                              setResetToken(token);
                              setAuthMode('RESET_PASSWORD');
                              setErrorMessage(null);
                              setSuccessMessage(null);
                              setActionLink(null);
                              return;
                            }
                          } catch {
                            // Fallback
                          }
                          window.location.href = actionLink.url;
                        }}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-yellow-400 hover:bg-yellow-300 text-slate-950 text-[11px] font-mono font-bold uppercase rounded shadow transition-all active:scale-95 cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>{actionLink.label}</span>
                      </button>
                    </div>
                  )}
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* MODE 1: LOGIN */}
          {authMode === 'LOGIN' && (
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              {/* Intrusion Detection Alert Panel */}
              {intrusionAlert?.detected && (
                <motion.div
                  initial={{ opacity: 0, y: -8 }}
                  animate={{ opacity: 1, y: 0 }}
                  className="p-3.5 bg-rose-950/40 border border-rose-500/80 rounded-lg space-y-2.5"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="relative flex h-2.5 w-2.5">
                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-rose-400 opacity-75"></span>
                        <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-rose-500"></span>
                      </span>
                      <ShieldAlert className="w-4 h-4 text-rose-400" />
                      <span className="text-xs font-mono font-bold uppercase tracking-wider text-rose-300">
                        Intrusion Detection Alert
                      </span>
                    </div>
                    <span className="text-[10px] font-mono font-bold px-2 py-0.5 bg-rose-500/20 text-rose-300 border border-rose-500/40 rounded">
                      LOCKDOWN ACTIVE
                    </span>
                  </div>

                  <p className="text-xs text-rose-200/90 font-mono leading-relaxed">
                    <span className="font-bold text-white">{intrusionAlert.failedAttempts} consecutive failed attempts</span> detected. An urgent intrusion alert email has been dispatched to{' '}
                    <span className="text-yellow-300 font-bold underline">{intrusionAlert.recipient}</span>.
                  </p>

                  <div className="p-2 bg-black/40 border border-rose-500/30 rounded flex items-center justify-between text-[11px] font-mono text-slate-300">
                    <div className="flex items-center gap-1.5 text-rose-400">
                      <Clock className="w-3.5 h-3.5" />
                      <span>Lockout Duration: {intrusionAlert.remainingMinutes || 15}m</span>
                    </div>
                    <span className="text-emerald-400 flex items-center gap-1">
                      <Check className="w-3 h-3" />
                      Alert Sent to Gmail
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        if (intrusionAlert.resetUrl) {
                          try {
                            const parsedUrl = new URL(intrusionAlert.resetUrl, window.location.origin);
                            const token = parsedUrl.searchParams.get('reset_password');
                            if (token) {
                              setResetToken(token);
                              setAuthMode('RESET_PASSWORD');
                              setErrorMessage(null);
                              setSuccessMessage(null);
                              return;
                            }
                          } catch {
                            // fallback
                          }
                        }
                        handleTabSwitch('FORGOT_PASSWORD');
                        setForgotEmail(intrusionAlert.recipient || loginEmail);
                      }}
                      className="py-2 px-3 bg-rose-600 hover:bg-rose-500 text-white font-mono text-xs font-bold uppercase rounded shadow transition-all flex items-center justify-center gap-1.5 cursor-pointer"
                    >
                      <KeyRound className="w-3.5 h-3.5" />
                      <span>Reset Password</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleClearLockout}
                      className="py-2 px-3 bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs font-bold uppercase rounded border border-slate-700 transition-all flex items-center justify-center gap-1.5 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Clear Lockout</span>
                    </button>
                  </div>
                </motion.div>
              )}

              {/* Failed Attempts IDS Warning Meter & Test Action */}
              {!intrusionAlert?.detected && (
                <div className="p-2.5 bg-slate-900/60 border border-slate-800 rounded-lg space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-amber-300 font-bold flex items-center gap-1">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                      Intrusion Detection Status
                    </span>
                    <span className={failedAttemptsCount > 0 ? 'text-rose-400 font-bold' : 'text-slate-400'}>
                      {failedAttemptsCount} / 5 Attempts
                    </span>
                  </div>

                  {/* 5-Pip Segment Meter */}
                  <div className="grid grid-cols-5 gap-1.5 pt-0.5">
                    {[1, 2, 3, 4, 5].map((level) => (
                      <div
                        key={level}
                        className={`h-1.5 rounded-full transition-colors ${
                          level <= failedAttemptsCount
                            ? level >= 4
                              ? 'bg-rose-500 animate-pulse'
                              : 'bg-amber-400'
                            : 'bg-slate-800'
                        }`}
                      />
                    ))}
                  </div>

                  <div className="flex items-center justify-between pt-1 text-[10px] font-mono text-slate-400">
                    <span>Locks and sends ALERT email at 5 failed attempts.</span>
                    <button
                      type="button"
                      onClick={handleTriggerTestIntrusion}
                      className="text-amber-400 hover:text-amber-300 font-bold underline cursor-pointer"
                    >
                      Test ALERT to Gmail
                    </button>
                  </div>
                </div>
              )}

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Gmail Address <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type="email"
                    value={loginEmail}
                    onChange={(e) => {
                      setLoginEmail(e.target.value);
                      setErrorMessage(null);
                    }}
                    placeholder="yourname@gmail.com"
                    required
                    className="w-full pl-10 pr-4 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                </div>
                {loginEmail && !validateGmail(loginEmail).valid ? (
                  <p className="text-[11px] text-amber-400/90 font-mono mt-1 flex items-center gap-1">
                    <AlertTriangle className="w-3 h-3 shrink-0" />
                    {validateGmail(loginEmail).error || 'Only @gmail.com accounts are permitted'}
                  </p>
                ) : null}
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    Password <span className="text-yellow-400">*</span>
                  </label>
                  <button
                    type="button"
                    onClick={() => handleTabSwitch('FORGOT_PASSWORD')}
                    className="text-[11px] font-mono text-yellow-400/90 hover:text-yellow-300 transition-colors"
                  >
                    Forgot Password?
                  </button>
                </div>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type={showLoginPassword ? 'text' : 'password'}
                    value={loginPassword}
                    onChange={(e) => {
                      setLoginPassword(e.target.value);
                      setErrorMessage(null);
                    }}
                    placeholder="••••••••••••"
                    required
                    className="w-full pl-10 pr-10 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowLoginPassword(!showLoginPassword)}
                    className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 transition-colors"
                  >
                    {showLoginPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || !validateGmail(loginEmail).valid || !loginPassword || Boolean(intrusionAlert?.locked)}
                className="w-full mt-2 py-3 px-4 bg-gradient-to-r from-amber-500 via-yellow-400 to-amber-500 hover:from-amber-400 hover:to-yellow-400 text-slate-950 font-bold font-mono text-xs uppercase tracking-widest rounded-lg shadow-[0_4px_14px_rgba(234,179,8,0.25)] hover:shadow-[0_6px_20px_rgba(234,179,8,0.4)] active:scale-[0.99] transition-all flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-slate-950" />
                    <span>Verifying Credentials...</span>
                  </>
                ) : intrusionAlert?.locked ? (
                  <>
                    <ShieldAlert className="w-4 h-4 text-slate-950" />
                    <span>Lockdown Active (Reset Required)</span>
                  </>
                ) : (
                  <>
                    <span>Authenticate Workstation</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>

              <div className="pt-3 border-t border-slate-800/80 flex items-center justify-center gap-1.5 text-[11px] text-slate-500 font-mono">
                <Shield className="w-3.5 h-3.5 text-yellow-500/80" />
                <span>Zero-Trust Workstation Access Policy</span>
              </div>
            </form>
          )}

          {/* MODE 2: REGISTER */}
          {authMode === 'REGISTER' && (
            <form onSubmit={handleRegisterSubmit} className="space-y-4">
              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Full Name <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <User className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type="text"
                    value={regFullName}
                    onChange={(e) => setRegFullName(e.target.value)}
                    placeholder="Analyst Name"
                    required
                    className="w-full pl-10 pr-4 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Gmail Address <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type="email"
                    value={regEmail}
                    onChange={(e) => setRegEmail(e.target.value)}
                    placeholder="yourname@gmail.com"
                    required
                    className="w-full pl-10 pr-4 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                </div>
                {regEmail && !validateGmail(regEmail).valid ? (
                  <p className="text-[11px] text-rose-400 font-mono mt-1 flex items-center gap-1">
                    <X className="w-3 h-3 shrink-0" />
                    {validateGmail(regEmail).error || 'Only @gmail.com accounts are permitted'}
                  </p>
                ) : regEmail && validateGmail(regEmail).valid ? (
                  <p className="text-[11px] text-emerald-400 font-mono mt-1 flex items-center gap-1">
                    <Check className="w-3 h-3 shrink-0" />
                    Valid Gmail address
                  </p>
                ) : null}
              </div>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Password <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type={showRegPassword ? 'text' : 'password'}
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    required
                    minLength={8}
                    className="w-full pl-10 pr-10 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegPassword(!showRegPassword)}
                    className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 transition-colors"
                  >
                    {showRegPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>

                {regPassword && (
                  <div className="mt-2 space-y-1">
                    <div className="flex items-center justify-between text-[10px] font-mono">
                      <span className="text-slate-400">Strength:</span>
                      <span className={regPassStrength.textCol}>{regPassStrength.label}</span>
                    </div>
                    <div className="h-1 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div className={`h-full ${regPassStrength.color} transition-all duration-300`} style={{ width: regPassStrength.barWidth }} />
                    </div>
                  </div>
                )}
              </div>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Confirm Password <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type={showRegConfirmPassword ? 'text' : 'password'}
                    value={regConfirmPassword}
                    onChange={(e) => setRegConfirmPassword(e.target.value)}
                    placeholder="Repeat password"
                    required
                    className="w-full pl-10 pr-10 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegConfirmPassword(!showRegConfirmPassword)}
                    className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 transition-colors"
                  >
                    {showRegConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {regConfirmPassword && regPassword !== regConfirmPassword && (
                  <p className="text-[11px] text-rose-400 font-mono mt-1">Passwords do not match</p>
                )}
              </div>

              <button
                type="submit"
                disabled={loading || !validateGmail(regEmail).valid || regPassword.length < 8 || regPassword !== regConfirmPassword}
                className="w-full mt-2 py-3 px-4 bg-gradient-to-r from-amber-500 via-yellow-400 to-amber-500 hover:from-amber-400 hover:to-yellow-400 text-slate-950 font-bold font-mono text-xs uppercase tracking-widest rounded-lg shadow-[0_4px_14px_rgba(234,179,8,0.25)] hover:shadow-[0_6px_20px_rgba(234,179,8,0.4)] active:scale-[0.99] transition-all flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-slate-950" />
                    <span>Creating Account &amp; Logging In...</span>
                  </>
                ) : (
                  <>
                    <span>Create Account</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>
          )}

          {/* MODE 3: FORGOT PASSWORD */}
          {authMode === 'FORGOT_PASSWORD' && (
            <form onSubmit={handleForgotPasswordSubmit} className="space-y-4">
              <div className="flex items-center gap-2 mb-2">
                <button
                  type="button"
                  onClick={() => handleTabSwitch('LOGIN')}
                  className="p-1 text-slate-400 hover:text-yellow-400 transition-colors"
                >
                  <ArrowLeft className="w-4 h-4" />
                </button>
                <h3 className="text-sm font-mono uppercase tracking-wider text-slate-200 font-bold">
                  Reset Password
                </h3>
              </div>

              <p className="text-xs text-slate-400 font-mono leading-relaxed">
                Enter your registered Gmail address. We will dispatch a secure link to reset your account password.
              </p>

              {/* Delivery Status Card */}
              {deliveryStatus && (
                <motion.div
                  initial={{ opacity: 0, y: -4 }}
                  animate={{ opacity: 1, y: 0 }}
                  className="space-y-3"
                >
                  {deliveryStatus.sent ? (
                    <div className="p-4 bg-emerald-950/40 border border-emerald-500/30 rounded-lg text-xs space-y-2">
                      <div className="flex items-center gap-2 text-emerald-300 font-bold font-mono uppercase tracking-wider text-xs">
                        <Inbox className="w-4 h-4 text-emerald-400" />
                        <span>Password Reset Email Sent</span>
                      </div>
                      <p className="text-emerald-300/90 leading-relaxed font-sans">
                        A password reset email has been dispatched to <strong className="text-emerald-200 font-mono underline">{deliveryStatus.recipient}</strong>.
                      </p>
                      <p className="text-emerald-400/80 text-[11px] leading-relaxed font-sans">
                        Please check your Gmail inbox and spam/junk folder. Click the secure link inside the email to set your new password.
                      </p>
                    </div>
                  ) : (
                    <div className="p-3.5 bg-amber-950/30 border border-yellow-500/30 rounded-lg text-xs space-y-3">
                      <div className="flex items-center gap-2 text-yellow-300 font-bold font-mono uppercase tracking-wider text-xs">
                        <AlertTriangle className="w-4 h-4 text-yellow-400 shrink-0" />
                        <span>Direct Reset Link Generated</span>
                      </div>

                      <p className="text-slate-300 leading-relaxed font-sans text-xs">
                        {deliveryStatus.reason === 'APP_PASSWORD_REQUIRED' ? (
                          <>
                            Google SMTP rejected inbox delivery because sender account (<span className="font-mono text-yellow-300">{deliveryStatus.sender || 'account'}</span>) requires a 16-character Google App Password (error <span className="font-mono text-amber-300">534-5.7.9</span>).
                          </>
                        ) : (
                          <>
                            Direct email dispatch could not reach your inbox via SMTP. A secure one-time link was generated below.
                          </>
                        )}
                      </p>

                      <div className="p-2.5 bg-black/40 border border-yellow-500/20 rounded">
                        <p className="text-yellow-200/90 text-[11px] font-mono mb-2">
                          Your single-use reset token is ready. Click below to reset your password immediately:
                        </p>
                        <button
                          type="button"
                          onClick={() => {
                            if (actionLink?.url) {
                              try {
                                const parsedUrl = new URL(actionLink.url, window.location.origin);
                                const token = parsedUrl.searchParams.get('reset_password');
                                if (token) {
                                  setResetToken(token);
                                  setAuthMode('RESET_PASSWORD');
                                  setErrorMessage(null);
                                  setSuccessMessage(null);
                                  return;
                                }
                              } catch {}
                              window.location.href = actionLink.url;
                            }
                          }}
                          className="w-full py-2.5 px-3 bg-gradient-to-r from-amber-500 via-yellow-400 to-amber-500 hover:from-amber-400 hover:to-yellow-400 text-slate-950 font-bold font-mono text-xs uppercase tracking-wider rounded shadow transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.98]"
                        >
                          <KeyRound className="w-4 h-4" />
                          <span>Reset Password Now</span>
                        </button>
                      </div>

                      {deliveryStatus.reason === 'APP_PASSWORD_REQUIRED' && (
                        <div className="pt-2 border-t border-yellow-500/20">
                          <button
                            type="button"
                            onClick={() => setShowAppPasswordGuide(!showAppPasswordGuide)}
                            className="flex items-center justify-between w-full text-[11px] font-mono text-yellow-400/80 hover:text-yellow-300 transition-colors"
                          >
                            <span className="flex items-center gap-1.5 text-left">
                              <Info className="w-3.5 h-3.5 shrink-0" />
                              <span>How to enable direct inbox delivery via Google App Password</span>
                            </span>
                            {showAppPasswordGuide ? <ChevronUp className="w-3.5 h-3.5 shrink-0" /> : <ChevronDown className="w-3.5 h-3.5 shrink-0" />}
                          </button>

                          {showAppPasswordGuide && (
                            <div className="mt-2.5 p-3 bg-black/60 border border-slate-800 rounded text-[11px] text-slate-300 space-y-2 font-mono">
                              <p className="text-yellow-400 font-bold">To send real emails to inboxes:</p>
                              <ol className="list-decimal list-inside space-y-1.5 text-slate-300/90 leading-relaxed">
                                <li>Open Google Account Security: <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener noreferrer" className="text-yellow-400 underline inline-flex items-center gap-0.5">myaccount.google.com/apppasswords <ExternalLink className="w-3 h-3 inline" /></a></li>
                                <li>Ensure 2-Step Verification is ON.</li>
                                <li>Generate an App Password for <strong className="text-yellow-300">Mail</strong>.</li>
                                <li>Copy the 16-character password (e.g., <span className="text-amber-300">abcd efgh ijkl mnop</span>).</li>
                                <li>Set <span className="text-yellow-300">EMAIL_PASSWORD</span> in AI Studio Settings.</li>
                              </ol>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </motion.div>
              )}

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Registered Gmail Address <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type="email"
                    value={forgotEmail}
                    onChange={(e) => setForgotEmail(e.target.value)}
                    placeholder="analyst@gmail.com"
                    required
                    className="w-full pl-10 pr-4 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || !isGmail(forgotEmail)}
                className="w-full mt-2 py-3 px-4 bg-gradient-to-r from-amber-500 via-yellow-400 to-amber-500 hover:from-amber-400 hover:to-yellow-400 text-slate-950 font-bold font-mono text-xs uppercase tracking-widest rounded-lg shadow-[0_4px_14px_rgba(234,179,8,0.25)] hover:shadow-[0_6px_20px_rgba(234,179,8,0.4)] active:scale-[0.99] transition-all flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-slate-950" />
                    <span>Sending Reset Link...</span>
                  </>
                ) : (
                  <>
                    <span>Send Reset Link</span>
                    <KeyRound className="w-4 h-4" />
                  </>
                )}
              </button>

              <div className="text-center pt-2">
                <button
                  type="button"
                  onClick={() => handleTabSwitch('LOGIN')}
                  className="text-xs font-mono text-yellow-400/90 hover:underline"
                >
                  Return to Sign In
                </button>
              </div>
            </form>
          )}

          {/* MODE 4: RESET PASSWORD */}
          {authMode === 'RESET_PASSWORD' && (
            <form onSubmit={handleResetPasswordSubmit} className="space-y-4">
              <div className="flex items-center gap-2 mb-2">
                <button
                  type="button"
                  onClick={() => handleTabSwitch('LOGIN')}
                  className="p-1 text-slate-400 hover:text-yellow-400 transition-colors"
                >
                  <ArrowLeft className="w-4 h-4" />
                </button>
                <h3 className="text-sm font-mono uppercase tracking-wider text-slate-200 font-bold">
                  Set New Password
                </h3>
              </div>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  New Password <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type={showNewPassword ? 'text' : 'password'}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    required
                    minLength={8}
                    className="w-full pl-10 pr-10 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowNewPassword(!showNewPassword)}
                    className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 transition-colors"
                  >
                    {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1.5">
                  Confirm New Password <span className="text-yellow-400">*</span>
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type={showNewPassword ? 'text' : 'password'}
                    value={confirmNewPassword}
                    onChange={(e) => setConfirmNewPassword(e.target.value)}
                    placeholder="Repeat new password"
                    required
                    className="w-full pl-10 pr-10 py-2.5 bg-[#07090e] border border-slate-700/80 rounded-lg text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-yellow-400/80 focus:ring-1 focus:ring-yellow-400/40 transition-all font-mono"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || newPassword.length < 8 || newPassword !== confirmNewPassword}
                className="w-full mt-2 py-3 px-4 bg-gradient-to-r from-amber-500 via-yellow-400 to-amber-500 hover:from-amber-400 hover:to-yellow-400 text-slate-950 font-bold font-mono text-xs uppercase tracking-widest rounded-lg shadow-[0_4px_14px_rgba(234,179,8,0.25)] hover:shadow-[0_6px_20px_rgba(234,179,8,0.4)] active:scale-[0.99] transition-all flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-slate-950" />
                    <span>Updating Password...</span>
                  </>
                ) : (
                  <>
                    <span>Update Password</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>
          )}
        </div>

        {/* Reset / Fresh Start Option */}
        <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-500">
          <span className="text-slate-500">Need to start completely clean?</span>
          <button
            type="button"
            onClick={handleClearAllData}
            disabled={loading}
            className="inline-flex items-center gap-1.5 text-slate-400 hover:text-amber-400 text-[11px] font-medium transition-colors cursor-pointer disabled:opacity-50"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Clear Dump Data &amp; Begin Newly</span>
          </button>
        </div>

        {/* Footer info */}
        <div className="mt-4 text-center text-[10px] font-mono text-slate-600 tracking-wider">
          NEUROTRACEX FORENSIC ENGINE &bull; VERSION 3.2.0
        </div>
      </div>
    </div>
  );
};
