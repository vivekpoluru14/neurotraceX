import { createClient, SupabaseClient } from '@supabase/supabase-js';

// Supabase Configuration from Environment or User Provided Project
export const SUPABASE_PROJECT_ID = 'aituyoohwwhlqdfpfzse';
export const SUPABASE_REGION = 'ap-southeast-1';
export const SUPABASE_DEFAULT_URL = `https://${SUPABASE_PROJECT_ID}.supabase.co`;
export const SUPABASE_DEFAULT_KEY = 'sb_secret_dt3ziXwuchJ2P9R2cvji9Q_xUdhvvy9';

const supabaseUrl = (process.env.SUPABASE_URL || SUPABASE_DEFAULT_URL).trim();
const supabaseKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_KEY || SUPABASE_DEFAULT_KEY).trim();

export let supabase: SupabaseClient | null = null;
export let isSupabaseConnected = false;
export let supabaseConnectionError: string | null = null;

try {
  supabase = createClient(supabaseUrl, supabaseKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });
  isSupabaseConnected = true;
  console.log(`[Supabase Service] Initialized client for ${supabaseUrl} [Region: ${SUPABASE_REGION}]`);
} catch (err: any) {
  supabaseConnectionError = err?.message || 'Failed to initialize Supabase client';
  console.error('[Supabase Service] Initialization error:', err);
}

// User Record Interface for Supabase
export interface SupabaseAnalystUser {
  id: string;
  email: string;
  full_name: string;
  password_hash: string;
  role?: string;
  clearance_level?: string;
  failed_attempts?: number;
  locked_until?: number | null;
  status?: string;
  created_at?: string;
  last_login?: string | null;
}

export interface SupabaseAuditLog {
  id?: string;
  email: string;
  event_type: string;
  status: string;
  ip_address?: string;
  user_agent?: string;
  details?: string;
  timestamp?: string;
}

export interface SupabaseMalwareAnalysis {
  id?: string;
  analyst_email?: string;
  sample_name: string;
  sha256: string;
  threat_score?: number;
  verdict?: string;
  report_json?: any;
  created_at?: string;
}

/**
 * Health check to verify live connectivity to Supabase
 */
export async function checkSupabaseHealth() {
  if (!supabase) {
    return {
      connected: false,
      projectId: SUPABASE_PROJECT_ID,
      region: SUPABASE_REGION,
      error: supabaseConnectionError || 'Client not initialized',
      tables: {},
    };
  }

  try {
    const startTime = Date.now();
    
    // Check users table
    const { count: usersCount, error: usersErr } = await supabase
      .from('analyst_users')
      .select('*', { count: 'exact', head: true });

    // Check audit logs table
    const { count: logsCount, error: logsErr } = await supabase
      .from('security_audit_logs')
      .select('*', { count: 'exact', head: true });

    // Check malware analyses table
    const { count: malwareCount, error: malwareErr } = await supabase
      .from('malware_analyses')
      .select('*', { count: 'exact', head: true });

    const latencyMs = Date.now() - startTime;
    const hasError = usersErr || logsErr || malwareErr;

    return {
      connected: !hasError,
      latencyMs,
      projectId: SUPABASE_PROJECT_ID,
      region: SUPABASE_REGION,
      url: supabaseUrl,
      error: hasError ? (usersErr?.message || logsErr?.message || malwareErr?.message) : null,
      tables: {
        analyst_users: { accessible: !usersErr, count: usersCount ?? 0 },
        security_audit_logs: { accessible: !logsErr, count: logsCount ?? 0 },
        malware_analyses: { accessible: !malwareErr, count: malwareCount ?? 0 },
      },
    };
  } catch (err: any) {
    return {
      connected: false,
      projectId: SUPABASE_PROJECT_ID,
      region: SUPABASE_REGION,
      error: err?.message || 'Database ping failure',
      tables: {},
    };
  }
}

/**
 * Fetch a user by email from Supabase
 */
export async function getSupabaseUser(email: string): Promise<SupabaseAnalystUser | null> {
  if (!supabase) return null;
  try {
    const { data, error } = await supabase
      .from('analyst_users')
      .select('*')
      .eq('email', email.trim().toLowerCase())
      .maybeSingle();

    if (error) {
      console.warn(`[Supabase Service] User fetch notice for ${email}:`, error.message);
      return null;
    }
    return data;
  } catch (err: any) {
    console.warn(`[Supabase Service] User lookup exception for ${email}:`, err?.message);
    return null;
  }
}

/**
 * Upsert or create user record in Supabase
 */
export async function upsertSupabaseUser(user: SupabaseAnalystUser): Promise<boolean> {
  if (!supabase) return false;
  try {
    const { error } = await supabase
      .from('analyst_users')
      .upsert(
        {
          id: user.id,
          email: user.email.toLowerCase().trim(),
          full_name: user.full_name,
          password_hash: user.password_hash,
          role: user.role || 'Malware Analyst',
          clearance_level: user.clearance_level || 'LEVEL 4 - FORENSIC ACCESS',
          failed_attempts: user.failed_attempts ?? 0,
          locked_until: user.locked_until ?? null,
          status: user.status || 'active',
          last_login: user.last_login || null,
        },
        { onConflict: 'email' }
      );

    if (error) {
      console.warn(`[Supabase Service] Upsert error for ${user.email}:`, error.message);
      return false;
    }
    return true;
  } catch (err: any) {
    console.warn(`[Supabase Service] Upsert exception for ${user.email}:`, err?.message);
    return false;
  }
}

/**
 * Update lockout status and failed attempts in Supabase
 */
export async function updateSupabaseLockout(
  email: string,
  failedAttempts: number,
  lockedUntil: number | null,
  status: string
): Promise<boolean> {
  if (!supabase) return false;
  try {
    const { error } = await supabase
      .from('analyst_users')
      .update({
        failed_attempts: failedAttempts,
        locked_until: lockedUntil,
        status,
      })
      .eq('email', email.toLowerCase().trim());

    if (error) {
      console.warn(`[Supabase Service] Lockout update error for ${email}:`, error.message);
      return false;
    }
    return true;
  } catch (err: any) {
    console.warn(`[Supabase Service] Lockout update exception:`, err?.message);
    return false;
  }
}

/**
 * Record an audit log entry in Supabase asynchronously
 */
export async function logSupabaseAudit(entry: SupabaseAuditLog): Promise<void> {
  if (!supabase) return;
  try {
    const { error } = await supabase
      .from('security_audit_logs')
      .insert({
        email: entry.email.toLowerCase().trim(),
        event_type: entry.event_type,
        status: entry.status,
        ip_address: entry.ip_address || '127.0.0.1',
        user_agent: entry.user_agent || 'Unknown Client',
        details: entry.details || '',
      });

    if (error) {
      console.warn('[Supabase Service] Audit log error:', error.message);
    }
  } catch (err: any) {
    console.warn('[Supabase Service] Audit log exception:', err?.message);
  }
}

/**
 * Record a malware analysis report into Supabase
 */
export async function saveSupabaseMalwareAnalysis(analysis: SupabaseMalwareAnalysis): Promise<void> {
  if (!supabase) return;
  try {
    const { error } = await supabase
      .from('malware_analyses')
      .insert({
        sample_name: analysis.sample_name,
        sha256: analysis.sha256,
        threat_score: analysis.threat_score ?? 0,
        verdict: analysis.verdict || 'Suspicious',
        analyst_email: analysis.analyst_email ? analysis.analyst_email.toLowerCase().trim() : null,
        report_json: analysis.report_json || {},
      });

    if (error) {
      console.warn('[Supabase Service] Malware analysis save error:', error.message);
    }
  } catch (err: any) {
    console.warn('[Supabase Service] Malware analysis save exception:', err?.message);
  }
}

/**
 * Fetch recent audit logs from Supabase
 */
export async function getSupabaseRecentAuditLogs(limit: number = 50) {
  if (!supabase) return [];
  try {
    const { data, error } = await supabase
      .from('security_audit_logs')
      .select('*')
      .order('timestamp', { ascending: false })
      .limit(limit);

    if (error) {
      console.warn('[Supabase Service] Get audit logs error:', error.message);
      return [];
    }
    return data || [];
  } catch {
    return [];
  }
}

/**
 * Wipe all dump/test data from Supabase tables (analyst_users, security_audit_logs, malware_analyses)
 */
export async function clearAllSupabaseData(): Promise<{ success: boolean; error?: string }> {
  if (!supabase) return { success: false, error: 'Supabase client not initialized' };
  try {
    const { error: err1 } = await supabase.from('analyst_users').delete().neq('email', '___never_match___');
    const { error: err2 } = await supabase.from('security_audit_logs').delete().neq('email', '___never_match___');
    const { error: err3 } = await supabase.from('malware_analyses').delete().neq('sample_name', '___never_match___');
    
    if (err1 || err2 || err3) {
      const msg = err1?.message || err2?.message || err3?.message;
      return { success: false, error: msg };
    }
    return { success: true };
  } catch (err: any) {
    return { success: false, error: err?.message || 'Failed to clear Supabase data' };
  }
}

/**
 * Fetch recent malware analyses from Supabase
 */
export async function getSupabaseRecentAnalyses(limit: number = 50) {
  if (!supabase) return [];
  try {
    const { data, error } = await supabase
      .from('malware_analyses')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(limit);

    if (error) {
      console.warn('[Supabase Service] Get analyses error:', error.message);
      return [];
    }
    return data || [];
  } catch {
    return [];
  }
}
