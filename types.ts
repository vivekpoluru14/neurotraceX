export type MalwareFamily = 
  | 'Emotet'
  | 'TrickBot'
  | 'WannaCry'
  | 'Ryuk'
  | 'AgentTesla'
  | 'Mirai'
  | 'CobaltStrike'
  | 'RedLine Stealer'
  | 'QakBot'
  | 'DarkSide'
  | (string & {});

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low' | 'Clean';

export type ReportType = 'STUDENT' | 'TECHNICAL';

export interface MemoryFeature {
  offset: string;
  size: string;
  entropy: number;
  protection: string;
  processName: string;
  pid: number;
  injected: boolean;
  yaraMatches: string[];
  hexSnippet: string;
}

export interface ApiCallStep {
  step: number;
  timestampMs: number;
  apiName: string;
  category: 'Process' | 'Memory' | 'Registry' | 'Network' | 'Crypto' | 'File';
  arguments: string;
  returnValue: string;
  suspiciousScore: number; // 0 to 1
}

export interface NetworkPacket {
  id: number;
  timestampSec: number;
  sourceIp: string;
  destIp: string;
  sourcePort: number;
  destPort: number;
  protocol: 'TCP' | 'UDP' | 'DNS' | 'HTTP' | 'TLS' | 'HTTPS';
  length: number;
  info: string;
  c2Flag: boolean;
  hexPayload: string;
}

export interface VolatilityOutput {
  plugin: string;
  command: string;
  timestamp: string;
  rawText: string;
  structuredData: Array<Record<string, any>>;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  matchedArtifacts: string[];
}

export interface MalwareSample {
  id: string;
  sampleType?: 'FILE' | 'URL' | 'HASH' | 'PASTE';
  url?: string;
  finalUrl?: string;
  pageTitle?: string;
  aiAnalysisSummary?: string;
  domain?: string;
  pastedContent?: string;
  ipAddress?: string;
  httpStatus?: number;
  serverHeader?: string;
  sslStatus?: string;
  dnsRecords?: Array<{ type: string; value: string }>;
  urlCategory?: string;
  detectedVendorsCount?: number;
  totalVendorsCount?: number;
  filename: string;
  filesize: string;
  md5: string;
  sha256: string;
  detectedFamily: MalwareFamily;
  confidence: number; // e.g. 0.994
  threatScore: number; // 0 to 100
  severity: SeverityLevel;
  uploadDate: string;
  architecture: 'x86' | 'x64';
  osTarget: 'Windows 10/11' | 'Linux Enterprise' | 'Embedded IoT';
  memoryFeatures: MemoryFeature[];
  apiCallTrace: ApiCallStep[];
  networkTelemetry: NetworkPacket[];
  volatilityReports: VolatilityOutput[];
  mitreTechniques: MitreTechnique[];
  yaraRule: string;
  entropyMap: number[]; // Array of 64 entropy floats
  byteHeatmap2D: number[][]; // 16x16 2D matrix representing 256 byte spatial grid
}

export interface NeuralLayerActivation {
  layerName: string;
  layerType: 'Input' | 'Conv2D' | 'ReLU' | 'MaxPool2D' | 'LSTM' | 'Attention' | 'Dense' | 'Softmax';
  shape: string;
  parameters: number;
  description: string;
  activations: number[]; // Normalized 0-1 values for visualization
  featureMapLabel?: string;
}

export interface ModelPredictionResult {
  sampleId: string;
  primaryFamily: MalwareFamily;
  confidenceScores: Record<MalwareFamily, number>;
  inferenceLatencyMs: number;
  modelArchitecture: 'Hybrid CNN (ResNet-18) + LSTM + Attention';
  shapFeatureAttributions: Array<{
    feature: string;
    importance: number;
    category: 'Memory Byte' | 'API Call' | 'Network Flow' | 'YARA Match';
  }>;
  aiThreatAnalysis?: {
    summary: string;
    attackVector: string;
    capabilities: string[];
    remediationSteps: string[];
    mitreMapping: string[];
  };
}

export interface ModelMetricEpoch {
  epoch: number;
  trainLoss: number;
  valLoss: number;
  trainAcc: number;
  valAcc: number;
}

export type IntakeVerdict = 'Malicious' | 'Clean' | 'Suspicious/Needs Review';
export type IntakeStatus = 'queued' | 'scanning' | 'complete' | 'failed';

export interface QrIntakeDetectionSources {
  virustotal_engines_flagged: number;
  virustotal_engines_total: number;
  yara_rules_matched: string[];
  ml_model_prediction: string;
  ml_model_confidence: number;
  volatility_anomalies_count?: number;
}

export interface MalwareReportJson {
  file_id: string;
  file_name: string;
  sha256: string;
  md5?: string;
  filesize?: string;
  upload_time: string;
  verdict: IntakeVerdict;
  malware_family: string;
  confidence: number;
  detection_sources: QrIntakeDetectionSources;
  behavioral_summary: string;
  report_status: IntakeStatus;
  session_id?: string;
  scan_stage?: string;
  scan_progress?: number;
  checks_run?: string[];
  sample_id?: string;
  full_sample_data?: MalwareSample;
}

export interface QrIntakeSession {
  sessionId: string;
  createdAt: number;
  expiresAt: number;
  status: 'active' | 'used' | 'expired';
  filesUploaded: number;
  qrTargetUrl: string;
}

// -------------------------------------------------------------
// Authentication & Security Types
// -------------------------------------------------------------

export interface UserAccount {
  id: string;
  email: string;
  fullName: string;
  role: 'Senior Malware Analyst' | 'Threat Intelligence Lead' | 'Incident Responder' | 'Security Researcher';
  clearanceLevel: 'LEVEL 4 - FORENSIC ACCESS' | 'LEVEL 3 - REVERSE ENGINEERING' | 'LEVEL 2 - ANALYST';
  avatarInitials: string;
  organization: string;
  emailVerified: boolean;
  status: 'active' | 'unverified' | 'locked';
  lastLoginAt: string;
  sessionExpiry?: number;
}

export type AuthMode = 'LOGIN' | 'REGISTER' | 'FORGOT_PASSWORD' | 'RESET_PASSWORD';

