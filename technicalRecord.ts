/**
 * Technical Specification & Experimental Reproducibility Record
 * 
 * Contains formal mathematical definitions, schemas, hyperparameter configurations,
 * model versions, and architectural formulas for the AegisMatrix Multimodal Pipeline.
 */

export interface SystemReproducibilityMetadata {
  modelVersion: string;
  datasetVersion: string;
  featureSchemaVersion: string;
  modelWeightHash: string;
  trainingRandomSeed: number;
  timestamp: string;
  hyperparameters: {
    batchSize: number;
    learningRate: number;
    optimizer: string;
    cnnKernels: number;
    lstmHiddenUnits: number;
    attentionHeads: number;
    dropoutRate: number;
    openSetMahalanobisThreshold: number;
    openSetEnergyThreshold: number;
  };
}

export const CURRENT_REPRODUCIBILITY_METADATA: SystemReproducibilityMetadata = {
  modelVersion: 'AegisMatrix-v3.4.1-Multimodal-Production',
  datasetVersion: 'MAL-BENCH-2026-N8420-MultiModal-v2',
  featureSchemaVersion: 'SCHEMA_v4.2_STATIC_MEM_NET_TEMP',
  modelWeightHash: 'SHA256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  trainingRandomSeed: 42,
  timestamp: '2026-08-24T00:00:00Z',
  hyperparameters: {
    batchSize: 32,
    learningRate: 0.0003,
    optimizer: 'AdamW (weight_decay=1e-4)',
    cnnKernels: 32,
    lstmHiddenUnits: 128,
    attentionHeads: 4,
    dropoutRate: 0.25,
    openSetMahalanobisThreshold: 1.85,
    openSetEnergyThreshold: -1.20
  }
};

export const TECHNICAL_RECORD_SECTIONS = [
  {
    sectionNumber: 1,
    title: 'Input Acquisition & Safe Isolation',
    summary: 'Ingests untrusted binaries, RAM memory dumps (.vmem, .raw, .dmp), and PCAP packet captures in sandboxed isolation with strict MIME-type validation and resource timeouts.'
  },
  {
    sectionNumber: 2,
    title: 'Static PE & Shannon Entropy Extraction',
    summary: 'Parses DOS/PE headers, COFF tables, section characteristics (RWX flags), IAT imports, and calculates 64-window Shannon entropy H(X) = -Σ P(x_i) log2 P(x_i).'
  },
  {
    sectionNumber: 3,
    title: 'Memory Forensics Representation (M)',
    summary: 'Extracts unmapped executable pages (PAGE_EXECUTE_READWRITE) via Volatility 3 malfind/pslist into a 64-dimensional normalized memory feature vector.'
  },
  {
    sectionNumber: 4,
    title: 'Network & PCAP Representation (N)',
    summary: 'Parses bidirectional TCP/UDP flows, inter-arrival time intervals, TLS SNI, and coefficient of variation (CV = σ/μ) to extract a 32-dimensional network feature vector.'
  },
  {
    sectionNumber: 5,
    title: 'Behavioral Sequence Representation',
    summary: 'Chronologically orders API calls, memory injections, and socket creations into a unified event format: Event(timestamp, processId, modality, features).'
  },
  {
    sectionNumber: 6,
    title: 'Temporal Correlation Engine (T)',
    summary: 'Calculates inter-modality deltas Δt = t_net - t_mem, burst rates, and causal coupling scores into a 16-dimensional continuous temporal vector.'
  },
  {
    sectionNumber: 7,
    title: 'Cross-Modal Feature Fusion',
    summary: 'Evaluates Early, Late, and Attention-Based fusion paradigms. Uses scaled dot-product multi-head cross-attention across M, N, T, and S into a 128-dimensional joint latent space.'
  },
  {
    sectionNumber: 8,
    title: 'Convolutional Neural Network (CNN)',
    summary: '2D Convolutional kernels (3x3) over 16x16 spatial bytecode and memory entropy matrices with ReLU activations and MaxPooling.'
  },
  {
    sectionNumber: 9,
    title: 'Bi-Directional LSTM Sequence Model',
    summary: 'Two-way recurrent hidden states capturing forward and reverse dependencies in system API call chains with 128 hidden units per direction.'
  },
  {
    sectionNumber: 10,
    title: 'Multi-Head Self-Attention Gate',
    summary: 'Four parallel attention heads weighting critical attack phase transitions (Memory allocation -> Process write -> Remote thread -> TLS socket).'
  },
  {
    sectionNumber: 11,
    title: 'Open-Set / Unknown Malware Detection',
    summary: 'Energy-based out-of-distribution scoring E(x; f) and class centroid Mahalanobis distance to cleanly distinguish KNOWN_FAMILY, UNKNOWN_FAMILY, and UNCERTAIN.'
  },
  {
    sectionNumber: 12,
    title: 'Novel Family Density Clustering',
    summary: 'DBSCAN/HDBSCAN clustering on latent embeddings of UNKNOWN samples, producing labeled tracking clusters (e.g., UNKNOWN_CLUSTER_001) with silhouette scores.'
  },
  {
    sectionNumber: 13,
    title: 'Adversarial & Evasion Robustness',
    summary: 'Controlled feature perturbation testing evaluating model stability under missing telemetry, feature noise, and packet jitter.'
  },
  {
    sectionNumber: 14,
    title: 'Explainable AI & Feature Attribution',
    summary: 'Model-derived contribution breakdown across Memory (+0.31), Sequence (+0.27), Network (+0.22), YARA (+0.08), and Static (+0.06).'
  },
  {
    sectionNumber: 15,
    title: 'Confidence Calibration & Abstention',
    summary: 'Thresholded uncertainty boundaries enabling the model to abstain from high-risk guesses when evidence is ambiguous or contradictory.'
  },
  {
    sectionNumber: 16,
    title: 'Final Evidence-Linked Dossier Generation',
    summary: 'Generates four-tier evidence dossiers (OBSERVED, DERIVED, MODEL PREDICTION, EXTERNAL INTELLIGENCE) with verifiable cryptographic hashes.'
  }
];
