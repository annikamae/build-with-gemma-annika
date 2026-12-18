-- 🗄️ Supabase Schema for CodeGuard Security & Telemetry
-- Run this SQL script in your Supabase SQL Editor.

-- 1. Scan Logs Table (Stores anonymized scan metadata & vulnerability summaries - zero source code leakage)
CREATE TABLE IF NOT EXISTS scan_logs (
    id SERIAL PRIMARY KEY,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    scan_mode VARCHAR(50) NOT NULL,
    risk_score INTEGER NOT NULL,
    summary TEXT,
    severity_counts JSONB DEFAULT '{}'::jsonb,
    target_hash VARCHAR(128) DEFAULT 'local-dev',
    model_name VARCHAR(100) NOT NULL,
    runtime_mode VARCHAR(50) DEFAULT 'production'
);

-- 2. Kaggle Benchmarks Table (Stores benchmark evaluation results for Gemma compliance)
CREATE TABLE IF NOT EXISTS kaggle_benchmarks (
    id SERIAL PRIMARY KEY,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    model_name VARCHAR(100) NOT NULL,
    total_samples INTEGER NOT NULL,
    schema_valid_rate FLOAT NOT NULL,
    avg_latency_ms FLOAT NOT NULL,
    coverage_summary JSONB DEFAULT '{}'::jsonb
);

-- Indexes for lightning-fast history retrieval
CREATE INDEX IF NOT EXISTS idx_scan_logs_created_at ON scan_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_logs_risk_score ON scan_logs(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_kaggle_benchmarks_created_at ON kaggle_benchmarks(created_at DESC);

-- Enable Row Level Security (RLS)
ALTER TABLE scan_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE kaggle_benchmarks ENABLE ROW LEVEL SECURITY;

-- RLS Policies: Allow backend service role full access, and anonymous inserts/reads for public demo dashboards
CREATE POLICY "Allow public insert on scan_logs" ON scan_logs FOR INSERT WITH CHECK (true);
CREATE POLICY "Allow public select on scan_logs" ON scan_logs FOR SELECT USING (true);

CREATE POLICY "Allow public insert on kaggle_benchmarks" ON kaggle_benchmarks FOR INSERT WITH CHECK (true);
CREATE POLICY "Allow public select on kaggle_benchmarks" ON kaggle_benchmarks FOR SELECT USING (true);
