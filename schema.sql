-- ============================================================================
-- LEXFORGE — Cross-Jurisdictional Regulatory Conflict Resolver
-- Supabase PostgreSQL Schema + Row Level Security (RLS)
-- ============================================================================

create extension if not exists "uuid-ossp";
create extension if not exists "pg_trgm";

-- 1. Regulatory Source Documents (Uploaded PDFs / Statutory Texts)
create table if not exists public.regulatory_documents (
  id uuid primary key default uuid_generate_v4(),
  user_id uuid references auth.users(id) on delete cascade,
  is_public_baseline boolean not null default false,
  jurisdiction text not null check (jurisdiction in ('India', 'EU', 'USA', 'UK', 'Singapore', 'Other')),
  legislation_title text not null,
  short_code text not null,
  effective_date date,
  source_filename text not null,
  storage_path text,
  created_at timestamptz not null default now()
);

-- 2. Regulatory Chunks (Traceable Statutory Provisions)
create table if not exists public.regulatory_chunks (
  id text primary key,
  document_id uuid references public.regulatory_documents(id) on delete cascade,
  user_id uuid references auth.users(id) on delete cascade,
  is_public_baseline boolean not null default false,
  jurisdiction text not null,
  legislation_title text not null,
  short_code text not null,
  section text not null,
  subsection text,
  clause_title text not null,
  verbatim_text text not null,
  topics text[] not null default '{}',
  keywords text[] not null default '{}',
  checksum text not null,
  tsv tsvector generated always as (
    to_tsvector('english', coalesce(legislation_title,'') || ' ' || coalesce(section,'') || ' ' || coalesce(clause_title,'') || ' ' || coalesce(verbatim_text,''))
  ) stored,
  created_at timestamptz not null default now()
);

create index if not exists idx_regulatory_chunks_tsv on public.regulatory_chunks using gin(tsv);
create index if not exists idx_regulatory_chunks_jur on public.regulatory_chunks (jurisdiction);

-- 3. Compliance Analyses
create table if not exists public.compliance_analyses (
  id text primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  feature_name text not null,
  industry text not null,
  jurisdictions text[] not null,
  input_payload jsonb not null,
  mode_label text not null,
  risk_score integer not null default 0,
  guardian_passed boolean not null default true,
  guardian_report jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 4. Detected Conflicts (Formal Conflict Matrix)
create table if not exists public.conflicts (
  id uuid primary key default uuid_generate_v4(),
  analysis_id text not null references public.compliance_analyses(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  conflict_code text not null,
  jurisdiction_a text not null,
  legislation_a text not null,
  citation_a_chunk_id text references public.regulatory_chunks(id),
  jurisdiction_b text not null,
  legislation_b text not null,
  citation_b_chunk_id text references public.regulatory_chunks(id),
  nature text not null check (nature in ('Direct Legal Conflict', 'Operational Tension', 'Compatible Obligation', 'Insufficient Evidence')),
  severity text not null,
  explanation text not null,
  workaround text not null,
  resolved boolean not null default false,
  created_at timestamptz not null default now()
);

-- 5. Generated Architectures
create table if not exists public.architectures (
  id uuid primary key default uuid_generate_v4(),
  analysis_id text not null references public.compliance_analyses(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  verified boolean not null default false,
  summary text not null,
  nodes jsonb not null default '[]'::jsonb,
  edges jsonb not null default '[]'::jsonb,
  implementation_steps jsonb not null default '[]'::jsonb,
  residual_risks jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

-- 6. Generated Compliance Policies
create table if not exists public.policies (
  id uuid primary key default uuid_generate_v4(),
  analysis_id text not null references public.compliance_analyses(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  title text not null,
  verified boolean not null default false,
  sections jsonb not null default '[]'::jsonb,
  disclaimer text not null default 'LexForge generates compliance-engineering drafts and technical recommendations, not formal legal counsel. It does not replace qualified legal professionals.',
  created_at timestamptz not null default now()
);

-- 7. Simulated Regulatory Amendments (Always flagged hypothetical)
create table if not exists public.amendment_simulations (
  id text primary key,
  analysis_id text not null references public.compliance_analyses(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  is_hypothetical boolean not null default true check (is_hypothetical = true),
  jurisdiction text not null,
  legislation_title text not null,
  section text not null,
  amended_text text not null,
  old_risk_score integer not null,
  new_risk_score integer not null,
  diff_payload jsonb not null,
  created_at timestamptz not null default now()
);

-- 8. Immutable Compliance Audit Logs
create table if not exists public.audit_logs (
  id uuid primary key default uuid_generate_v4(),
  user_id uuid references auth.users(id) on delete set null,
  action text not null,
  resource_type text not null,
  resource_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- ============================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES
-- ============================================================================
alter table public.regulatory_documents enable row level security;
alter table public.regulatory_chunks enable row level security;
alter table public.compliance_analyses enable row level security;
alter table public.conflicts enable row level security;
alter table public.architectures enable row level security;
alter table public.policies enable row level security;
alter table public.amendment_simulations enable row level security;
alter table public.audit_logs enable row level security;

-- Public baseline statutes readable by authenticated users; private uploads scoped to owner
create policy "Read baseline or own documents" on public.regulatory_documents
  for select using (is_public_baseline = true or auth.uid() = user_id);
create policy "Insert own documents" on public.regulatory_documents
  for insert with check (auth.uid() = user_id);
create policy "Delete own documents" on public.regulatory_documents
  for delete using (auth.uid() = user_id and is_public_baseline = false);

create policy "Read baseline or own chunks" on public.regulatory_chunks
  for select using (is_public_baseline = true or auth.uid() = user_id);
create policy "Insert own chunks" on public.regulatory_chunks
  for insert with check (auth.uid() = user_id);
create policy "Delete own chunks" on public.regulatory_chunks
  for delete using (auth.uid() = user_id and is_public_baseline = false);

create policy "Owner access analyses" on public.compliance_analyses
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Owner access conflicts" on public.conflicts
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Owner access architectures" on public.architectures
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Owner access policies" on public.policies
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Owner access simulations" on public.amendment_simulations
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Owner read/insert audit logs" on public.audit_logs
  for select using (auth.uid() = user_id);
create policy "Owner write audit logs" on public.audit_logs
  for insert with check (auth.uid() = user_id);

-- Storage Bucket for Uploaded Regulatory PDFs (run in Supabase SQL editor)
insert into storage.buckets (id, name, public)
values ('regulatory-pdfs', 'regulatory-pdfs', false)
on conflict (id) do nothing;

create policy "Users manage own regulatory PDFs" on storage.objects
  for all using (bucket_id = 'regulatory-pdfs' and auth.uid()::text = (storage.foldername(name))[1])
  with check (bucket_id = 'regulatory-pdfs' and auth.uid()::text = (storage.foldername(name))[1]);
