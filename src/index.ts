/**
 * GitHub Advisory Feed Module — free / MIT-licensed ThreatCrush module.
 *
 * Polls the public GitHub Advisory Database REST API and emits one ThreatEvent
 * per newly published high- or critical-severity security advisory.
 *
 * No API key required for public advisories (rate-limit: 60 req/h unauthenticated).
 * Covers npm, pip, Go, Maven, RubyGems, Rust, PHP, and more.
 *
 * State is persisted via ctx.setState so restarts don't re-emit old advisories.
 */

import type {
  ThreatCrushModule,
  ModuleContext,
  ThreatEvent,
  EventSeverity,
} from '@threatcrush/sdk';

interface GhAdvisory {
  ghsa_id: string;
  summary: string;
  description: string | null;
  severity: string;
  published_at: string;
  updated_at: string;
  html_url: string;
  identifiers: Array<{ type: string; value: string }>;
  vulnerabilities: Array<{
    package: {
      ecosystem: string;
      name: string;
    };
    vulnerable_version_range: string | null;
    first_patched_version: string | null;
  }>;
}

const SEVERITY_MAP: Record<string, EventSeverity> = {
  critical: 'critical',
  high: 'high',
  moderate: 'medium',
  medium: 'medium',
  low: 'low',
  unknown: 'info',
};

export default class GhAdvisoryFeedModule implements ThreatCrushModule {
  name = 'gh-advisory-feed';
  version = '0.1.0';
  description = 'Polls GitHub Advisory Database and emits high/critical ThreatEvents';

  private ctx!: ModuleContext;
  private timer: NodeJS.Timeout | null = null;
  private running = false;

  async init(ctx: ModuleContext): Promise<void> {
    this.ctx = ctx;
    this.ctx.logger.info('[%s] initialized', this.name);
  }

  async start(): Promise<void> {
    const intervalSec =
      (this.ctx.config.poll_interval_seconds as number | undefined) ?? 3600;
    this.ctx.logger.info(
      '[%s] starting poll loop (every %ds)',
      this.name,
      intervalSec,
    );
    this.running = true;
    void this.tick();
    this.timer = setInterval(() => void this.tick(), intervalSec * 1000);
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.ctx.logger.info('[%s] stopped', this.name);
  }

  private async tick(): Promise<void> {
    if (!this.running) return;

    const ecosystem =
      (this.ctx.config.ecosystem as string | undefined) ?? 'all';
    const minSeverity =
      (this.ctx.config.min_severity as string | undefined) ?? 'high';
    const lastSeenId =
      (this.ctx.getState('last_seen_ghsa_id') as string) ?? '';

    let advisories: GhAdvisory[] = [];
    try {
      advisories = await this.fetchAdvisories(ecosystem);
    } catch (err) {
      this.ctx.logger.error(
        '[%s] fetch failed: %s',
        this.name,
        String(err),
      );
      return;
    }

    const minRank = this.severityRank(minSeverity);
    let newest = lastSeenId;
    let emitted = 0;

    for (const advisory of advisories) {
      if (lastSeenId && advisory.ghsa_id <= lastSeenId) continue;

      const severity = SEVERITY_MAP[advisory.severity.toLowerCase()] ?? 'info';
      if (this.severityRank(severity) < minRank) continue;

      const cves = advisory.identifiers
        .filter((id) => id.type === 'CVE')
        .map((id) => id.value);

      const packages = advisory.vulnerabilities.map(
        (v) => `${v.package.ecosystem}/${v.package.name}`,
      );

      const event: ThreatEvent = {
        timestamp: new Date(advisory.published_at),
        module: this.name,
        category: 'vulnerability',
        severity,
        message: `${advisory.ghsa_id}: ${advisory.summary}`,
        details: {
          ghsa_id: advisory.ghsa_id,
          cves,
          packages,
          severity: advisory.severity,
          url: advisory.html_url,
          published_at: advisory.published_at,
        },
      };
      this.ctx.emit(event);
      emitted++;

      if (!newest || advisory.ghsa_id > newest) newest = advisory.ghsa_id;
    }

    if (newest && newest !== lastSeenId) {
      this.ctx.setState('last_seen_ghsa_id', newest);
    }

    this.ctx.logger.info(
      '[%s] processed %d advisories, emitted %d',
      this.name,
      advisories.length,
      emitted,
    );
  }

  private async fetchAdvisories(ecosystem: string): Promise<GhAdvisory[]> {
    const params = new URLSearchParams({
      per_page: '100',
      sort: 'published',
      direction: 'desc',
    });
    if (ecosystem !== 'all') {
      params.set('ecosystem', ecosystem);
    }

    const url = `https://api.github.com/advisories?${params.toString()}`;
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    };

    const token =
      (this.ctx.config.github_token as string | undefined) ?? '';
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await fetch(url, { headers });
    if (!res.ok) {
      throw new Error(`GitHub API returned HTTP ${res.status}`);
    }
    return res.json() as Promise<GhAdvisory[]>;
  }

  private severityRank(s: string): number {
    const ranks: Record<string, number> = {
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
      critical: 4,
    };
    return ranks[s.toLowerCase()] ?? 0;
  }
}
