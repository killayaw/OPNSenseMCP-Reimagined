// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Jim Canon

import { describe, it, expect } from '@jest/globals';
import crowdsec from '../../../src/features/crowdsec.js';
import { featureHarness } from '../../helpers/feature-harness.js';

describe('CrowdSec alert tool', () => {
  it('uses GET in read-only mode, sorts by time, and bounds output', async () => {
    const h = featureHarness(crowdsec, { readOnly: true, api: {
      'GET /crowdsec/alerts/search': { rows: [
        { id: 1, created: '2026-12-01T01:00:00Z', value: 'Ip:192.0.2.1', reason: 'example/scan', decisions: 'ban:1' },
        { id: 2, created: '2026-12-01T02:00:00Z', value: 'Ip:203.0.113.1', reason: 'example/scan', decisions: 'ban:1', events: ['payload not returned'] },
      ], total: 2 },
    } });
    const result = JSON.parse(await h.text('crowdsec_list_alerts', { limit: 1 }));
    expect(h.requests).toEqual([{ method: 'GET', path: '/crowdsec/alerts/search', body: { current: '1', rowCount: '-1' } }]);
    expect(result).toEqual({ returned: 1, more: true, alerts: [{ id: 2, created: '2026-12-01T02:00:00Z', source: 'Ip:203.0.113.1', scenario: 'example/scan', decisions: 'ban:1' }] });
  });
  it('falls back to the older read-only API, never returning raw event payloads', async () => {
    const h = featureHarness(crowdsec, { readOnly: true, api: {
      'GET /crowdsec/alerts/get': [{ id: 4, created_at: '2026-12-01T03:00:00Z', source: { scope: 'Ip', value: '192.0.2.4' }, scenario: 'example/probe', decisions: [{ type: 'ban' }], events: ['never return this'] }],
    } });
    const result = JSON.parse(await h.text('crowdsec_list_alerts', { search: 'probe' }));
    expect(h.requests.map(r => [r.method, r.path])).toEqual([['GET', '/crowdsec/alerts/search'], ['GET', '/crowdsec/alerts/get']]);
    expect(result.alerts).toEqual([{ id: 4, created: '2026-12-01T03:00:00Z', source: 'Ip:192.0.2.4', scenario: 'example/probe', decisions: 'ban:1' }]);
  });
  it('does not fall back on forbidden access', async () => {
    const h = featureHarness(crowdsec, { readOnly: true, allowed: /alerts\/get/ });
    expect(await h.text('crowdsec_list_alerts')).toMatch(/Forbidden/i);
    expect(h.requests.map(r => r.path)).toEqual(['/crowdsec/alerts/search']);
  });
  it('does not report no alerts when the source fails', async () => {
    const h = featureHarness(crowdsec, { api: { 'GET /crowdsec/alerts/search': { message: 'unable to retrieve data' } } });
    expect(await h.text('crowdsec_list_alerts')).toContain('unverified');
  });
  it('returns an empty result when the source reports no alerts', async () => {
    const h = featureHarness(crowdsec, { api: { 'GET /crowdsec/alerts/search': { rows: [], total: 0 } } });
    expect(JSON.parse(await h.text('crowdsec_list_alerts'))).toEqual({ returned: 0, more: false, alerts: [] });
  });
});
