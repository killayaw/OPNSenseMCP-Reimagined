// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Jim Canon

import { describe, it, expect } from '@jest/globals';
import ids from '../../../src/features/ids.js';
import { featureHarness } from '../../helpers/feature-harness.js';
import { OPNSenseAPIClient } from '../../../src/api/client.js';

describe('Suricata alert tool', () => {
  it('uses only the exact POST read, in read-only mode, without returning payloads', async () => {
    const harness = featureHarness(ids, { readOnly: true, api: {
      'POST /ids/service/queryAlerts': { rows: [
        { timestamp: '2026-12-01T12:00:00+0000', alert_sid: 123, alert: 'Example alert', alert_action: 'blocked', src_ip: '192.0.2.8', dest_ip: '203.0.113.2', payload: 'do not return', http: { hostname: 'untrusted' }, filepos: 100 },
        { timestamp: '2026-12-01T11:59:00+0000', alert_sid: 124, alert: 'Detection only', alert_action: 'allowed' },
      ], total: 3, origin: 'eve.json' },
    } });
    const result = JSON.parse(await harness.text('search_ids_alerts', { limit: 2 }));
    expect(harness.requests).toEqual([{ method: 'POST', path: '/ids/service/queryAlerts', body: { current: 1, rowCount: 2, searchPhrase: '' } }]);
    expect(result).toMatchObject({ returned: 2, more: true, alerts: [
      { signature_id: 123, action: 'blocked', src_ip: '192.0.2.8' },
      { signature_id: 124, action: 'allowed' },
    ] });
    expect(JSON.stringify(result)).not.toContain('payload');
    expect(JSON.stringify(result)).not.toContain('untrusted');
  });
  it('distinguishes an API failure from zero alerts', async () => {
    const h = featureHarness(ids, { readOnly: true, api: { 'POST /ids/service/queryAlerts': {} } });
    expect(await h.text('search_ids_alerts')).toContain('unverified');
  });
  it('allows only the read route, not mutation routes', () => {
    expect(OPNSenseAPIClient.isPostRead('/ids/service/queryAlerts')).toBe(true);
    for (const path of ['/ids/service/reloadRules', '/ids/service/dropAlertLog', '/ids/service/updateRules', '/ids/settings/toggleRule', '/ids/service/queryAlerts/delete']) {
      expect(OPNSenseAPIClient.isPostRead(path)).toBe(false);
    }
  });
  it('returns a valid empty alert list', async () => {
    const h = featureHarness(ids, { api: { 'POST /ids/service/queryAlerts': { rows: [], total: 0 } } });
    expect(JSON.parse(await h.text('search_ids_alerts'))).toMatchObject({ returned: 0, more: false, alerts: [] });
  });
});
