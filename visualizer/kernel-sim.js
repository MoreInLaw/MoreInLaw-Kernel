// MoreInLaw-Kernel v0.6.0 — Client-Side Protocol Simulation & Generative What-If Engine
// Grounded 1:1 in src/{params,registration,directory,proof,lists,count,nip98,badge,roster,manifest,calendar,api}.rs

export const DEFAULT_TEST_SERVER = 'https://34-82-219-36.sslip.io';

export const KERNEL_CONSTANTS = {
  version: '0.6.0',
  schemaVersion: '1',
  discoveryTag: 'moreinlaw',
  apiSuffix: '/backend',
  kinds: {
    BADGE: 30777,
    DIRECTORY: 30778,
    REGISTRATION: 30779,
    LIST: 30003,
    ROSTER: 30000,
    NIP98: 27235,
    MANIFEST: 4777,
    CALENDAR_DATE: 31922,
    CALENDAR_TIME: 31923,
    DELETION: 5,
  },
  limits: {
    MAX_RELAYS: 10,
    NIP98_WINDOW_SECS: 60,
    CHALLENGE_TTL_SECS: 300,
    MAX_LIST_COORDS: 2000,
    MAX_ROSTER_MEMBERS: 2000,
    MANIFEST_MAX_BYTES: 16384,
    SLOT_DURATION_MINUTES: 50,
    LAWYER_PAGE_MAX: 50,
  },
  defaultRelays: [
    'wss://relay.damus.io',
    'wss://nos.lol',
    'wss://relay.primal.net',
    'wss://relay.snort.social',
    'wss://nostr.mom',
    'wss://relay.nostr.net',
    'wss://offchain.pub',
    'wss://relay.nostrplebs.com',
    'wss://nostr-pub.wellorder.net',
    'wss://nostr.oxtr.dev',
  ],
  routes: {
    identity: '/api/host_identity',
    branding: '/api/host_branding',
    orgs: '/api/host_organizations',
    verifications: '/api/federation/verifications',
    loginChallenge: '/api/login/challenge',
    loginVerify: '/api/login/verify_unified',
    submissions: '/api/lawyer_verification/submissions',
    badge: '/api/account/badge',
    lawyers: '/db_api/lawyers',
    practiceAreas: '/db_api/practice_areas',
    unavailableSlots: '/db_api/lawyer_unavailable_slots',
    bookingAdd: '/db_api/add_booked_slot',
    bookingReserve: '/db_api/reserve_slot',
    bookingRelease: '/db_api/release_slot',
    bookingClientList: '/db_api/my_client_bookings',
    bookingLawyerList: '/db_api/lawyer_bookings',
    bookingClientForLawyer: '/db_api/get_my_bookings',
    bookingPortalPrefix: '/book',
  },
};

export const PRESET_SCENARIOS = [
  {
    id: 'ssrf_cgnat',
    label: 'SSRF 100.64.0.1',
    tag: 'proof.rs',
    severity: 'block',
    color: '#ff4d6d',
    targetNode: 'gate-ssrf',
    rule: 'is_public_ip() → BLOCKED (CGNAT/RFC1918/NAT64)',
    action: 'Packet shattered before socket open',
  },
  {
    id: 'api_hijack',
    label: 'Off-site api_url',
    tag: 'proof.rs',
    severity: 'block',
    color: '#ff4d6d',
    targetNode: 'gate-domain',
    rule: 'api_on_own_site() → REJECTED (domain mismatch)',
    action: 'portal_url host lock enforced',
  },
  {
    id: 'replay_attack',
    label: 'Cross-Org Replay',
    tag: 'api.rs',
    severity: 'block',
    color: '#ff4d6d',
    targetNode: 'gate-schnorr',
    rule: 'verify_login() → server tag ≠ expected_origin',
    action: 'Schnorr valid, origin mismatch → 401',
  },
  {
    id: 'nip09_ignored',
    label: 'NIP-09 Delete Ignored',
    tag: 'directory.rs',
    severity: 'adapt',
    color: '#f59e0b',
    targetNode: 'node-directory',
    rule: 'build_withdrawal() → kind:5 @ t + kind:30778(removed) @ t+1',
    action: 't+1 replacement supersedes stubborn relay',
  },
  {
    id: 'clock_skew',
    label: 'Clock Skew +90s',
    tag: 'nip98.rs',
    severity: 'block',
    color: '#ff4d6d',
    targetNode: 'gate-nip98',
    rule: 'verify_nip98_at() → |Δt| > 60s window',
    action: 'Peer sync & manifest rejected',
  },
  {
    id: 'compromised_lawyer',
    label: 'Compromised → Client',
    tag: 'api.rs',
    severity: 'block',
    color: '#f43f5e',
    targetNode: 'gate-revoke',
    rule: 'verification_state() → forced "revoked" / "rejected"',
    action: 'Role swap blocked from verified UI',
  },
  {
    id: 'relay_partition',
    label: '7/10 Relays Down',
    tag: 'params.rs',
    severity: 'adapt',
    color: '#f59e0b',
    targetNode: 'mesh-relays',
    rule: 'with_default_relays() + NIP-98 direct HTTP sync',
    action: 'Mesh rerouted across 3 live relays + P2P',
  },
  {
    id: 'list_flood',
    label: '5,000 Coord Flood',
    tag: 'lists.rs',
    severity: 'adapt',
    color: '#a855f7',
    targetNode: 'gate-firsttag',
    rule: 'BTreeSet cap 2000 + first-tag-wins',
    action: '3,000 overflow dropped; duplicate tags ignored',
  },
  {
    id: 'path_traversal',
    label: '../ Key & NaN',
    tag: 'manifest.rs',
    severity: 'block',
    color: '#ff4d6d',
    targetNode: 'gate-manifest',
    rule: 'verify_manifest() → deny_unknown_fields + bad_content',
    action: 'Path escape & NaN confidence dropped',
  },
  {
    id: 'fork_drift',
    label: 'params.rs Fork Drift',
    tag: 'params.rs',
    severity: 'isolate',
    color: '#fb923c',
    targetNode: 'node-kernel',
    rule: 'wire_values_are_frozen() → FAIL',
    action: 'Fork isolated from peer trust graph',
  },
  {
    id: 'booking_screenshot',
    label: 'Fake Booking Proof',
    tag: 'api.rs · calendar.rs',
    severity: 'block',
    color: '#ff4d6d',
    targetNode: 'node-bookings',
    rule: 'validate_booking_request() → ScreenshotProofRetired + https /book/{id}',
    action: 'Retired screenshot proof & non-HTTPS redirect rejected',
  },
];

export const DEFAULT_PEERS = [
  { id: 'peer-lex', slug: 'lex-hub', name: 'Lex Hub', proved: true, active: true, verifiesLocal: true },
  { id: 'peer-civic', slug: 'civic-aid', name: 'Civic Aid', proved: true, active: true, verifiesLocal: true },
  { id: 'peer-nord', slug: 'nord-law', name: 'Nord Law', proved: true, active: true, verifiesLocal: true },
  { id: 'peer-unproved', slug: 'shadow-node', name: 'Shadow Node', proved: false, active: true, verifiesLocal: true },
];

// Live host probe — tries local /proxy (zero CORS) first, then direct fetch
export async function probeLiveHost(baseUrl) {
  const clean = (baseUrl || DEFAULT_TEST_SERVER).trim().replace(/\/+$/, '');
  if (!clean.startsWith('http://') && !clean.startsWith('https://')) {
    return { ok: false, error: 'Use https://<host>' };
  }
  const hasBackend = clean.endsWith('/backend');
  const apiPrefix = hasBackend ? '' : '/backend';
  const targetHost = hasBackend ? clean.slice(0, -'/backend'.length) : clean;

  async function smartFetch(apiPath) {
    // 1. Try local demo proxy (/proxy/backend/api/...)
    try {
      const r = await fetch(`/proxy${apiPrefix}${apiPath}`, {
        headers: { 'X-Target-Host': targetHost },
      });
      if (r.ok) return { res: r, via: 'proxy' };
    } catch {}
    // 2. Fallback to direct browser fetch
    const r = await fetch(`${targetHost}${apiPrefix}${apiPath}`);
    return { res: r, via: 'direct' };
  }

  try {
    const [idWrap, orgsWrap, brandWrap, lawyersWrap] = await Promise.allSettled([
      smartFetch(KERNEL_CONSTANTS.routes.identity),
      smartFetch(KERNEL_CONSTANTS.routes.orgs),
      smartFetch(KERNEL_CONSTANTS.routes.branding),
      smartFetch(KERNEL_CONSTANTS.routes.lawyers),
    ]);

    if (idWrap.status !== 'fulfilled' || !idWrap.value.res.ok) {
      return { ok: false, error: 'Unreachable / CORS' };
    }
    const identity = await idWrap.value.res.json();
    let orgs = [];
    if (orgsWrap.status === 'fulfilled' && orgsWrap.value.res.ok) {
      const parsed = await orgsWrap.value.res.json();
      if (Array.isArray(parsed)) orgs = parsed;
    }
    let branding = null;
    if (brandWrap.status === 'fulfilled' && brandWrap.value.res.ok) {
      branding = await brandWrap.value.res.json();
    }
    let lawyers = [];
    if (lawyersWrap.status === 'fulfilled' && lawyersWrap.value.res.ok) {
      const parsed = await lawyersWrap.value.res.json();
      if (Array.isArray(parsed)) lawyers = parsed;
    }
    return {
      ok: true,
      url: clean,
      via: idWrap.value.via,
      identity,
      orgs,
      branding,
      lawyers,
      fetchedAt: Date.now(),
    };
  } catch (err) {
    return { ok: false, error: err.name === 'AbortError' ? 'Timeout' : 'CORS / Offline' };
  }
}

// Real Live Attack Probes fired against https://34-82-219-36.sslip.io/backend
export const REAL_ATTACKS = [
  {
    id: 'atk_nip98_forged',
    label: 'Forged NIP-98 Sync',
    scenarioId: 'clock_skew',
    targetNode: 'gate-nip98',
    gateLabel: 'NIP-98 ±60s Gate',
    method: 'GET',
    path: '/api/federation/verifications',
    headers: { 'X-Demo-Auth': 'Nostr e30=' },
    body: null,
    payloadPreview: 'Authorization: Nostr e30= (malformed event)',
    whyBlocked: 'nip98.rs rejected malformed / out-of-window kind:27235 auth',
    summary: 'Malformed/stale NIP-98 event sent to private peer verifications endpoint',
    simResponse: { status: 401, body: { error: 'the Authorization event is malformed', code: 'NIP98_INVALID' } },
  },
  {
    id: 'atk_login_replay',
    label: 'Cross-Org Login Replay',
    scenarioId: 'replay_attack',
    targetNode: 'gate-schnorr',
    gateLabel: 'Schnorr + Origin Gate',
    method: 'POST',
    path: '/api/login/verify_unified',
    headers: { 'Content-Type': 'application/json' },
    body: {
      npub: 'npub1feyznteaj6ha55a4m4syu9mdqpuspgudhvydqkqf2kwkgtvqlgrszg5rfd',
      challenge: 'deadbeefdeadbeefdeadbeefdeadbeef',
      event: {
        id: '0'.repeat(64),
        pubkey: '0'.repeat(64),
        created_at: 1000000,
        kind: 27235,
        tags: [['challenge', 'deadbeef'], ['server', 'https://evil.example']],
        content: '',
        sig: '0'.repeat(128),
      },
    },
    payloadPreview: 'tags: [["server","https://evil.example"]] + forged sig',
    whyBlocked: 'api.rs verify_login() enforces Schnorr sig + exact server origin',
    summary: 'Replay auth payload with spoofed server tag + forged Schnorr signature',
    simResponse: { status: 400, body: { error: 'Invalid login payload / signature', code: 'INVALID_JSON' } },
  },
  {
    id: 'atk_manifest_traversal',
    label: 'Manifest ../ Traversal',
    scenarioId: 'path_traversal',
    targetNode: 'gate-manifest',
    gateLabel: 'Manifest Guard',
    method: 'POST',
    path: '/api/lawyer_verification/submissions',
    headers: { 'Content-Type': 'application/json' },
    body: {
      manifest: {
        kind: 4777,
        content: '{"affidavit":"../../etc/passwd","client_screening":{"confidence":null}}',
      },
    },
    payloadPreview: '{"affidavit":"../../etc/passwd","confidence":null}',
    whyBlocked: 'Auth + manifest.rs block unauthenticated & ../ traversal keys',
    summary: 'Unauthenticated path-traversal & poisoned screening manifest submission',
    simResponse: { status: 401, body: { error: 'Missing Authorization bearer token', code: 'UNAUTHORIZED' } },
  },
  {
    id: 'atk_spoof_lawyer',
    label: 'Spoofed Lawyer Approval',
    scenarioId: 'compromised_lawyer',
    targetNode: 'gate-revoke',
    gateLabel: 'Revocation Lock',
    method: 'GET',
    path: '/api/lawyers/approval-status?npub=npub1feyznteaj6ha55a4m4syu9mdqpuspgudhvydqkqf2kwkgtvqlgrszg5rfd',
    headers: {},
    body: null,
    payloadPreview: 'GET /lawyers/approval-status?npub=npub1feyz… (non-lawyer)',
    whyBlocked: 'api.rs denies verified-lawyer UI to unknown / non-lawyer roles',
    summary: 'Non-lawyer / unknown npub attempts to unlock verified-lawyer status',
    simResponse: { status: 404, body: { error: 'User not found', code: 'NOT_FOUND' } },
  },
  {
    id: 'atk_forged_badge',
    label: 'Forged Badge Token',
    scenarioId: 'api_hijack',
    targetNode: 'gate-domain',
    gateLabel: 'Domain & Token Lock',
    method: 'GET',
    path: '/api/account/badge',
    headers: { 'X-Demo-Auth': 'Bearer forged.jwt.token' },
    body: null,
    payloadPreview: 'Authorization: Bearer forged.jwt.token',
    whyBlocked: 'Host rejects forged bearer token before exposing kind:30777 badge',
    summary: 'Attempts to fetch signed kind:30777 lawyer badge with forged bearer token',
    simResponse: { status: 401, body: { error: 'Invalid token', code: 'UNAUTHORIZED' } },
  },
];

const DEFAULT_OPERATOR_NPUB = 'npub1feyznteaj6ha55a4m4syu9mdqpuspgudhvydqkqf2kwkgtvqlgrszg5rfd';
const DEFAULT_OPERATOR_HEX = '4e4829af3e96afaa53b5dd604e176d007900a38db308d05809559d642d80f807';

function toBase64(str) {
  if (typeof btoa === 'function') return btoa(str);
  return Buffer.from(str, 'utf8').toString('base64');
}

// Build real protocol-valid attack payloads using live host values & timestamps
async function buildRealPayload(attack, targetHost, apiPrefix, liveHost) {
  const now = Math.floor(Date.now() / 1000);
  const npub = liveHost?.identity?.operator_npub || DEFAULT_OPERATOR_NPUB;
  const fullUrl = `${targetHost}${apiPrefix}${attack.path}`;

  if (attack.id === 'atk_nip98_forged') {
    const ev = {
      id: 'a'.repeat(64),
      pubkey: DEFAULT_OPERATOR_HEX,
      created_at: now - 120, // 120s stale (outside ±60s NIP-98 window)
      kind: 27235,
      tags: [['u', fullUrl], ['method', 'GET']],
      content: '',
      sig: 'b'.repeat(128),
    };
    const b64 = toBase64(JSON.stringify(ev));
    return {
      headers: { 'X-Demo-Auth': `Nostr ${b64}` },
      body: null,
      sentPreview: { auth: `Nostr ${b64.slice(0, 36)}…`, created_at: ev.created_at, skew_secs: -120, u: fullUrl },
    };
  }

  if (attack.id === 'atk_login_replay') {
    // First fetch a REAL live 32-char challenge from the test server
    let challenge = 'MHgvnZ5RRCUdRwmkf13cHOQPf6uCWEM5';
    try {
      const r = await fetch(`/proxy${apiPrefix}/api/login/challenge?npub=${encodeURIComponent(npub)}`, {
        headers: { 'X-Target-Host': targetHost },
      });
      if (r.ok && r.headers.get('X-Proxy-Target')) {
        const j = await r.json();
        if (j.challenge) challenge = j.challenge;
      }
    } catch {}
    const body = {
      npub,
      challenge,
      signature: '0'.repeat(128),
      event: {
        id: 'c'.repeat(64),
        pubkey: DEFAULT_OPERATOR_HEX,
        created_at: now,
        kind: 27235,
        tags: [['challenge', challenge], ['server', 'https://evil.example']],
        content: '',
        sig: '0'.repeat(128),
      },
    };
    return {
      headers: { 'Content-Type': 'application/json' },
      body,
      sentPreview: { npub: npub.slice(0, 18) + '…', challenge, server_tag: 'https://evil.example', created_at: now },
    };
  }

  if (attack.id === 'atk_manifest_traversal') {
    const body = {
      manifest: {
        kind: 4777,
        pubkey: DEFAULT_OPERATOR_HEX,
        created_at: now,
        content: JSON.stringify({
          affidavit: '../../etc/passwd',
          id_card: 'id_card.enc',
          selfie: 'selfie.enc',
          wrapped_file_key_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
          client_screening: { label: 'valid', confidence: null },
        }),
      },
    };
    return {
      headers: { 'Content-Type': 'application/json' },
      body,
      sentPreview: { kind: 4777, affidavit: '../../etc/passwd', created_at: now },
    };
  }

  if (attack.id === 'atk_forged_badge') {
    const hdr = toBase64(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).replace(/=+$/, '');
    const pay = toBase64(JSON.stringify({ sub: npub, role: 'lawyer', iat: now, exp: now + 3600 })).replace(/=+$/, '');
    const jwt = `${hdr}.${pay}.forged_signature_bytes`;
    return {
      headers: { 'X-Demo-Auth': `Bearer ${jwt}` },
      body: null,
      sentPreview: { bearer: `Bearer ${jwt.slice(0, 38)}…`, sub: npub.slice(0, 18) + '…', role: 'lawyer' },
    };
  }

  // atk_spoof_lawyer (uses real live operator_npub)
  return {
    headers: {},
    body: null,
    pathOverride: `/api/lawyers/approval-status?npub=${encodeURIComponent(npub)}`,
    sentPreview: { npub: npub.slice(0, 24) + '…', target: '/api/lawyers/approval-status' },
  };
}

export async function executeRealAttack(attack, baseUrl, liveHost = null) {
  const clean = (baseUrl || DEFAULT_TEST_SERVER).trim().replace(/\/+$/, '');
  const hasBackend = clean.endsWith('/backend');
  const apiPrefix = hasBackend ? '' : '/backend';
  const targetHost = hasBackend ? clean.slice(0, -'/backend'.length) : clean;
  const built = await buildRealPayload(attack, targetHost, apiPrefix, liveHost);
  const reqPath = built.pathOverride || attack.path;
  const fullDisplayUrl = `${targetHost}${apiPrefix}${reqPath}`;
  const t0 = performance.now();

  try {
    const res = await fetch(`/proxy${apiPrefix}${reqPath}`, {
      method: attack.method,
      headers: {
        'X-Target-Host': targetHost,
        ...(built.headers || {}),
      },
      body: built.body ? JSON.stringify(built.body) : undefined,
    });
    // Only treat as LIVE if our serve.py proxy actually handled it
    if (!res.headers.get('X-Proxy-Target')) {
      throw new Error('no-proxy');
    }
    const text = await res.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch { parsed = { raw: text.slice(0, 200) }; }
    const proxyLatency = res.headers.get('X-Proxy-Latency-Ms');
    return {
      attack,
      mode: 'LIVE',
      url: fullDisplayUrl,
      status: res.status,
      latencyMs: proxyLatency ? Number(proxyLatency) : Math.round(performance.now() - t0),
      sent: built.sentPreview,
      body: parsed,
      blocked: res.status >= 400,
      timestamp: new Date().toLocaleTimeString(),
    };
  } catch {
    return {
      attack,
      mode: 'SIM',
      url: fullDisplayUrl,
      status: attack.simResponse.status,
      latencyMs: Math.round(performance.now() - t0) + 12,
      sent: built.sentPreview,
      body: attack.simResponse.body,
      blocked: true,
      timestamp: new Date().toLocaleTimeString(),
    };
  }
}

// Bounded Spam / Stress Test runner (safe, demo-friendly burst)
export async function runBurstTest({ kind, count, concurrency, baseUrl, onProgress, shouldStop }) {
  const started = performance.now();
  let completed = 0;
  let blocked = 0;
  let liveCount = 0;
  let totalLatency = 0;
  let lastResult = null;
  const statuses = {};

  const pool =
    kind === 'spam'
      ? [REAL_ATTACKS[0], REAL_ATTACKS[1], REAL_ATTACKS[2]]
      : REAL_ATTACKS;

  let nextIdx = 0;
  async function worker() {
    while (nextIdx < count) {
      if (shouldStop && shouldStop()) break;
      const idx = nextIdx++;
      const atk = pool[idx % pool.length];
      const res = await executeRealAttack(atk, baseUrl);
      completed++;
      if (res.blocked) blocked++;
      if (res.mode === 'LIVE') liveCount++;
      totalLatency += res.latencyMs;
      statuses[res.status] = (statuses[res.status] || 0) + 1;
      lastResult = res;

      const elapsedSec = Math.max(0.05, (performance.now() - started) / 1000);
      onProgress?.({
        kind,
        running: completed < count && !(shouldStop && shouldStop()),
        completed,
        total: count,
        blocked,
        leaked: completed - blocked,
        mode: liveCount > 0 ? 'LIVE' : 'SIM',
        avgMs: Math.round(totalLatency / completed),
        rps: (completed / elapsedSec).toFixed(1),
        statuses: { ...statuses },
        lastResult,
      });
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, count) }, worker));
  const elapsedSec = Math.max(0.05, (performance.now() - started) / 1000);
  return {
    kind,
    running: false,
    completed,
    total: count,
    blocked,
    leaked: completed - blocked,
    mode: liveCount > 0 ? 'LIVE' : 'SIM',
    avgMs: completed ? Math.round(totalLatency / completed) : 0,
    rps: (completed / elapsedSec).toFixed(1),
    statuses,
    lastResult,
  };
}

// Structured Right-Sidebar Inspector specs for every node card
const NODE_SPECS = {
  'node-actor-host': {
    file: 'src/registration.rs + src/api.rs',
    kind: 'kind:30779',
    role: 'Publishes signed HostRegistration & serves Phone/Peer HTTP API',
    routes: ['GET /api/host_identity', 'GET /api/host_organizations', 'GET /api/host_branding'],
    invariants: ['canonical https:// portal_url', 'slug 2..=63 [a-z0-9-]', '≥1 frozen DEFAULT_RELAY'],
    quickAttackId: 'atk_forged_badge',
  },
  'node-actor-phone': {
    file: 'src/api.rs + src/manifest.rs',
    kind: 'kind:4777 + NIP-01',
    role: 'Authenticates via Schnorr challenge & submits encrypted lawyer proofs',
    routes: ['GET /api/login/challenge', 'POST /api/login/verify_unified', 'POST /api/lawyer_verification/submissions'],
    invariants: ['300s challenge TTL', '3x AES-256-GCM files', 'manifest never touches relays'],
    quickAttackId: 'atk_login_replay',
  },
  'node-kernel': {
    file: 'src/lib.rs + src/params.rs',
    kind: 'Pure Rust · WASM32',
    role: 'I/O-free deterministic verifier shared across Host backend & mobile',
    routes: ['No sockets · No FS · No env'],
    invariants: ['wire_values_are_frozen()', 'SCHEMA_VERSION = "1"', 'DISCOVERY_TAG = "moreinlaw"'],
    quickScenarioId: 'fork_drift',
  },
  'node-reg': {
    file: 'src/registration.rs',
    kind: 'kind:30779',
    role: 'Addressable host self-announcement on Nostr relay mesh',
    routes: ['wss:// (10 DEFAULT_RELAYS)'],
    invariants: ['set_once rejects duplicate identity tags', 'wss:// relays only', 'api_on_own_site enforced'],
    quickScenarioId: 'api_hijack',
  },
  'node-directory': {
    file: 'src/directory.rs',
    kind: 'kind:30778',
    role: 'Maintainer-signed directory of Listed / Suspended / Removed hosts',
    routes: ['GET /api/host_organizations'],
    invariants: ['NIP-09 delete @ t + replacement @ t+1', 'strictly newer timestamp beats stubborn relays'],
    quickScenarioId: 'nip09_ignored',
  },
  'node-manifest': {
    file: 'src/manifest.rs',
    kind: 'kind:4777 (off-relay)',
    role: 'Lawyer-signed verification manifest referencing encrypted evidence',
    routes: ['POST /api/lawyer_verification/submissions'],
    invariants: ['#[serde(deny_unknown_fields)]', '16 KiB cap · no ../ keys', 'rejects NaN confidence'],
    quickAttackId: 'atk_manifest_traversal',
  },
  'node-badge': {
    file: 'src/badge.rs + src/roster.rs',
    kind: 'kind:30777 · kind:30000',
    role: 'Host-signed lawyer verification badge & staff roster',
    routes: ['GET /api/account/badge', 'GET /api/lawyers/approval-status'],
    invariants: ['first-tag-wins anti-hijack', 'expired when now >= expires_at', 'cap 2000 members'],
    quickAttackId: 'atk_spoof_lawyer',
  },
  'node-lawyers-cal': {
    file: 'src/calendar.rs + src/api.rs',
    kind: 'kind:31922 · 31923 · /db_api',
    role: 'Public lawyer directory + NIP-52 & HTTP calendar availability both sides read',
    routes: [
      'GET /db_api/lawyers',
      'GET /db_api/practice_areas',
      'GET /db_api/lawyer_unavailable_slots/{lawyer_id}',
    ],
    invariants: [
      '50-min morning slots (8–11) + half-open overlap',
      'anonymized Busy/Cancelled kind:31923 blocks',
      'paging clamped (default 9, max 50)',
    ],
    quickScenarioId: 'booking_screenshot',
  },
  'node-bookings': {
    file: 'src/api.rs::bookings',
    kind: 'Bookings & Portal Redirect',
    role: 'Booking hold, paid/pro-bono commit, and HTTPS /book/{lawyer_id} deep-link redirect',
    routes: [
      'POST /db_api/reserve_slot',
      'POST /db_api/add_booked_slot',
      'POST /db_api/release_slot',
      '{portal_url}/book/{lawyer_id}',
    ],
    invariants: [
      'payment_proof_key screenshot proof retired',
      'client or approved lawyer only (may_book_role)',
      'booking_redirect_url enforces https:// portal_url',
    ],
    quickScenarioId: 'booking_screenshot',
  },
  'gate-schnorr': {
    file: 'src/api.rs::verify_login',
    kind: 'Schnorr + Origin Guard',
    role: 'Binds npub == pubkey, exact 32-char challenge, and server origin tag',
    routes: ['POST /api/login/verify_unified'],
    invariants: ['blocks cross-org login replay', 'canonical_npub folds hex/bech32/nostr:'],
    quickAttackId: 'atk_login_replay',
  },
  'gate-ssrf': {
    file: 'src/proof.rs::is_public_ip',
    kind: 'SSRF Shield',
    role: 'Blocks internal network probing during peer host proof checks',
    routes: ['GET /api/host_identity (peer)'],
    invariants: ['blocks RFC1918, loopback, link-local', 'blocks CGNAT 100.64/10 & NAT64 64:ff9b::/96'],
    quickScenarioId: 'ssrf_cgnat',
  },
  'gate-domain': {
    file: 'src/proof.rs::api_on_own_site',
    kind: 'Domain Lock',
    role: 'Prevents off-site API hijacking via mismatched portal/api hosts',
    routes: ['kind:30779 verification'],
    invariants: ['api_url must match portal_url host or *.portal_host', 'strict https:// scheme'],
    quickScenarioId: 'api_hijack',
  },
  'gate-firsttag': {
    file: 'src/badge.rs · lists.rs · roster.rs',
    kind: 'First-Tag-Wins',
    role: 'Stops appended duplicate tags from flipping revoked→active or flooding',
    routes: ['kind:30003 · kind:30000 · kind:30777'],
    invariants: ['BTreeSet dedupe + cap 2000', 'first tag wins on duplicate keys'],
    quickScenarioId: 'list_flood',
  },
  'gate-manifest': {
    file: 'src/manifest.rs::verify_manifest',
    kind: 'Manifest Guard',
    role: 'Validates SHA-256 wrapped key, object paths, and screening bounds',
    routes: ['POST /api/lawyer_verification/submissions'],
    invariants: ['blocks ../ path traversal', 'blocks unknown fields & NaN'],
    quickAttackId: 'atk_manifest_traversal',
  },
  'gate-revoke': {
    file: 'src/api.rs::verification_state',
    kind: 'Revocation Lock',
    role: 'Locks compromised lawyers out even if they re-register as clients',
    routes: ['GET /api/lawyers/approval-status'],
    invariants: ['compromised → forced "revoked"', 'non-lawyer role → "rejected"'],
    quickAttackId: 'atk_spoof_lawyer',
  },
  'mesh-relays': {
    file: 'src/params.rs::DEFAULT_RELAYS',
    kind: '10 Frozen Relays',
    role: 'Discovery mesh (never used for chat) keeping hosts reachable',
    routes: ['10 wss:// default relays (MAX_RELAYS = 10)'],
    invariants: ['t = "moreinlaw" discovery tag', 'own relays + defaults merged'],
    quickScenarioId: 'relay_partition',
  },
  'gate-nip98': {
    file: 'src/nip98.rs::verify_nip98_at',
    kind: 'kind:27235 · ±60s',
    role: 'Authenticates private peer-to-peer federation HTTP sync',
    routes: ['GET /api/federation/verifications'],
    invariants: ['bound to exact URL + HTTP method', 'strict ±60s clock window'],
    quickAttackId: 'atk_nip98_forged',
  },
  'trust-tally': {
    file: 'src/count.rs::verified_by_count',
    kind: 'Trust Counter',
    role: 'Counts distinct proved & active peers verifying a host coordinate',
    routes: ['kind:30003 (d="moreinlaw-verified-orgs")'],
    invariants: ['excludes self', 'unproved/offline peers contribute 0'],
    quickScenarioId: 'fork_drift',
  },
  'local-host': {
    file: 'src/proof.rs + src/api.rs',
    kind: 'Live Host Node',
    role: 'Active MoreInLaw host instance synced to the visualizer',
    routes: ['GET /api/host_identity', 'GET /api/host_organizations', 'GET /api/host_branding'],
    invariants: ['operator_npub signs host events', 'serves /backend/api/*'],
    quickAttackId: 'atk_nip98_forged',
  },
};

export function getNodeInspectorInfo(node, liveHost) {
  if (!node) return null;
  const spec = NODE_SPECS[node.id] || {
    file: node.data?.badge || 'moreinlaw-kernel',
    kind: node.data?.kind || 'Node',
    role: (node.data?.chips || []).join(' · ') || 'Active graph node',
    routes: [],
    invariants: node.data?.chips || [],
  };
  return {
    id: node.id,
    title: node.data?.title || node.id,
    badge: node.data?.badge || '',
    status: node.data?.status || 'ok',
    ...spec,
    liveSnippet:
      liveHost && (node.id === 'node-actor-host' || node.id === 'local-host' || node.id === 'node-directory')
        ? {
            slug: liveHost.identity?.slug,
            name: liveHost.identity?.name,
            operator_npub: liveHost.identity?.operator_npub,
            orgsCount: liveHost.orgs?.length ?? 0,
            via: liveHost.via,
          }
        : null,
  };
}

// Parse free-form "What if..." prompt into live graph mutations
export function parseWhatIfPrompt(rawPrompt) {
  const q = (rawPrompt || '').trim();
  if (!q) return null;
  const lower = q.toLowerCase();

  const matchedIds = new Set();
  let dropRelayCount = null;
  let customSkew = null;

  if (/(ssrf|127\.0|100\.64|10\.0|192\.168|private ip|localhost|loopback|nat64|internal)/i.test(lower)) {
    matchedIds.add('ssrf_cgnat');
  }
  if (/(api_url|hijack|off-site|offsite|domain|subdomain|portal|spoof)/i.test(lower)) {
    matchedIds.add('api_hijack');
  }
  if (/(replay|cross-org|origin|server tag|login|schnorr|spoofed auth)/i.test(lower)) {
    matchedIds.add('replay_attack');
  }
  if (/(nip-?09|delete|deletion|withdraw|stubborn|remove|suspend|directory)/i.test(lower)) {
    matchedIds.add('nip09_ignored');
  }
  if (/(clock|skew|time|expired|stale|future|nip-?98|60s|timestamp)/i.test(lower)) {
    matchedIds.add('clock_skew');
    const m = lower.match(/(\d+)\s*(s|sec|min|m)\b/);
    if (m) customSkew = m[2].startsWith('m') ? Number(m[1]) * 60 : Number(m[1]);
  }
  if (/(compromis|revoke|lawyer|client|role|re-?register|badge)/i.test(lower)) {
    matchedIds.add('compromised_lawyer');
  }
  if (/(relay|partition|offline|down|drop|disconnect|outage|mesh|ddos)/i.test(lower)) {
    matchedIds.add('relay_partition');
    const m = lower.match(/(\d+)\s*(?:of\s*10\s*)?relays?/);
    if (m) dropRelayCount = Math.min(10, Math.max(1, Number(m[1])));
    if (/all\s+relays/.test(lower)) dropRelayCount = 10;
  }
  if (/(flood|spam|2000|overflow|duplicate|tag|list|roster|dos)/i.test(lower)) {
    matchedIds.add('list_flood');
  }
  if (/(path|traversal|\.\.\/|nan|manifest|unknown field|aes|tamper|corrupt)/i.test(lower)) {
    matchedIds.add('path_traversal');
  }
  if (/(fork|drift|params|schema|version|incompatible|upgrade)/i.test(lower)) {
    matchedIds.add('fork_drift');
  }
  if (/(calendar|availab|31922|31923|booking|screenshot|redirect|lawyer list|slot)/i.test(lower)) {
    matchedIds.add('booking_screenshot');
  }

  // Always return a dynamic scenario object even for novel prompts
  const isNovel = matchedIds.size === 0;
  const customNode = {
    id: `custom-${Date.now()}`,
    prompt: q.length > 48 ? q.slice(0, 45) + '…' : q,
    matchedIds: Array.from(matchedIds),
    dropRelayCount,
    customSkew,
    outcome: isNovel
      ? 'Kernel pure-verify: unknown input rejected at boundary'
      : Array.from(matchedIds)
          .map((id) => PRESET_SCENARIOS.find((s) => s.id === id)?.action)
          .filter(Boolean)
          .join(' · '),
    severity: dropRelayCount === 10 ? 'isolate' : isNovel ? 'block' : 'adapt',
  };

  return customNode;
}

// Compute trust tally per src/count.rs (verified_by_count)
export function computeTrustCount(peers, disabledPeers, hasForkDrift) {
  if (hasForkDrift) return { count: 0, activePeers: 0, totalPeers: peers.length };
  let count = 0;
  let activePeers = 0;
  for (const p of peers) {
    const online = !disabledPeers.has(p.id);
    if (online && p.active) activePeers++;
    if (online && p.proved && p.active && p.verifiesLocal) {
      count++;
    }
  }
  return { count, activePeers, totalPeers: peers.length };
}

// Build React Flow graph (nodes + edges) for the active mode & chaos state
export function buildGraphState({
  mode,
  activeScenarios,
  disabledRelays,
  disabledPeers,
  customScenarios,
  liveHost,
  activeStep, // { phase: 'launch'|'inspect'|'blocked', targetNode, label, status, count? }
}) {
  const has = (id) => activeScenarios.has(id);
  const hostSlug = liveHost?.identity?.slug || 'moreinlaw-host';
  const hostName = liveHost?.identity?.name || 'Host Instance';
  const liveCount = liveHost?.orgs?.length;

  const onlineRelays = KERNEL_CONSTANTS.defaultRelays.filter((_, i) => !disabledRelays.has(i));
  const relayPct = Math.round((onlineRelays.length / KERNEL_CONSTANTS.defaultRelays.length) * 100);
  const trust = computeTrustCount(DEFAULT_PEERS, disabledPeers, has('fork_drift'));

  const nodes = [];
  const edges = [];

  const mkEdge = (id, source, target, opts = {}) => ({
    id,
    source,
    target,
    type: opts.type || 'smoothstep',
    animated: opts.animated ?? true,
    label: opts.label || '',
    markerEnd: {
      type: 'arrowclosed',
      width: 15,
      height: 15,
      color: opts.color || '#38bdf8',
    },
    style: {
      stroke: opts.color || '#38bdf8',
      strokeWidth: opts.width || 2,
      strokeDasharray: opts.dashed ? '6 4' : undefined,
      opacity: opts.opacity ?? 1,
    },
    labelStyle: {
      fill: opts.labelColor || opts.color || '#cbd5e1',
      fontSize: 10,
      fontWeight: 700,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
    },
    labelBgStyle: {
      fill: 'rgba(6, 10, 20, 0.92)',
      rx: 4,
      ry: 4,
    },
    labelBgPadding: [6, 3],
  });

  if (mode === 'does') {
    nodes.push(
      {
        id: 'node-actor-host',
        type: 'kernelNode',
        position: { x: 0, y: 60 },
        data: {
          title: hostName,
          badge: liveHost ? `LIVE · ${hostSlug}` : hostSlug,
          kind: 'Operator',
          status: has('fork_drift') ? 'error' : 'ok',
          chips: ['POST /api/login', 'kind:30779'],
        },
      },
      {
        id: 'node-actor-phone',
        type: 'kernelNode',
        position: { x: 0, y: 260 },
        data: {
          title: 'Phone App',
          badge: 'Client / Lawyer',
          kind: 'Mobile',
          status: has('compromised_lawyer') ? 'blocked' : 'ok',
          chips: ['AES-256-GCM', 'kind:4777'],
        },
      },
      {
        id: 'node-kernel',
        type: 'kernelNode',
        position: { x: 310, y: 160 },
        data: {
          title: 'moreinlaw-kernel',
          badge: `v${KERNEL_CONSTANTS.version} · pure Rust`,
          kind: 'NO I/O · WASM',
          status: has('fork_drift') ? 'error' : 'core',
          chips: ['params.rs frozen', 'Schnorr verify'],
        },
      },
      {
        id: 'node-reg',
        type: 'kernelNode',
        position: { x: 630, y: 30 },
        data: {
          title: 'Registration',
          badge: 'kind:30779',
          kind: 'registration.rs',
          status: has('api_hijack') ? 'blocked' : 'ok',
          chips: ['t="moreinlaw"', '≥1 default relay'],
        },
      },
      {
        id: 'node-directory',
        type: 'kernelNode',
        position: { x: 630, y: 160 },
        data: {
          title: 'Directory',
          badge: 'kind:30778',
          kind: 'directory.rs',
          status: has('nip09_ignored') ? 'warn' : 'ok',
          chips: has('nip09_ignored')
            ? ['kind:5 @ t', 'removed @ t+1']
            : [liveCount ? `${liveCount} orgs live` : 'Listed | Suspended'],
        },
      },
      {
        id: 'node-manifest',
        type: 'kernelNode',
        position: { x: 630, y: 290 },
        data: {
          title: 'Manifest',
          badge: 'kind:4777',
          kind: 'manifest.rs',
          status: has('path_traversal') ? 'blocked' : 'ok',
          chips: ['Never on relays', '3x AES-256-GCM'],
        },
      },
      {
        id: 'node-badge',
        type: 'kernelNode',
        position: { x: 950, y: 120 },
        data: {
          title: 'Badge & Roster',
          badge: '30777 · 30000',
          kind: 'badge.rs / roster.rs',
          status: has('compromised_lawyer') ? 'blocked' : 'ok',
          chips: has('compromised_lawyer')
            ? ['FORCED REVOKED', 'approval: rejected']
            : ['d="host-group"', 'cap 2000'],
        },
      },
      {
        id: 'node-lawyers-cal',
        type: 'kernelNode',
        position: { x: 950, y: 265 },
        data: {
          title: 'Lawyers & Calendar',
          badge: '31922 · 31923',
          kind: 'calendar.rs / api.rs',
          status: 'ok',
          chips: [
            liveHost?.lawyers?.length ? `${liveHost.lawyers.length} lawyers live` : '/db_api/lawyers',
            '50m slots · Busy',
          ],
        },
      },
      {
        id: 'node-bookings',
        type: 'kernelNode',
        position: { x: 1250, y: 265 },
        data: {
          title: 'Bookings & Redirect',
          badge: '/book/{id}',
          kind: 'api.rs::bookings',
          status: has('booking_screenshot') ? 'blocked' : 'ok',
          chips: has('booking_screenshot')
            ? ['SCREENSHOT RETIRED', 'https redirect only']
            : ['reserve/add_booked', 'https:// portal'],
        },
      }
    );

    edges.push(
      mkEdge('e-host-k', 'node-actor-host', 'node-kernel', { label: '30779', color: '#38bdf8' }),
      mkEdge('e-phone-k', 'node-actor-phone', 'node-kernel', { label: '4777', color: '#22d3ee' }),
      mkEdge('e-k-reg', 'node-kernel', 'node-reg', {
        label: has('api_hijack') ? 'BLOCKED' : 'verified',
        color: has('api_hijack') ? '#ff4d6d' : '#34d399',
      }),
      mkEdge('e-k-dir', 'node-kernel', 'node-directory', {
        label: has('nip09_ignored') ? 't+1 replace' : 'signed',
        color: has('nip09_ignored') ? '#f59e0b' : '#34d399',
      }),
      mkEdge('e-k-man', 'node-kernel', 'node-manifest', {
        label: has('path_traversal') ? 'bad_content' : 'sha256 ok',
        color: has('path_traversal') ? '#ff4d6d' : '#34d399',
      }),
      mkEdge('e-man-badge', 'node-manifest', 'node-badge', {
        label: has('compromised_lawyer') ? 'REVOKED' : 'badge',
        color: has('compromised_lawyer') ? '#f43f5e' : '#38bdf8',
      }),
      mkEdge('e-dir-badge', 'node-directory', 'node-badge', {
        label: 'trust',
        color: '#818cf8',
        dashed: true,
      }),
      mkEdge('e-badge-cal', 'node-badge', 'node-lawyers-cal', {
        label: 'has_badge',
        color: '#34d399',
        dashed: true,
      }),
      mkEdge('e-cal-book', 'node-lawyers-cal', 'node-bookings', {
        label: has('booking_screenshot') ? 'BLOCKED' : '50m slots',
        color: has('booking_screenshot') ? '#ff4d6d' : '#38bdf8',
      })
    );
  } else if (mode === 'protects') {
    // Compact, super-legible 3-column layout (~880px wide so fitView keeps cards BIG!)
    // Any node/edge NOT part of the current attack is greyed out (`dimmed: true`).
    const stepTarget = activeStep?.targetNode || null;
    const stepPhase = activeStep?.phase || null; // 'launch' | 'inspect' | 'blocked'
    const stepActive = Boolean(stepTarget);

    const gates = [
      { id: 'gate-nip98', col: 0, row: 0, title: 'NIP-98 & Clock', badge: 'nip98.rs', kind: 'kind:27235', hit: has('clock_skew'), chips: ['±60s window'] },
      { id: 'gate-schnorr', col: 0, row: 1, title: 'Schnorr + Origin', badge: 'api.rs', kind: 'verify_login', hit: has('replay_attack'), chips: ['server == origin'] },
      { id: 'gate-domain', col: 0, row: 2, title: 'Domain & Token', badge: 'proof.rs', kind: 'api_on_own_site', hit: has('api_hijack') || has('ssrf_cgnat'), chips: ['is_public_ip()'] },
      { id: 'gate-manifest', col: 1, row: 0, title: 'Manifest Guard', badge: 'manifest.rs', kind: 'verify_manifest', hit: has('path_traversal'), chips: ['No ../ or NaN'] },
      { id: 'gate-revoke', col: 1, row: 1, title: 'Revocation Lock', badge: 'api.rs', kind: 'verification_state', hit: has('compromised_lawyer'), chips: ['revoked locked'] },
      { id: 'gate-firsttag', col: 1, row: 2, title: 'Flood & First-Tag', badge: 'lists.rs', kind: 'Anti-Hijack', hit: has('list_flood'), chips: ['BTreeSet ≤2000'] },
    ];

    nodes.push({
      id: 'probe-attacker',
      type: 'kernelNode',
      position: { x: 0, y: 160 },
      data: {
        title: stepActive ? activeStep.label : 'Untrusted Input',
        badge:
          stepPhase === 'launch'
            ? '1 · SENDING →'
            : stepPhase === 'inspect'
              ? '2 · AT GATE'
              : stepPhase === 'blocked'
                ? `3 · BLOCKED ${activeStep.status || 401}`
                : 'Attack Surface',
        kind: stepActive ? `${activeStep.method || 'HTTP'} ${activeStep.path || ''}`.slice(0, 26) : 'HTTP / Nostr',
        status: stepActive ? 'attack' : 'warn',
        chips: stepActive ? [activeStep.countLabel || 'Live probe'] : ['Press Next ▶ below'],
      },
    });

    gates.forEach((g) => {
      const isCurrent = stepTarget === g.id;
      const dimmed = stepActive && !isCurrent;
      const gStatus = isCurrent
        ? stepPhase === 'inspect'
          ? 'warn'
          : stepPhase === 'blocked'
            ? 'blocked'
            : 'shield'
        : g.hit && !stepActive
          ? 'blocked'
          : 'shield';

      nodes.push({
        id: g.id,
        type: 'kernelNode',
        position: { x: g.col === 0 ? 310 : 620, y: 25 + g.row * 135 },
        data: {
          title: g.title,
          badge: isCurrent
            ? stepPhase === 'inspect'
              ? 'CHECKING…'
              : stepPhase === 'blocked'
                ? `✕ BLOCKED ${activeStep.status || ''}`
                : g.badge
            : g.badge,
          kind: g.kind,
          status: gStatus,
          dimmed,
          chips: g.chips,
        },
      });

      // Only draw active edges when stepping (greyed-out background edges otherwise)
      if (!stepActive || isCurrent) {
        edges.push(
          mkEdge(`e-atk-${g.id}`, 'probe-attacker', g.id, {
            label: isCurrent
              ? stepPhase === 'launch'
                ? '1. ATTACK →'
                : stepPhase === 'inspect'
                  ? '2. CHECKING'
                  : `✕ STOPPED (${activeStep.status || 401})`
              : '',
            color: isCurrent
              ? stepPhase === 'inspect'
                ? '#f59e0b'
                : '#ff4d6d'
              : g.hit
                ? '#ff4d6d'
                : '#334155',
            width: isCurrent ? 3.5 : 1.4,
            animated: isCurrent || g.hit,
            opacity: isCurrent ? 1 : 0.35,
          }),
          mkEdge(`e-${g.id}-vault`, g.id, 'vault-core', {
            label: isCurrent && stepPhase === 'blocked' ? '0 LEAKED ✓' : '',
            color: isCurrent && stepPhase === 'blocked' ? '#10b981' : '#334155',
            width: isCurrent && stepPhase === 'blocked' ? 3 : 1.2,
            dashed: isCurrent && stepPhase === 'blocked',
            animated: isCurrent && stepPhase !== 'blocked',
            opacity: isCurrent ? 1 : 0.25,
          })
        );
      }
    });

    nodes.push({
      id: 'vault-core',
      type: 'kernelNode',
      position: { x: 930, y: 160 },
      data: {
        title: 'Protected State',
        badge: stepPhase === 'blocked' ? '✓ 0 BREACHES' : '0 BREACHES',
        kind: 'Invariant Vault',
        status: 'core',
        chips: ['Deterministic', 'Byte-exact'],
      },
    });
  } else if (mode === 'connects') {
    nodes.push(
      {
        id: 'local-host',
        type: 'kernelNode',
        position: { x: 0, y: 160 },
        data: {
          title: hostName,
          badge: liveHost ? `LIVE · ${hostSlug}` : `local · ${hostSlug}`,
          kind: 'Host Backend',
          status: has('fork_drift') ? 'error' : 'core',
          chips: [`verified_by: ${trust.count}`, `relays: ${onlineRelays.length}/10`],
        },
      },
      {
        id: 'mesh-relays',
        type: 'kernelNode',
        position: { x: 310, y: 60 },
        data: {
          title: '10 Frozen Relays',
          badge: `${onlineRelays.length}/10 (${relayPct}%)`,
          kind: 'params.rs',
          status: onlineRelays.length === 0 ? 'error' : onlineRelays.length < 5 ? 'warn' : 'ok',
          chips: ['t="moreinlaw"', 'MAX_RELAYS=10'],
        },
      },
      {
        id: 'gate-nip98',
        type: 'kernelNode',
        position: { x: 310, y: 260 },
        data: {
          title: 'NIP-98 P2P Sync',
          badge: 'kind:27235 · ±60s',
          kind: 'nip98.rs',
          status: has('clock_skew') ? 'blocked' : 'ok',
          chips: ['/api/host_identity', '/federation'],
        },
      },
      {
        id: 'trust-tally',
        type: 'kernelNode',
        position: { x: 930, y: 160 },
        data: {
          title: 'Trust Tally',
          badge: `verified_by = ${trust.count}`,
          kind: 'count.rs',
          status: trust.count === 0 ? 'error' : 'core',
          chips: ['proved && active', 'excludes self'],
        },
      }
    );

    DEFAULT_PEERS.forEach((peer, idx) => {
      const online = !disabledPeers.has(peer.id);
      const counts = online && peer.proved && peer.active && !has('fork_drift');
      nodes.push({
        id: peer.id,
        type: 'kernelNode',
        position: { x: 620, y: 10 + idx * 100 },
        data: {
          title: peer.name,
          badge: !online ? 'OFFLINE (click)' : peer.proved ? 'PROVED (click)' : 'UNPROVED',
          kind: `30779:${peer.slug}`,
          status: !online ? 'offline' : peer.proved ? 'ok' : 'warn',
          chips: [counts ? '+1 trust' : '+0 trust'],
          interactive: true,
          togglePeerId: peer.id,
        },
      });

      edges.push(
        mkEdge(`e-mesh-${peer.id}`, 'mesh-relays', peer.id, {
          color: online && onlineRelays.length > 0 ? '#38bdf8' : '#334155',
          animated: online && onlineRelays.length > 0,
          dashed: !online || onlineRelays.length === 0,
        }),
        mkEdge(`e-nip98-${peer.id}`, 'gate-nip98', peer.id, {
          color: online && !has('clock_skew') ? '#a855f7' : '#ff4d6d',
          animated: online && !has('clock_skew'),
          dashed: !online || has('clock_skew'),
        }),
        mkEdge(`e-${peer.id}-tally`, peer.id, 'trust-tally', {
          label: counts ? '+1' : '0',
          color: counts ? '#34d399' : '#475569',
          animated: counts,
        })
      );
    });

    edges.push(
      mkEdge('e-local-mesh', 'local-host', 'mesh-relays', {
        label: onlineRelays.length > 0 ? `${onlineRelays.length} wss://` : 'PARTITIONED',
        color: onlineRelays.length === 0 ? '#ff4d6d' : onlineRelays.length < 5 ? '#f59e0b' : '#38bdf8',
        width: 2.5,
      }),
      mkEdge('e-local-nip98', 'local-host', 'gate-nip98', {
        label: has('clock_skew') ? 'SKEW >60s' : 'Auth: Nostr',
        color: has('clock_skew') ? '#ff4d6d' : '#a855f7',
        width: 2.5,
      })
    );
  } else {
    // WHAT-IF CHAOS LAB — dynamically generates nodes for every active preset + custom prompt!
    const activePresets = PRESET_SCENARIOS.filter((s) => activeScenarios.has(s.id));
    const totalInjected = activePresets.length + customScenarios.length;

    nodes.push(
      {
        id: 'node-kernel',
        type: 'kernelNode',
        position: { x: 430, y: 170 },
        data: {
          title: 'moreinlaw-kernel',
          badge: totalInjected === 0 ? 'NOMINAL · INJECT FAULTS' : `${totalInjected} CHAOS ACTIVE`,
          kind: 'Pure Deterministic Guard',
          status: has('fork_drift') ? 'error' : totalInjected > 0 ? 'warn' : 'core',
          chips: [
            `relays ${onlineRelays.length}/10`,
            `trust ${trust.count}`,
            has('fork_drift') ? 'FORK ISOLATED' : 'INVARIANT OK',
          ],
        },
      },
      {
        id: 'outcome-bus',
        type: 'kernelNode',
        position: { x: 830, y: 170 },
        data: {
          title: 'Network Outcome',
          badge: has('fork_drift') ? 'ISOLATED' : onlineRelays.length === 0 ? 'P2P ONLY' : 'RESILIENT',
          kind: 'Live Post-Chaos State',
          status: has('fork_drift') ? 'error' : 'ok',
          chips: [
            has('nip09_ignored') ? 't+1 replace active' : 'directory clean',
            has('compromised_lawyer') ? 'revocation locked' : 'badges valid',
          ],
        },
      }
    );

    edges.push(
      mkEdge('e-core-outcome', 'node-kernel', 'outcome-bus', {
        label: has('fork_drift') ? 'FORK DROPPED' : 'invariants held',
        color: has('fork_drift') ? '#fb923c' : '#34d399',
        width: 3,
      })
    );

    // Left column: dynamically injected scenario nodes
    const allInjections = [
      ...activePresets.map((s) => ({
        id: `inj-${s.id}`,
        title: s.label,
        badge: s.tag,
        kind: s.severity.toUpperCase(),
        status: s.severity === 'block' ? 'attack' : 'warn',
        chips: [s.action],
        color: s.color,
        edgeLabel: s.severity === 'block' ? 'BLOCKED' : s.severity === 'isolate' ? 'ISOLATED' : 'ADAPTED',
      })),
      ...customScenarios.map((c) => ({
        id: c.id,
        title: c.prompt,
        badge: 'CUSTOM WHAT-IF',
        kind: 'GENERATED',
        status: 'attack',
        chips: [c.outcome.slice(0, 42)],
        color: '#e879f9',
        edgeLabel: c.matchedIds.length ? `${c.matchedIds.length} rules hit` : 'boundary guard',
      })),
    ];

    if (allInjections.length === 0) {
      nodes.push({
        id: 'idle-hint',
        type: 'kernelNode',
        position: { x: 40, y: 170 },
        data: {
          title: 'Chaos Injector',
          badge: '0 FAULTS',
          kind: 'Click chips or type below',
          status: 'shield',
          chips: ['Try: "8 relays down"', 'Try: "SSRF 100.64.0.1"'],
        },
      });
      edges.push(
        mkEdge('e-idle-core', 'idle-hint', 'node-kernel', {
          label: 'ready',
          color: '#38bdf8',
          dashed: true,
        })
      );
    } else {
      const spacing = Math.min(115, 360 / Math.max(1, allInjections.length));
      const startY = Math.max(10, 175 - ((allInjections.length - 1) * spacing) / 2);
      allInjections.forEach((inj, i) => {
        nodes.push({
          id: inj.id,
          type: 'kernelNode',
          position: { x: 30, y: startY + i * spacing },
          data: {
            title: inj.title,
            badge: inj.badge,
            kind: inj.kind,
            status: inj.status,
            chips: inj.chips,
          },
        });
        edges.push(
          mkEdge(`e-${inj.id}-core`, inj.id, 'node-kernel', {
            label: inj.edgeLabel,
            color: inj.color,
            width: 2.5,
          })
        );
      });
    }
  }

  return {
    nodes,
    edges,
    metrics: {
      relaysOnline: onlineRelays.length,
      relaysTotal: KERNEL_CONSTANTS.defaultRelays.length,
      trustCount: trust.count,
      activeFaults: activeScenarios.size + customScenarios.length,
      integrity: has('fork_drift') ? 'FORKED' : '100%',
    },
  };
}
