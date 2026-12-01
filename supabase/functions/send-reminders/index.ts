// Smart Workspace — Supabase Edge Function: Web Push Reminders (RFC 8291 + RFC 8292, zero external deps)
// Deploy: Supabase Dashboard -> Edge Functions -> send-reminders (hoac CLI: supabase functions deploy send-reminders --no-verify-jwt)

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-cron-secret',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

const encoder = new TextEncoder();

function b64urlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function b64urlDecode(str: string): Uint8Array {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function importVapidSigningKey(publicKeyB64: string, privateKeyB64: string): Promise<CryptoKey> {
  const pubBytes = b64urlDecode(publicKeyB64.trim());
  if (pubBytes.length !== 65 || pubBytes[0] !== 0x04) {
    throw new Error('VAPID_PUBLIC_KEY phai la EC P-256 uncompressed 65 bytes.');
  }
  const x = b64urlEncode(pubBytes.slice(1, 33));
  const y = b64urlEncode(pubBytes.slice(33, 65));
  const d = privateKeyB64.trim();
  return await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x, y, d, ext: true },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
}

async function createVapidJwt(
  endpoint: string,
  subject: string,
  signingKey: CryptoKey
): Promise<string> {
  const aud = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const header = b64urlEncode(encoder.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payload = b64urlEncode(encoder.encode(JSON.stringify({ aud, exp, sub: subject })));
  const unsigned = `${header}.${payload}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, encoder.encode(unsigned))
  );
  return `${unsigned}.${b64urlEncode(sig)}`;
}

async function sendWebPushNotification(
  subscription: { endpoint: string; keys: { p256dh: string; auth: string } },
  payloadObj: Record<string, unknown>,
  vapidPublicKey: string,
  vapidSigningKey: CryptoKey,
  vapidSubject: string,
  urgency: 'normal' | 'high' = 'high'
): Promise<{ ok: boolean; status: number; expired: boolean; detail?: string }> {
  const uaPublicBytes = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);

  const uaPublicKey = await crypto.subtle.importKey(
    'raw',
    uaPublicBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const localKeyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const localPublicRaw = new Uint8Array(await crypto.subtle.exportKey('raw', localKeyPair.publicKey));
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: uaPublicKey },
    localKeyPair.privateKey,
    256
  );

  const ikmKey = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveBits']);
  const ikmInfo = concatBytes(encoder.encode('WebPush: info\0'), uaPublicBytes, localPublicRaw);
  const ikm = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: authSecret, info: ikmInfo },
    ikmKey,
    256
  );

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prkKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const cekBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('Content-Encoding: aes128gcm\0') },
    prkKey,
    128
  );
  const nonceBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('Content-Encoding: nonce\0') },
    prkKey,
    96
  );

  const cek = await crypto.subtle.importKey('raw', cekBits, 'AES-GCM', false, ['encrypt']);
  const plaintext = concatBytes(encoder.encode(JSON.stringify(payloadObj)), new Uint8Array([0x02]));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonceBits }, cek, plaintext)
  );

  const rsBytes = new Uint8Array([0x00, 0x00, 0x10, 0x00]); // 4096 big-endian
  const idlenBytes = new Uint8Array([localPublicRaw.length]); // 65
  const body = concatBytes(salt, rsBytes, idlenBytes, localPublicRaw, ciphertext);

  const jwt = await createVapidJwt(subscription.endpoint, vapidSubject, vapidSigningKey);

  const res = await fetch(subscription.endpoint, {
    method: 'POST',
    headers: {
      Authorization: `vapid t=${jwt}, k=${vapidPublicKey}`,
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      TTL: '86400',
      Urgency: urgency,
    },
    body,
  });

  if (res.ok || res.status === 201) {
    return { ok: true, status: res.status, expired: false };
  }
  const detail = await res.text().catch(() => '');
  return {
    ok: false,
    status: res.status,
    expired: res.status === 404 || res.status === 410,
    detail,
  };
}

function fmtRemainingHours(hours: number): string {
  const mins = Math.max(0, Math.round(hours * 60));
  const d = Math.floor(mins / 1440);
  const h = Math.floor((mins % 1440) / 60);
  const m = mins % 60;
  if (d > 0) return `${d} ngày ${h}g`;
  if (h > 0) return `${h}g ${m}p`;
  return `${m} phút`;
}

function fmtDateVN(iso: string): string {
  const parts = String(iso || '').split('-');
  return parts.length === 3 ? `${parts[2]}/${parts[1]}` : iso;
}

function normalizeHHMM(rawTime: string | null | undefined): string {
  const parts = String(rawTime || '00:00').trim().split(':');
  const hh = String(Math.min(23, Math.max(0, parseInt(parts[0] || '0', 10) || 0))).padStart(2, '0');
  const mm = String(Math.min(59, Math.max(0, parseInt(parts[1] || '0', 10) || 0))).padStart(2, '0');
  return `${hh}:${mm}`;
}

interface TaskRow {
  id: string;
  user_id: string;
  title: string;
  due_date: string;
  due_time: string;
  priority: number;
  done: boolean;
}

function computeReminderMilestone(task: TaskRow, nowMs: number) {
  if (task.done || !task.due_date) return null;
  const hhmm = normalizeHHMM(task.due_time);
  const deadlineMs = Date.parse(`${task.due_date}T${hhmm}:00+07:00`);
  if (Number.isNaN(deadlineMs)) return null;

  const diffHours = (deadlineMs - nowMs) / 3600000;
  if (diffHours < -24) return null; // Ignore stale tasks overdue > 24h

  const p = Number(task.priority) || 1;
  const dueStr = `${hhmm} ${fmtDateVN(task.due_date)}`;

  if (p === 1) {
    if (diffHours <= 12 && diffHours > 2) {
      return {
        marker: 'p1_12h',
        title: 'Nhắc việc (Mức 1)',
        body: `${task.title} — Còn ${fmtRemainingHours(diffHours)} (hạn ${dueStr})`,
        urgency: 'normal' as const,
        requireInteraction: false,
      };
    }
    if (diffHours <= 2 && diffHours >= 0) {
      return {
        marker: 'p1_2h',
        title: 'Sắp tới hạn (Mức 1)',
        body: `${task.title} — Chỉ còn ${fmtRemainingHours(diffHours)}!`,
        urgency: 'high' as const,
        requireInteraction: true,
      };
    }
    if (diffHours < 0) {
      return {
        marker: 'p1_overdue',
        title: 'Đã quá hạn (Mức 1)',
        body: `${task.title} — Quá hạn ${fmtRemainingHours(Math.abs(diffHours))}`,
        urgency: 'high' as const,
        requireInteraction: true,
      };
    }
    return null;
  }

  if (p === 2) {
    if (diffHours <= 24 && diffHours > 12) {
      return {
        marker: 'p2_24h',
        title: 'Cảnh báo trước 1 ngày (Mức 2)',
        body: `${task.title} — Hạn ${dueStr}`,
        urgency: 'normal' as const,
        requireInteraction: false,
      };
    }
    if (diffHours <= 12 && diffHours > 0) {
      const slot = Math.ceil(diffHours / 4) * 4; // 12, 8, 4
      return {
        marker: `p2_${slot}h`,
        title: 'Nhắc 4h/lần (Mức 2)',
        body: `${task.title} — Còn ${fmtRemainingHours(diffHours)} (chưa tick hoàn thành)`,
        urgency: 'high' as const,
        requireInteraction: true,
      };
    }
    if (diffHours <= 0) {
      return {
        marker: 'p2_0h',
        title: 'Đến hạn / Quá hạn (Mức 2)',
        body: `${task.title} — Hãy xử lý & tick hoàn thành để dừng nhắc!`,
        urgency: 'high' as const,
        requireInteraction: true,
      };
    }
    return null;
  }

  // Priority 3: 72h before; within 24h repeat every 3h (-24, -21, -18, -15, -12, -9, -6, -3, 0)
  if (diffHours <= 72 && diffHours > 24) {
    return {
      marker: 'p3_72h',
      title: 'Cảnh báo sớm 3 ngày (Mức 3)',
      body: `${task.title} — Cực kì quan trọng (hạn ${dueStr})`,
      urgency: 'normal' as const,
      requireInteraction: false,
    };
  }
  if (diffHours <= 24 && diffHours > 0) {
    const slot = Math.ceil(diffHours / 3) * 3; // 24, 21, 18, 15, 12, 9, 6, 3
    return {
      marker: `p3_${slot}h`,
      title: 'KHẨN CẤP 3h/lần (Mức 3)',
      body: `${task.title} — Còn ${fmtRemainingHours(diffHours)} (chưa tick hoàn thành!)`,
      urgency: 'high' as const,
      requireInteraction: true,
    };
  }
  if (diffHours <= 0) {
    return {
      marker: 'p3_0h',
      title: 'QUÁ HẠN KHẨN CẤP (Mức 3)',
      body: `${task.title} — Đã quá hạn, vào app tick hoàn thành ngay!`,
      urgency: 'high' as const,
      requireInteraction: true,
    };
  }
  return null;
}

function parseSubscription(raw: string | null | undefined) {
  if (!raw) return null;
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj.endpoint === 'string' && obj.keys?.p256dh && obj.keys?.auth) {
      return obj as { endpoint: string; keys: { p256dh: string; auth: string } };
    }
  } catch (_e) {}
  return null;
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  try {
    const SUPABASE_URL = Deno.env.get('SUPABASE_URL') || '';
    const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') || '';
    const VAPID_PUBLIC_KEY = Deno.env.get('VAPID_PUBLIC_KEY') || '';
    const VAPID_PRIVATE_KEY = Deno.env.get('VAPID_PRIVATE_KEY') || '';
    const VAPID_SUBJECT = Deno.env.get('VAPID_SUBJECT') || 'mailto:smartworkspace@example.com';
    const CRON_SECRET = Deno.env.get('CRON_SECRET') || '';

    if (!SUPABASE_URL || !SERVICE_KEY || !VAPID_PUBLIC_KEY || !VAPID_PRIVATE_KEY) {
      return new Response(
        JSON.stringify({ error: 'Thiếu biến môi trường VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY / SUPABASE_SERVICE_ROLE_KEY trong Supabase Secrets.' }),
        { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    const vapidSigningKey = await importVapidSigningKey(VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);

    let bodyJson: Record<string, unknown> = {};
    try {
      bodyJson = await req.json();
    } catch (_e) {}

    // Mode 1: Authenticated user testing push notification directly from browser/PWA
    if (bodyJson?.action === 'test') {
      const authHeader = req.headers.get('Authorization') || '';
      const userRes = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
        headers: { apikey: SERVICE_KEY, Authorization: authHeader },
      });
      if (!userRes.ok) {
        return new Response(JSON.stringify({ error: 'Phiên đăng nhập không hợp lệ.' }), {
          status: 401,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' },
        });
      }
      const user = await userRes.json();
      const sub = bodyJson.subscription as { endpoint: string; keys: { p256dh: string; auth: string } } | undefined;
      if (!sub?.endpoint || !sub.keys?.p256dh || !sub.keys?.auth) {
        return new Response(JSON.stringify({ error: 'Thiếu PushSubscription hợp lệ.' }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' },
        });
      }
      const pushRes = await sendWebPushNotification(
        sub,
        {
          title: 'Smart Workspace — Kết nối thành công!',
          body: 'Thông báo đẩy về điện thoại đã sẵn sàng theo quy tắc 3 mức độ.',
          tag: 'sw-test-' + user.id,
          url: './',
          requireInteraction: false,
        },
        VAPID_PUBLIC_KEY,
        vapidSigningKey,
        VAPID_SUBJECT,
        'high'
      );
      return new Response(JSON.stringify({ ok: pushRes.ok, status: pushRes.status, detail: pushRes.detail }), {
        status: pushRes.ok ? 200 : 502,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      });
    }

    // Mode 2: Scheduled Cron sweep (requires CRON_SECRET or SERVICE_ROLE_KEY)
    const authHdr = req.headers.get('Authorization') || '';
    const cronHdr = req.headers.get('x-cron-secret') || '';
    const authorizedCron =
      (CRON_SECRET && cronHdr === CRON_SECRET) ||
      authHdr === `Bearer ${SERVICE_KEY}`;
    if (!authorizedCron) {
      return new Response(JSON.stringify({ error: 'Unauthorized cron caller' }), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      });
    }

    const dbHeaders = {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`,
      'Content-Type': 'application/json',
    };

    const [tasksRes, devicesRes, logsRes] = await Promise.all([
      fetch(`${SUPABASE_URL}/rest/v1/tasks?done=eq.false&select=id,user_id,title,due_date,due_time,priority,done`, { headers: dbHeaders }),
      fetch(`${SUPABASE_URL}/rest/v1/user_devices?fcm_token=not.is.null&select=id,user_id,platform,fcm_token`, { headers: dbHeaders }),
      fetch(`${SUPABASE_URL}/rest/v1/notification_logs?select=user_id,task_id,marker`, { headers: dbHeaders }),
    ]);

    if (!tasksRes.ok || !devicesRes.ok || !logsRes.ok) {
      throw new Error('Không đọc được dữ liệu tasks / user_devices / notification_logs.');
    }

    const tasks: TaskRow[] = await tasksRes.json();
    const devices: Array<{ id: string; user_id: string; platform: string; fcm_token: string }> = await devicesRes.json();
    const sentLogs: Array<{ user_id: string; task_id: string; marker: string }> = await logsRes.json();

    const sentSet = new Set(sentLogs.map(l => `${l.user_id}::${l.task_id}::${l.marker}`));
    const devicesByUser = new Map<string, Array<{ id: string; sub: { endpoint: string; keys: { p256dh: string; auth: string } } }>>();
    for (const dev of devices) {
      const sub = parseSubscription(dev.fcm_token);
      if (!sub) continue;
      const arr = devicesByUser.get(dev.user_id) || [];
      arr.push({ id: dev.id, sub });
      devicesByUser.set(dev.user_id, arr);
    }

    const nowMs = Date.now();
    let sentCount = 0;
    let skippedCount = 0;
    const expiredDeviceIds: string[] = [];

    for (const task of tasks) {
      const milestone = computeReminderMilestone(task, nowMs);
      if (!milestone) continue;
      const logKey = `${task.user_id}::${task.id}::${milestone.marker}`;
      if (sentSet.has(logKey)) {
        skippedCount++;
        continue;
      }
      const userSubs = devicesByUser.get(task.user_id);
      if (!userSubs || !userSubs.length) continue;

      let deliveredAny = false;
      for (const dev of userSubs) {
        const res = await sendWebPushNotification(
          dev.sub,
          {
            title: milestone.title,
            body: milestone.body,
            tag: `sw-${task.id}-${milestone.marker}`,
            url: './',
            requireInteraction: milestone.requireInteraction,
          },
          VAPID_PUBLIC_KEY,
          vapidSigningKey,
          VAPID_SUBJECT,
          milestone.urgency
        );
        if (res.ok) {
          deliveredAny = true;
        } else if (res.expired) {
          expiredDeviceIds.push(dev.id);
        }
      }

      if (deliveredAny) {
        sentSet.add(logKey);
        sentCount++;
        await fetch(`${SUPABASE_URL}/rest/v1/notification_logs`, {
          method: 'POST',
          headers: { ...dbHeaders, Prefer: 'resolution=ignore-duplicates' },
          body: JSON.stringify({ user_id: task.user_id, task_id: task.id, marker: milestone.marker }),
        });
      }
    }

    for (const devId of expiredDeviceIds) {
      await fetch(`${SUPABASE_URL}/rest/v1/user_devices?id=eq.${devId}`, {
        method: 'DELETE',
        headers: dbHeaders,
      });
    }

    return new Response(
      JSON.stringify({ ok: true, sentCount, skippedCount, cleanedExpiredDevices: expiredDeviceIds.length }),
      { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  } catch (err) {
    return new Response(
      JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
});
