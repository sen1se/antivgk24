// Vercel Serverless Function: /api/status
// Supports Upstash Redis (via UPSTASH_REDIS_REST_URL & UPSTASH_REDIS_REST_TOKEN)
// with an in-memory fallback for quick testing.

const DEFAULT_USER = 'vely242';
const DEFAULT_SECRET = 'vely242_9fK3mP8xQ2vL7nR4wZ6tB1yH5jC0dN8sG3pW9qX2kM4z'; // 53 chars
let memoryStatus = 'server_on';

async function getStatus() {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;

  if (url && token) {
    const res = await fetch(`${url}/get/antivgk_server_status`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store'
    });
    if (res.ok) {
      const data = await res.json();
      if (data.result === 'server_on' || data.result === 'server_off') {
        return data.result;
      }
    }
    return 'server_on';
  }
  return memoryStatus;
}

async function setStatus(newStatus) {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;

  if (url && token) {
    await fetch(`${url}/set/antivgk_server_status/${newStatus}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` }
    });
  } else {
    memoryStatus = newStatus;
  }
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');

  if (req.method === 'GET') {
    const status = await getStatus();
    return res.status(200).json({ status });
  }

  if (req.method === 'POST') {
    const adminUser = process.env.ADMIN_USER || DEFAULT_USER;
    const adminSecret = process.env.ADMIN_SECRET || DEFAULT_SECRET;
    const providedUser = req.headers['x-admin-user'] || req.body?.username || '';
    const providedSecret = req.headers['x-admin-secret'] || req.body?.secret || '';

    if (providedUser !== adminUser || providedSecret !== adminSecret) {
      return res.status(401).json({ error: 'Hatalı kullanıcı adı veya şifre!' });
    }

    if (req.body?.action === 'login') {
      const status = await getStatus();
      return res.status(200).json({ ok: true, status });
    }

    const { status } = req.body || {};
    if (status !== 'server_on' && status !== 'server_off') {
      return res.status(400).json({ error: 'Invalid status. Use server_on or server_off.' });
    }

    await setStatus(status);
    return res.status(200).json({ status, ok: true });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
