// Slabstone shared storage (Vercel serverless function).
// Needs a Redis store connected to the project (Vercel → Storage → Upstash Redis / KV), which provides
// KV_REST_API_URL + KV_REST_API_TOKEN (or UPSTASH_REDIS_REST_URL/TOKEN). Optional: set SLABSTONE_KEY to require a password.
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOK = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const CH = 700000; // stay under per-value limits: the state is stored in chunks
async function redis(cmds) {
  const r = await fetch(URL_ + '/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + TOK, 'content-type': 'application/json' }, body: JSON.stringify(cmds) });
  if (!r.ok) throw new Error('redis ' + r.status);
  return r.json();
}
module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!URL_ || !TOK) return res.status(501).json({ error: 'storage not configured' });
  if (process.env.SLABSTONE_KEY && req.headers['x-slabstone-key'] !== process.env.SLABSTONE_KEY) return res.status(401).json({ error: 'password required' });
  try {
    if (req.method === 'GET') {
      const [[m]] = [await redis([['GET', 'slab:meta']])].map(x => x.map(y => y.result));
      if (!m) return res.status(200).json({ ts: 0, data: null });
      const meta = JSON.parse(m);
      const parts = (await redis(Array.from({ length: meta.n }, (_, i) => ['GET', 'slab:c' + i]))).map(x => x.result || '');
      return res.status(200).json({ ts: meta.ts, data: parts.join('') });
    }
    if (req.method === 'PUT') {
      const b = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
      if (!b || typeof b.data !== 'string') return res.status(400).json({ error: 'bad body' });
      const cur = (await redis([['GET', 'slab:meta']]))[0].result;
      const oldN = cur ? JSON.parse(cur).n : 0;
      const chunks = []; for (let i = 0; i < b.data.length; i += CH) chunks.push(b.data.slice(i, i + CH));
      const cmds = chunks.map((c, i) => ['SET', 'slab:c' + i, c]);
      for (let i = chunks.length; i < oldN; i++) cmds.push(['DEL', 'slab:c' + i]);
      cmds.push(['SET', 'slab:meta', JSON.stringify({ ts: b.ts, n: chunks.length })]);
      await redis(cmds);
      return res.status(200).json({ ok: true, ts: b.ts });
    }
    res.status(405).end();
  } catch (e) { res.status(500).json({ error: String(e.message || e) }); }
};
