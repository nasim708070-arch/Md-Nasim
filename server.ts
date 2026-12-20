import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(__dirname, 'data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');

interface MemberRecord {
  id: string;
  name: string;
  role: string;
  phone: string;
  photo: string;
}

interface EntryRecord {
  id: string;
  date: string;
  day: string;
  bigha: number;
  katha: number;
  location: string;
  owner: string;
  crop: string;
  note: string;
  paymentStatus: 'clear' | 'due';
  workerIds: string[];
}

interface AppDataPayload {
  members: MemberRecord[];
  entries: EntryRecord[];
}

interface AuthConfig {
  phone: string;
  passwordHash: string;
}

interface StoreFile {
  initialized: boolean;
  updatedAt: string;
  data: AppDataPayload | null;
  auth: AuthConfig | null;
}

const VALID_DAYS = new Set(['শনি', 'রবি', 'সোম', 'মঙ্গল', 'বুধ', 'বৃহঃ', 'শুক্র']);
const BN_DAYS = ['রবি', 'সোম', 'মঙ্গল', 'বুধ', 'বৃহঃ', 'শুক্র', 'শনি'];

// Ephemeral in-memory admin session tokens (active only when admin lock is configured)
const activeSessions = new Set<string>();

function sanitizeId(raw: unknown, prefix: string): string {
  const s = String(raw || '').trim();
  if (s && s.length <= 64 && /^[a-zA-Z0-9_-]+$/.test(s)) return s;
  return `${prefix}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
}

function getBnDayFromIso(dateStr: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr);
  if (!m) return 'শনি';
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  if (Number.isNaN(d.getTime())) return 'শনি';
  return BN_DAYS[d.getDay()] || 'শনি';
}

function sanitizePhoto(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const s = raw.trim();
  if (!s) return '';
  // Allow compressed base64 images, relative asset paths, or http/https URLs only
  if (
    /^data:image\/(jpeg|jpg|png|webp|gif);base64,/i.test(s) ||
    s.startsWith('/') ||
    /^https?:\/\//i.test(s)
  ) {
    return s.slice(0, 400_000);
  }
  return '';
}

function validateDataPayload(raw: unknown): AppDataPayload | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (!Array.isArray(obj.members) || !Array.isArray(obj.entries)) return null;

  const members: MemberRecord[] = [];
  const seenMemberIds = new Set<string>();
  for (const item of obj.members.slice(0, 500)) {
    if (!item || typeof item !== 'object') continue;
    const m = item as Record<string, unknown>;
    const name = String(m.name || '').trim().slice(0, 80);
    if (!name) continue;
    let id = sanitizeId(m.id, 'm');
    if (seenMemberIds.has(id)) id = sanitizeId('', 'm');
    seenMemberIds.add(id);
    members.push({
      id,
      name,
      role: String(m.role || '').trim().slice(0, 50) || 'Team Member',
      phone: String(m.phone || '').trim().slice(0, 30),
      photo: sanitizePhoto(m.photo),
    });
  }

  const entries: EntryRecord[] = [];
  const seenEntryIds = new Set<string>();
  for (const item of obj.entries.slice(0, 2000)) {
    if (!item || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    const date = String(e.date || '').trim().slice(0, 20);
    if (!date) continue;
    let id = sanitizeId(e.id, 'e');
    if (seenEntryIds.has(id)) id = sanitizeId('', 'e');
    seenEntryIds.add(id);
    const rawDay = String(e.day || '').trim();
    const day = VALID_DAYS.has(rawDay) ? rawDay : getBnDayFromIso(date);
    const rawBigha = Math.max(0, Number(e.bigha) || 0);
    const rawKatha = Math.max(0, Number(e.katha) || 0);
    const totalK = rawBigha * 20 + rawKatha;
    const bigha = Math.floor(totalK / 20);
    const katha = Math.round((totalK - bigha * 20) * 10) / 10;
    const workerIds = Array.isArray(e.workerIds)
      ? Array.from(new Set(e.workerIds.map((w) => String(w || '').trim()).filter(Boolean))).slice(0, 200)
      : [];

    entries.push({
      id,
      date,
      day,
      bigha,
      katha,
      location: String(e.location || '').trim().slice(0, 120),
      owner: String(e.owner || '').trim().slice(0, 100),
      crop: String(e.crop || '').trim().slice(0, 80),
      note: String(e.note || '').trim().slice(0, 200),
      paymentStatus: e.paymentStatus === 'due' ? 'due' : 'clear',
      workerIds,
    });
  }

  return { members, entries };
}

function normalizePhone(raw: unknown): string {
  const enDigits: Record<string, string> = {
    '০': '0', '১': '1', '২': '2', '৩': '3', '৪': '4',
    '৫': '5', '৬': '6', '৭': '7', '৮': '8', '৯': '9',
  };
  return String(raw || '')
    .replace(/[০-৯]/g, (d) => enDigits[d] || d)
    .replace(/[^0-9+]/g, '')
    .slice(0, 24);
}

function ensureStoreDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function readStore(): StoreFile {
  try {
    if (fs.existsSync(STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8')) as Partial<StoreFile>;
      const validData = parsed.data ? validateDataPayload(parsed.data) : null;
      const validAuth =
        parsed.auth &&
        typeof parsed.auth === 'object' &&
        typeof parsed.auth.phone === 'string' &&
        typeof parsed.auth.passwordHash === 'string' &&
        parsed.auth.phone.length > 0 &&
        parsed.auth.passwordHash.length > 0
          ? { phone: parsed.auth.phone, passwordHash: parsed.auth.passwordHash }
          : null;
      return {
        initialized: Boolean(parsed.initialized && validData),
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : '',
        data: validData,
        auth: validAuth,
      };
    }
  } catch (err) {
    console.error('Failed to read store.json:', err);
  }
  return { initialized: false, updatedAt: '', data: null, auth: null };
}

function writeStore(store: StoreFile): void {
  ensureStoreDir();
  const tmpPath = `${STORE_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tmpPath, STORE_PATH);
}

function getBearerToken(req: Request): string {
  const hdr = req.headers.authorization || '';
  if (hdr.startsWith('Bearer ')) return hdr.slice(7).trim();
  return '';
}

function isAuthorized(req: Request, store: StoreFile): boolean {
  if (!store.auth) return true;
  const token = getBearerToken(req);
  return Boolean(token && activeSessions.has(token));
}

function hashEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '8mb' }));

  // Prevent browser/proxy caching on API responses so all visitors get live admin updates
  app.use('/api', (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
  });

  app.get('/api/data', (_req: Request, res: Response) => {
    const store = readStore();
    res.json({
      initialized: store.initialized,
      updatedAt: store.updatedAt,
      data: store.data,
      lockEnabled: Boolean(store.auth),
      lockPhone: store.auth ? store.auth.phone : '',
    });
  });

  app.post('/api/data', (req: Request, res: Response) => {
    const store = readStore();
    if (!isAuthorized(req, store)) {
      res.status(401).json({ error: 'অনুমতি নেই। অনুগ্রহ করে আবার এডমিন লগইন করুন।' });
      return;
    }

    const validated = validateDataPayload(req.body?.data ?? req.body);
    if (!validated) {
      res.status(400).json({ error: 'তথ্যের ফরম্যাট সঠিক নয়।' });
      return;
    }

    const nextStore: StoreFile = {
      initialized: true,
      updatedAt: new Date().toISOString(),
      data: validated,
      auth: store.auth,
    };

    try {
      writeStore(nextStore);
      res.json({ ok: true, updatedAt: nextStore.updatedAt, data: validated });
    } catch (err) {
      console.error('Failed to write store.json:', err);
      res.status(500).json({ error: 'সার্ভারে তথ্য সংরক্ষণ করা যায়নি।' });
    }
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const store = readStore();
    if (!store.auth) {
      res.json({ ok: true, lockEnabled: false, token: '' });
      return;
    }

    const phone = normalizePhone(req.body?.phone);
    const passwordHash = String(req.body?.passwordHash || '').trim();
    if (!phone || !passwordHash || phone !== normalizePhone(store.auth.phone) || !hashEqual(passwordHash, store.auth.passwordHash)) {
      res.status(401).json({ error: 'মোবাইল নাম্বার বা পাসওয়ার্ড সঠিক নয়।' });
      return;
    }

    const token = crypto.randomBytes(24).toString('hex');
    activeSessions.add(token);
    res.json({ ok: true, lockEnabled: true, token });
  });

  app.post('/api/auth/set', (req: Request, res: Response) => {
    const store = readStore();
    if (!isAuthorized(req, store)) {
      res.status(401).json({ error: 'অনুমতি নেই। অনুগ্রহ করে আগে লগইন করুন।' });
      return;
    }

    const phone = normalizePhone(req.body?.phone);
    const passwordHash = String(req.body?.passwordHash || '').trim();
    if (!phone || passwordHash.length < 32) {
      res.status(400).json({ error: 'সঠিক মোবাইল নাম্বার ও পাসওয়ার্ড দিন।' });
      return;
    }

    const token = crypto.randomBytes(24).toString('hex');
    activeSessions.clear();
    activeSessions.add(token);

    const nextStore: StoreFile = {
      initialized: store.initialized,
      updatedAt: new Date().toISOString(),
      data: store.data,
      auth: { phone, passwordHash },
    };

    try {
      writeStore(nextStore);
      res.json({ ok: true, lockEnabled: true, lockPhone: phone, token });
    } catch (err) {
      console.error('Failed to update auth config:', err);
      res.status(500).json({ error: 'সিকিউরিটি সেটিংস সংরক্ষণ করা যায়নি।' });
    }
  });

  app.post('/api/auth/clear', (req: Request, res: Response) => {
    const store = readStore();
    if (!isAuthorized(req, store)) {
      res.status(401).json({ error: 'অনুমতি নেই। অনুগ্রহ করে আগে লগইন করুন।' });
      return;
    }

    activeSessions.clear();
    const nextStore: StoreFile = {
      initialized: store.initialized,
      updatedAt: new Date().toISOString(),
      data: store.data,
      auth: null,
    };

    try {
      writeStore(nextStore);
      res.json({ ok: true, lockEnabled: false });
    } catch (err) {
      console.error('Failed to clear auth config:', err);
      res.status(500).json({ error: 'লক মুছে ফেলা যায়নি।' });
    }
  });

  if (IS_PROD) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir, { index: false }));
    app.use((req: Request, res: Response, next: NextFunction) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'Not found' });
        return;
      }
      if (req.method !== 'GET') {
        next();
        return;
      }
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build not found');
      }
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`বাঘো পাড়া ঠিকেবাহিনী server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Server failed to start:', err);
  process.exit(1);
});
