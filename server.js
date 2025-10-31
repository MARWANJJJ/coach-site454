require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();

// ============================================
// 🔑 متغيرات البيئة (Environment Variables)
// ============================================
const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET || 'supersecret_test_jwt';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'aya83493@gmail.com';
const ADMIN_PASS = process.env.ADMIN_PASS || 'panda9994440';
const NODE_ENV = process.env.NODE_ENV || 'development';

// ============================================
// ملاحظات مهمة - أضف هذه المتغيرات في Railway/Vercel:
// ============================================
// DATABASE_URL = postgresql://user:password@host:port/database
// JWT_SECRET = your-super-secret-key-here
// ADMIN_EMAIL = aya83493@gmail.com
// ADMIN_PASS = your-admin-password
// NODE_ENV = production
// PORT = 3000 (أو الرقم اللي تختاره)

if (!DATABASE_URL) {
  console.error('❌ خطأ: DATABASE_URL لم يتم تعيينه في متغيرات البيئة');
  process.exit(1);
}

// إعداد الاتصال بقاعدة البيانات
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 15000,
});

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use(helmet());
app.set('trust proxy', 1);

// إنشاء الجداول
(async () => {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        name TEXT,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS subscriptions (
        id SERIAL PRIMARY KEY,
        email TEXT NOT NULL,
        full_name TEXT NOT NULL,
        phone TEXT NOT NULL,
        package TEXT NOT NULL,
        duration TEXT NOT NULL,
        price TEXT NOT NULL,
        training_days TEXT NOT NULL,
        weight TEXT NOT NULL,
        goal TEXT NOT NULL,
        injuries TEXT,
        body_photo BYTEA,
        transaction_id TEXT NOT NULL UNIQUE,
        transaction_photo BYTEA,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP,
        UNIQUE(email, package, duration)
      );
    `);

    // Create indexes
    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_subscriptions_email ON subscriptions(email);
      CREATE INDEX IF NOT EXISTS idx_subscriptions_status ON subscriptions(status);
      CREATE INDEX IF NOT EXISTS idx_subscriptions_phone ON subscriptions(phone);
      CREATE INDEX IF NOT EXISTS idx_subscriptions_full_name ON subscriptions(full_name);
    `);

    // تحقق من وجود المدير
    const adminExists = await pool.query(
      'SELECT * FROM users WHERE email = $1 AND role = $2',
      [ADMIN_EMAIL, 'admin']
    );

    if (adminExists.rows.length === 0) {
      const hashedPass = await bcrypt.hash(ADMIN_PASS, 10);
      await pool.query(
        'INSERT INTO users (email, name, password, role) VALUES ($1, $2, $3, $4)',
        [ADMIN_EMAIL, 'مروان - مدير', hashedPass, 'admin']
      );
      console.log('✅ تم إنشاء حساب المدير تلقائياً');
    }

    console.log('✅ جداول قاعدة البيانات جاهزة');
  } catch (err) {
    console.error('❌ خطأ في إنشاء الجداول:', err);
  }
})();

// Rate Limiter
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 6,
  message: { ok: false, message: 'محاولات دخول كثيرة، حاول لاحقاً' },
});

const subscriptionLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  message: { ok: false, message: 'عدد طلبات كثير، حاول لاحقاً' },
});

// Middleware للتحقق من التوكن
function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const parts = auth.split(' ');
  
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return res.status(401).json({ ok: false, message: 'missing token' });
  }
  
  try {
    const payload = jwt.verify(parts[1], JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ ok: false, message: 'invalid token' });
  }
}

// Middleware للتحقق من الأدمن
function requireAdmin(req, res, next) {
  const payload = req.user || {};
  if (payload.role !== 'admin') {
    return res.status(403).json({ ok: false, message: 'forbidden' });
  }
  next();
}

// تسجيل دخول موحد
app.post('/api/users/login', authLimiter, async (req, res) => {
  const { email, password } = req.body || {};

  if (!email || !password) {
    return res.status(400).json({ 
      ok: false, 
      message: 'البريد الإلكتروني وكلمة المرور مطلوبة' 
    });
  }

  if (!email.includes('@')) {
    return res.status(400).json({ 
      ok: false, 
      message: 'البريد الإلكتروني غير صحيح' 
    });
  }

  try {
    const result = await pool.query(
      'SELECT * FROM users WHERE email = $1',
      [email.toLowerCase()]
    );

    const user = result.rows[0];
    if (!user) {
      return res.status(401).json({ 
        ok: false, 
        message: 'بيانات دخول غير صحيحة' 
      });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ 
        ok: false, 
        message: 'بيانات دخول غير صحيحة' 
      });
    }

    const token = jwt.sign(
      { 
        email: user.email, 
        id: user.id, 
        role: user.role, 
        name: user.name 
      },
      JWT_SECRET, 
      { expiresIn: '24h' }
    );

    res.json({ 
      ok: true, 
      token, 
      role: user.role,
      name: user.name,
      email: user.email,
      message: user.role === 'admin' ? '🔐 مرحباً أيها المدير!' : '✅ مرحباً!'
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// تسجيل مستخدم جديد
app.post('/api/users/register', async (req, res) => {
  const { email, password, name } = req.body || {};

  if (!email || !password) {
    return res.status(400).json({ 
      ok: false, 
      message: 'البريد الإلكتروني وكلمة المرور مطلوبة' 
    });
  }

  if (password.length < 6) {
    return res.status(400).json({ 
      ok: false, 
      message: 'كلمة المرور يجب أن تكون 6 أحرف على الأقل' 
    });
  }

  if (!email.includes('@')) {
    return res.status(400).json({ 
      ok: false, 
      message: 'البريد الإلكتروني غير صحيح' 
    });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    const role = 'user';

    const result = await pool.query(
      'INSERT INTO users (email, name, password, role) VALUES ($1, $2, $3, $4) RETURNING *',
      [email.toLowerCase(), name || 'مستخدم', hashed, role]
    );

    const user = result.rows[0];
    const token = jwt.sign(
      { email: user.email, id: user.id, role: user.role, name: user.name },
      JWT_SECRET, 
      { expiresIn: '24h' }
    );

    res.status(201).json({ 
      ok: true, 
      token, 
      role: user.role,
      message: '✅ تم إنشاء الحساب بنجاح!'
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ 
        ok: false, 
        message: 'البريد الإلكتروني مسجل بالفعل' 
      });
    }
    console.error('Register error:', err);
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// التحقق من صحة الصورة
function validateImage(base64String, maxSizeMB = 5) {
  if (!base64String || typeof base64String !== 'string') {
    return { valid: false, error: 'صورة غير صحيحة' };
  }

  const base64Data = base64String.split(',')[1] || base64String;
  const sizeInBytes = Buffer.byteLength(base64Data, 'base64');
  const sizeInMB = sizeInBytes / (1024 * 1024);

  if (sizeInMB > maxSizeMB) {
    return { valid: false, error: `حجم الصورة يجب أن يكون أقل من ${maxSizeMB}MB` };
  }

  return { valid: true };
}

// إنشاء اشتراك جديد
app.post('/api/subscriptions', subscriptionLimiter, async (req, res) => {
  const { 
    email, fullName, phone, package: pkg, duration, price,
    trainingDays, weight, goal, injuries,
    bodyPhoto, transactionId, transactionPhoto
  } = req.body;

  // Validation
  if (!email || !fullName || !phone || !pkg || !duration || !price || 
      !trainingDays || !weight || !goal || !transactionId || !bodyPhoto || !transactionPhoto) {
    return res.status(400).json({ ok: false, message: 'جميع الحقول مطلوبة' });
  }

  // التحقق من صحة الصور
  const bodyValidation = validateImage(bodyPhoto);
  const transferValidation = validateImage(transactionPhoto);

  if (!bodyValidation.valid) {
    return res.status(400).json({ ok: false, message: bodyValidation.error });
  }

  if (!transferValidation.valid) {
    return res.status(400).json({ ok: false, message: transferValidation.error });
  }

  // التحقق من صحة البيانات
  if (!/^\d{10,}$/.test(phone.replace(/[^\d]/g, ''))) {
    return res.status(400).json({ ok: false, message: 'رقم الموبايل غير صحيح' });
  }

  if (!/^\d+$/.test(weight)) {
    return res.status(400).json({ ok: false, message: 'الوزن يجب أن يكون رقماً' });
  }

  try {
    const result = await pool.query(
      `INSERT INTO subscriptions (
        email, full_name, phone, package, duration, price, 
        training_days, weight, goal, injuries, body_photo, 
        transaction_id, transaction_photo
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       RETURNING *`,
      [
        email.toLowerCase(), 
        fullName, 
        phone, 
        pkg, 
        duration, 
        price,
        trainingDays, 
        weight, 
        goal, 
        injuries || 'لا توجد',
        bodyPhoto ? Buffer.from(bodyPhoto.split(',')[1] || bodyPhoto, 'base64') : null,
        transactionId,
        transactionPhoto ? Buffer.from(transactionPhoto.split(',')[1] || transactionPhoto, 'base64') : null
      ]
    );

    res.status(201).json({ ok: true, entry: result.rows[0], message: '✅ تم حفظ الطلب بنجاح' });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ 
        ok: false, 
        message: 'لديك طلب معلق بنفس الباقة' 
      });
    }
    console.error('Insert error:', err);
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// عرض الصور
app.get('/api/subscriptions/:id/images', requireAuth, requireAdmin, async (req, res) => {
  const { id } = req.params;
  const { type } = req.query;

  try {
    const result = await pool.query(
      `SELECT body_photo, transaction_photo FROM subscriptions WHERE id = $1`,
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ ok: false, message: 'الطلب غير موجود' });
    }

    const photoData = type === 'transfer' 
      ? result.rows[0].transaction_photo 
      : result.rows[0].body_photo;

    if (!photoData) {
      return res.status(404).json({ ok: false, message: 'الصورة غير موجودة' });
    }

    const base64 = photoData.toString('base64');
    res.json({ ok: true, image: `data:image/jpeg;base64,${base64}` });
  } catch (err) {
    console.error('Image fetch error:', err);
    res.status(500).json({ ok: false, message: 'خطأ في جلب الصورة' });
  }
});

// عرض اشتراكات المستخدم الحالي
app.get('/api/subscriptions/me', requireAuth, async (req, res) => {
  const email = req.user.email;
  try {
    const result = await pool.query(
      `SELECT id, email, full_name, phone, package, duration, price, 
              training_days, weight, goal, injuries, status, created_at 
       FROM subscriptions WHERE email = $1 ORDER BY created_at DESC`,
      [email.toLowerCase()]
    );
    res.json({ ok: true, list: result.rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// عرض كل الاشتراكات (أدمن فقط) مع معلومات الصور
app.get('/api/subscriptions', requireAuth, requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT 
        id, email, full_name, phone, package, duration, price, 
        training_days, weight, goal, injuries, transaction_id, status, 
        created_at, 
        CASE WHEN body_photo IS NOT NULL THEN true ELSE false END as has_body_photo,
        CASE WHEN transaction_photo IS NOT NULL THEN true ELSE false END as has_transaction_photo
       FROM subscriptions ORDER BY created_at DESC LIMIT 100`
    );
    res.json({ ok: true, list: result.rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// تحديث حالة اشتراك (أدمن فقط)
app.post('/api/subscriptions/:id/status', requireAuth, requireAdmin, async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!['pending', 'accepted', 'rejected'].includes(status)) {
    return res.status(400).json({ ok: false, message: 'invalid status' });
  }

  try {
    const result = await pool.query(
      `UPDATE subscriptions SET status=$1, updated_at=NOW() WHERE id=$2 RETURNING *`,
      [status, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ ok: false, message: 'الطلب غير موجود' });
    }

    res.json({ ok: true, entry: result.rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// اختبار السيرفر
app.get('/api/ping', (req, res) => res.json({ ok: true, message: 'Server is running' }));

// تشغيل السيرفر
app.listen(PORT, () => {
  console.log(`✅ السيرفر يعمل على http://localhost:${PORT}`);
  console.log(`🌍 البيئة: ${NODE_ENV}`);
  console.log(`🔐 بيانات المدير: ${ADMIN_EMAIL}`);
});