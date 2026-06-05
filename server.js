const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const Stripe = require('stripe');
require('dotenv').config();

const app = express();
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY);
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

app.use(cors({ origin: process.env.FRONTEND_URL || '*' }));

// Raw body needed for Stripe webhooks
app.use('/webhook', express.raw({ type: 'application/json' }));
app.use(express.json());

/* ══════════════════════════════════════
   MIDDLEWARE — verify JWT
══════════════════════════════════════ */
function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No autorizado' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token inválido' });
  }
}

/* ══════════════════════════════════════
   AUTH — REGISTER
══════════════════════════════════════ */
app.post('/auth/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'Faltan campos' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Contraseña muy corta' });

  // Check duplicate
  const { data: existing } = await supabase
    .from('users').select('id').eq('email', email).single();
  if (existing)
    return res.status(409).json({ error: 'El correo ya está registrado' });

  const hash = await bcrypt.hash(password, 10);

  // Create Stripe customer
  const customer = await stripe.customers.create({ email, name });

  const { data: user, error } = await supabase
    .from('users')
    .insert({ name, email, password_hash: hash, stripe_customer_id: customer.id, subscribed: false })
    .select().single();

  if (error) return res.status(500).json({ error: 'Error al crear usuario' });

  const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, subscribed: user.subscribed } });
});

/* ══════════════════════════════════════
   AUTH — LOGIN
══════════════════════════════════════ */
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Faltan campos' });

  const { data: user } = await supabase
    .from('users').select('*').eq('email', email).single();
  if (!user)
    return res.status(401).json({ error: 'Correo o contraseña incorrectos' });

  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid)
    return res.status(401).json({ error: 'Correo o contraseña incorrectos' });

  const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, subscribed: user.subscribed } });
});

/* ══════════════════════════════════════
   AUTH — GET ME
══════════════════════════════════════ */
app.get('/auth/me', auth, async (req, res) => {
  const { data: user } = await supabase
    .from('users').select('id, name, email, subscribed').eq('id', req.user.id).single();
  if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
  res.json({ user });
});

/* ══════════════════════════════════════
   STRIPE — Create Payment Intent ($85 MXN)
══════════════════════════════════════ */
app.post('/subscribe/create-intent', auth, async (req, res) => {
  const { data: user } = await supabase
    .from('users').select('*').eq('id', req.user.id).single();
  if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });
  if (user.subscribed) return res.status(400).json({ error: 'Ya estás suscrito' });

  try {
    // Create or get subscription via PaymentIntent
    const paymentIntent = await stripe.paymentIntents.create({
      amount: 8500,           // 8500 centavos = $85.00 MXN
      currency: 'mxn',
      customer: user.stripe_customer_id,
      metadata: { user_id: user.id, plan: 'monthly_85mxn' },
      description: 'QuantumStream Premium — $85 MXN/mes',
      automatic_payment_methods: { enabled: true },
    });

    res.json({ clientSecret: paymentIntent.client_secret });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ══════════════════════════════════════
   STRIPE — Confirm subscription manually
   (called after successful payment on frontend)
══════════════════════════════════════ */
app.post('/subscribe/confirm', auth, async (req, res) => {
  const { paymentIntentId } = req.body;
  try {
    const pi = await stripe.paymentIntents.retrieve(paymentIntentId);
    if (pi.status !== 'succeeded')
      return res.status(400).json({ error: 'Pago no completado' });
    if (pi.metadata.user_id !== String(req.user.id))
      return res.status(403).json({ error: 'No autorizado' });

    await supabase.from('users')
      .update({ subscribed: true, subscribed_at: new Date().toISOString(), stripe_payment_intent: paymentIntentId })
      .eq('id', req.user.id);

    // Log payment
    await supabase.from('payments').insert({
      user_id: req.user.id,
      amount: 8500,
      currency: 'mxn',
      stripe_payment_intent: paymentIntentId,
      status: 'succeeded'
    });

    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ══════════════════════════════════════
   STRIPE WEBHOOK
   (set endpoint in Stripe dashboard)
══════════════════════════════════════ */
app.post('/webhook', async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'payment_intent.succeeded') {
    const pi = event.data.object;
    const userId = pi.metadata.user_id;
    if (userId) {
      await supabase.from('users')
        .update({ subscribed: true, subscribed_at: new Date().toISOString() })
        .eq('id', userId);
    }
  }

  res.json({ received: true });
});

/* ══════════════════════════════════════
   STREAM STATUS (public)
══════════════════════════════════════ */
app.get('/stream/status', async (req, res) => {
  const { data } = await supabase
    .from('stream_config').select('*').eq('id', 1).single();
  res.json(data || { live: false, title: 'Sin transmisión', viewers: 0 });
});

app.post('/stream/status', auth, async (req, res) => {
  // Only admin can update (validated by secret header)
  const adminKey = req.headers['x-admin-key'];
  if (adminKey !== process.env.ADMIN_KEY)
    return res.status(403).json({ error: 'No autorizado' });

  const { live, title, viewers } = req.body;
  await supabase.from('stream_config')
    .upsert({ id: 1, live, title, viewers, updated_at: new Date().toISOString() });
  res.json({ success: true });
});

/* ══════════════════════════════════════
   HEALTH CHECK
══════════════════════════════════════ */
app.get('/health', (_, res) => res.json({ status: 'ok', ts: Date.now() }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 QuantumStream API corriendo en puerto ${PORT}`));
