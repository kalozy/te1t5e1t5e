const db = require('../db');

// Require user to be logged in
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    // Use originalUrl para detectar rotas de API mesmo quando montadas com prefixo
    const isApi = req.originalUrl.startsWith('/api') ||
                  req.originalUrl.startsWith('/bot-api') ||
                  req.headers['accept'] === 'application/json' ||
                  req.headers['content-type'] === 'application/json';
    if (isApi) {
      return res.status(401).json({ error: 'Não autenticado' });
    }
    return res.redirect('/login');
  }
  // Attach user to request
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  if (!user || user.status !== 'active') {
    req.session.destroy();
    const isApi = req.originalUrl.startsWith('/api') || req.originalUrl.startsWith('/bot-api');
    if (isApi) return res.status(401).json({ error: 'Sessão expirada' });
    return res.redirect('/login?error=suspended');
  }
  req.user = user;
  next();
}

// Require super admin
function requireAdmin(req, res, next) {
  if (!req.session || !req.session.userId) return res.redirect('/login');
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  if (!user || user.plan !== 'admin') return res.status(403).send('Acesso negado');
  req.user = user;
  next();
}

module.exports = { requireAuth, requireAdmin };
