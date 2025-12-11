import express from 'express';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import Database from 'better-sqlite3';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

// Initialisation de la base de données
const db = new Database('./data/chess.db');

// Création de la table users si elle n'existe pas
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// Configuration des sessions sécurisées
app.use(session({
    secret: 'votre-secret-super-securise-a-changer', // TODO: Mettre dans .env en prod
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,      // Protection XSS: cookie non accessible en JS
        secure: false,       // TODO: mettre true en HTTPS (production)
        maxAge: 1000 * 60 * 60 * 24, // 24 heures
        sameSite: 'strict'   // Protection CSRF
    }
}));

// Middleware de vérification d'authentification
function requireAuth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({ error: 'Non authentifié' });
    }
    next();
}

// Validation des inputs
function validateUsername(username) {
    if (!username || typeof username !== 'string') return false;
    if (username.length < 3 || username.length > 20) return false;
    // Alphanumerique et underscore uniquement
    return /^[a-zA-Z0-9_]+$/.test(username);
}

function validatePassword(password) {
    if (!password || typeof password !== 'string') return false;
    if (password.length < 6) return false;
    return true;
}

// ==================== ROUTES ====================

// Route d'inscription (pour créer des utilisateurs de test)
app.post('/api/register', async (req, res) => {
    try {
        const { username, password } = req.body;

        // Validation
        if (!validateUsername(username)) {
            return res.status(400).json({
                error: 'Nom d\'utilisateur invalide (3-20 caractères, alphanumerique)'
            });
        }

        if (!validatePassword(password)) {
            return res.status(400).json({
                error: 'Mot de passe trop court (minimum 6 caractères)'
            });
        }

        // Vérifier si l'utilisateur existe déjà
        const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
        if (existing) {
            return res.status(409).json({ error: 'Nom d\'utilisateur déjà pris' });
        }

        // Hasher le mot de passe (salt rounds: 10)
        const passwordHash = await bcrypt.hash(password, 10);

        // Insérer dans la BDD
        const result = db.prepare(
            'INSERT INTO users (username, password_hash) VALUES (?, ?)'
        ).run(username, passwordHash);

        res.status(201).json({
            message: 'Utilisateur créé avec succès',
            userId: result.lastInsertRowid
        });

    } catch (error) {
        console.error('Erreur lors de l\'inscription:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    }
});

// Route de connexion
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        // Validation basique
        if (!username || !password) {
            return res.status(400).json({ error: 'Identifiants manquants' });
        }

        // Récupérer l'utilisateur
        const user = db.prepare(
            'SELECT id, username, password_hash FROM users WHERE username = ?'
        ).get(username);

        if (!user) {
            // Message générique pour éviter l'énumération d'utilisateurs
            return res.status(401).json({ error: 'Identifiants incorrects' });
        }

        // Vérifier le mot de passe
        const passwordMatch = await bcrypt.compare(password, user.password_hash);

        if (!passwordMatch) {
            return res.status(401).json({ error: 'Identifiants incorrects' });
        }

        // Créer la session
        req.session.userId = user.id;
        req.session.username = user.username;

        res.json({
            message: 'Connexion réussie',
            username: user.username
        });

    } catch (error) {
        console.error('Erreur lors de la connexion:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    }
});

// Route de déconnexion
app.post('/api/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({ error: 'Erreur lors de la déconnexion' });
        }
        res.json({ message: 'Déconnexion réussie' });
    });
});

// Route pour vérifier si l'utilisateur est connecté
app.get('/api/me', requireAuth, (req, res) => {
    const user = db.prepare(
        'SELECT id, username, created_at FROM users WHERE id = ?'
    ).get(req.session.userId);

    res.json({ user });
});

// Route pour obtenir la liste des utilisateurs connectés
app.get('/api/users/online', requireAuth, (req, res) => {
    // Pour l'instant, retourne tous les users (vous ajouterez la gestion "online" plus tard)
    const users = db.prepare(
        'SELECT id, username FROM users WHERE id != ?'
    ).all(req.session.userId);

    res.json({ users });
});

// Route pour servir home.html (seulement si authentifié)
app.get('/home', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'home.html'));
});

// Démarrage du serveur
app.listen(PORT, () => {
    console.log(`🚀 Serveur démarré sur http://localhost:${PORT}`);
    console.log(`📁 Base de données: ./data/chess.db`);
    console.log('\n🔐 Pour créer un utilisateur de test, utilisez:');
    console.log('POST http://localhost:3000/api/register');
    console.log('{ "username": "test", "password": "test123" }');
});