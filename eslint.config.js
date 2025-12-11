{
  "name": "chessweb",
  "version": "1.0.0",
  "type": "module",
  "description": "Application web d'échecs avec authentification sécurisée",
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "dev": "node --watch server.js",
    "lint": "eslint .",
    "lint:fix": "eslint . --fix",
    "security:audit": "npm audit",
    "security:check": "npm audit && npm run lint"
  },
  "dependencies": {
    "express": "^4.18.2",
    "express-session": "^1.17.3",
    "bcrypt": "^5.1.1",
    "better-sqlite3": "^9.2.2"
  },
  "devDependencies": {
    "eslint": "^9.0.0",
    "@eslint/js": "^9.0.0",
    "eslint-plugin-security": "^3.0.1"
  }
}
