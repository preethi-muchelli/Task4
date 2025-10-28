const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const session = require('express-session');
const bodyParser = require('body-parser');
const path = require('path');

const app = express();
const DB_FILE = path.join(__dirname, 'app.db');

app.use(bodyParser.urlencoded({ extended: true }));
app.use(session({
  secret: 'change_this_secret',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24*60*60*1000 }
}));

// Simple middleware to expose user to templates
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

// Initialize DB
const db = new sqlite3.Database(DB_FILE);
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    email TEXT UNIQUE,
    password_hash TEXT,
    is_admin INTEGER DEFAULT 0
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS products(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT,
    description TEXT,
    price REAL
  )`);

  // seed admin if not exists
  db.get("SELECT id FROM users WHERE email = ?", ['admin@example.com'], (err, row) => {
    if (err) return console.error(err);
    if (!row) {
      const plain = 'admin123';
      bcrypt.hash(plain, 10).then(hash => {
        db.run("INSERT INTO users(name,email,password_hash,is_admin) VALUES(?,?,?,1)",
          ['Admin','admin@example.com',hash], (e) => {
            if (e) console.error(e);
            else console.log('Seeded admin user: admin@example.com / admin123');
          });
      });
    }
  });

  // seed demo products if none
  db.get("SELECT id FROM products LIMIT 1", (err,row) => {
    if (err) return console.error(err);
    if (!row) {
      const stmt = db.prepare("INSERT INTO products(title,description,price) VALUES (?,?,?)");
      stmt.run("Sample Book","A great book to start with",199.00);
      stmt.run("Tasty Pizza","Order a delicious pizza",499.00);
      stmt.run("Coffee Mug","Mug for your favorite drink",299.00);
      stmt.finalize();
      console.log('Seeded demo products.');
    }
  });
});

// ---------- Helpers ----------
function ensureAuth(req,res,next){
  if (req.session.user) return next();
  res.redirect('/login');
}
function ensureAdmin(req,res,next){
  if (req.session.user && req.session.user.is_admin) return next();
  res.status(403).send('Forbidden - admin only');
}

// ---------- Simple templates ----------
function layout(title, content, user){
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>${title}</title>
  <style>
    body{font-family:Arial,Helvetica,sans-serif;margin:20px;}
    header{display:flex;justify-content:space-between;align-items:center;}
    nav a{margin-right:10px;}
    .card{border:1px solid #ddd;padding:12px;margin:10px 0;border-radius:6px;}
    form input, form textarea {display:block;margin:6px 0;padding:8px;width:100%;max-width:400px;}
    .grid{display:flex;gap:12px;flex-wrap:wrap;}
    .product{border:1px solid #eee;padding:12px;border-radius:6px;width:220px;}
    .admin-actions a{margin-right:8px;}
  </style>
</head>
<body>
  <header>
    <h1>Mini Full-Stack App</h1>
    <nav>
      <a href="/">Home</a>
      ${user ? `<span>Hi, ${user.name}</span> <a href="/logout">Logout</a>` : `<a href="/login">Login</a> <a href="/register">Register</a>`}
      ${user && user.is_admin ? `<a href="/admin">Admin</a>` : ''}
    </nav>
  </header>
  <main>
    ${content}
  </main>
</body>
</html>`;
}

// ---------- Public / User routes ----------
app.get('/', (req,res) => {
  db.all("SELECT * FROM products", (err, rows) => {
    if (err) return res.status(500).send('DB error');
    let html = `<h2>Products</h2><div class="grid">`;
    rows.forEach(p=>{
      html += `<div class="product card">
        <h3>${p.title}</h3>
        <p>${p.description}</p>
        <p><strong>₹ ${p.price.toFixed(2)}</strong></p>
      </div>`;
    });
    html += '</div>';
    res.send(layout('Home', html, req.session.user));
  });
});

app.get('/register', (req,res) => {
  const form = `<h2>Register</h2>
  <form method="post" action="/register">
    <input name="name" placeholder="Name" required />
    <input name="email" placeholder="Email" type="email" required />
    <input name="password" placeholder="Password" type="password" required />
    <button type="submit">Register</button>
  </form>`;
  res.send(layout('Register', form, req.session.user));
});

app.post('/register', (req,res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.send('Missing fields');
  bcrypt.hash(password, 10).then(hash => {
    db.run("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)", [name,email,hash], function(err){
      if (err) {
        if (err.message.includes('UNIQUE')) return res.send('Email already in use');
        return res.status(500).send('DB error');
      }
      req.session.user = { id: this.lastID, name, email, is_admin: 0 };
      res.redirect('/');
    });
  });
});

app.get('/login', (req,res) => {
  const form = `<h2>Login</h2>
  <form method="post" action="/login">
    <input name="email" placeholder="Email" type="email" required />
    <input name="password" placeholder="Password" type="password" required />
    <button type="submit">Login</button>
  </form>`;
  res.send(layout('Login', form, req.session.user));
});

app.post('/login', (req,res) => {
  const { email, password } = req.body;
  db.get("SELECT * FROM users WHERE email = ?", [email], (err, user) => {
    if (err) return res.status(500).send('DB error');
    if (!user) return res.send('Invalid email or password');
    bcrypt.compare(password, user.password_hash).then(match => {
      if (!match) return res.send('Invalid email or password');
      req.session.user = { id: user.id, name: user.name, email: user.email, is_admin: user.is_admin?1:0 };
      res.redirect('/');
    });
  });
});

app.get('/logout', (req,res) => {
  req.session.destroy(()=> res.redirect('/'));
});

// ---------- Admin routes ----------
app.get('/admin', ensureAdmin, (req,res) => {
  // show key stats and links
  db.get("SELECT COUNT(*) AS users FROM users", (e,uRow) => {
    db.get("SELECT COUNT(*) AS products FROM products", (e2,pRow) => {
      const html = `<h2>Admin Dashboard</h2>
      <div class="card">
        <p>Users: ${uRow.users}</p>
        <p>Products: ${pRow.products}</p>
        <div class="admin-actions">
          <a href="/admin/users">Manage Users</a>
          <a href="/admin/products">Manage Products</a>
          <a href="/admin/products/new">Add Product</a>
        </div>
      </div>`;
      res.send(layout('Admin', html, req.session.user));
    });
  });
});

app.get('/admin/users', ensureAdmin, (req,res) => {
  db.all("SELECT id,name,email,is_admin FROM users", (err, rows) => {
    if (err) return res.status(500).send('DB error');
    let html = `<h2>Users</h2>`;
    rows.forEach(u=>{
      html += `<div class="card"><strong>${u.name}</strong> (${u.email}) ${u.is_admin?'[ADMIN]':''}</div>`;
    });
    res.send(layout('Users', html, req.session.user));
  });
});

// Products CRUD for admin
app.get('/admin/products', ensureAdmin, (req,res) => {
  db.all("SELECT * FROM products", (err, rows) => {
    if (err) return res.status(500).send('DB error');
    let html = `<h2>Products</h2><a href="/admin/products/new">Create New Product</a>`;
    rows.forEach(p=>{
      html += `<div class="card"><h3>${p.title}</h3>
        <p>${p.description}</p>
        <p>₹ ${p.price.toFixed(2)}</p>
        <div class="admin-actions">
          <a href="/admin/products/${p.id}/edit">Edit</a>
          <form method="post" action="/admin/products/${p.id}/delete" style="display:inline">
            <button type="submit">Delete</button>
          </form>
        </div>
      </div>`;
    });
    res.send(layout('Manage Products', html, req.session.user));
  });
});

app.get('/admin/products/new', ensureAdmin, (req,res) => {
  const form = `<h2>New Product</h2>
    <form method="post" action="/admin/products">
      <input name="title" placeholder="Title" required />
      <textarea name="description" placeholder="Description"></textarea>
      <input name="price" placeholder="Price" required />
      <button type="submit">Create</button>
    </form>`;
  res.send(layout('New Product', form, req.session.user));
});

app.post('/admin/products', ensureAdmin, (req,res) => {
  const { title, description, price } = req.body;
  const p = parseFloat(price || 0);
  db.run("INSERT INTO products(title,description,price) VALUES(?,?,?)", [title,description,p], (err) => {
    if (err) return res.status(500).send('DB error');
    res.redirect('/admin/products');
  });
});

app.get('/admin/products/:id/edit', ensureAdmin, (req,res) => {
  db.get("SELECT * FROM products WHERE id = ?", [req.params.id], (err, p) => {
    if (err || !p) return res.status(404).send('Not found');
    const form = `<h2>Edit Product</h2>
      <form method="post" action="/admin/products/${p.id}/edit">
        <input name="title" value="${escapeHtml(p.title)}" required />
        <textarea name="description">${escapeHtml(p.description)}</textarea>
        <input name="price" value="${p.price}" required />
        <button type="submit">Save</button>
      </form>`;
    res.send(layout('Edit Product', form, req.session.user));
  });
});

app.post('/admin/products/:id/edit', ensureAdmin, (req,res) => {
  const { title, description, price } = req.body;
  const p = parseFloat(price || 0);
  db.run("UPDATE products SET title=?, description=?, price=? WHERE id=?", [title, description, p, req.params.id], (err) => {
    if (err) return res.status(500).send('DB error');
    res.redirect('/admin/products');
  });
});

app.post('/admin/products/:id/delete', ensureAdmin, (req,res) => {
  db.run("DELETE FROM products WHERE id = ?", [req.params.id], (err) => {
    if (err) return res.status(500).send('DB error');
    res.redirect('/admin/products');
  });
});

// ---------- Util ----------
function escapeHtml(s){
  if (!s) return '';
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// ---------- Start server ----------
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
