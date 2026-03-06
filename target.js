// target.js
const express = require('express');
const bodyParser = require('body-parser');
const app = express();
const PORT = 9000;
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

app.get('/', (req, res) => {
  res.send(`Hello from target. You requested ${req.originalUrl}`);
});

app.post('/submit', (req, res) => {
  res.json({ ok: true, received: req.body });
});

app.get('/info', (req, res) => {
  res.json({
    from: 'target-server',
    time: new Date().toISOString(),
    headers: req.headers
  });
});

app.listen(PORT, () => {
  console.log(`Target server running on http://localhost:${PORT}`);
});
