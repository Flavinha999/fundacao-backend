require("dotenv").config();

const express = require("express");
const cors = require("cors");
const mysql = require("mysql2");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();

app.use(cors());
app.use(express.json());

// conexão MySQL
const db = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});

// conectar banco
db.connect((err) => {
  if (err) {
    console.log("Erro MySQL:", err);
  } else {
    console.log("MySQL conectado 🚀");
  }
});

// rota teste
app.get("/", (req, res) => {
  res.send("API FCR funcionando 🚀");
});

// cadastro usuário
app.post("/register", async (req, res) => {
  const { nome, email, senha } = req.body;

  try {
    // criptografar senha
    const senhaHash = await bcrypt.hash(senha, 10);

    const sql = "INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)";

    db.query(sql, [nome, email, senhaHash], (err, result) => {
      if (err) {
        console.log(err);

        return res.status(500).json({
          erro: "Erro ao cadastrar usuário",
        });
      }

      res.json({
        mensagem: "Usuário cadastrado com sucesso 🚀",
      });
    });
  } catch (error) {
    console.log(error);

    res.status(500).json({
      erro: "Erro no servidor",
    });
  }
});

// login usuário
app.post("/login", (req, res) => {
  const { email, senha } = req.body;

  const sql = "SELECT * FROM usuarios WHERE email = ?";

  db.query(sql, [email], async (err, result) => {
    if (err) {
      return res.status(500).json({
        erro: "Erro no servidor",
      });
    }

    if (result.length === 0) {
      return res.status(401).json({
        erro: "Usuário não encontrado",
      });
    }

    const usuario = result[0];

    // comparar senha
    const senhaCorreta = await bcrypt.compare(senha, usuario.senha);

    if (!senhaCorreta) {
      return res.status(401).json({
        erro: "Senha incorreta",
      });
    }

    // gerar token
    const token = jwt.sign(
      {
        id: usuario.id,
        email: usuario.email,
      },
      process.env.JWT_SECRET,
      {
        expiresIn: "1d",
      },
    );

    res.json({
      mensagem: "Login realizado com sucesso 🚀",
      token,
      usuario: {
        id: usuario.id,
        nome: usuario.nome,
        email: usuario.email,
      },
    });
  });
});

const PORT = 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});
