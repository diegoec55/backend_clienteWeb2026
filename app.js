const express = require('express')
const Database = require('better-sqlite3')
const cors = require('cors')
const jwt = require('jsonwebtoken')
const bcrypt = require('bcryptjs')
const bodyParser = require('body-parser')

const app = express()
const PORT = process.env.PORT || 3000

const JWT_SECRET = 'losgatitossonlomejor'

//middleware
app.use(bodyParser.json())
app.use(express.urlencoded({extended:true}))
app.use(cors())

const db = new Database('datos.db')

db.exec(`
    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        titulo TEXT NOT NULL,
        cuerpo TEXT NOT NULL
    )
`)

db.exec(`
    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    )
`)

console.log('Base de datos lista');

const verificarToken = (req,res, next) => {
    const authHeader = req.headers['authorization']

    if (!authHeader){
        return res.status(401).json({error: 'Token requerido'})
    }

    const token = authHeader.split(' ')[1]

    if (!token){
        return res.status(401).json({error: 'Token requerido'})
    }

    try {
        // verificar que el token es valido y no expiro, si el valida me devuelve el payload
        const decoded = jwt.verify(token,JWT_SECRET)

        // guardat los datos usuario para usarlos en la ruta si hace falta
        req.usuario = decoded

        next()
        
    } catch (error) {
        return res.status(401).json({error: 'Token invalido o expirado'})
    }
}

app.get('/posts', verificarToken, (req, res) => {
    const posts = db.prepare('SELECT * FROM posts').all()
    res.json(posts)
})

app.get('/posts/:id', verificarToken, (req, res) => {
    const id = req.params.id
    const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(id)

    if (!post) {
        return res.status(404).json({error: 'Post no encontrado'})
    }

    res.json(post)
})

app.post('/posts', verificarToken, (req, res) => {
    const {titulo, cuerpo} = req.body

    if (!titulo || !cuerpo) {
        return res.status(400).json({error: 'Titulo y cuerpo son obligatorios'})
    }

    const resultado = db.prepare('INSERT INTO posts (titulo, cuerpo) VALUES (?, ?)').run(titulo, cuerpo)
    console.log('resultado:', JSON.stringify(resultado, null, 4));
    
    const nuevoPost = db.prepare('SELECT * FROM posts WHERE id = ?').get(resultado.lastInsertRowid)

    res.status(201).json(nuevoPost)
})

app.post('/register',(req, res) => {
    const {email, password} = req.body

    if (!email || !password) {
        return res.status(400).json({error: 'email y password son obligatorios'})
    }

    const usuarioExistente = db.prepare('SELECT * FROM usuarios WHERE email = ?').get(email)

    if (usuarioExistente) {
        return res.status(400).json({error: 'email ya registrado'})
    }

    const passwordHash = bcrypt.hashSync(password,10)

    db.prepare('INSERT INTO usuarios (email, password) VALUES (?, ?)').run(email, passwordHash)

    res.status(201).json({mensaje: 'usuario registrado correctamente'})
})

app.post('/login',(req, res) => {
    const {email, password} = req.body

    if (!email || !password) {
        return res.status(400).json({error: 'email y password son obligatorios'})
    }

    const usuario = db.prepare('SELECT * FROM usuarios WHERE email = ?').get(email)

    if (!usuario) {
        return res.status(400).json({error: 'credenciales invalidas'})
    }

    const passwordCorrecta = bcrypt.compareSync(password, usuario.password)

    if (!passwordCorrecta) {
        return res.status(400).json({error: 'credenciales invalidas'})
    }

    const token = jwt.sign({id:usuario.id, email:usuario.email},JWT_SECRET,{expiresIn:'24h'})

    res.json({token})
})

app.listen(PORT, () => {
    console.log(`Servidor corriento en http://localhost:${PORT}`);
})