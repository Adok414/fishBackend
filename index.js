const express = require('express');
const pool = require("./db");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config();
const cors = require("cors");

const app = express();
const port = 3000;

app.use(cors({credentials: true}));
app.use(express.json());


//Товарлардын тызымы
app.get("/fish", async (req, res) => {
    try {
        const result = await pool.query("SELECT * FROM products");
        res.json(result.rows)
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})

//Товарларды id аркылы шыгару
app.get("/fish/:id", async (req, res) => {
    const id = req.params.id;
    try {
        const result = await pool.query("SELECT * FROM products WHERE products_id = $1", [id]);
        if (result.rows.length === 0) {
            res.status(400).send("Product not found");
            return;
        }
        res.json(result.rows[0]);
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})


//Тыркелген адамдар тызымы
app.get("/users", async (req, res) => {
    try {
        const result = await pool.query("SELECT * FROM users");
        res.json(result.rows)
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})


//парольды хэштеу
const hashPassword = async (password) => {
const saltRounds = 10;
const hashedPassword = await bcrypt.hash(password, saltRounds);
return hashedPassword;
};

//жазган пароль мен хэштелген парольды тексеру
const checkPassword = async (password, hashedPassword) => {
const match = await bcrypt.compare(password, hashedPassword);
return match;
};




//Адамдар тыркеу
app.post("/register", async (req, res) => {
    const user = req.body;
    try {
        const hashedPassword = await hashPassword(user.password);
        const result = await pool.query("INSERT INTO users (email, password, first_name, last_name, address, phone_number) VALUES ($1, $2, $3, $4, $5, $6)", [user.email, hashedPassword, user.first_name, user.last_name, user.address, user.phone_number]);
        res.status(201).send("User registered successfully");
    } catch (error) {
        console.error(error);
        res.status(500).send("Internal Server Error");
    }
})





//✅ JWT токен жасау (sign)
const generateToken = (user) => {
return jwt.sign(
{user_id: user.user_id, first_name: user.first_name},
process.env.JWT_SECRET,
{ expiresIn: "1h" }
);
};




//✅ Токенді тексеру (verify)
const verifyToken = (token) => {
try {
return jwt.verify(token, process.env.JWT_SECRET);
} catch (err) {
return null;
}
};




//📌 Токенді тексеретін Middleware
const authenticateToken = (req, res, next) => {
const token = req.header("Authorization")?.split(" ")[1];
if (!token) return res.status(403).json({ error: "Авторизациядан өту қажет!" });
try {
const user = jwt.verify(token, process.env.JWT_SECRET);
req.user = user;
next();
} catch (err) {
res.status(403).json({ error: "Токен жарамсыз" });
}
};










app.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body;
        const result = await pool.query("SELECT * FROM users WHERE email = $1", [email]);

        if (result.rows.length === 0) return res.status(401).json({ error: "Қолданушы табылмады" });

        const validPassword = await checkPassword (password, result.rows[0].password);
        if (!validPassword) return res.status(401).json({ error: "Қате пароль" });

        const token = generateToken(result.rows[0]);
        res.json({ token });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
})







app.get("/profile", authenticateToken, async (req, res) => {
    try {
        const user = req.user;
        const users = await pool.query("SELECT * FROM users WHERE user_id = $1", [user.user_id]);
        const profile = {...users.rows[0]};
        delete profile.password;
        res.json(profile);
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})

//ID аркылы шыгару адамдарды
app.get("/users/:id", async (req, res) => {
    const userId = req.params.id;
    try {
        const result = await pool.query("SELECT * FROM users WHERE user_id = $1", [userId]);
        if (result.rows.length === 0) {
            res.status(400).send("User not found");
        } else {
            res.json(result.rows[0]);
        }
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})

//бул адамдардын данный озгерту ушын 
app.put("/users/:id", async (req, res) => {
    const userId = req.params.id;
    try {
        const result = await pool.query("SELECT * FROM users WHERE user_id = $1", [userId]);
        if (result.rows.length === 0) {
            res.status(400).send("User not found");
            return;
        } 
        const updatedUser = {...result.rows[0], ...req.body};
        const result1 = await pool.query("UPDATE users SET email = $1, password = $2, first_name = $3, last_name = $4, address = $5, phone_number = $6 WHERE user_id = $7 RETURNING*", [updatedUser.email, updatedUser.password, updatedUser.first_name, updatedUser.last_name, updatedUser.address, updatedUser.phone_number, userId]);
        res.json(result1.rows[0]);
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})





// Корзинага товар косу
app.post("/basket", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.user_id;
        const productsId = req.body.products_id;
        const quantity = req.body.quantity;
        const result = await pool.query("INSERT INTO user_carts (user_id, products_id, quantity) VALUES ($1, $2, $3) RETURNING*", [userId, productsId, quantity]);
        res.json(result.rows[0]);
    } catch (error) {
        res.status(500).send("Internal Server Error");
    }
})





//  Корзинадан товарды жою
app.delete("/basket/:products_id", authenticateToken, async (req, res) => {             //URL ішінен товардын ID-сын алады  , Токенді тексеріп, user_id алады
  try {
    const userId = req.user.user_id;
    const productsId = req.params.products_id;

    await pool.query(
      "DELETE FROM user_carts WHERE user_id = $1 AND products_id = $2",            //Осы қолданушының корзинасынан нақты товарды жояды
      [userId, productsId]
    );

    res.json({ message: "Тауар себеттен өшірілді" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Сервер қатесі" });
  }
});







//  Корзинаны көру
app.get("/basket", authenticateToken, async (req, res) => {
  try {
    const userId = req.user.user_id;               //Пайдаланушы ID-н алады

    const result = await pool.query(`
      SELECT products.*, user_carts.quantity
      FROM user_carts
      INNER JOIN products ON user_carts.products_id = products.products_id
      WHERE user_carts.user_id = $1
    `, [userId]);

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).send("Internal Server Error");
  }
});





//  Товардын жалпы санын санау
app.get('/products/count', async (req, res) => {

  try {

    const result = await pool.query('SELECT COUNT(*) FROM products');
    const count = parseInt(result.rows[0].count, 10);
    res.json({ count });

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Сервер қатесі' });
  }
});



//  Quantity жаңарту (React-тағы + / - кнопкалары үшін)
app.patch("/basket/:products_id", authenticateToken, async (req, res) => {                //Корзинадагы нақты товарды өзгертуге арналған маршрут
  const { products_id } = req.params;
  const { quantity } = req.body;
  const userId = req.user.user_id;

  if (typeof quantity !== "number" || quantity < 1) {                             //Сан және 1-ден аз емес екені тексеріледі
    return res.status(400).json({ error: "Quantity дұрыс емес" });
  }

  try {
    await pool.query(
      "UPDATE user_carts SET quantity = $1 WHERE user_id = $2 AND products_id = $3",       //Жаңа санмен quantity жаңартылады
      [quantity, userId, products_id]
    );
    res.json({ message: "Quantity updated" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Сервер қатесі" });
  }
});





/////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
//  Сатып алу
app.post("/purchase", authenticateToken, async (req, res) => {
  try {
    const userId = req.user.user_id;

    const cartItems = await pool.query(
      "SELECT * FROM user_carts WHERE user_id = $1",              //Корзинадагы барлық товарларды алады
      [userId]
    );

    if (cartItems.rows.length === 0) {
      return res.status(400).json({ error: "Себет бос" });         //Корзина бос болса — сатып алу болмайды
    }

    for (const item of cartItems.rows) {
      await pool.query(
        "INSERT INTO orders (user_id, products_id, quantity) VALUES ($1, $2, $3)",             //Әр товарды тапсырыс кестесіне жазады (orders деген таблицага)
        [item.user_id, item.products_id, item.quantity]
      );
    }

    await pool.query("DELETE FROM user_carts WHERE user_id = $1", [userId]);            //Сатып алғаннан кейін корзинаны тазалайды

    res.status(200).json({ message: "Сатып алу сәтті өтті!" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Сервер қатесі" });
  }
});

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////










app.listen(port, () => {
    console.log(`Server is running on port ${port}`);
});