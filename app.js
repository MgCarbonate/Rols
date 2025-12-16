const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const { Sequelize, DataTypes, Op } = require("sequelize");
const session = require("express-session");
const bcrypt = require("bcrypt");

const app = express();
const PORT = 3000;

const sequelize = new Sequelize({
  dialect: 'sqlite',
  storage: path.join(__dirname, 'database.sqlite'),
  logging: false
});

const Role = sequelize.define('Role', {
  id: {
    type: DataTypes.INTEGER,
    primaryKey: true,
    autoIncrement: true
  },
  name: {
    type: DataTypes.STRING,
    allowNull: false,
    unique: true
  },
  code: {
    type: DataTypes.STRING,
    allowNull: false,
    unique: true
  },
  description: {
    type: DataTypes.TEXT,
    allowNull: true
  },
  canUploadFiles: {
    type: DataTypes.BOOLEAN,
    defaultValue: false
  },
  canViewFiles: {
    type: DataTypes.BOOLEAN,
    defaultValue: false
  },
  canDownloadFiles: {
    type: DataTypes.BOOLEAN,
    defaultValue: false
  },
  canEditProfile: {
    type: DataTypes.BOOLEAN,
    defaultValue: false
  },
  canManageUsers: {
    type: DataTypes.BOOLEAN,
    defaultValue: false
  }
}, {
  tableName: 'roles',
  timestamps: false
});

const User = sequelize.define('User', {
  id: {
    type: DataTypes.INTEGER,
    primaryKey: true,
    autoIncrement: true
  },
  username: {
    type: DataTypes.STRING,
    allowNull: false,
    unique: true
  },
  email: {
    type: DataTypes.STRING,
    allowNull: false,
    unique: true,
    validate: {
      isEmail: true
    }
  },
  password: {
    type: DataTypes.STRING,
    allowNull: false
  },
  profilePhoto: {
    type: DataTypes.STRING,
    allowNull: true,
    defaultValue: '/images/default-avatar.png'
  },
  createdAt: {
    type: DataTypes.DATE,
    defaultValue: Sequelize.NOW
  }
}, {
  tableName: 'users',
  timestamps: false
});

const File = sequelize.define('File', {
  id: {
    type: DataTypes.INTEGER,
    primaryKey: true,
    autoIncrement: true
  },
  filename: {
    type: DataTypes.STRING,
    allowNull: false
  },
  originalname: {
    type: DataTypes.STRING,
    allowNull: false
  },
  filePath: {
    type: DataTypes.STRING,
    allowNull: true
  },
  fileType: {
    type: DataTypes.ENUM('text', 'image', 'video', 'file'),
    allowNull: false,
    defaultValue: 'file'
  },
  uploadDate: {
    type: DataTypes.DATE,
    defaultValue: Sequelize.NOW
  }
}, {
  tableName: 'files',
  timestamps: false
});

User.belongsTo(Role, { foreignKey: 'roleId' });
Role.hasMany(User, { foreignKey: 'roleId' });

User.hasMany(File, { foreignKey: 'userId' });
File.belongsTo(User, { foreignKey: 'userId' });

const uploadDir = "uploads";
const profilePhotosDir = "public/images/profile-photos";
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir);
}
if (!fs.existsSync(profilePhotosDir)) {
  fs.mkdirSync(profilePhotosDir, { recursive: true });
}

const defaultAvatarPath = path.join(__dirname, 'public', 'images', 'default-avatar.png');
if (!fs.existsSync(path.dirname(defaultAvatarPath))) {
  fs.mkdirSync(path.dirname(defaultAvatarPath), { recursive: true });
}
if (!fs.existsSync(defaultAvatarPath)) {
  const defaultAvatarContent = `
    <svg width="200" height="200" xmlns="http://www.w3.org/2000/svg">
      <circle cx="100" cy="100" r="80" fill="#4CAF50"/>
      <text x="100" y="120" text-anchor="middle" fill="white" font-size="80" font-family="Arial">👤</text>
    </svg>
  `;
  fs.writeFileSync(defaultAvatarPath, defaultAvatarContent);
}

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, uploadDir);
  },
  filename: function (req, file, cb) {
    cb(null, file.originalname);
  }
});

const profilePhotoStorage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, profilePhotosDir);
  },
  filename: function (req, file, cb) {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, 'profile-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({ storage: storage });
const uploadProfilePhoto = multer({ 
  storage: profilePhotoStorage,
  fileFilter: function (req, file, cb) {
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Можно загружать только изображения'), false);
    }
  },
  limits: {
    fileSize: 5 * 1024 * 1024 
  }
});

app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
  secret: 'your-secret-key-change-this',
  resave: false,
  saveUninitialized: false,
  cookie: { 
    maxAge: 24 * 60 * 60 * 1000 
  }
}));

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.redirect('/login');
  }
  next();
}

function checkRoleAccess(permissionField) {
  return async (req, res, next) => {
    if (!req.user || !req.user.Role) {
      return res.status(403).send(`
        <div class="error-message">
          <h2>Доступ запрещен</h2>
          <p>У вас недостаточно прав для доступа к этой странице.</p>
          <a href="/">На главную</a>
        </div>
      `);
    }
    
    if (!req.user.Role[permissionField]) {
      return res.status(403).send(`
        <div class="error-message">
          <h2>Доступ запрещен</h2>
          <p>Ваша роль "${req.user.Role.name}" не имеет права на это действие.</p>
          <p>Требуемое право: ${permissionField}</p>
          <a href="/">На главную</a>
        </div>
      `);
    }
    
    next();
  };
}

app.use(async (req, res, next) => {
  if (req.session.userId) {
    try {
      const user = await User.findByPk(req.session.userId, {
        attributes: ['id', 'username', 'email', 'profilePhoto'],
        include: [{
          model: Role,
          attributes: ['id', 'name', 'code', 'description', 'canUploadFiles', 'canViewFiles', 'canDownloadFiles', 'canEditProfile', 'canManageUsers']
        }]
      });
      req.user = user; 
      res.locals.user = user; 
    } catch (error) {
      console.error('Ошибка при получении пользователя:', error);
    }
  }
  next();
});

function processTemplate(html, req, additionalData = {}) {
  if (req.user && req.user.username) {
    html = html.replace(/{{user\.username}}/g, req.user.username);
    if (req.user.Role) {
      html = html.replace(/{{user\.role\.name}}/g, req.user.Role.name);
      html = html.replace(/{{user\.role\.code}}/g, req.user.Role.code);
    } else {
      html = html.replace(/{{user\.role\.name}}/g, 'Не определена');
      html = html.replace(/{{user\.role\.code}}/g, 'undefined');
    }
  } else {
    html = html.replace(/{{user\.username}}/g, 'Пользователь');
    html = html.replace(/{{user\.role\.name}}/g, 'Гость');
    html = html.replace(/{{user\.role\.code}}/g, 'guest');
  }
  
  Object.keys(additionalData).forEach(key => {
    const regex = new RegExp(`{{${key}}}`, 'g');
    html = html.replace(regex, additionalData[key] || '');
  });
  
  return html;
}

app.get("/role-page-1", requireAuth, async (req, res) => {
  try {
    if (!req.user.Role || req.user.Role.code !== 'admin') {
      return res.status(403).send(`
        <div class="error-message">
          <h2>Доступ запрещен</h2>
          <p>Эта страница доступна только для роли "Администратор".</p>
          <p>Ваша роль: ${req.user.Role ? req.user.Role.name : 'Не определена'}</p>
          <a href="/">На главную</a>
        </div>
      `);
    }
    
    let html = fs.readFileSync(path.join(__dirname, "views", "role-page-1.html"), "utf8");
    html = processTemplate(html, req);
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке страницы роли 1:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/role-page-2", requireAuth, async (req, res) => {
  try {
    if (!req.user.Role || req.user.Role.code !== 'editor') {
      return res.status(403).send(`
        <div class="error-message">
          <h2>Доступ запрещен</h2>
          <p>Эта страница доступна только для роли "Редактор".</p>
          <p>Ваша роль: ${req.user.Role ? req.user.Role.name : 'Не определена'}</p>
          <a href="/">На главную</a>
        </div>
      `);
    }
    
    let html = fs.readFileSync(path.join(__dirname, "views", "role-page-2.html"), "utf8");
    html = processTemplate(html, req);
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке страницы роли 2:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/role-page-3", requireAuth, async (req, res) => {
  try {
    if (!req.user.Role || !['viewer', 'guest'].includes(req.user.Role.code)) {
      return res.status(403).send(`
        <div class="error-message">
          <h2>Доступ запрещен</h2>
          <p>Эта страница доступна только для ролей "Просмотрщик" и "Гость".</p>
          <p>Ваша роль: ${req.user.Role ? req.user.Role.name : 'Не определена'}</p>
          <a href="/">На главную</a>
        </div>
      `);
    }
    
    let html;
    if (req.user.Role.code === 'viewer') {
      html = fs.readFileSync(path.join(__dirname, "views", "role-page-3-viewer.html"), "utf8");
    } else {
      html = fs.readFileSync(path.join(__dirname, "views", "role-page-3-guest.html"), "utf8");
    }
    
    html = processTemplate(html, req);
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке страницы роли 3:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/roles-info", requireAuth, async (req, res) => {
  try {
    const roles = await Role.findAll({
      order: [['id', 'ASC']]
    });
    
    let html = fs.readFileSync(path.join(__dirname, "views", "roles-info.html"), "utf8");
    html = processTemplate(html, req);
    
    let rolesTable = '';
    roles.forEach(role => {
      rolesTable += `
        <tr>
          <td>${role.id}</td>
          <td><span class="role-badge role-${role.code}">${role.name}</span></td>
          <td>${role.code}</td>
          <td>${role.description || '-'}</td>
          <td>${role.canUploadFiles ? '☺' : '❌'}</td>
          <td>${role.canViewFiles ? '☺' : '❌'}</td>
          <td>${role.canDownloadFiles ? '☺' : '❌'}</td>
          <td>${role.canEditProfile ? '☺' : '❌'}</td>
          <td>${role.canManageUsers ? '☺' : '❌'}</td>
        </tr>
      `;
    });
    
    html = html.replace(/{{ROLES_TABLE}}/g, rolesTable);
    
    let availablePages = '';
    if (req.user.Role) {
      if (req.user.Role.code === 'admin') {
        availablePages = `
          <a href="/role-page-1" class="btn">Страница роли 1 (Администратор)</a>
          <a href="/role-page-2" class="btn">Страница роли 2 (Редактор)</a>
          <a href="/role-page-3" class="btn">Страница роли 3 (Просмотрщик/Гость)</a>
        `;
      } else if (req.user.Role.code === 'editor') {
        availablePages = `
          <a href="/role-page-2" class="btn">Страница роли 2 (Редактор)</a>
          <a href="/role-page-3" class="btn">Страница роли 3 (Просмотрщик/Гость)</a>
        `;
      } else {
        availablePages = `
          <a href="/role-page-3" class="btn">Страница роли 3 (Просмотрщик/Гость)</a>
        `;
      }
    }
    
    html = html.replace(/{{AVAILABLE_PAGES}}/g, availablePages);
    
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке информации о ролях:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/", requireAuth, (req, res) => {
  try {
    let html = fs.readFileSync(path.join(__dirname, "views", "index.html"), "utf8");
    html = processTemplate(html, req);
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке главной страницы:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/register", (req, res) => {
  if (req.session.userId) {
    return res.redirect('/');
  }
  res.sendFile(path.join(__dirname, "views", "register.html"));
});

app.post("/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;
    
    const existingUser = await User.findOne({ 
      where: { 
        [Op.or]: [{ username }, { email }]
      }
    });
    
    if (existingUser) {
      return res.send(`
        <div class="error-message">
          <h2>Ошибка регистрации</h2>
          <p>Пользователь с таким именем или email уже существует</p>
          <a href="/register">Вернуться к регистрации</a>
        </div>
      `);
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);
    
    const guestRole = await Role.findOne({ where: { code: 'guest' } });
    if (!guestRole) {
      return res.status(500).send("Роль по умолчанию не найдена");
    }
    
    const user = await User.create({
      username,
      email,
      password: hashedPassword,
      roleId: guestRole.id
    });
    
    req.session.userId = user.id;
    res.redirect('/profile');
    
  } catch (error) {
    console.error("Ошибка при регистрации:", error);
    res.status(500).send(`
      <div class="error-message">
        <h2>Ошибка сервера</h2>
        <p>Произошла ошибка при регистрации</p>
        <a href="/register">Вернуться к регистрации</a>
      </div>
    `);
  }
});

app.get("/login", (req, res) => {
  if (req.session.userId) {
    return res.redirect('/');
  }
  res.sendFile(path.join(__dirname, "views", "login.html"));
});

app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    
    const user = await User.findOne({ 
      where: { username },
      include: [Role]
    });
    
    if (!user) {
      return res.send(`
        <div class="error-message">
          <h2>Ошибка входа</h2>
          <p>Неверное имя пользователя или пароль</p>
          <a href="/login">Вернуться ко входу</a>
        </div>
      `);
    }
    
    const passwordMatch = await bcrypt.compare(password, user.password);
    
    if (!passwordMatch) {
      return res.send(`
        <div class="error-message">
          <h2>Ошибка входа</h2>
          <p>Неверное имя пользователя или пароль</p>
          <a href="/login">Вернуться ко входу</a>
        </div>
      `);
    }
    
    req.session.userId = user.id;
    res.redirect('/profile');
    
  } catch (error) {
    console.error("Ошибка при входе:", error);
    res.status(500).send(`
      <div class="error-message">
        <h2>Ошибка сервера</h2>
        <p>Произошла ошибка при входе</p>
        <a href="/login">Вернуться ко входу</a>
      </div>
    `);
  }
});

app.get("/logout", (req, res) => {
  req.session.destroy();
  res.redirect('/login');
});

app.get("/profile", requireAuth, async (req, res) => {
  try {
    const user = await User.findByPk(req.session.userId, {
      attributes: ['id', 'username', 'email', 'profilePhoto', 'createdAt'],
      include: [{
        model: Role,
        attributes: ['id', 'name', 'code', 'description']
      }]
    });
    
    if (!user) {
      return res.redirect('/logout');
    }
    
    let userFiles = [];
    if (user.Role && user.Role.canViewFiles) {
      userFiles = await File.findAll({
        where: { userId: user.id },
        order: [['uploadDate', 'DESC']],
        limit: 5
      });
    }
    
    let html = fs.readFileSync(path.join(__dirname, "views", "profile.html"), "utf8");
    
    html = html
      .replace(/{{username}}/g, user.username)
      .replace(/{{email}}/g, user.email)
      .replace(/{{profilePhoto}}/g, user.profilePhoto)
      .replace(/{{roleName}}/g, user.Role ? user.Role.name : 'Не определена')
      .replace(/{{createdAt}}/g, new Date(user.createdAt).toLocaleDateString())
      .replace(/{{userId}}/g, user.id);
    
    let recentFiles = "";
    if (userFiles.length > 0) {
      userFiles.forEach(file => {
        recentFiles += `
          <tr>
            <td>${file.originalname}</td>
            <td>${file.fileType}</td>
            <td>${new Date(file.uploadDate).toLocaleString()}</td>
            <td><a href="/download/${file.id}">Скачать</a></td>
          </tr>
        `;
      });
    } else {
      if (user.Role && !user.Role.canViewFiles) {
        recentFiles = `<tr><td colspan='4'>Просмотр файлов недоступен для вашей роли (${user.Role.name})</td></tr>`;
      } else {
        recentFiles = "<tr><td colspan='4'>Нет загруженных файлов</td></tr>";
      }
    }
    
    html = html.replace(/{{RECENT_FILES}}/g, recentFiles);
    
    res.send(html);
    
  } catch (error) {
    console.error("Ошибка при загрузке профиля:", error);
    res.status(500).send("Ошибка при загрузке профиля");
  }
});

app.get("/profile/edit", requireAuth, checkRoleAccess('canEditProfile'), async (req, res) => {
  try {
    const user = await User.findByPk(req.session.userId, {
      attributes: ['id', 'username', 'email', 'profilePhoto'],
      include: [Role]
    });
    
    if (!user) {
      return res.redirect('/logout');
    }
    
    let html = fs.readFileSync(path.join(__dirname, "views", "edit-profile.html"), "utf8");
    
    html = html
      .replace(/{{username}}/g, user.username)
      .replace(/{{email}}/g, user.email)
      .replace(/{{profilePhoto}}/g, user.profilePhoto)
      .replace(/{{roleName}}/g, user.Role ? user.Role.name : 'Не определена');
    
    res.send(html);
    
  } catch (error) {
    console.error("Ошибка при загрузке формы редактирования:", error);
    res.status(500).send("Ошибка при загрузке формы редактирования");
  }
});

app.post("/profile/update", requireAuth, checkRoleAccess('canEditProfile'), uploadProfilePhoto.single('profilePhoto'), async (req, res) => {
  try {
    const { username, email } = req.body;
    const userId = req.session.userId;
    
    const user = await User.findByPk(userId);
    if (!user) {
      return res.redirect('/logout');
    }
    
    if (username !== user.username) {
      const existingUser = await User.findOne({ where: { username } });
      if (existingUser) {
        return res.send(`
          <div class="error-message">
            <h2>Ошибка обновления</h2>
            <p>Имя пользователя уже занято</p>
            <a href="/profile/edit">Вернуться к редактированию</a>
          </div>
        `);
      }
    }
    
    if (email !== user.email) {
      const existingEmail = await User.findOne({ where: { email } });
      if (existingEmail) {
        return res.send(`
          <div class="error-message">
            <h2>Ошибка обновления</h2>
            <p>Email уже используется другим пользователем</p>
            <a href="/profile/edit">Вернуться к редактированию</a>
          </div>
        `);
      }
    }
    
    user.username = username;
    user.email = email;
    
    if (req.file) {
      if (user.profilePhoto && !user.profilePhoto.includes('default-avatar')) {
        const oldPhotoPath = path.join(__dirname, user.profilePhoto);
        if (fs.existsSync(oldPhotoPath)) {
          fs.unlinkSync(oldPhotoPath);
        }
      }
      user.profilePhoto = '/images/profile-photos/' + req.file.filename;
    }
    
    await user.save();
    
    res.redirect('/profile');
    
  } catch (error) {
    console.error("Ошибка при обновлении профиля:", error);
    res.status(500).send(`
      <div class="error-message">
        <h2>Ошибка сервера</h2>
        <p>Произошла ошибка при обновлении профиля</p>
        <a href="/profile/edit">Вернуться к редактированию</a>
      </div>
    `);
  }
});

app.post("/upload", requireAuth, checkRoleAccess('canUploadFiles'), upload.single("filedata"), async (req, res) => {
  try {
    if (!req.file) {
      return res.sendFile(path.join(__dirname, "views", "error.html"));
    }

    const filename = req.file.filename;
    const originalname = req.file.originalname;
    const filePath = req.file.path;
    
    let fileType = 'file';
    if (req.file.mimetype.startsWith('image/')) {
      fileType = 'image';
    } else if (req.file.mimetype.startsWith('video/')) {
      fileType = 'video';
    } else if (req.file.mimetype.startsWith('text/')) {
      fileType = 'text';
    }

    const fileRecord = await File.create({
      filename: filename,
      originalname: originalname,
      filePath: filePath,
      fileType: fileType,
      uploadDate: new Date(),
      userId: req.session.userId
    });

    let html = fs.readFileSync(path.join(__dirname, "views", "success.html"), "utf8");
    html = processTemplate(html, req, {
      originalname: originalname,
      fileType: fileType,
      id: fileRecord.id
    });
    
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке файла:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/files", requireAuth, checkRoleAccess('canViewFiles'), async (req, res) => {
  try {
    const files = await File.findAll({
      where: { userId: req.session.userId },
      order: [['uploadDate', 'DESC']]
    });

    let html = fs.readFileSync(path.join(__dirname, "views", "files.html"), "utf8");
    
    html = processTemplate(html, req);
    
    html = html.replace(/{{filesCount}}/g, files.length);
    
    let tableRows = "";
    if (files.length === 0) {
      tableRows = "<tr><td colspan='7'>Нет загруженных файлов</td></tr>";
    } else {
      files.forEach(file => {
        const typeClass = `type-${file.fileType}`;
        tableRows += `
          <tr>
            <td>${file.id}</td>
            <td>${file.originalname}</td>
            <td class="${typeClass}">${file.fileType}</td>
            <td>${file.filename}</td>
            <td>${new Date(file.uploadDate).toLocaleString()}</td>
            <td>${file.filePath}</td>
            <td><a href="/download/${file.id}" class="download-btn">Скачать</a></td>
          </tr>
        `;
      });
    }
    
    html = html.replace(/{{TABLE_ROWS}}/g, tableRows);
    
    res.send(html);
  } catch (error) {
    console.error("Ошибка при получении файлов:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/download/:id", requireAuth, checkRoleAccess('canDownloadFiles'), async (req, res) => {
  try {
    const fileId = req.params.id;
    const fileRecord = await File.findByPk(fileId);
    
    if (!fileRecord) {
      return res.status(404).send("Файл не найден");
    }
    
    if (req.user.Role.code !== 'admin' && fileRecord.userId !== req.session.userId) {
      return res.status(403).send("Доступ запрещен");
    }
    
    const filePath = fileRecord.filePath || path.join(uploadDir, fileRecord.filename);
    
    if (!fs.existsSync(filePath)) {
      return res.status(404).send("Файл не найден на диске");
    }
    
    res.download(filePath, fileRecord.originalname, (err) => {
      if (err) {
        console.error("Ошибка при скачивании файла:", err);
        res.status(500).send("Ошибка при скачивании файла");
      }
    });
    
  } catch (error) {
    console.error("Ошибка при скачивании файла:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.get("/admin/users", requireAuth, checkRoleAccess('canManageUsers'), async (req, res) => {
  try {
    const users = await User.findAll({
      attributes: ['id', 'username', 'email', 'createdAt'],
      include: [{
        model: Role,
        attributes: ['id', 'name', 'code']
      }],
      order: [['createdAt', 'DESC']]
    });
    
    let html = fs.readFileSync(path.join(__dirname, "views", "admin-users.html"), "utf8");
    html = processTemplate(html, req);
    
    let usersRows = "";
    if (users.length === 0) {
      usersRows = "<tr><td colspan='5'>Нет пользователей</td></tr>";
    } else {
      users.forEach(user => {
        usersRows += `
          <tr>
            <td>${user.id}</td>
            <td>${user.username}</td>
            <td>${user.email}</td>
            <td><span class="role-badge role-${user.Role ? user.Role.code : 'undefined'}">${user.Role ? user.Role.name : 'Не определена'}</span></td>
            <td>${new Date(user.createdAt).toLocaleDateString()}</td>
          </tr>
        `;
      });
    }
    
    html = html.replace(/{{USERS_ROWS}}/g, usersRows);
    res.send(html);
  } catch (error) {
    console.error("Ошибка при загрузке пользователей:", error);
    res.status(500).send("Ошибка сервера");
  }
});

app.post("/admin/change-role", requireAuth, checkRoleAccess('canManageUsers'), async (req, res) => {
  try {
    const { userId, roleId } = req.body;
    
    const user = await User.findByPk(userId);
    if (!user) {
      return res.status(404).send("Пользователь не найден");
    }
    
    const role = await Role.findByPk(roleId);
    if (!role) {
      return res.status(404).send("Роль не найдена");
    }
    
    if (user.id === req.session.userId) {
      return res.status(400).send("Нельзя изменить свою собственную роль");
    }
    
    user.roleId = roleId;
    await user.save();
    
    res.redirect('/admin/users');
  } catch (error) {
    console.error("Ошибка при изменении роли:", error);
    res.status(500).send("Ошибка сервера");
  }
});

sequelize.sync({ force: false })
  .then(async () => {
    // Создаем роли, если их нет
    const rolesCount = await Role.count();
    if (rolesCount === 0) {
      await Role.bulkCreate([
        {
          name: 'Администратор',
          code: 'admin',
          description: 'Полный доступ ко всем функциям системы',
          canUploadFiles: true,
          canViewFiles: true,
          canDownloadFiles: true,
          canEditProfile: true,
          canManageUsers: true
        },
        {
          name: 'Редактор',
          code: 'editor',
          description: 'Может загружать и скачивать файлы, но не может редактировать профиль',
          canUploadFiles: true,
          canViewFiles: true,
          canDownloadFiles: true,
          canEditProfile: false,
          canManageUsers: false
        },
        {
          name: 'Просмотрщик',
          code: 'viewer',
          description: 'Может только просматривать профиль, без доступа к файлам',
          canUploadFiles: false,
          canViewFiles: false,
          canDownloadFiles: false,
          canEditProfile: false,
          canManageUsers: false
        },
        {
          name: 'Гость',
          code: 'guest',
          description: 'Минимальные права, начальная роль для новых пользователей',
          canUploadFiles: false,
          canViewFiles: false,
          canDownloadFiles: false,
          canEditProfile: false,
          canManageUsers: false
        }
      ]);
      console.log('Созданы 4 роли: Администратор, Редактор, Просмотрщик, Гость');
    }
    
    // Находим роли
    const adminRole = await Role.findOne({ where: { code: 'admin' } });
    const editorRole = await Role.findOne({ where: { code: 'editor' } });
    const viewerRole = await Role.findOne({ where: { code: 'viewer' } });
    const guestRole = await Role.findOne({ where: { code: 'guest' } });
    
    // Создаем изначальные аккаунты для каждой роли (кроме гостя)
    const initialAccounts = [
      {
        username: 'admin',
        email: 'admin@example.com',
        password: 'admin123',
        role: adminRole,
        description: 'Администратор системы'
      },
      {
        username: 'editor1',
        email: 'editor1@example.com',
        password: 'editor123',
        role: editorRole,
        description: 'Редактор 1'
      },
      {
        username: 'editor2',
        email: 'editor2@example.com',
        password: 'editor123',
        role: editorRole,
        description: 'Редактор 2'
      },
      {
        username: 'viewer1',
        email: 'viewer1@example.com',
        password: 'viewer123',
        role: viewerRole,
        description: 'Просмотрщик 1'
      },
      {
        username: 'viewer2',
        email: 'viewer2@example.com',
        password: 'viewer123',
        role: viewerRole,
        description: 'Просмотрщик 2'
      }
    ];
    
    // Счетчик созданных аккаунтов
    let createdAccounts = 0;
    
    // Создаем каждый аккаунт, если он не существует
    for (const account of initialAccounts) {
      const existingUser = await User.findOne({ where: { username: account.username } });
      
      if (!existingUser) {
        const hashedPassword = await bcrypt.hash(account.password, 10);
        await User.create({
          username: account.username,
          email: account.email,
          password: hashedPassword,
          roleId: account.role.id
        });
        createdAccounts++;
        console.log(`Создан аккаунт: ${account.username} / ${account.password} (${account.description})`);
      }
    }
    
    if (createdAccounts > 0) {
      console.log(`\nВсего создано ${createdAccounts} изначальных аккаунтов`);
    }
    
    console.log("\n========== ИЗНАЧАЛЬНЫЕ АККАУНТЫ ==========");
    console.log("Администраторы:");
    console.log("  admin / admin123 - Полный доступ");
    
    console.log("\nРедакторы (могут работать с файлами, но не редактировать профиль):");
    console.log("  editor1 / editor123");
    console.log("  editor2 / editor123");
    
    console.log("\nПросмотрщики (только просмотр профиля, без файлов):");
    console.log("  viewer1 / viewer123");
    console.log("  viewer2 / viewer123");
    
    console.log("\nГости (регистрируются самостоятельно)");
    console.log("=========================================\n");
    
    console.log("База данных подключена и синхронизирована");
    
    app.listen(PORT, () => {
      console.log(`Сервер запущен на http://localhost:${PORT}`);
      console.log('\nНовые страницы по ролям:');
      console.log('  /role-page-1 - только для Администратора');
      console.log('  /role-page-2 - только для Редактора');
      console.log('  /role-page-3 - для Просмотрщика и Гостя (разный контент)');
      console.log('  /roles-info  - информация о всех ролях');
      console.log('\nСуществующие страницы с проверкой прав:');
      console.log('  / - главная (загрузка файлов)');
      console.log('  /files - список файлов');
      console.log('  /profile - профиль пользователя');
      console.log('  /profile/edit - редактирование профиля');
      console.log('  /admin/users - управление пользователями (только для админов)');
    });
  })
  .catch(err => {
    console.error("Ошибка подключения к базе данных:", err);
  });