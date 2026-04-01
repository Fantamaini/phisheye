// ── PhishEye i18n System ──────────────────────────────────────────────────────

const TRANSLATIONS = {
  en: {
    // Navbar
    'nav.home': 'Home',
    'nav.dashboard': 'Dashboard',
    'nav.scanner': 'Scanner',
    'nav.history': 'History',
    'nav.monitor': 'Monitor',
    'nav.schedules': 'Schedules',
    'nav.game': 'Phish Quiz',
    'nav.leaderboard': 'Leaderboard',
    'nav.persona': 'CyberPersona',
    'nav.education': 'Education',
    'nav.passwordCheck': 'Password Check',
    'nav.premium': 'Premium',
    'nav.admin': 'Admin',
    'nav.login': 'Login',
    'nav.signup': 'Sign Up',
    'nav.logout': 'Logout',

    // Login
    'login.subtitle': 'Sign in to your account',
    'login.email': 'Email Address',
    'login.password': 'Password',
    'login.forgotPassword': 'Forgot password?',
    'login.submit': 'Login',
    'login.loggingIn': 'Logging in...',
    'login.noAccount': "Don't have an account?",
    'login.signup': 'Sign up',
    'login.noVerif': 'Didn\'t receive verification email?',
    'login.resend': 'Resend it',

    // Register
    'register.subtitle': 'Create your account',
    'register.username': 'Username',
    'register.usernamePlaceholder': 'Choose a username',
    'register.email': 'Email Address',
    'register.password': 'Password',
    'register.passwordPlaceholder': 'Min 8 characters',
    'register.confirmPassword': 'Confirm Password',
    'register.confirmPlaceholder': 'Repeat password',
    'register.submit': 'Create Account',
    'register.creating': 'Creating account...',
    'register.hasAccount': 'Already have an account?',
    'register.signin': 'Sign in',
    'register.passwordMismatch': 'Passwords do not match.',

    // Forgot Password
    'forgot.title': 'Forgot Password',
    'forgot.subtitle': 'Enter your email to receive a reset link',
    'forgot.email': 'Email Address',
    'forgot.submit': 'Send Reset Link',
    'forgot.sending': 'Sending...',
    'forgot.backToLogin': 'Back to login',

    // Reset Password
    'reset.title': 'Reset Password',
    'reset.subtitle': 'Enter your new password',
    'reset.password': 'New Password',
    'reset.confirmPassword': 'Confirm Password',
    'reset.submit': 'Reset Password',
    'reset.resetting': 'Resetting...',
    'reset.invalidLink': 'Invalid reset link.',
    'reset.passwordMismatch': 'Passwords do not match.',

    // Home
    'home.hero.title': 'Detect',
    'home.hero.highlight': 'Phishing',
    'home.hero.titleEnd': 'Before It Catches You',
    'home.hero.description': 'Advanced AI-powered phishing link and email detection platform. Analyze URLs, scan suspicious emails, and build your cybersecurity awareness.',
    'home.hero.getStarted': '🛡️ Get Started Free',
    'home.hero.tryScanner': '🔍 Try Scanner',
    'home.features.title': 'Powerful Security Features',
    'home.feat1.title': 'URL Phishing Detection',
    'home.feat1.desc': 'Analyze any URL with 10+ heuristic checks including domain reputation, SSL inspection, and suspicious pattern detection.',
    'home.feat2.title': 'Email Phishing Scanner',
    'home.feat2.desc': 'Paste suspicious emails to detect urgency language, credential requests, and common phishing tactics.',
    'home.feat3.title': 'CyberPersona Quiz',
    'home.feat3.desc': 'Discover your cybersecurity personality type and get personalized tips to improve your digital safety.',
    'home.feat4.title': 'Security Dashboard',
    'home.feat4.desc': 'Track your scans, view analytics, and monitor your security score with interactive charts.',
    'home.feat5.title': 'Password Strength Checker',
    'home.feat5.desc': 'Test your password strength with entropy analysis and get improvement suggestions.',
    'home.feat6.title': 'PDF Security Reports',
    'home.feat6.desc': 'Generate professional security reports for each scan. Available for premium users.',
    'home.cta.title': 'Ready to Stay Secure?',
    'home.cta.desc': 'Join thousands of users protecting themselves from phishing attacks.',
    'home.cta.btn': 'Create Free Account',
    'home.footer': '© 2024 PhishEye — Cybersecurity Phishing Detection Platform. Built for educational purposes.',

    // Dashboard
    'dashboard.title': '📊 Security Dashboard',
    'dashboard.subtitle': 'Your personal cybersecurity overview',
    'dashboard.urlScans': 'URL Scans',
    'dashboard.emailScans': 'Email Scans',
    'dashboard.phishingUrls': 'Phishing URLs',
    'dashboard.phishingEmails': 'Phishing Emails',
    'dashboard.securityScore': '🛡️ Security Score',
    'dashboard.weeklyActivity': '📈 Weekly Scan Activity',
    'dashboard.breakdown': '🎯 Threat Breakdown',
    'dashboard.recentScans': '🕒 Recent Scans',
    'dashboard.badges': '🏆 Your Badges',
    'dashboard.noScans': 'No scans yet.',
    'dashboard.noBadges': 'No badges available yet.',
    'dashboard.url': 'URL',
    'dashboard.risk': 'Risk',
    'dashboard.result': 'Result',
    'dashboard.date': 'Date',

    // Scanner
    'scan.title': '🔍 Phishing Scanner',
    'scan.subtitle': 'Analyze URLs, emails, and files for phishing threats',
    'scan.urlTab': '🔗 URL Scanner',
    'scan.emailTab': '📧 Email Scanner',
    'scan.uploadTab': '📁 File Upload',
    'scan.qrTab': '📷 QR Code',
    'scan.headersTab': '📨 Headers',
    'scan.urlPrompt': 'Paste a URL to analyze',
    'scan.urlPlaceholder': 'https://suspicious-site.com/login',
    'scan.urlBtn': '🔍 Scan URL',
    'scan.scanning': 'Scanning...',
    'scan.emailPrompt': 'Paste suspicious email content',
    'scan.emailPlaceholder': 'Paste the full email content here...',
    'scan.emailBtn': '📧 Analyze Email',
    'scan.uploadPrompt': 'Upload email file or screenshot',
    'scan.uploadDesc': 'Supported formats: .txt, .png, .jpg. For images, paste the extracted text below.',
    'scan.uploadBtn': '📁 Upload & Analyze',
    'scan.qrPrompt': 'Scan a QR Code',
    'scan.qrDesc': 'Upload an image containing a QR code. The URL encoded in the QR code will be automatically extracted and analyzed.',
    'scan.qrBtn': '📷 Decode & Scan',
    'scan.headersPrompt': 'Analyze Email Headers',
    'scan.headersDesc': 'Paste raw email headers to check SPF, DKIM, DMARC and detect spoofing.',
    'scan.headersBtn': '📨 Analyze Headers',

    // Education
    'edu.title': '🎓 Cybersecurity Education',
    'edu.subtitle': 'Learn to protect yourself from phishing attacks',

    // Password Checker
    'pwd.title': '🔑 Password Strength Checker',
    'pwd.subtitle': 'Test how strong your password is',
    'pwd.placeholder': 'Enter a password to test...',
    'pwd.btn': 'Check Strength',

    // Premium
    'premium.title': '⭐ Go Premium',
    'premium.subtitle': 'Unlock advanced features',

    // Settings
    'settings.title': '⚙️ Settings',
    'settings.subtitle': 'Manage your account preferences',

    // History
    'history.title': '📜 Scan History',
    'history.subtitle': 'All your previous scans',

    // Monitor
    'monitor.title': '👁️ Domain Monitor',
    'monitor.subtitle': 'Track suspicious domains',

    // Leaderboard
    'leaderboard.title': '🏆 Leaderboard',
    'leaderboard.subtitle': 'Top security champions',

    // Game
    'game.title': '🎮 Phish or Legit?',
    'game.subtitle': 'Test your phishing detection skills',

    // Common
    'common.loading': 'Loading...',
    'common.error': 'An error occurred.',
    'common.save': 'Save',
    'common.cancel': 'Cancel',
    'common.submit': 'Submit',
    'common.back': 'Back',
  },

  fr: {
    // Navbar
    'nav.home': 'Accueil',
    'nav.dashboard': 'Tableau de bord',
    'nav.scanner': 'Scanner',
    'nav.history': 'Historique',
    'nav.monitor': 'Moniteur',
    'nav.schedules': 'Planifications',
    'nav.game': 'Quiz Phishing',
    'nav.leaderboard': 'Classement',
    'nav.persona': 'CyberPersona',
    'nav.education': 'Éducation',
    'nav.passwordCheck': 'Vérif. mot de passe',
    'nav.premium': 'Premium',
    'nav.admin': 'Admin',
    'nav.login': 'Connexion',
    'nav.signup': "S'inscrire",
    'nav.logout': 'Déconnexion',

    // Login
    'login.subtitle': 'Connectez-vous à votre compte',
    'login.email': 'Adresse e-mail',
    'login.password': 'Mot de passe',
    'login.forgotPassword': 'Mot de passe oublié ?',
    'login.submit': 'Connexion',
    'login.loggingIn': 'Connexion en cours...',
    'login.noAccount': "Pas encore de compte ?",
    'login.signup': "S'inscrire",
    'login.noVerif': "Vous n'avez pas reçu l'e-mail de vérification ?",
    'login.resend': 'Renvoyer',

    // Register
    'register.subtitle': 'Créez votre compte',
    'register.username': "Nom d'utilisateur",
    'register.usernamePlaceholder': "Choisissez un nom d'utilisateur",
    'register.email': 'Adresse e-mail',
    'register.password': 'Mot de passe',
    'register.passwordPlaceholder': '8 caractères minimum',
    'register.confirmPassword': 'Confirmer le mot de passe',
    'register.confirmPlaceholder': 'Répétez le mot de passe',
    'register.submit': 'Créer le compte',
    'register.creating': 'Création en cours...',
    'register.hasAccount': 'Déjà un compte ?',
    'register.signin': 'Se connecter',
    'register.passwordMismatch': 'Les mots de passe ne correspondent pas.',

    // Forgot Password
    'forgot.title': 'Mot de passe oublié',
    'forgot.subtitle': 'Entrez votre e-mail pour recevoir un lien de réinitialisation',
    'forgot.email': 'Adresse e-mail',
    'forgot.submit': 'Envoyer le lien',
    'forgot.sending': 'Envoi en cours...',
    'forgot.backToLogin': 'Retour à la connexion',

    // Reset Password
    'reset.title': 'Réinitialiser le mot de passe',
    'reset.subtitle': 'Entrez votre nouveau mot de passe',
    'reset.password': 'Nouveau mot de passe',
    'reset.confirmPassword': 'Confirmer le mot de passe',
    'reset.submit': 'Réinitialiser',
    'reset.resetting': 'Réinitialisation...',
    'reset.invalidLink': 'Lien de réinitialisation invalide.',
    'reset.passwordMismatch': 'Les mots de passe ne correspondent pas.',

    // Home
    'home.hero.title': 'Détectez le',
    'home.hero.highlight': 'Phishing',
    'home.hero.titleEnd': 'avant qu\'il ne vous piège',
    'home.hero.description': "Plateforme avancée de détection de phishing par IA. Analysez des URLs, scannez des e-mails suspects et renforcez votre cybersécurité.",
    'home.hero.getStarted': '🛡️ Commencer gratuitement',
    'home.hero.tryScanner': '🔍 Essayer le scanner',
    'home.features.title': 'Fonctionnalités de sécurité puissantes',
    'home.feat1.title': 'Détection de phishing par URL',
    'home.feat1.desc': "Analysez n'importe quelle URL avec plus de 10 vérifications heuristiques incluant la réputation du domaine, l'inspection SSL et la détection de patterns suspects.",
    'home.feat2.title': 'Scanner d\'e-mails phishing',
    'home.feat2.desc': "Collez des e-mails suspects pour détecter le langage d'urgence, les demandes d'identifiants et les tactiques de phishing courantes.",
    'home.feat3.title': 'Quiz CyberPersona',
    'home.feat3.desc': "Découvrez votre profil de cybersécurité et obtenez des conseils personnalisés pour améliorer votre sécurité numérique.",
    'home.feat4.title': 'Tableau de bord sécurité',
    'home.feat4.desc': "Suivez vos scans, visualisez des analyses et surveillez votre score de sécurité avec des graphiques interactifs.",
    'home.feat5.title': 'Vérificateur de mot de passe',
    'home.feat5.desc': "Testez la force de votre mot de passe avec une analyse d'entropie et obtenez des suggestions d'amélioration.",
    'home.feat6.title': 'Rapports PDF de sécurité',
    'home.feat6.desc': "Générez des rapports de sécurité professionnels pour chaque scan. Disponible pour les utilisateurs premium.",
    'home.cta.title': 'Prêt à rester en sécurité ?',
    'home.cta.desc': 'Rejoignez des milliers d\'utilisateurs qui se protègent contre les attaques de phishing.',
    'home.cta.btn': 'Créer un compte gratuit',
    'home.footer': '© 2024 PhishEye — Plateforme de détection de phishing. Créée à des fins éducatives.',

    // Dashboard
    'dashboard.title': '📊 Tableau de bord',
    'dashboard.subtitle': 'Votre aperçu personnel de cybersécurité',
    'dashboard.urlScans': 'Scans URL',
    'dashboard.emailScans': 'Scans e-mail',
    'dashboard.phishingUrls': 'URLs phishing',
    'dashboard.phishingEmails': 'E-mails phishing',
    'dashboard.securityScore': '🛡️ Score de sécurité',
    'dashboard.weeklyActivity': '📈 Activité hebdomadaire',
    'dashboard.breakdown': '🎯 Répartition des menaces',
    'dashboard.recentScans': '🕒 Scans récents',
    'dashboard.badges': '🏆 Vos badges',
    'dashboard.noScans': 'Aucun scan pour le moment.',
    'dashboard.noBadges': 'Aucun badge disponible pour le moment.',
    'dashboard.url': 'URL',
    'dashboard.risk': 'Risque',
    'dashboard.result': 'Résultat',
    'dashboard.date': 'Date',

    // Scanner
    'scan.title': '🔍 Scanner de phishing',
    'scan.subtitle': 'Analysez les URLs, e-mails et fichiers pour détecter les menaces',
    'scan.urlTab': '🔗 Scanner URL',
    'scan.emailTab': '📧 Scanner e-mail',
    'scan.uploadTab': '📁 Fichier',
    'scan.qrTab': '📷 QR Code',
    'scan.headersTab': '📨 En-têtes',
    'scan.urlPrompt': 'Collez une URL à analyser',
    'scan.urlPlaceholder': 'https://site-suspect.com/login',
    'scan.urlBtn': '🔍 Scanner l\'URL',
    'scan.scanning': 'Analyse en cours...',
    'scan.emailPrompt': 'Collez le contenu de l\'e-mail suspect',
    'scan.emailPlaceholder': 'Collez le contenu complet de l\'e-mail ici...',
    'scan.emailBtn': '📧 Analyser l\'e-mail',
    'scan.uploadPrompt': 'Téléchargez un fichier e-mail ou une capture d\'écran',
    'scan.uploadDesc': 'Formats supportés : .txt, .png, .jpg. Pour les images, collez le texte extrait ci-dessous.',
    'scan.uploadBtn': '📁 Télécharger et analyser',
    'scan.qrPrompt': 'Scanner un QR Code',
    'scan.qrDesc': "Téléchargez une image contenant un QR code. L'URL encodée sera automatiquement extraite et analysée.",
    'scan.qrBtn': '📷 Décoder et scanner',
    'scan.headersPrompt': "Analyser les en-têtes d'e-mail",
    'scan.headersDesc': "Collez les en-têtes bruts pour vérifier SPF, DKIM, DMARC et détecter l'usurpation.",
    'scan.headersBtn': "📨 Analyser les en-têtes",

    // Education
    'edu.title': '🎓 Éducation en cybersécurité',
    'edu.subtitle': 'Apprenez à vous protéger des attaques de phishing',

    // Password Checker
    'pwd.title': '🔑 Vérificateur de mot de passe',
    'pwd.subtitle': 'Testez la force de votre mot de passe',
    'pwd.placeholder': 'Entrez un mot de passe à tester...',
    'pwd.btn': 'Vérifier la force',

    // Premium
    'premium.title': '⭐ Passer Premium',
    'premium.subtitle': 'Débloquez les fonctionnalités avancées',

    // Settings
    'settings.title': '⚙️ Paramètres',
    'settings.subtitle': 'Gérez vos préférences de compte',

    // History
    'history.title': '📜 Historique des scans',
    'history.subtitle': 'Tous vos scans précédents',

    // Monitor
    'monitor.title': '👁️ Moniteur de domaines',
    'monitor.subtitle': 'Suivez les domaines suspects',

    // Leaderboard
    'leaderboard.title': '🏆 Classement',
    'leaderboard.subtitle': 'Les meilleurs champions de la sécurité',

    // Game
    'game.title': '🎮 Phishing ou Légitime ?',
    'game.subtitle': 'Testez vos compétences de détection de phishing',

    // Common
    'common.loading': 'Chargement...',
    'common.error': 'Une erreur est survenue.',
    'common.save': 'Enregistrer',
    'common.cancel': 'Annuler',
    'common.submit': 'Envoyer',
    'common.back': 'Retour',
  },

  zh: {
    // Navbar
    'nav.home': '首页',
    'nav.dashboard': '控制台',
    'nav.scanner': '扫描器',
    'nav.history': '历史记录',
    'nav.monitor': '监控',
    'nav.schedules': '计划任务',
    'nav.game': '网络钓鱼测验',
    'nav.leaderboard': '排行榜',
    'nav.persona': '网络画像',
    'nav.education': '教育',
    'nav.passwordCheck': '密码检测',
    'nav.premium': '高级版',
    'nav.admin': '管理员',
    'nav.login': '登录',
    'nav.signup': '注册',
    'nav.logout': '退出登录',

    // Login
    'login.subtitle': '登录您的账户',
    'login.email': '电子邮件地址',
    'login.password': '密码',
    'login.forgotPassword': '忘记密码？',
    'login.submit': '登录',
    'login.loggingIn': '登录中...',
    'login.noAccount': '还没有账户？',
    'login.signup': '注册',
    'login.noVerif': '没有收到验证邮件？',
    'login.resend': '重新发送',

    // Register
    'register.subtitle': '创建您的账户',
    'register.username': '用户名',
    'register.usernamePlaceholder': '选择一个用户名',
    'register.email': '电子邮件地址',
    'register.password': '密码',
    'register.passwordPlaceholder': '最少8个字符',
    'register.confirmPassword': '确认密码',
    'register.confirmPlaceholder': '重复密码',
    'register.submit': '创建账户',
    'register.creating': '创建中...',
    'register.hasAccount': '已有账户？',
    'register.signin': '登录',
    'register.passwordMismatch': '两次输入的密码不一致。',

    // Forgot Password
    'forgot.title': '忘记密码',
    'forgot.subtitle': '输入您的邮箱以接收重置链接',
    'forgot.email': '电子邮件地址',
    'forgot.submit': '发送重置链接',
    'forgot.sending': '发送中...',
    'forgot.backToLogin': '返回登录',

    // Reset Password
    'reset.title': '重置密码',
    'reset.subtitle': '输入您的新密码',
    'reset.password': '新密码',
    'reset.confirmPassword': '确认密码',
    'reset.submit': '重置密码',
    'reset.resetting': '重置中...',
    'reset.invalidLink': '无效的重置链接。',
    'reset.passwordMismatch': '两次输入的密码不一致。',

    // Home
    'home.hero.title': '检测',
    'home.hero.highlight': '网络钓鱼',
    'home.hero.titleEnd': '在它捕获您之前',
    'home.hero.description': '先进的AI网络钓鱼链接和电子邮件检测平台。分析URL、扫描可疑电子邮件，提升您的网络安全意识。',
    'home.hero.getStarted': '🛡️ 免费开始',
    'home.hero.tryScanner': '🔍 试用扫描器',
    'home.features.title': '强大的安全功能',
    'home.feat1.title': 'URL钓鱼检测',
    'home.feat1.desc': '通过10多项启发式检查分析任何URL，包括域名声誉、SSL检测和可疑模式识别。',
    'home.feat2.title': '电子邮件钓鱼扫描器',
    'home.feat2.desc': '粘贴可疑电子邮件以检测紧急语言、凭据请求和常见网络钓鱼策略。',
    'home.feat3.title': '网络画像测验',
    'home.feat3.desc': '发现您的网络安全性格类型，获取个性化建议以提升数字安全。',
    'home.feat4.title': '安全控制台',
    'home.feat4.desc': '通过交互式图表跟踪您的扫描、查看分析并监控您的安全分数。',
    'home.feat5.title': '密码强度检测器',
    'home.feat5.desc': '通过熵分析测试密码强度并获取改进建议。',
    'home.feat6.title': 'PDF安全报告',
    'home.feat6.desc': '为每次扫描生成专业的安全报告。高级用户专享功能。',
    'home.cta.title': '准备好保持安全了吗？',
    'home.cta.desc': '加入数千名保护自己免受网络钓鱼攻击的用户。',
    'home.cta.btn': '创建免费账户',
    'home.footer': '© 2024 PhishEye — 网络钓鱼检测平台。仅供教育目的。',

    // Dashboard
    'dashboard.title': '📊 安全控制台',
    'dashboard.subtitle': '您的个人网络安全概览',
    'dashboard.urlScans': 'URL扫描',
    'dashboard.emailScans': '邮件扫描',
    'dashboard.phishingUrls': '钓鱼URL',
    'dashboard.phishingEmails': '钓鱼邮件',
    'dashboard.securityScore': '🛡️ 安全分数',
    'dashboard.weeklyActivity': '📈 每周扫描活动',
    'dashboard.breakdown': '🎯 威胁分布',
    'dashboard.recentScans': '🕒 最近扫描',
    'dashboard.badges': '🏆 您的徽章',
    'dashboard.noScans': '暂无扫描记录。',
    'dashboard.noBadges': '暂无可用徽章。',
    'dashboard.url': 'URL',
    'dashboard.risk': '风险',
    'dashboard.result': '结果',
    'dashboard.date': '日期',

    // Scanner
    'scan.title': '🔍 网络钓鱼扫描器',
    'scan.subtitle': '分析URL、电子邮件和文件中的钓鱼威胁',
    'scan.urlTab': '🔗 URL扫描',
    'scan.emailTab': '📧 邮件扫描',
    'scan.uploadTab': '📁 文件上传',
    'scan.qrTab': '📷 二维码',
    'scan.headersTab': '📨 邮件头',
    'scan.urlPrompt': '粘贴要分析的URL',
    'scan.urlPlaceholder': 'https://可疑网站.com/login',
    'scan.urlBtn': '🔍 扫描URL',
    'scan.scanning': '扫描中...',
    'scan.emailPrompt': '粘贴可疑电子邮件内容',
    'scan.emailPlaceholder': '在此粘贴完整的电子邮件内容...',
    'scan.emailBtn': '📧 分析邮件',
    'scan.uploadPrompt': '上传电子邮件文件或截图',
    'scan.uploadDesc': '支持格式：.txt、.png、.jpg。对于图片，请在下方粘贴提取的文本。',
    'scan.uploadBtn': '📁 上传并分析',
    'scan.qrPrompt': '扫描二维码',
    'scan.qrDesc': '上传包含二维码的图片。二维码中编码的URL将被自动提取并分析。',
    'scan.qrBtn': '📷 解码并扫描',
    'scan.headersPrompt': '分析电子邮件头',
    'scan.headersDesc': '粘贴原始邮件头以检查SPF、DKIM、DMARC并检测欺骗。',
    'scan.headersBtn': '📨 分析邮件头',

    // Education
    'edu.title': '🎓 网络安全教育',
    'edu.subtitle': '学习如何保护自己免受网络钓鱼攻击',

    // Password Checker
    'pwd.title': '🔑 密码强度检测器',
    'pwd.subtitle': '测试您的密码有多强',
    'pwd.placeholder': '输入要测试的密码...',
    'pwd.btn': '检测强度',

    // Premium
    'premium.title': '⭐ 升级高级版',
    'premium.subtitle': '解锁高级功能',

    // Settings
    'settings.title': '⚙️ 设置',
    'settings.subtitle': '管理您的账户偏好',

    // History
    'history.title': '📜 扫描历史',
    'history.subtitle': '您之前的所有扫描',

    // Monitor
    'monitor.title': '👁️ 域名监控',
    'monitor.subtitle': '跟踪可疑域名',

    // Leaderboard
    'leaderboard.title': '🏆 排行榜',
    'leaderboard.subtitle': '顶级安全冠军',

    // Game
    'game.title': '🎮 钓鱼还是合法？',
    'game.subtitle': '测试您的网络钓鱼检测技能',

    // Common
    'common.loading': '加载中...',
    'common.error': '发生错误。',
    'common.save': '保存',
    'common.cancel': '取消',
    'common.submit': '提交',
    'common.back': '返回',
  }
};

// ── Core functions ────────────────────────────────────────────────────────────

function getCurrentLang() {
  return localStorage.getItem('lang') || 'en';
}

function t(key) {
  const lang = getCurrentLang();
  return (TRANSLATIONS[lang] && TRANSLATIONS[lang][key]) ||
         (TRANSLATIONS['en'] && TRANSLATIONS['en'][key]) ||
         key;
}

function setLanguage(lang) {
  if (!TRANSLATIONS[lang]) return;
  localStorage.setItem('lang', lang);
  applyTranslations();
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : lang;
  // Re-render nav to update language switcher active state
  if (typeof renderNav === 'function') renderNav();
}

function applyTranslations() {
  // Text content
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.getAttribute('data-i18n');
    el.textContent = t(key);
  });
  // Placeholders
  document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
    el.placeholder = t(el.getAttribute('data-i18n-placeholder'));
  });
  // HTML content (for elements with markup)
  document.querySelectorAll('[data-i18n-html]').forEach(el => {
    el.innerHTML = t(el.getAttribute('data-i18n-html'));
  });
  // Page title
  const titleKey = document.body.getAttribute('data-page-title');
  if (titleKey) document.title = t(titleKey) + ' — PhishEye';
}

// Apply on load
document.addEventListener('DOMContentLoaded', applyTranslations);
