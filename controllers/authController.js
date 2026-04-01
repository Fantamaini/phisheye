const crypto = require('crypto');
const sendVerificationEmail = require('../utils/sendVerificationEmail');

exports.register = async (req, res) => {
    const { email, password } = req.body;
    const emailVerificationToken = crypto.randomBytes(32).toString('hex');
    const user = new User({
        email,
        password,
        emailVerificationToken
    });
    await user.save();
    await sendVerificationEmail(user.email, emailVerificationToken);
    res.status(201).json({ message: 'Compte créé. Vérifiez votre email.' });
};

exports.verifyEmail = async (req, res) => {
    const { token } = req.query;
    const user = await User.findOne({ emailVerificationToken: token });
    if (!user) return res.status(400).json({ message: 'Token invalide.' });
    user.emailVerified = true;
    user.emailVerificationToken = undefined;
    await user.save();
    res.json({ message: 'Email vérifié avec succès.' });
};