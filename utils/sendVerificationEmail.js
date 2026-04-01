const nodemailer = require('nodemailer');

module.exports = async (email, token) => {
    const transporter = nodemailer.createTransport({
        // Configure ton SMTP ici
    });
    const verificationUrl = `http://localhost:3000/auth/verify-email?token=${token}`;
    await transporter.sendMail({
        to: email,
        subject: 'Vérification de votre email',
        html: `<p>Merci de cliquer sur ce lien pour vérifier votre email : <a href="${verificationUrl}">${verificationUrl}</a></p>`
    });
};
