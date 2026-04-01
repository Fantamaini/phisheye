const nodemailer = require("nodemailer");

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT),
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

const sendVerificationEmail = async (email, code) => {

  await transporter.sendMail({
    from: `"PhishHunter Security" <${process.env.FROM_EMAIL}>`,
    to: email,
    subject: "Verify your email",
    html: `
      <h2>Email Verification</h2>
      <p>Your verification code:</p>
      <h1>${code}</h1>
      <p>This code expires in 10 minutes.</p>
    `
  });

};

module.exports = sendVerificationEmail;