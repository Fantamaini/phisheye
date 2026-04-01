const nodemailer = require('nodemailer');

// Create reusable transporter
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || 'smtp.gmail.com',
  port: parseInt(process.env.SMTP_PORT) || 587,
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

/**
 * Send a verification email to new users
 */
async function sendVerificationEmail(email, token) {
  const verifyUrl = `${process.env.APP_URL}/api/auth/verify?token=${token}`;
  await transporter.sendMail({
    from: `"PhishEye" <${process.env.FROM_EMAIL}>`,
    to: email,
    subject: 'Verify your PhishEye account',
    html: `
      <div style="background:#0a0e27;color:#e0e0e0;padding:40px;font-family:monospace;">
        <h1 style="color:#00d4ff;">🛡️ PhishEye — Email Verification</h1>
        <p>Click the link below to verify your account:</p>
        <a href="${verifyUrl}" style="display:inline-block;margin:20px 0;padding:12px 24px;background:#00d4ff;color:#0a0e27;text-decoration:none;border-radius:4px;font-weight:bold;">Verify Email</a>
        <p style="color:#8892a4;font-size:12px;">If you did not create an account, ignore this email. This link expires in 24 hours.</p>
      </div>
    `
  });
}

/**
 * Send a password reset email
 */
async function sendResetEmail(email, token) {
  const resetUrl = `${process.env.APP_URL}/reset-password?token=${token}`;
  await transporter.sendMail({
    from: `"PhishEye" <${process.env.FROM_EMAIL}>`,
    to: email,
    subject: 'Reset your PhishEye password',
    html: `
      <div style="background:#0a0e27;color:#e0e0e0;padding:40px;font-family:monospace;">
        <h1 style="color:#00d4ff;">🛡️ PhishEye — Password Reset</h1>
        <p>Click the link below to reset your password:</p>
        <a href="${resetUrl}" style="display:inline-block;margin:20px 0;padding:12px 24px;background:#00d4ff;color:#0a0e27;text-decoration:none;border-radius:4px;font-weight:bold;">Reset Password</a>
        <p style="color:#8892a4;font-size:12px;">This link expires in 1 hour. If you did not request a password reset, ignore this email.</p>
      </div>
    `
  });
}

/**
 * Send a security alert email
 */
async function sendSecurityAlert(email, domain, message) {
  await transporter.sendMail({
    from: `"PhishEye Alerts" <${process.env.FROM_EMAIL}>`,
    to: email,
    subject: `⚠️ Security Alert: ${domain}`,
    html: `
      <div style="background:#0a0e27;color:#e0e0e0;padding:40px;font-family:monospace;">
        <h1 style="color:#ff4444;">⚠️ Security Alert</h1>
        <p><strong>Domain:</strong> ${domain}</p>
        <p>${message}</p>
      </div>
    `
  });
}

module.exports = { transporter, sendVerificationEmail, sendResetEmail, sendSecurityAlert };
