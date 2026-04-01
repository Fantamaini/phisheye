const express = require('express');
const router = express.Router();
const PDFDocument = require('pdfkit');
const fs = require('fs');
const { transporter } = require('../utils/mailer');

// Génération du PDF et envoi par email si demandé
router.post('/send-review', async (req, res) => {
  const { clientEmail, testResult, recommendations, sendEmail } = req.body;

  const doc = new PDFDocument();
  const pdfPath = `./review_${Date.now()}.pdf`;
  doc.pipe(fs.createWriteStream(pdfPath));
  doc.fontSize(18).text('Résultat du test Personna', { underline: true });
  doc.moveDown();
  doc.fontSize(14).text(`Résultat :\n${testResult}`);
  doc.moveDown();
  doc.fontSize(14).text(`Recommandations :\n${recommendations}`);
  doc.end();

  doc.on('finish', async () => {
    if (sendEmail && clientEmail) {
      await transporter.sendMail({
        from: `"PhishEye" <${process.env.FROM_EMAIL}>`,
        to: clientEmail,
        subject: 'Votre review Personna',
        text: 'Veuillez trouver en pièce jointe votre review PDF.',
        attachments: [{ filename: 'review.pdf', path: pdfPath }]
      });
      fs.unlinkSync(pdfPath);
      return res.json({ success: true, message: 'PDF envoyé par email.' });
    } else {
      return res.download(pdfPath, 'review.pdf', () => {
        fs.unlinkSync(pdfPath);
      });
    }
  });
});

module.exports = router;
