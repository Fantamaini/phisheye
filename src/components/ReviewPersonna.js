import React, { useState } from 'react';

const ReviewPersonna = ({ testResult, recommendations }) => {
  const [loading, setLoading] = useState(false);

  const handleDownloadPDF = async () => {
    setLoading(true);
    const response = await fetch('/review/send-review', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        testResult,
        recommendations
      })
    });
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'review.pdf';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
    setLoading(false);
  };

  return (
    <div>
      {/* ...existing code... */}
      <button onClick={handleDownloadPDF} disabled={loading}>
        {loading ? 'Génération...' : 'Télécharger le PDF'}
      </button>
      {/* ...existing code... */}
    </div>
  );
};

export default ReviewPersonna;