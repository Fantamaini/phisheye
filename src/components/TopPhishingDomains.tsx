import React, { useEffect, useState } from "react";

const TopPhishingDomains = () => {
  const [domains, setDomains] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Remplace par ta méthode de récupération des données
    fetch("/api/top-phishing-domains")
      .then(res => res.json())
      .then(data => {
        setDomains(data);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, []);

  if (loading) return <div>Chargement...</div>;
  if (!domains.length) return <div>Aucun domaine trouvé.</div>;

  return (
    <div>
      <h2>Top Phishing Domains - phisheye</h2>
      <ul>
        {domains.map((domain, idx) => (
          <li key={idx}>
            {domain.name} - {domain.count}
          </li>
        ))}
      </ul>
    </div>
  );
};

export default TopPhishingDomains;