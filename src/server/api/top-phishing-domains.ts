import { NextApiRequest, NextApiResponse } from "next";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  // Exemple de données retournées
  const domains = [
    { name: "phishing.com", count: 12 },
    { name: "malicious.net", count: 8 },
    // ...autres domaines...
  ];
  res.status(200).json(domains);
}