import React, { useState } from "react";
import { registerUser, loginUser } from "./firebaseAuth";

const RegisterLoginExample = () => {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");

  const handleRegister = async () => {
    try {
      await registerUser(email, password);
      setMessage("Email de vérification envoyé. Veuillez vérifier votre boîte mail.");
    } catch (error: any) {
      setMessage(error.message);
    }
  };

  const handleLogin = async () => {
    try {
      await loginUser(email, password);
      setMessage("Connexion réussie !");
    } catch (error: any) {
      setMessage(error.message);
    }
  };

  return (
    <div>
      <h2>Inscription / Connexion</h2>
      <input
        type="email"
        placeholder="Email"
        value={email}
        onChange={e => setEmail(e.target.value)}
      />
      <input
        type="password"
        placeholder="Mot de passe"
        value={password}
        onChange={e => setPassword(e.target.value)}
      />
      <button onClick={handleRegister}>S'inscrire</button>
      <button onClick={handleLogin}>Se connecter</button>
      <p>{message}</p>
    </div>
  );
};

export default RegisterLoginExample;
