import { Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { User } from '../models/user';
import * as dotenv from 'dotenv';
import { sendVerificationEmail } from '../utils/email';

dotenv.config();
const JWT_SECRET = process.env.JWT_SECRET || 'default_secret';

// REGISTER a new user with email verification
export const register = async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password are required.' });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(409).json({ message: 'User already exists.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    // Génération du code de vérification
    const verificationCode = Math.floor(100000 + Math.random() * 900000).toString();

    const user = new User({ 
      email, 
      password: hashedPassword, 
      verificationCode, 
      isVerified: false 
    });

    await user.save();

    // Envoi de l'email de vérification
    if (typeof sendVerificationEmail === 'function') {
      await sendVerificationEmail(email, verificationCode);
    }

    return res.status(201).json({ 
      message: 'User registered successfully. Please check your email to verify your account.' 
    });

  } catch (error: any) {
    return res.status(500).json({ message: 'Server error.' });
  }
};

// VERIFY EMAIL
export const verifyEmail = async (req: Request, res: Response) => {
  try {
    const { email, code } = req.body;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(404).json({ message: 'User not found.' });
    }

    if (user.verificationCode !== code) {
      return res.status(400).json({ message: 'Invalid verification code.' });
    }

    user.isVerified = true;
    user.verificationCode = undefined; // ou null selon le schéma
    await user.save();

    return res.status(200).json({ message: 'Email verified successfully.' });
  } catch (error: any) {
    return res.status(500).json({ message: 'Server error.' });
  }
};

// LOGIN user
export const login = async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password are required.' });
    }

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials.' });
    }

    // Vérification de l'email
    if (!user.isVerified) {
      return res.status(403).json({ message: 'Please verify your email before logging in.' });
    }

    // Vérification du mot de passe
    if (!user.password || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: 'Invalid credentials.' });
    }

    const token = jwt.sign(
      { id: user._id, email: user.email }, 
      JWT_SECRET, 
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );

    return res.status(200).json({ token, user: { id: user._id, email: user.email } });
  } catch (error: any) {
    return res.status(500).json({ message: 'Server error.' });
  }
};

// LOGOUT user (stateless JWT: client must delete token)
export const logout = async (req: Request, res: Response) => {
  // Pour JWT, il suffit de supprimer le token côté client
  return res.status(200).json({ message: 'Logged out successfully.' });
};
