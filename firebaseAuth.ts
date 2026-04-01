import { initializeApp } from "firebase/app";
import { 
  getAuth, 
  createUserWithEmailAndPassword, 
  sendEmailVerification, 
  signInWithEmailAndPassword 
} from "firebase/auth";

const firebaseConfig = {
  apiKey: "AIzaSyBtT1YmIEDab28tH2MAw4NKIrQuBzUSwiTQ",
  authDomain: "phishhunter-8533d.firebaseapp.com",
  projectId: "phishhunter-8533d",
  storageBucket: "phishhunter-8533d.appspot.com",
  messagingSenderId: "100213095521",
  appId: "1:100213095521:web:97340558b6c9ed8d1dbe20",
  measurementId: "G-M29ZKN9WDC"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);

export async function registerUser(email: string, password: string) {
  const userCredential = await createUserWithEmailAndPassword(auth, email, password);
  await sendEmailVerification(userCredential.user);
  // L'utilisateur doit vérifier son email avant de pouvoir se connecter
}

export async function loginUser(email: string, password: string) {
  const userCredential = await signInWithEmailAndPassword(auth, email, password);
  if (!userCredential.user.emailVerified) {
    throw new Error("Veuillez vérifier votre email avant de vous connecter.");
  }
  return userCredential.user;
}