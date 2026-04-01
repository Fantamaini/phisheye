// firebase.js
import { initializeApp } from "firebase/app";
import { getAnalytics } from "firebase/analytics";

// Configuration Firebase
const firebaseConfig = {
  apiKey: "AIzaSyBTt1YmIEDab28tH2MAw4NKrQuBzUSwiTQ",
  authDomain: "phishhunter-8533d.firebaseapp.com",
  projectId: "phishhunter-8533d",
  storageBucket: "phishhunter-8533d.appspot.com",
  messagingSenderId: "100213095521",
  appId: "1:100213095521:web:97340558b6c9ed8d1dbe20",
  measurementId: "G-M29ZKN9WDC"
};

// Initialisation Firebase
const app = initializeApp(firebaseConfig);
const analytics = getAnalytics(app);

export { app, analytics };