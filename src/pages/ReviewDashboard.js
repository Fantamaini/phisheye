import ReviewPersonna from '../components/ReviewPersonna';

const ReviewDashboard = () => {
  // Ajoute les données nécessaires pour le test et les recommandations
  const testResult = "Résultat du test personna";
  const recommendations = "Recommandations personnalisées";

  return (
    <div>
      <ReviewPersonna testResult={testResult} recommendations={recommendations} />
    </div>
  );
};

export default ReviewDashboard;