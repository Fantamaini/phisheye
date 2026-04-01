import ReviewPersonna from '../components/ReviewPersonna';

const PersonnaResult = () => {
  const result = { /* ...existing code... */ };
  const reco = { /* ...existing code... */ };
  return (
    <div>
      {/* ...existing code... */}
      <ReviewPersonna testResult={result} recommendations={reco} />
      {/* ...existing code... */}
    </div>
  );
};

export default PersonnaResult;