// Suppose your data is called adminData
{
  Array.isArray(adminData)
    ? adminData.map(item => (
        // ...existing code pour afficher chaque item...
      ))
    : <div>Chargement...</div>
}  : <div>Loading...</div>    ))      // ...render item...  ? adminData.map(item => (  // ...render item...)