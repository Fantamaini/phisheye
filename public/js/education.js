// Education page is mostly static HTML. This file handles any interactive elements.

document.addEventListener('DOMContentLoaded', () => {
  // Accordion/expand behavior for education cards
  document.querySelectorAll('.edu-card').forEach(card => {
    const header = card.querySelector('h3');
    if (header) {
      header.style.cursor = 'pointer';
      const content = card.querySelector('.edu-content');
      if (content) {
        content.style.display = 'none';
        header.addEventListener('click', () => {
          content.style.display = content.style.display === 'none' ? 'block' : 'none';
        });
      }
    }
  });
});
