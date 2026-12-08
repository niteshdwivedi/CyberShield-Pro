(() => {
  const palette = ['#18c9ec', '#9675f2', '#16d8a5', '#ff6478', '#ffb84d', '#46a5ff'];
  const parse = (value) => { try { return JSON.parse(value || '[]'); } catch { return []; } };
  const baseOptions = { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#b4c9da', usePointStyle: true, boxWidth: 7, font: { size: 10 } } } } };
  const eventCanvas = document.getElementById('eventChart');
  if (eventCanvas && window.Chart) new Chart(eventCanvas, { type: 'line', data: { labels: parse(eventCanvas.dataset.labels), datasets: [{ label: 'Events', data: parse(eventCanvas.dataset.values), borderColor: '#18c9ec', backgroundColor: 'rgba(24,201,236,.12)', fill: true, tension: .35, pointRadius: 3 }] }, options: { ...baseOptions, scales: { x: { ticks: { color: '#829aaf' }, grid: { color: '#17334a' } }, y: { beginAtZero: true, ticks: { color: '#829aaf', precision: 0 }, grid: { color: '#17334a' } } } } });
  for (const id of ['classChart', 'severityChart']) {
    const canvas = document.getElementById(id);
    if (canvas && window.Chart) new Chart(canvas, { type: 'doughnut', data: { labels: parse(canvas.dataset.labels), datasets: [{ data: parse(canvas.dataset.values), backgroundColor: palette, borderColor: '#0b1d30', borderWidth: 3, hoverOffset: 5 }] }, options: { ...baseOptions, cutout: '68%' } });
  }
  const fileInput = document.getElementById('dataset');
  if (fileInput) fileInput.addEventListener('change', () => { const name = document.getElementById('fileName'); if (name && fileInput.files.length) name.textContent = fileInput.files[0].name; });
  const uploadForm = document.getElementById('uploadForm');
  if (uploadForm) uploadForm.addEventListener('submit', () => { const button = uploadForm.querySelector('button[type=submit]'); const spinner = button?.querySelector('.spinner'); if (button && fileInput?.files.length) { button.disabled = true; button.setAttribute('aria-busy', 'true'); if (spinner) spinner.hidden = false; } });
  document.querySelectorAll('[data-table-filter]').forEach((input) => { input.addEventListener('input', () => { const table = document.getElementById(input.dataset.tableFilter); const query = input.value.toLocaleLowerCase(); table?.querySelectorAll('tbody tr').forEach((row) => { row.hidden = !row.innerText.toLocaleLowerCase().includes(query); }); }); });
})();
