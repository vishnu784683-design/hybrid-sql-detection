function renderModelChart(containerId, data, label) {
    const ctx = document.getElementById(containerId)?.getContext('2d');
    if (!ctx) return;
    new Chart(ctx, {
        type: 'bar',
        data: {
            labels: data.map(item => item.model_name),
            datasets: [{ label, data: data.map(item => item.accuracy), backgroundColor: '#4dd0ff' }]
        },
        options: { responsive: true }
    });
}
