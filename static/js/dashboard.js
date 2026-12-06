const API = {
    interfaces: '/api/interfaces',
    status: '/api/status',
    start: '/api/capture/start',
    stop: '/api/capture/stop',
    packets: '/api/packets',
    stats: '/api/statistics',
    alerts: '/api/alerts',
    network: '/api/network-info'
};

const state = {
    packets: [],
    charts: {},
    chartsPaused: false,
    lastPacketId: null,
    packetBaselineSet: false
};

function fetchJson(url, options = {}) {
    return fetch(url, {
        headers: { 'Content-Type': 'application/json' },
        ...options
    }).then(response => response.json());
}

function updateMetrics(summary) {
    document.getElementById('totalPackets').textContent = summary.total_packets || 0;
    document.getElementById('totalBytes').textContent = summary.total_bytes || 0;
    document.getElementById('packetsPerSec').textContent = summary.packets_per_second || 0;
    document.getElementById('tcpCount').textContent = summary.tcp_count || 0;
    document.getElementById('udpCount').textContent = summary.udp_count || 0;
    document.getElementById('icmpCount').textContent = summary.icmp_count || 0;
}

function renderTable(packets, newPacketIds = new Set()) {
    const tbody = document.getElementById('packetTableBody');
    tbody.innerHTML = '';

    if (!packets.length) {
        tbody.innerHTML = '<tr><td colspan="6">No packets yet.</td></tr>';
        return;
    }

    packets.slice().reverse().slice(0, 20).forEach((packet, index) => {
        const isNew = newPacketIds.has(Number(packet.id));
        const row = document.createElement('tr');
        if (isNew) row.classList.add('packet-new');
        row.innerHTML = `
            <td>#${packet.id ?? packets.length - index}${isNew ? '<span class="packet-new-badge">NEW</span>' : ''}</td>
            <td>${packet.timestamp || 'N/A'}</td>
            <td>${packet.src_ip || 'Unknown'}</td>
            <td>${packet.dst_ip || 'Unknown'}</td>
            <td>${packet.protocol || 'UNKNOWN'}</td>
            <td>${packet.length || 0} B</td>
        `;
        row.addEventListener('click', () => alert(JSON.stringify(packet, null, 2)));
        tbody.appendChild(row);
    });
}

function findNewPackets(packets) {
    const packetIds = packets.map(packet => Number(packet.id)).filter(Number.isFinite);
    const latestPacketId = packetIds.length ? Math.max(...packetIds) : 0;

    if (!state.packetBaselineSet) {
        state.packetBaselineSet = true;
        state.lastPacketId = latestPacketId;
        return [];
    }

    const newPackets = packets.filter(packet => Number(packet.id) > state.lastPacketId);
    state.lastPacketId = Math.max(state.lastPacketId, latestPacketId);
    return newPackets;
}

function showNewPacketNotice(newPackets) {
    if (!newPackets.length) return;

    const latest = newPackets[newPackets.length - 1];
    const packetWord = newPackets.length === 1 ? 'packet' : 'packets';
    document.getElementById('packetNotice').textContent =
        `${newPackets.length} new ${packetWord}. Latest: #${latest.id} ${latest.src_ip || 'Unknown'} -> ${latest.dst_ip || 'Unknown'} | ${latest.protocol || 'UNKNOWN'} | ${latest.length || 0} B`;
}

function updateCharts(summary, packets) {
    if (state.chartsPaused) return;

    const labels = Array.from({ length: 10 }, (_, i) => `T${i + 1}`);
    const trafficData = packets.slice(-10).map(p => Number(p.length || 0));
    const protocolCounts = summary.protocol_counts || {};
    const sourceCounts = countByAddress(packets, 'src_ip');
    const destinationCounts = countByAddress(packets, 'dst_ip');

    const ctxTraffic = document.getElementById('trafficChart').getContext('2d');
    const ctxProtocol = document.getElementById('protocolChart').getContext('2d');

    if (!state.charts.traffic) {
        state.charts.traffic = new Chart(ctxTraffic, {
            type: 'line',
            data: {
                labels,
                datasets: [{
                    label: 'Bytes over time',
                    data: trafficData,
                    borderColor: '#5dd0ff',
                    fill: false,
                    tension: 0.25
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, animation: false }
        });
    } else {
        state.charts.traffic.data.labels = labels;
        state.charts.traffic.data.datasets[0].data = trafficData;
        state.charts.traffic.update('none');
    }

    if (!state.charts.protocol) {
        state.charts.protocol = new Chart(ctxProtocol, {
            type: 'doughnut',
            data: {
                labels: Object.keys(protocolCounts),
                datasets: [{
                    label: 'Protocols',
                    data: Object.values(protocolCounts),
                    backgroundColor: ['#5dd0ff', '#7ef29a', '#ffc857', '#f76565']
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, animation: false }
        });
    } else {
        state.charts.protocol.data.labels = Object.keys(protocolCounts);
        state.charts.protocol.data.datasets[0].data = Object.values(protocolCounts);
        state.charts.protocol.update('none');
    }

    updateAddressChart('sources', 'sourceChart', sourceCounts, 'Source packets', '#7ef29a');
    updateAddressChart('destinations', 'destinationChart', destinationCounts, 'Destination packets', '#ffc857');
}

function countByAddress(packets, addressField) {
    return packets.reduce((counts, packet) => {
        const address = packet[addressField] || 'Unknown';
        counts[address] = (counts[address] || 0) + 1;
        return counts;
    }, {});
}

function updateAddressChart(chartKey, canvasId, addressCounts, label, color) {
    const entries = Object.entries(addressCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const chartLabels = entries.length ? entries.map(([address]) => address) : ['No packets yet'];
    const chartData = entries.length ? entries.map(([, count]) => count) : [0];

    if (!state.charts[chartKey]) {
        state.charts[chartKey] = new Chart(document.getElementById(canvasId).getContext('2d'), {
            type: 'bar',
            data: {
                labels: chartLabels,
                datasets: [{ label, data: chartData, backgroundColor: color }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                animation: false,
                plugins: { legend: { display: false } },
                scales: { x: { beginAtZero: true, ticks: { precision: 0 } } }
            }
        });
        return;
    }

    state.charts[chartKey].data.labels = chartLabels;
    state.charts[chartKey].data.datasets[0].data = chartData;
    state.charts[chartKey].update('none');
}

function loadInterfaces() {
    fetchJson(API.interfaces).then((data) => {
        const select = document.getElementById('interfaceSelect');
        select.innerHTML = '';
        const list = data.interfaces || [];
        if (!list.length) {
            const option = document.createElement('option');
            option.value = '';
            option.textContent = 'No interfaces available';
            select.appendChild(option);
            return;
        }

        list.forEach((iface) => {
            const option = document.createElement('option');
            option.value = iface;
            option.textContent = iface;
            select.appendChild(option);
        });
    });
}

function refreshStatus() {
    fetchJson(API.status).then((status) => {
        const modeText = status.demo_mode ? 'DEMO MODE' : 'LIVE CAPTURE';
        document.getElementById('captureStatus').textContent = status.running ? 'RUNNING' : 'STOPPED';
        document.getElementById('modeStatus').textContent = modeText;
        document.getElementById('statusText').textContent = status.running ? 'Network Status: ACTIVE' : 'Network Status: IDLE';
        document.getElementById('selectedInterface').textContent = document.getElementById('interfaceSelect').value || 'System';
    });
}

async function refreshData() {
    const packets = await fetchJson(API.packets);
    const stats = await fetchJson(API.stats);
    state.packets = packets.packets || [];
    const newPackets = findNewPackets(state.packets);
    renderTable(state.packets, new Set(newPackets.map(packet => Number(packet.id))));
    showNewPacketNotice(newPackets);
    updateMetrics(stats);
    updateCharts(stats, state.packets);
}

async function startCapture() {
    const interfaceName = document.getElementById('interfaceSelect').value;
    const response = await fetchJson(API.start, {
        method: 'POST',
        body: JSON.stringify({ interface: interfaceName, demo_mode: false })
    });
    if (!response.success) {
        alert(response.error || 'Unable to start capture.');
    }
    refreshStatus();
    refreshData();
}

async function stopCapture() {
    const response = await fetchJson(API.stop, { method: 'POST' });
    if (!response.success) {
        alert(response.error || 'Unable to stop capture.');
    }
    refreshStatus();
}

async function demoMode() {
    const response = await fetchJson(API.start, {
        method: 'POST',
        body: JSON.stringify({ demo_mode: true })
    });
    if (!response.success) {
        alert(response.error || 'Unable to start demo mode.');
    }
    refreshStatus();
    refreshData();
}

document.getElementById('startCaptureBtn').addEventListener('click', startCapture);
document.getElementById('stopCaptureBtn').addEventListener('click', stopCapture);
document.getElementById('demoModeBtn').addEventListener('click', demoMode);
document.getElementById('toggleChartsBtn').addEventListener('click', (event) => {
    state.chartsPaused = !state.chartsPaused;
    event.currentTarget.textContent = state.chartsPaused ? 'Resume Graphs' : 'Pause Graphs';
});

loadInterfaces();
refreshStatus();
refreshData();
setInterval(refreshStatus, 1500);
setInterval(refreshData, 2000);
