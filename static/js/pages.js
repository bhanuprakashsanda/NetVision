const pageRoot = document.querySelector('[data-page]');

if (pageRoot) {
    const api = {
        packets: '/api/packets',
        statistics: '/api/statistics',
        alerts: '/api/alerts',
        network: '/api/network-info'
    };

    async function getJson(url) {
        const response = await fetch(url);
        if (!response.ok) throw new Error(`Request failed (${response.status})`);
        return response.json();
    }

    function setMessage(element, text, kind = 'info') {
        element.className = `page-message ${kind}`;
        element.textContent = text;
    }

    function makeCard(title, value, detail = '') {
        const card = document.createElement('article');
        card.className = 'info-card';
        const heading = document.createElement('h3');
        heading.textContent = title;
        const valueElement = document.createElement('p');
        valueElement.className = 'info-value';
        valueElement.textContent = value;
        card.append(heading, valueElement);
        if (detail) {
            const detailElement = document.createElement('p');
            detailElement.className = 'info-detail';
            detailElement.textContent = detail;
            card.appendChild(detailElement);
        }
        return card;
    }

    function renderAnalytics() {
        const summaryElement = document.getElementById('analyticsSummary');
        const protocolElement = document.getElementById('protocolBreakdown');
        const messageElement = document.getElementById('pageMessage');

        return getJson(api.statistics).then((summary) => {
            summaryElement.replaceChildren(
                makeCard('Packets collected', String(summary.total_packets ?? 0)),
                makeCard('Total data', `${summary.total_bytes ?? 0} bytes`),
                makeCard('Average packet size', `${Math.round(summary.average_packet_size ?? 0)} bytes`),
                makeCard('Alerts detected', String(summary.alerts_count ?? 0)),
                makeCard('Smallest packet', `${summary.min_packet_size ?? 0} bytes`),
                makeCard('Largest packet', `${summary.max_packet_size ?? 0} bytes`)
            );

            const protocols = Object.entries(summary.protocol_counts || {}).sort((a, b) => b[1] - a[1]);
            if (!protocols.length) {
                protocolElement.replaceChildren(makeCard('No traffic yet', '0 packets', 'Start Demo Mode or live capture from the Dashboard to populate analytics.'));
            } else {
                protocolElement.replaceChildren(...protocols.map(([name, count]) =>
                    makeCard(name, `${count} packets`, `${summary.protocol_percentages?.[name] ?? 0}% of collected traffic`)
                ));
            }

            setMessage(messageElement, summary.total_packets ? 'Statistics update automatically while you view this page.' : 'No packets have been collected yet. The values below show the current empty state.');
        });
    }

    function renderPackets() {
        const list = document.getElementById('packetsList');
        const messageElement = document.getElementById('pageMessage');

        return getJson(api.packets).then((data) => {
            const packets = data.packets || [];
            if (!packets.length) {
                list.replaceChildren(makeCard('Waiting for packets', 'No packet records yet', 'Go to the Dashboard and choose Demo Mode or start live capture.'));
                setMessage(messageElement, 'Packet list refreshes automatically.');
                return;
            }

            const entries = packets.slice(-50).reverse().map((packet, index) => {
                const entry = document.createElement('article');
                entry.className = 'packet-entry';
                const heading = document.createElement('h2');
                heading.textContent = `Packet #${packet.id ?? packets.length - index} | ${packet.protocol || 'UNKNOWN'}`;
                const route = document.createElement('p');
                route.className = 'packet-route';
                const source = packet.src_port ? `${packet.src_ip || 'Unknown'}:${packet.src_port}` : (packet.src_ip || 'Unknown');
                const destination = packet.dst_port ? `${packet.dst_ip || 'Unknown'}:${packet.dst_port}` : (packet.dst_ip || 'Unknown');
                route.textContent = `${source} -> ${destination}`;
                const details = document.createElement('p');
                details.className = 'info-detail';
                details.textContent = `${packet.length ?? 0} bytes | ${packet.timestamp || 'Time unavailable'}`;
                entry.append(heading, route, details);
                return entry;
            });
            list.replaceChildren(...entries);
            setMessage(messageElement, `Showing the latest ${entries.length} of ${packets.length} available packet records. Refreshing automatically.`);
        });
    }

    function renderAlerts() {
        const container = document.getElementById('alertsContainer');
        const statusElement = document.getElementById('alertsStatus');

        return getJson(api.alerts).then((data) => {
            const alerts = data.alerts || [];
            if (!alerts.length) {
                container.replaceChildren(makeCard('No alerts detected', 'Nothing to review right now', 'Alerts are generated only when collected packets match the analyzer rules.'));
                setMessage(statusElement, 'No alerts in the current packet data. Try Demo Mode or live capture to collect traffic.');
                return;
            }

            const entries = alerts.map((alert) => {
                const entry = document.createElement('article');
                const severity = String(alert.severity || 'info').toLowerCase().replace(/[^a-z0-9-]/g, '');
                entry.className = `alert-entry severity-${severity}`;
                const heading = document.createElement('h2');
                heading.textContent = `${alert.type || 'Network alert'} (${alert.severity || 'INFO'})`;
                const description = document.createElement('p');
                description.textContent = alert.description || 'Review the related packet activity.';
                const source = document.createElement('p');
                source.className = 'info-detail';
                source.textContent = `Source: ${alert.source_ip || 'Unknown'} | ${alert.timestamp || 'Time unavailable'}`;
                entry.append(heading, description, source);
                return entry;
            });
            container.replaceChildren(...entries);
            setMessage(statusElement, `${alerts.length} alert${alerts.length === 1 ? '' : 's'} detected from the current packet data.`);
        });
    }

    function renderNetworkInfo() {
        const container = document.getElementById('networkInfo');
        const messageElement = document.getElementById('pageMessage');

        return getJson(api.network).then((info) => {
            container.replaceChildren(
                makeCard('Computer name', info.hostname || 'Unavailable'),
                makeCard('Local IP address', info.local_ip || 'Unavailable'),
                makeCard('MAC address', info.mac_address || 'Unavailable'),
                makeCard('Network interface', info.network_interface || 'Not selected'),
                makeCard('Capture status', info.capture_status || 'Unknown'),
                makeCard('Default gateway', info.default_gateway || 'Not reported by this app')
            );
            setMessage(messageElement, 'Local network details detected on this computer. Some values may not be available on every system.');
        });
    }

    const pageRenderers = {
        packets: { render: renderPackets, interval: 2000 },
        analytics: { render: renderAnalytics, interval: 3000 },
        alerts: { render: renderAlerts, interval: 3000 },
        network: { render: renderNetworkInfo, interval: 5000 }
    };
    const pageConfig = pageRenderers[pageRoot.dataset.page];

    if (pageConfig) {
        const statusElement = document.getElementById(pageRoot.dataset.page === 'alerts' ? 'alertsStatus' : 'pageMessage');
        const refresh = () => pageConfig.render().catch((error) => {
            setMessage(statusElement, `Unable to load this information: ${error.message}`, 'error');
        });
        refresh();
        window.setInterval(refresh, pageConfig.interval);
    }
}