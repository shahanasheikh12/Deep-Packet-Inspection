// Frontend logic for DPI Engine Dashboard

// State variables
let currentPackets = [];
let filteredPackets = [];
let currentPage = 1;
const itemsPerPage = 15;
let appChart = null;
let protoChart = null;

// DOM Elements
const pcapSelect = document.getElementById('pcap-select');
const btnRun = document.getElementById('btn-run');
const btnRegenerate = document.getElementById('btn-regenerate');
const btnDownload = document.getElementById('btn-download');
const uploadZone = document.getElementById('upload-zone');
const fileInput = document.getElementById('pcap-file-input');

// Rules Elements
const ruleType = document.getElementById('rule-type');
const ruleValue = document.getElementById('rule-value');
const btnAddRule = document.getElementById('btn-add-rule');
const listBlockedIps = document.getElementById('list-blocked-ips');
const listBlockedApps = document.getElementById('list-blocked-apps');
const listBlockedDomains = document.getElementById('list-blocked-domains');

// Stats Elements
const statTotalPackets = document.getElementById('stat-total-packets');
const statTotalBytes = document.getElementById('stat-total-bytes');
const statForwarded = document.getElementById('stat-forwarded');
const statDropped = document.getElementById('stat-dropped');

// Table & Search Elements
const searchInput = document.getElementById('log-search');
const statusFilter = document.getElementById('filter-status');
const tableBody = document.getElementById('packet-table-body');
const pagPrev = document.getElementById('pag-prev');
const pagNext = document.getElementById('pag-next');
const pagInfo = document.getElementById('pag-info');

// Modal Elements
const modal = document.getElementById('packet-modal');
const btnCloseModal = document.getElementById('btn-close-modal');

// Page Load Setup
document.addEventListener('DOMContentLoaded', () => {
    loadStatus();
    setupEventListeners();
    initCharts();
});

// Setup Event Listeners
function setupEventListeners() {
    // Run inspection
    btnRun.addEventListener('click', runInspection);
    
    // Regenerate pcap
    btnRegenerate.addEventListener('click', regeneratePcap);
    
    // Download filtered pcap
    btnDownload.addEventListener('click', () => {
        window.location.href = '/api/download';
    });

    // Add rule
    btnAddRule.addEventListener('click', addRule);
    ruleValue.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') addRule();
    });

    // Search and filters
    searchInput.addEventListener('input', applyFilters);
    statusFilter.addEventListener('change', applyFilters);

    // Pagination
    pagPrev.addEventListener('click', () => changePage(-1));
    pagNext.addEventListener('click', () => changePage(1));

    // Modal Close
    btnCloseModal.addEventListener('click', () => modal.classList.remove('open'));
    window.addEventListener('click', (e) => {
        if (e.target === modal) modal.classList.remove('open');
    });

    // Rule tab switching
    const tabs = document.querySelectorAll('.tab-btn');
    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            
            const target = tab.dataset.tab;
            document.querySelectorAll('.tab-content').forEach(content => {
                content.classList.remove('active');
            });
            document.getElementById(target).classList.add('active');
        });
    });

    // File drag & drop
    uploadZone.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', handleFileSelect);
    
    uploadZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        uploadZone.classList.add('dragging');
    });
    
    uploadZone.addEventListener('dragleave', () => {
        uploadZone.classList.remove('dragging');
    });
    
    uploadZone.addEventListener('drop', (e) => {
        e.preventDefault();
        uploadZone.classList.remove('dragging');
        if (e.dataTransfer.files.length > 0) {
            uploadFile(e.dataTransfer.files[0]);
        }
    });
}

// Fetch files and rules
async function loadStatus() {
    try {
        const res = await fetch('/api/status');
        const data = await res.json();
        
        // Populate PCAP dropdown
        const currentVal = pcapSelect.value;
        pcapSelect.innerHTML = '<option value="" disabled selected>Select a file...</option>';
        data.available_pcaps.forEach(file => {
            const opt = document.createElement('option');
            opt.value = file;
            opt.textContent = file;
            pcapSelect.appendChild(opt);
        });
        
        if (data.available_pcaps.includes(currentVal)) {
            pcapSelect.value = currentVal;
        } else if (data.available_pcaps.includes("test_dpi.pcap")) {
            pcapSelect.value = "test_dpi.pcap";
        }
        
        // Populate lists
        renderRuleList(listBlockedIps, data.blocked_ips, 'ip');
        renderRuleList(listBlockedApps, data.blocked_apps, 'app');
        renderRuleList(listBlockedDomains, data.blocked_domains, 'domain');
        
    } catch (e) {
        showToast('Error loading server status', 'error');
    }
}

// Render Rule lists
function renderRuleList(element, list, type) {
    if (!list || list.length === 0) {
        element.innerHTML = `<li class="empty-list">No blocked ${type}s</li>`;
        return;
    }
    
    element.innerHTML = '';
    list.forEach(val => {
        const li = document.createElement('li');
        li.innerHTML = `
            <span>${val}</span>
            <button class="btn-remove" onclick="removeRule('${type}', '${val}')">
                <i class="fa-solid fa-trash-can"></i>
            </button>
        `;
        element.appendChild(li);
    });
}

// Add rule
async function addRule() {
    const type = ruleType.value;
    const value = ruleValue.value.strip ? ruleValue.value.strip() : ruleValue.value.trim();
    
    if (!value) {
        showToast('Please specify a rule value', 'error');
        return;
    }
    
    try {
        const res = await fetch('/api/rules/add', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type, value })
        });
        const data = await res.json();
        
        if (data.success) {
            showToast(data.message, 'success');
            ruleValue.value = '';
            loadStatus();
            // Automatically re-run inspection if we have data
            if (pcapSelect.value) {
                runInspection();
            }
        } else {
            showToast(data.error, 'error');
        }
    } catch (e) {
        showToast('Failed to add rule', 'error');
    }
}

// Remove rule
window.removeRule = async function(type, value) {
    try {
        const res = await fetch('/api/rules/remove', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type, value })
        });
        const data = await res.json();
        
        if (data.success) {
            showToast(data.message, 'success');
            loadStatus();
            // Automatically re-run inspection if we have data
            if (pcapSelect.value) {
                runInspection();
            }
        } else {
            showToast(data.error, 'error');
        }
    } catch (e) {
        showToast('Failed to remove rule', 'error');
    }
};

// Run Inspection
async function runInspection() {
    const filename = pcapSelect.value;
    if (!filename) {
        showToast('Please select a PCAP file first', 'error');
        return;
    }
    
    // Show spinner inside button
    const originalHtml = btnRun.innerHTML;
    btnRun.innerHTML = '<span class="spinner"></span> Inspecting...';
    btnRun.disabled = true;
    
    try {
        const res = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ filename })
        });
        const data = await res.json();
        
        if (data.success) {
            showToast(`Analysis completed for ${filename}`, 'success');
            
            // Update stats cards with count animation
            animateCount(statTotalPackets, data.stats.total_packets);
            statTotalBytes.textContent = formatBytes(data.stats.total_bytes);
            animateCount(statForwarded, data.stats.forwarded_packets);
            animateCount(statDropped, data.stats.dropped_packets);
            
            // Store packets
            currentPackets = data.packets;
            applyFilters();
            
            // Update Charts
            updateCharts(data.stats);
            
            // Enable download
            btnDownload.classList.remove('disabled');
            btnDownload.disabled = false;
        } else {
            showToast(data.error, 'error');
        }
    } catch (e) {
        showToast('Error during packet inspection', 'error');
    } finally {
        btnRun.innerHTML = originalHtml;
        btnRun.disabled = false;
    }
}

// Regenerate PCAP
async function regeneratePcap() {
    const originalHtml = btnRegenerate.innerHTML;
    btnRegenerate.innerHTML = '<span class="spinner"></span> Regenerating...';
    btnRegenerate.disabled = true;
    
    try {
        const res = await fetch('/api/generate_pcap', { method: 'POST' });
        const data = await res.json();
        
        if (data.success) {
            showToast(data.message, 'success');
            loadStatus();
        } else {
            showToast(data.error, 'error');
        }
    } catch (e) {
        showToast('Failed to regenerate mock PCAP file', 'error');
    } finally {
        btnRegenerate.innerHTML = originalHtml;
        btnRegenerate.disabled = false;
    }
}

// File Select Handlers
function handleFileSelect(e) {
    if (e.target.files.length > 0) {
        uploadFile(e.target.files[0]);
    }
}

async function uploadFile(file) {
    if (!file.name.endsWith('.pcap')) {
        showToast('Only .pcap files are allowed', 'error');
        return;
    }
    
    const formData = new FormData();
    formData.append('file', file);
    
    showToast(`Uploading ${file.name}...`, 'info');
    
    try {
        const res = await fetch('/api/upload', {
            method: 'POST',
            body: formData
        });
        const data = await res.json();
        
        if (data.success) {
            showToast(data.message, 'success');
            await loadStatus();
            pcapSelect.value = data.filename;
            runInspection();
        } else {
            showToast(data.error, 'error');
        }
    } catch (e) {
        showToast('Upload failed', 'error');
    }
}

// Apply Filters and Search
function applyFilters() {
    const query = searchInput.value.toLowerCase().trim();
    const status = statusFilter.value;
    
    filteredPackets = currentPackets.filter(pkt => {
        // Status filter
        if (status !== 'all' && pkt.status !== status) {
            return false;
        }
        
        // Search query
        if (query) {
            const src_ip = pkt.src_ip.toLowerCase();
            const dst_ip = pkt.dst_ip.toLowerCase();
            const sni = (pkt.sni || '').toLowerCase();
            const app = pkt.app_type.toLowerCase();
            const sport = String(pkt.src_port);
            const dport = String(pkt.dst_port);
            
            return src_ip.includes(query) || 
                   dst_ip.includes(query) || 
                   sni.includes(query) || 
                   app.includes(query) ||
                   sport.includes(query) ||
                   dport.includes(query);
        }
        
        return true;
    });
    
    currentPage = 1;
    renderTable();
}

// Render Packets Table
function renderTable() {
    tableBody.innerHTML = '';
    
    if (filteredPackets.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="10" class="table-placeholder">
                    <i class="fa-solid fa-ban placeholder-icon"></i>
                    <p>No packets matched your filters</p>
                </td>
            </tr>
        `;
        pagPrev.disabled = true;
        pagNext.disabled = true;
        pagInfo.textContent = 'Page 0 of 0';
        return;
    }
    
    const start = (currentPage - 1) * itemsPerPage;
    const end = Math.min(start + itemsPerPage, filteredPackets.length);
    const totalPages = Math.ceil(filteredPackets.length / itemsPerPage);
    
    const pageItems = filteredPackets.slice(start, end);
    
    pageItems.forEach(pkt => {
        const tr = document.createElement('tr');
        tr.addEventListener('click', () => showPacketDetails(pkt));
        
        // App badge mapping class
        const appClass = `badge-app ${pkt.app_type.toLowerCase()}`;
        const statusClass = `status-pill ${pkt.status.toLowerCase()}`;
        
        // Protocol mapping
        let protoStr = 'OTHER';
        if (pkt.protocol === 6) protoStr = 'TCP';
        else if (pkt.protocol === 17) protoStr = 'UDP';
        
        tr.innerHTML = `
            <td>${pkt.id}</td>
            <td>${formatTime(pkt.time_sec, pkt.time_usec)}</td>
            <td>${pkt.src_ip}</td>
            <td>${pkt.dst_ip}</td>
            <td><span class="badge-app">${protoStr}</span></td>
            <td>${pkt.src_port || '-'}</td>
            <td>${pkt.dst_port || '-'}</td>
            <td><span class="${appClass}">${pkt.app_type}</span></td>
            <td class="code-font">${pkt.sni || '-'}</td>
            <td><span class="${statusClass}">${pkt.status}</span></td>
        `;
        tableBody.appendChild(tr);
    });
    
    // Update pagination buttons
    pagPrev.disabled = currentPage === 1;
    pagNext.disabled = currentPage === totalPages;
    pagInfo.textContent = `Page ${currentPage} of ${totalPages}`;
}

// Change Page
function changePage(direction) {
    currentPage += direction;
    renderTable();
}

// Detailed Packet Decoder Modal
function showPacketDetails(pkt) {
    document.getElementById('modal-pkt-id').textContent = pkt.id;
    
    // Layer 2
    document.getElementById('m-eth-src').textContent = pkt.src_mac || '00:00:00:00:00:00';
    document.getElementById('m-eth-dst').textContent = pkt.dst_mac || '00:00:00:00:00:00';
    document.getElementById('m-eth-type').textContent = pkt.protocol ? '0x0800 (IPv4)' : 'Unknown';
    
    // Layer 3
    document.getElementById('m-ip-src').textContent = pkt.src_ip;
    document.getElementById('m-ip-dst').textContent = pkt.dst_ip;
    document.getElementById('m-ip-ttl').textContent = '64';
    
    let protoName = 'Other';
    if (pkt.protocol === 6) protoName = 'TCP (6)';
    else if (pkt.protocol === 17) protoName = 'UDP (17)';
    document.getElementById('m-ip-proto').textContent = protoName;
    
    // Layer 4
    const transType = pkt.protocol === 6 ? 'TCP' : pkt.protocol === 17 ? 'UDP' : 'Unknown';
    document.getElementById('m-trans-type').textContent = transType;
    document.getElementById('m-trans-sport').textContent = pkt.src_port || '-';
    document.getElementById('m-trans-dport').textContent = pkt.dst_port || '-';
    
    const rowTcpFlags = document.getElementById('row-tcp-flags');
    if (pkt.protocol === 6) {
        rowTcpFlags.style.display = 'flex';
        document.getElementById('m-tcp-flags').textContent = pkt.tcp_flags || 'None';
    } else {
        rowTcpFlags.style.display = 'none';
    }
    
    // Layer 7 DPI
    const dpiApp = document.getElementById('m-dpi-app');
    dpiApp.textContent = pkt.app_type;
    dpiApp.className = `badge-app ${pkt.app_type.toLowerCase()}`;
    
    document.getElementById('m-dpi-sni').textContent = pkt.sni || 'N/A (No Domain / SNI Extracted)';
    
    const dpiStatus = document.getElementById('m-dpi-status');
    dpiStatus.textContent = pkt.status;
    dpiStatus.className = `status-pill ${pkt.status.toLowerCase()}`;
    
    // Payload Dump
    document.getElementById('m-payload-len').textContent = pkt.payload_len || '0';
    
    const hexDump = document.getElementById('m-hex-dump');
    const asciiDump = document.getElementById('m-ascii-dump');
    
    if (pkt.payload_len > 0) {
        hexDump.textContent = pkt.payload_hex;
        asciiDump.textContent = pkt.payload_ascii;
    } else {
        hexDump.textContent = 'No application payload data in this packet.';
        asciiDump.textContent = 'No application payload data in this packet.';
    }
    
    // Open Modal
    modal.classList.add('open');
}

// Chart Initializations
function initCharts() {
    const appCtx = document.getElementById('chart-apps').getContext('2d');
    const protoCtx = document.getElementById('chart-protocols').getContext('2d');
    
    // Dark mode charts styles
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.font.family = "'Outfit', sans-serif";
    
    appChart = new Chart(appCtx, {
        type: 'doughnut',
        data: {
            labels: ['No Data'],
            datasets: [{
                data: [1],
                backgroundColor: ['rgba(255, 255, 255, 0.05)'],
                borderColor: ['rgba(255, 255, 255, 0.1)'],
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'right',
                    labels: { boxWidth: 12, padding: 15 }
                }
            },
            cutout: '65%'
        }
    });
    
    protoChart = new Chart(protoCtx, {
        type: 'bar',
        data: {
            labels: ['TCP', 'UDP', 'DNS', 'HTTP', 'HTTPS', 'OTHER'],
            datasets: [{
                label: 'Packets',
                data: [0, 0, 0, 0, 0, 0],
                backgroundColor: [
                    'rgba(79, 172, 254, 0.5)',
                    'rgba(0, 242, 254, 0.5)',
                    'rgba(248, 209, 83, 0.5)',
                    'rgba(0, 245, 160, 0.5)',
                    'rgba(79, 172, 254, 0.7)',
                    'rgba(255, 255, 255, 0.1)'
                ],
                borderColor: [
                    '#4facfe',
                    '#00f2fe',
                    '#f8d153',
                    '#00f5a0',
                    '#4facfe',
                    'rgba(255, 255, 255, 0.2)'
                ],
                borderWidth: 1,
                borderRadius: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, border: { display: false } },
                x: { grid: { display: false } }
            }
        }
    });
}

// Update Charts Data
function updateCharts(stats) {
    // 1. Applications Chart
    const appLabels = Object.keys(stats.app_stats);
    const appData = Object.values(stats.app_stats);
    
    if (appLabels.length > 0) {
        appChart.data.labels = appLabels;
        appChart.data.datasets[0].data = appData;
        
        // Generate glowing cyber colors for active apps
        const colors = [
            'rgba(0, 242, 254, 0.65)',  // Cyan
            'rgba(79, 172, 254, 0.65)',  // Blue
            'rgba(0, 245, 160, 0.65)',  // Green
            'rgba(248, 209, 83, 0.65)',  // Yellow
            'rgba(255, 8, 68, 0.65)',    // Red
            'rgba(168, 85, 247, 0.65)',  // Purple
            'rgba(236, 72, 153, 0.65)',  // Pink
            'rgba(249, 115, 22, 0.65)'   // Orange
        ];
        
        appChart.data.datasets[0].backgroundColor = appLabels.map((_, i) => colors[i % colors.length]);
        appChart.data.datasets[0].borderColor = appLabels.map((_, i) => colors[i % colors.length].replace('0.65', '1'));
    } else {
        appChart.data.labels = ['No Classified Apps'];
        appChart.data.datasets[0].data = [1];
        appChart.data.datasets[0].backgroundColor = ['rgba(255, 255, 255, 0.05)'];
        appChart.data.datasets[0].borderColor = ['rgba(255, 255, 255, 0.1)'];
    }
    appChart.update();
    
    // 2. Protocols Chart
    const pStats = stats.protocol_stats;
    protoChart.data.datasets[0].data = [
        pStats.TCP || 0,
        pStats.UDP || 0,
        pStats.DNS || 0,
        pStats.HTTP || 0,
        pStats.HTTPS || 0,
        pStats.OTHER || 0
    ];
    protoChart.update();
}

// Helpers
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatTime(sec, usec) {
    const d = new Date(sec * 1000);
    const pad = (num, size = 2) => ('00' + num).slice(-size);
    const ms = pad(Math.floor(usec / 1000), 3);
    
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${ms}`;
}

function animateCount(element, target) {
    const duration = 800; // ms
    const startTime = performance.now();
    const startVal = parseInt(element.textContent.replace(/,/g, '')) || 0;
    
    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        
        // Easing function
        const easeOutQuad = progress * (2 - progress);
        const currentVal = Math.floor(startVal + easeOutQuad * (target - startVal));
        
        element.textContent = currentVal.toLocaleString();
        
        if (progress < 1) {
            requestAnimationFrame(update);
        } else {
            element.textContent = target.toLocaleString();
        }
    }
    
    requestAnimationFrame(update);
}

function showToast(message, type = 'success') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    
    let icon = 'fa-circle-check';
    if (type === 'error') icon = 'fa-circle-xmark';
    else if (type === 'info') icon = 'fa-circle-info';
    
    toast.innerHTML = `
        <i class="fa-solid ${icon} toast-icon"></i>
        <span class="toast-msg">${message}</span>
    `;
    
    container.appendChild(toast);
    
    // Trigger animation
    setTimeout(() => toast.classList.add('show'), 10);
    
    // Remove after 4 seconds
    setTimeout(() => {
        toast.classList.remove('show');
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}
