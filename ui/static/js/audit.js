/**
 * RxShield - Live Session Audit Visualization
 * Updates the audit log UI dynamically
 */
function appendAuditLog(operation, status, details) {
    const container = document.querySelector('.audit-container');
    if (!container) return;

    const entry = document.createElement('div');
    entry.className = 'log-entry';
    
    const timestamp = new Date().toLocaleTimeString();
    const statusClass = status.toLowerCase() === 'success' ? 'status-success' : 'status-fail';
    const indicator = status.toLowerCase() === 'success' ? '✅' : '❌';

    entry.innerHTML = `
        <span class="timestamp">[${timestamp}]</span>
        <span class="${statusClass}">${indicator} ${operation}</span>
        <span class="details">- ${details}</span>
    `;

    container.prepend(entry); // Newest logs at the top for clinical visibility
}

// Example usage: Simulate the callback from database.py
window.addEventListener('rxshield:audit', (e) => {
    const data = e.detail;
    appendAuditLog(data.operation, data.status, data.details);
});