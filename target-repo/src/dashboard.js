/**
 * FinVault Dashboard — Sample Vulnerable Frontend Code
 * =====================================================
 * ⚠️  THIS FILE IS INTENTIONALLY VULNERABLE FOR TESTING PURPOSES.
 * 
 * Contains deliberate XSS and DOM manipulation vulnerabilities.
 */

// =============================================================================
// VULNERABILITY: Cross-Site Scripting via innerHTML (CWE-79)
// =============================================================================
// Semgrep finvault-xss-innerhtml rule should catch this.
// User input is directly assigned to innerHTML without sanitization.

function displayTransactionDetails(transactionData) {
    const detailsPanel = document.getElementById("transaction-details");

    // ⚠️ VULNERABLE: Direct innerHTML assignment with user-controlled data
    detailsPanel.innerHTML = transactionData.description;
}

function renderSearchResults(results) {
    const resultsList = document.getElementById("search-results");

    results.forEach(result => {
        const item = document.createElement("div");
        // ⚠️ VULNERABLE: innerHTML with unsanitized data
        item.innerHTML = result.merchant_name + " — $" + result.amount;
        resultsList.appendChild(item);
    });
}

// =============================================================================
// VULNERABILITY: Another innerHTML XSS vector
// =============================================================================

function showNotification(message) {
    const notificationArea = document.getElementById("notifications");

    // ⚠️ VULNERABLE: User-controlled message rendered as HTML
    notificationArea.innerHTML = message;
}

function updateUserProfile(userData) {
    const profileSection = document.getElementById("user-profile");

    // ⚠️ VULNERABLE: Rendering user data without escaping
    profileSection.innerHTML = "<h3>" + userData.display_name + "</h3>"
        + "<p>" + userData.email + "</p>"
        + "<p>Role: " + userData.role + "</p>";
}

// =============================================================================
// VULNERABILITY: Hardcoded API Token (CWE-798)
// =============================================================================

const API_TOKEN = "sk-proj-r4Xm9Lq2vT7nW5kB3jF8pY1sA6dH0eC4gUqZ8wR2xJ5mN";
const API_KEY = "AIzaSyD7kM2rTn5vBqX9jF3pL8wY1sH6dR0eA4cG";

async function fetchDashboardData() {
    const response = await fetch("/api/v1/dashboard", {
        headers: {
            "Authorization": "Bearer " + API_TOKEN,
            "X-API-Key": API_KEY
        }
    });
    return response.json();
}
