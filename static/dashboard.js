// Animate the security counters
function animateCounter(id, target) {
    const element = document.getElementById(id);
    const start = Number(element.textContent) || 0;
    const duration = 600;
    const startTime = performance.now();

    if (start === target) return;

    function update(time) {
        const progress = Math.min(
            (time - startTime) / duration, 1
        );

        element.textContent = Math.round(
            start + (target - start) * progress
        );

        if (progress < 1) {
            requestAnimationFrame(update);
        }
    }

    requestAnimationFrame(update);
}


// Create analytics bars
function renderBars(id, items) {
    const container = document.getElementById(id);
    container.replaceChildren();

    if (items.length === 0) {
        container.textContent = "No activity recorded";
        return;
    }

    const maximum = Math.max(
        ...items.map(item => item[1]), 1
    );

    items.forEach(([label, count]) => {
        const title = document.createElement("div");
        title.className = "bar-label";

        const name = document.createElement("span");
        name.textContent = label;

        const value = document.createElement("span");
        value.textContent = count;

        title.append(name, value);

        const bar = document.createElement("div");
        bar.className = "bar";

        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = "0%";

        bar.appendChild(fill);
        container.append(title, bar);

        requestAnimationFrame(() => {
            requestAnimationFrame(() => {
                fill.style.width =
                    `${count / maximum * 100}%`;
            });
        });
    });
}


// Display recent security events
function renderEvents(events) {
    const feed = document.getElementById("event-feed");
    feed.replaceChildren();

    events.forEach(event => {
        const row = document.createElement("tr");

        const values = [
            event.timestamp,
            event.ip,
            event.event
        ];

        values.forEach((value, index) => {
    const cell = document.createElement("td");

    if (index === 1) {
        const button = document.createElement("button");

        button.className = "investigate-ip";
        button.textContent = value;

        button.addEventListener("click", () => {
            investigateIP(value);
        });

        cell.appendChild(button);
    } else {
        cell.textContent = value;
    }

    row.appendChild(cell);
});

        const severityCell = document.createElement("td");
        const badge = document.createElement("span");

        badge.className =
            "severity " + event.severity.toLowerCase();

        badge.textContent = event.severity;

        severityCell.appendChild(badge);
        row.appendChild(severityCell);
        feed.appendChild(row);
    });
}


// Retrieve live security data
let previousData = "";

async function updateDashboard() {
    const status = document.getElementById(
        "connection-status"
    );

    try {
        const response = await fetch("/api/stats", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("API unavailable");
        }

        const data = await response.json();

        status.textContent = "API Connected";
        status.parentElement.style.color = "#34d399";

        const snapshot = JSON.stringify(data);

        if (snapshot === previousData) return;

        Object.entries(data.stats).forEach(
            ([id, value]) => {
                animateCounter(id, value);
            }
        );

        renderBars("event-chart", [
            ["Page Visits", data.stats.page_visits],
            ["Login Attempts", data.stats.login_attempts],
            ["Suspicious Paths", data.stats.suspicious_paths],
            ["Security Alerts", data.stats.alerts]
        ]);

        renderBars("top-usernames", data.top_usernames);
        renderBars("top-ips", data.top_ips);

        renderEvents(data.recent_events);
        updateRadar(data.recent_events);

        previousData = snapshot;

    } catch (error) {
        status.textContent = "API Disconnected";
        status.parentElement.style.color = "#fb475d";

        console.error(error);

    } finally {
        setTimeout(updateDashboard, 5000);
    }
}


// Live dashboard clock
function updateClock() {
    document.getElementById("clock").textContent =
        new Date().toLocaleString();
}


// Start monitoring
updateDashboard();
updateClock();

setInterval(updateClock, 1000);
// Update the CyberHive threat radar
function updateRadar(events) {
    const panel = document.querySelector(".radar-panel");
    const status = document.getElementById("radar-status");

    panel.classList.remove(
        "radar-low",
        "radar-medium",
        "radar-high",
        "radar-offline"
    );

    if (events.length === 0) {
        status.textContent = "Monitoring for activity...";
        return;
    }

    const latest = events[0];

    document.getElementById("radar-event").textContent =
        latest.event;

    document.getElementById("radar-ip").textContent =
        latest.ip;

    document.getElementById("radar-time").textContent =
        latest.timestamp;

    if (latest.severity === "High") {
        panel.classList.add("radar-high");
        status.textContent = "Security Alert Detected";
    } else if (latest.severity === "Medium") {
        panel.classList.add("radar-medium");
        status.textContent = "Suspicious Activity Detected";
    } else {
        panel.classList.add("radar-low");
        status.textContent = "Normal Activity Detected";
    }
}
// CyberHive Investigation Engine

async function investigateIP(ip) {
    const panel = document.getElementById("investigation-panel");
    const status = document.getElementById("investigation-status");

    document.getElementById("investigation-ip").textContent = ip;

    const fields = {
        "risk": "risk",
        "total": "total_events",
        "logins": "login_attempts",
        "paths": "suspicious_paths",
        "alerts": "alerts",
        "first": "first_seen",
        "last": "last_seen"
    };

    for (const id of Object.keys(fields)) {
        document.getElementById("investigation-" + id).textContent = "--";
    }

    document.getElementById("investigation-users").replaceChildren();
    document.getElementById("investigation-history").replaceChildren();

    status.textContent = "Investigating source IP...";

    if (!panel.open) {
        panel.showModal();
    }

    try {
        const response = await fetch(
            "/api/investigate/" + encodeURIComponent(ip),
            { cache: "no-store" }
        );

        if (!response.ok) {
            throw new Error("Investigation failed");
        }

        const data = await response.json();

        for (const [id, key] of Object.entries(fields)) {
            document.getElementById("investigation-" + id)
                .textContent = data[key] ?? "--";
        }

        renderBars("investigation-users", data.usernames);

        const history = document.getElementById("investigation-history");

        data.history.forEach(event => {
            const entry = document.createElement("p");

            entry.textContent =
                event.timestamp + " | " + event.event;

            entry.style.padding = "12px 0";
            entry.style.borderBottom = "1px solid #333";

            history.appendChild(entry);
        });

        status.textContent = "Investigation complete";

    } catch (error) {
        status.textContent = "Unable to retrieve investigation data";
        console.error(error);
    }
}

document.getElementById("close-investigation")
    .addEventListener("click", () => {
        document.getElementById("investigation-panel").close();
    });
