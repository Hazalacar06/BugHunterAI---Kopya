
const API = "/api/v1";

const $ = (selector) => document.querySelector(selector);

let currentAnalysisId = null;
let toastTimer = null;

function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 3000);
}

async function apiRequest(path, options = {}) {
    const response = await fetch(`${API}${path}`, {
        ...options,
        headers: {
            "Content-Type": "application/json",
            ...(options.headers || {})
        }
    });

    const text = await response.text();
    let data = {};

    try {
        data = text ? JSON.parse(text) : {};
    } catch {
        throw new Error("Sunucudan geçersiz JSON yanıtı alındı.");
    }

    if (!response.ok) {
        throw new Error(
            data?.error?.message || `İstek başarısız: ${response.status}`
        );
    }

    return data;
}

function setLoading(button, loading, text) {
    button.disabled = loading;
    button.innerHTML = loading ? "Analyzing..." : text;
}

function renderFinding(finding) {
    const card = document.createElement("article");
    card.className = "finding-card";

    const top = document.createElement("div");
    top.className = "finding-top";

    const title = document.createElement("h3");
    title.textContent = finding.title || finding.rule_id || "Analysis finding";

    const severity = document.createElement("span");
    const level = String(finding.severity || "low").toLowerCase();
    severity.className = `severity ${level}`;
    severity.textContent = level.toUpperCase();

    top.append(title, severity);

    const description = document.createElement("p");
    description.textContent = finding.description || "Açıklama bulunmuyor.";

    const suggestion = document.createElement("p");
    suggestion.textContent = `Öneri: ${finding.suggestion || "Ek öneri bulunmuyor."}`;

    card.append(top, description, suggestion);
    return card;
}

async function analyzeCode() {
    const button = $("#analyze-button");
    const originalText = button.innerHTML;
    const sourceCode = $("#source-code").value;

    if (!sourceCode.trim()) {
        showToast("Lütfen önce Python kodu gir.");
        return;
    }

    setLoading(button, true, originalText);
    $("#empty-results").classList.add("hidden");
    $("#analysis-summary").classList.add("hidden");
    $("#findings-list").replaceChildren();
    $("#ai-area").classList.add("hidden");
    $("#explain-button").classList.add("hidden");
    $("#result-status").textContent = "Analyzing";
    $("#result-status").className = "result-badge neutral";

    try {
        const result = await apiRequest("/analyses", {
            method: "POST",
            body: JSON.stringify({ source_code: sourceCode })
        });

        currentAnalysisId = result.id;

        const findings = Array.isArray(result.findings)
            ? result.findings
            : [];

        $("#finding-count").textContent = findings.length;
        $("#summary-text").textContent =
            `Analysis ID: ${result.id} · Status: ${result.status}`;

        $("#analysis-summary").classList.remove("hidden");
        $("#result-status").textContent =
            findings.length === 0 ? "Clean" : "Findings detected";
        $("#result-status").className =
            findings.length === 0
                ? "result-badge success"
                : "result-badge danger";

        findings.forEach(finding => {
            $("#findings-list").appendChild(renderFinding(finding));
        });

        if (findings.length === 0) {
            const clean = document.createElement("div");
            clean.className = "empty-state";
            clean.innerHTML = "<h3>✓ No findings detected</h3><p>Statik analiz herhangi bir bulgu tespit etmedi.</p>";
            $("#findings-list").appendChild(clean);
        }

        if (findings.length > 0) {
            $("#explain-button").classList.remove("hidden");
        }

        await loadDashboardStats();
        showToast("Kod analizi başarıyla tamamlandı.");

    } catch (error) {
        $("#result-status").textContent = "Error";
        $("#result-status").className = "result-badge danger";
        $("#empty-results").classList.remove("hidden");
        showToast(error.message);
    } finally {
        button.disabled = false;
        button.innerHTML = originalText;
    }
}

async function explainFindings() {
    if (!currentAnalysisId) {
        showToast("Önce bir kod analizi yapmalısın.");
        return;
    }

    const button = $("#explain-button");
    button.disabled = true;
    button.textContent = "Generating explanation...";

    try {
        const result = await apiRequest(
            `/analyses/${currentAnalysisId}/explain`,
            { method: "POST" }
        );

        $("#ai-summary").textContent = result.summary || "";

        const container = $("#ai-explanations");
        container.replaceChildren();

        (result.explanations || []).forEach(item => {
            const block = document.createElement("div");
            block.className = "explanation";

            const title = document.createElement("strong");
            title.textContent = item.title || item.rule_id || "Finding explanation";

            const explanation = document.createElement("p");
            explanation.textContent = item.explanation || "";

            const cause = document.createElement("p");
            cause.textContent = `Neden: ${item.root_cause || "Belirtilmemiş"}`;

            const impact = document.createElement("p");
            impact.textContent = `Etki: ${item.impact || "Belirtilmemiş"}`;

            const suggestion = document.createElement("p");
            suggestion.textContent = `Çözüm: ${item.suggestion || "Belirtilmemiş"}`;

            block.append(title, explanation, cause, impact, suggestion);
            container.appendChild(block);
        });

        $("#ai-note").textContent = result.educational_note || "";
        $("#ai-area").classList.remove("hidden");

    } catch (error) {
        showToast(error.message);
    } finally {
        button.disabled = false;
       button.innerHTML = "✦";
    }
}

async function loadDashboardStats() {
    try {
        const records = await apiRequest("/analyses");
        const list = Array.isArray(records) ? records : [];

        const findings = list.reduce(
            (total, item) => total + (item.findings || []).length,
            0
        );

        const clean = list.filter(
            item => item.status === "clean"
        ).length;

        $("#total-analyses").textContent = list.length;
        $("#total-findings").textContent = findings;
        $("#clean-analyses").textContent = clean;
    } catch (error) {
        console.error("Dashboard stats:", error);
    }
}

async function loadHistory() {
    const container = $("#history-list");
    container.replaceChildren();

    try {
        const records = await apiRequest("/analyses");
        const list = Array.isArray(records) ? records : [];

        if (!list.length) {
            container.textContent = "Henüz kayıtlı analiz bulunmuyor.";
            return;
        }

        list.forEach(item => {
            const row = document.createElement("div");
            row.className = "history-row";

            const info = document.createElement("div");
            const title = document.createElement("strong");
            title.textContent = `Analysis #${item.id}`;

            const date = document.createElement("small");
            date.textContent = item.created_at || "Tarih bilgisi yok";

            info.append(title, date);

            const status = document.createElement("span");
            status.className = `result-badge ${
                item.status === "clean" ? "success" : "danger"
            }`;
            status.textContent = item.status || "unknown";

            row.append(info, status);
            row.addEventListener("click", () => {
                currentAnalysisId = item.id;
                showSection("analyzer");
                showToast(`Analysis #${item.id} seçildi. Yeni analiz yaparak sonuçları görüntüleyebilirsin.`);
            });

            container.appendChild(row);
        });
    } catch (error) {
        container.textContent = error.message;
    }
}

async function loadRules() {
    const container = $("#rules-list");
    container.replaceChildren();

    try {
        const rules = await apiRequest("/rules");
        const list = Array.isArray(rules) ? rules : [];

        $("#rules-count").textContent = `${list.length} rules`;

        list.forEach(rule => {
            const card = document.createElement("article");
            card.className = "rule-card";

            const title = document.createElement("strong");
            title.textContent = `${rule.rule_id} · ${rule.title}`;

            const category = document.createElement("small");
            category.textContent =
                `${rule.category} · ${rule.severity}`;

            const description = document.createElement("p");
            description.textContent = rule.description || "";

            card.append(title, category, description);
            container.appendChild(card);
        });
    } catch (error) {
        container.textContent = error.message;
    }
}

function showSection(section) {
    const sections = {
        analyzer: {
            title: "Code Analyzer",
            description: "Kaynak kodunu analiz et, sorunları keşfet ve kod kaliteni yükselt."
        },
        history: {
            title: "Analysis History",
            description: "Daha önce gerçekleştirdiğin analiz kayıtlarını incele."
        },
        rules: {
            title: "Detection Rules",
            description: "BugHunter AI statik analiz kurallarını keşfet."
        }
    };

    $("#analyzer-section").classList.toggle("hidden", section !== "analyzer");
    $("#history-section").classList.toggle("hidden", section !== "history");
    $("#rules-section").classList.toggle("hidden", section !== "rules");

    $("#page-title").textContent = sections[section].title + ".";
    $("#breadcrumb-title").textContent = sections[section].title;
    $("#page-description").textContent = sections[section].description;

    document.querySelectorAll(".nav-item").forEach(button => {
        button.classList.toggle(
            "active",
            button.dataset.section === section
        );
    });

    if (section === "history") loadHistory();
    if (section === "rules") loadRules();
}

$("#analyze-button").addEventListener("click", analyzeCode);
$("#explain-button").addEventListener("click", explainFindings);
$("#refresh-history").addEventListener("click", loadHistory);

$("#source-code").addEventListener("input", event => {
    $("#char-count").textContent =
        `${event.target.value.length} characters`;
});

document.querySelectorAll(".nav-item").forEach(button => {
    button.addEventListener("click", () => {
        showSection(button.dataset.section);
    });
});

document.addEventListener("DOMContentLoaded", () => {
    loadDashboardStats();
});
const clearButton = document.getElementById("clear-button");

if (clearButton) {
    clearButton.addEventListener("click", function () {
        const sourceCode = document.getElementById("source-code");
        const emptyResults = document.getElementById("empty-results");
        const analysisSummary = document.getElementById("analysis-summary");
        const findingsList = document.getElementById("findings-list");
        const aiArea = document.getElementById("ai-area");
        const explainButton = document.getElementById("explain-button");
        const resultStatus = document.getElementById("result-status");
        const charCount = document.getElementById("char-count");

        sourceCode.value = "";

        if (charCount) {
            charCount.textContent = "0 karakter";
        }

        if (emptyResults) emptyResults.classList.remove("hidden");
        if (analysisSummary) analysisSummary.classList.add("hidden");
        if (findingsList) findingsList.innerHTML = "";
        if (aiArea) aiArea.classList.add("hidden");
        if (explainButton) explainButton.classList.add("hidden");

        if (resultStatus) {
            resultStatus.textContent = "Bekleniyor";
            resultStatus.className = "result-badge neutral";
        }

        sourceCode.focus();
    });
}
