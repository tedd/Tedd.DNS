// Small browser helpers of the Tedd.DNS web interface. No external resources.
window.teddDns = {
    theme() {
        return document.documentElement.dataset.theme || "dark";
    },
    applyTheme() {
        try {
            const stored = localStorage.getItem("tedd-theme");
            if (stored === "light" || stored === "dark") document.documentElement.dataset.theme = stored;
        } catch { /* The storage can be blocked; the default theme stays. */ }
    },
    toggleTheme() {
        const next = this.theme() === "light" ? "dark" : "light";
        document.documentElement.dataset.theme = next;
        try { localStorage.setItem("tedd-theme", next); } catch { /* See above. */ }
        return next;
    },
    // Minutes to add to UTC to get the local time of the browser.
    timezoneOffset() {
        return -new Date().getTimezoneOffset();
    },
    download(fileName, text, contentType) {
        const url = URL.createObjectURL(new Blob([text], { type: contentType || "application/octet-stream" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = fileName;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    async copy(text) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch {
            return false;
        }
    },
    isSecureContext() {
        return window.isSecureContext === true;
    },
    origin() {
        return window.location.origin;
    },
    dismissedUpdate() {
        try { return localStorage.getItem("tedd-dismissed-update") || ""; } catch { return ""; }
    },
    dismissUpdate(version) {
        try { localStorage.setItem("tedd-dismissed-update", version || ""); } catch { /* See above. */ }
    }
};
window.teddDns.applyTheme();
// A navigation that Blazor does without a full page load replaces the attributes of the root element.
if (window.Blazor && typeof window.Blazor.addEventListener === "function") window.Blazor.addEventListener("enhancedload", () => window.teddDns.applyTheme());
