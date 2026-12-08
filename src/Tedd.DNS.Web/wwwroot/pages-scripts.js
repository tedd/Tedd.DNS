// Browser side of the script editor page. The Monaco editor comes from the BlazorMonaco package (local files, no CDN).
window.teddScripts = (() => {
    const stylePath = "_content/BlazorMonaco/lib/monaco-editor/min/vs/editor/editor.main.css";
    // Monaco editor color → CSS variable of app.css, so that the editor follows the light and the dark theme.
    const themeColors = {
        "editor.background": "--surface",
        "editor.foreground": "--text",
        "editorGutter.background": "--surface",
        "editorLineNumber.foreground": "--muted",
        "editorLineNumber.activeForeground": "--text",
        "editorCursor.foreground": "--accent",
        "editor.lineHighlightBackground": "--surface-2",
        "editorIndentGuide.background1": "--border",
        "editorIndentGuide.activeBackground1": "--border-strong",
        "editorWidget.background": "--surface-2",
        "editorWidget.border": "--border-strong",
        "editorHoverWidget.background": "--surface-2",
        "editorHoverWidget.border": "--border-strong",
        "editorSuggestWidget.background": "--surface-2",
        "editorSuggestWidget.border": "--border-strong",
        "input.background": "--bg",
        "input.border": "--border-strong",
        "focusBorder": "--accent"
    };
    let attached = null;
    let editorCreated = false;

    function cssVariable(name) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }

    function loadMonaco() {
        return new Promise((resolve, reject) => {
            if (window.monaco && window.monaco.editor) {
                resolve();
                return;
            }
            if (typeof window.require !== "function") {
                reject(new Error("The loader script of the editor is absent."));
                return;
            }
            window.require(["vs/editor/editor.main"], () => resolve(),
                error => reject(new Error(error && error.message ? error.message : "The editor files did not load.")));
        });
    }

    // Monaco adds its style sheet to the head when its script runs. A navigation that Blazor does without a full page
    // load (between the account pages) removes elements that the server did not send, so the link can be absent.
    function ensureStyleSheet() {
        for (const link of document.head.querySelectorAll("link[rel=stylesheet]"))
            if (link.href.includes("/monaco-editor/min/vs/editor/editor.main")) return;
        const link = document.createElement("link");
        link.rel = "stylesheet";
        link.href = new URL(stylePath, document.baseURI).href;
        document.head.appendChild(link);
    }

    function applyTheme() {
        if (!(window.monaco && window.monaco.editor)) return;
        const light = window.teddDns.theme() === "light";
        const colors = {};
        for (const [key, variable] of Object.entries(themeColors)) {
            const value = cssVariable(variable);
            // Monaco accepts only the forms #rrggbb and #rrggbbaa.
            if (/^#(?:[0-9a-f]{6}|[0-9a-f]{8})$/i.test(value)) colors[key] = value;
        }
        const name = light ? "tedd-light" : "tedd-dark";
        window.monaco.editor.defineTheme(name, { base: light ? "vs" : "vs-dark", inherit: true, rules: [], colors });
        window.monaco.editor.setTheme(name);
    }

    function findEditor(id) {
        return window.monaco.editor.getEditors().find(editor => editor.getContainerDomNode().id === id) || null;
    }

    function release() {
        if (!attached) return;
        attached.change.dispose();
        attached.observer.disconnect();
        clearTimeout(attached.timer);
        document.removeEventListener("keydown", attached.keydown, true);
        attached = null;
    }

    return {
        // Resolves when the editor code is loaded and the theme is set. Returns the name of the page theme.
        async ready() {
            await loadMonaco();
            ensureStyleSheet();
            // Monaco keeps its colors in style elements that it creates one time. If a navigation removed them after
            // an editor existed, only a full page load brings them back.
            if (editorCreated && !document.head.querySelector("style.monaco-colors")) {
                window.location.reload();
                return new Promise(() => { });
            }
            applyTheme();
            return window.teddDns.theme();
        },

        // Connects the editor with the page: change notices without the text (a large text in one message would exceed
        // the message size limit of the connection), Ctrl+S, and the theme switch.
        attach(id, page) {
            release();
            const editor = findEditor(id);
            if (!editor) return false;
            editorCreated = true;
            editor.updateOptions({ fontFamily: cssVariable("--mono") });
            window.monaco.editor.remeasureFonts();

            const state = { timer: 0, pending: false };
            const notify = () => page.invokeMethodAsync("OnEditorChanged").catch(() => { });
            state.change = editor.onDidChangeModelContent(event => {
                // A flush is a text that the page itself set, not an edit of the user.
                if (event.isFlush) return;
                if (state.timer) {
                    state.pending = true;
                    return;
                }
                notify();
                state.timer = setTimeout(() => {
                    state.timer = 0;
                    if (state.pending) {
                        state.pending = false;
                        notify();
                    }
                }, 250);
            });
            state.keydown = event => {
                if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.key.toLowerCase() !== "s") return;
                event.preventDefault();
                event.stopPropagation();
                page.invokeMethodAsync("OnSaveShortcut").catch(() => { });
            };
            document.addEventListener("keydown", state.keydown, true);
            state.observer = new MutationObserver(applyTheme);
            state.observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
            attached = state;
            return true;
        },

        // The text of the editor with "\n" line ends, as a stream: the size of one message is limited, a stream is not.
        read(id) {
            const editor = findEditor(id);
            if (!editor || !editor.getModel()) throw new Error("The editor is not ready.");
            const text = editor.getModel().getValue(window.monaco.editor.EndOfLinePreference.LF);
            // Blazor makes the stream reference itself, because the caller asks for one.
            return new TextEncoder().encode(text);
        },

        // The text of a text field as a stream, for a text that can be longer than one message of the connection.
        readField(element) {
            return new TextEncoder().encode(element ? element.value : "");
        },

        // Removes the listeners and the editor. BlazorMonaco does not remove the editor when its component goes away.
        detach(id) {
            release();
            if (!(window.monaco && window.monaco.editor)) return;
            const editor = findEditor(id);
            if (editor) editor.dispose();
            if (window.blazorMonaco && Array.isArray(window.blazorMonaco.editors))
                window.blazorMonaco.editors = window.blazorMonaco.editors.filter(holder => holder.id !== id);
        }
    };
})();
