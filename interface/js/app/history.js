/*
 * Copyright (C) 2017 Vsevolod Stakhov <vsevolod@highsecure.ru>
 */

define(["app/common", "app/libft", "app/tab-utils", "tabulator", "bootstrap"],
    (common, libft, tabUtils, Tabulator, bootstrap) => {
        "use strict";
        const ui = {};
        let prevVersion = null;

        // History range: offset and count
        const histFromDef = 0;
        const historyCountDef = 1000;
        let histFrom = histFromDef;
        let histCount = parseInt(localStorage.getItem("historyCount"), 10) || historyCountDef;

        function process_history_legacy(data) {
            const items = [];

            function compare(e1, e2) { return e1.name.localeCompare(e2.name); }

            common.hide("#selSymOrder_history, label[for='selSymOrder_history']");

            data.forEach((item) => {
                libft.preprocess_item(item);
                item.symbols = Object.keys(item.symbols)
                    .map((key) => item.symbols[key])
                    .sort(compare)
                    .map((e) => e.name)
                    .join(", ");
                item.time = item.unix_time;

                items.push(item);
            });

            return {items: items};
        }

        function columns_legacy() {
            return [{
                formatter: "responsiveCollapse",
                width: 23,
                minWidth: 23,
                responsive: 0,
                hozAlign: "center",
                resizable: false,
                headerSort: false,
            }, {
                title: "ID",
                field: "id",
                responsive: 0,
                minWidth: 300,
            }, {
                title: "IP address",
                field: "ip",
                responsive: 2,
                minWidth: 98,
                width: 98,
            }, {
                title: "Action",
                field: "action",
                responsive: 0,
                minWidth: 110,
                width: 110,
            }, {
                title: "Score",
                field: "score",
                responsive: 0,
                sorter: "number",
                minWidth: 110,
                width: 110,
            }, {
                title: "Symbols",
                field: "symbols",
                formatter: "html",
                // responsive:100 collapses first; the large minWidth forces
                // overflow at any realistic width so symbols always renders in
                // the detail row.
                responsive: 100,
                minWidth: 4000,
            }, {
                title: "Message size",
                field: "size",
                responsive: 2,
                sorter: "number",
                formatter: (cell) => libft.formatBytesIEC(cell.getValue()),
                minWidth: 120,
                width: 120,
            }, {
                title: "Scan time",
                field: "scan_time",
                responsive: 2,
                sorter: "number",
                minWidth: 80,
                width: 80,
            }, {
                title: "Time",
                field: "time",
                responsive: 0,
                sorter: "number",
                formatter: (cell) => libft.unix_time_format(cell.getValue()),
                minWidth: 130,
                width: 130,
            }, {
                title: "Authenticated user",
                field: "user",
                responsive: 2,
                minWidth: 200,
                width: 200,
            }];
        }

        const columns = {
            2: libft.columns_v2("history"),
            legacy: columns_legacy()
        };

        // Toggle the Refresh and Update-history buttons together: the `disabled`
        // property controls behaviour, the `disabled` class keeps Bootstrap
        // `.btn` styling in sync (redundant for the attribute alone on buttons).
        function setControlsDisabled(disabled) {
            document.querySelectorAll("#refresh, #updateHistory").forEach((el) => {
                el.disabled = disabled;
                el.classList.toggle("disabled", disabled);
            });
        }

        function process_history_data(data) {
            const process_functions = {
                2: libft.process_history_v2,
                legacy: process_history_legacy
            };
            let pf = process_functions.legacy;

            if (data.version) {
                const strkey = data.version.toString();
                if (process_functions[strkey]) {
                    pf = process_functions[strkey];
                }
            }

            return pf(data, "history");
        }

        function get_history_columns(data) {
            let func = columns.legacy;

            if (data.version) {
                const strkey = data.version.toString();
                if (columns[strkey]) {
                    func = columns[strkey];
                }
            }

            return func;
        }

        // Join the row lists of the neighbours. An element that is not an object
        // is no row, and one of them must not break the table for all servers.
        function mergeRows(lists) {
            return [].concat.apply([], lists).filter((row) => typeof row === "object" && row !== null);
        }

        ui.getHistory = function () {
            setControlsDisabled(true);
            const histTo = histFrom - 1 + histCount;
            common.query(`history?from=${histFrom}&to=${histTo}`, {
                success: function (req_data) {
                    function differentVersions(neighbours_data) {
                        const dv = neighbours_data.some((e) => e.version !== neighbours_data[0].version);
                        if (dv) {
                            common.logError({
                                server: "Multi-server",
                                endpoint: "history",
                                message: "Neighbours history backend versions do not match. Cannot display history.",
                                errorType: "data_inconsistency"
                            });
                            return true;
                        }
                        return false;
                    }

                    const neighbours_data = req_data
                        .filter((d) => d.status) // filter out unavailable neighbours
                        .map((d) => d.data);
                    if (neighbours_data.length && !differentVersions(neighbours_data)) {
                        let data = {};
                        const [{version}] = neighbours_data;
                        if (version) {
                            data.rows = mergeRows(neighbours_data.map((e) => e.rows));
                            data.version = version;
                            common.hide("#legacy-history-badge");
                        } else {
                            // Legacy version
                            data = mergeRows(neighbours_data);
                            common.show("#legacy-history-badge");
                        }
                        const o = process_history_data(data);
                        const {items} = o;
                        common.symbols.history = o.symbols;

                        if (Object.prototype.hasOwnProperty.call(common.tables, "history") &&
                            version === prevVersion) {
                            common.tables.history.setData(items);
                        } else {
                            libft.destroyTable("history");
                            libft.initHistoryTable(data, items, "history", get_history_columns(data), false,
                                () => {
                                    document.querySelectorAll("#history .tab-columns-dropdown .btn-dropdown-apply")
                                        .forEach((el) => {
                                            el.disabled = false;
                                        });
                                    ui.updateHistoryControlsState();
                                    if (version) libft.bindFuzzyHashButtons("history");
                                });
                        }
                        prevVersion = version;
                    } else {
                        libft.destroyTable("history");
                    }
                },
                error: () => ui.updateHistoryControlsState(),
                errorMessage: "Cannot receive history",
            });
        };

        function initErrorsTable(rows) {
            common.tables.errors = new Tabulator("#errorsLog", {
                layout: "fitColumns",
                responsiveLayout: "collapse",
                responsiveLayoutCollapseStartOpen: false,
                // Values are HTML-escaped upstream (getErrors); render as HTML so
                // entities decode instead of showing literally via "plaintext".
                columnDefaults: {formatter: "html"},
                selectable: false,
                pagination: "local",
                paginationSize: common.page_size.errors,
                paginationButtonCount: 5,
                data: rows,
                initialSort: [{column: "ts", dir: "desc"}],
                columns: [
                    {
                        // Toggle to expand collapsed (responsive) columns
                        formatter: "responsiveCollapse",
                        width: 23,
                        minWidth: 23,
                        responsive: 0,
                        hozAlign: "center",
                        resizable: false,
                        headerSort: false,
                    },
                    {
                        title: "Time",
                        field: "ts",
                        sorter: "number",
                        minWidth: 105,
                        width: 130,
                        formatter: (cell) => libft.unix_time_format(cell.getValue()),
                    },
                    {
                        title: "Worker type",
                        field: "type",
                        responsive: 4,
                        width: 110,
                        minWidth: 110,
                        headerFilter: "input",
                    },
                    {
                        title: "PID",
                        field: "pid",
                        sorter: "number",
                        responsive: 5,
                        width: 50,
                        minWidth: 50,
                        headerFilter: "input",
                    },
                    {title: "Module", field: "module", responsive: 4, width: 120, minWidth: 85, headerFilter: "input"},
                    {title: "Internal ID", field: "id", responsive: 3, width: 100, minWidth: 100, headerFilter: "input"},
                    {
                        title: "Message",
                        field: "message",
                        responsive: 0,
                        minWidth: 300,
                        widthGrow: 2,
                        headerFilter: "input",
                    },
                ],
            });

            // Common Tabulator UI setup (helpers in libft.js).
            tabUtils.hideFooterOnSinglePage("errors");
            tabUtils.stripTableholderTabindex("errors");
            tabUtils.bindRowClickToggle("errors");
            tabUtils.patchScrollIntoViewOnce();
            tabUtils.installScrollPreservation("errors", {
                armTriggers: [document.getElementById("updateErrors")].filter(Boolean),
            });
        }

        ui.getErrors = function () {
            common.query("errors", {
                success: function (data) {
                    const neighbours_data = data
                        .filter((d) => d.status) // filter out unavailable neighbours
                        .map((d) => d.data);
                    const rows = mergeRows(neighbours_data);
                    rows.forEach((item) => libft.preprocess_fields(item));
                    if (Object.prototype.hasOwnProperty.call(common.tables, "errors")) {
                        common.tables.errors.setData(rows);
                    } else {
                        initErrorsTable(rows);
                    }
                }
            });
        };

        ui.updateHistoryControlsState = function () {
            const from = parseInt(document.getElementById("history-from").value, 10);
            const count = parseInt(document.getElementById("history-count").value, 10);
            const valid = !(isNaN(from) || from < 0 || isNaN(count) || count < 1);
            setControlsDisabled(!valid);
        };

        function validateAndClampInput(el) {
            const min = el.id === "history-from" ? 0 : 1;
            let v = parseInt(el.value, 10);
            if (isNaN(v) || v < min) {
                v = min;
                el.classList.add("is-invalid");
            } else {
                el.classList.remove("is-invalid");
            }
            return v;
        }

        document.getElementById("history-from").value = histFrom;
        document.getElementById("history-count").value = histCount;
        document.querySelectorAll("#history-from, #history-count").forEach((el) => {
            el.addEventListener("input", () => {
                validateAndClampInput(el);
                ui.updateHistoryControlsState();
            });
            el.addEventListener("blur", () => {
                const v = validateAndClampInput(el);
                el.value = v;
                el.classList.remove("is-invalid");
                ui.updateHistoryControlsState();
            });
            el.addEventListener("change", () => {
                histFrom = parseInt(document.getElementById("history-from").value, 10) || histFromDef;
                histCount = parseInt(document.getElementById("history-count").value, 10) || historyCountDef;
            });
        });

        libft.set_page_size("history", document.getElementById("history_page_size").value);
        libft.bindHistoryTableEventHandlers("history", 9);

        document.getElementById("updateHistory").addEventListener("click", (e) => {
            e.preventDefault();
            ui.getHistory();
        });

        // @reset history log
        document.getElementById("resetHistory").addEventListener("click", (e) => {
            e.preventDefault();
            if (!confirm("Are you sure you want to reset history log?")) { // eslint-disable-line no-alert
                return;
            }
            common.query("historyreset", {
                success: function () {
                    libft.destroyTable("history");
                    libft.destroyTable("errors");
                    ui.getHistory();
                    ui.getErrors();
                },
                errorMessage: "Cannot reset history log",
                method: "POST"
            });
        });

        document.getElementById("updateErrors").addEventListener("click", (e) => {
            e.preventDefault();
            ui.getErrors();
        });

        // ── Add sender IP, address or domain to a writable map ───────────────

        const addToMap = (() => {
            const KINDS = {
                ip: {
                    label: "IP address",
                    hint: /(^|[^a-z])ip|radix|addr/i,
                    validate: (v) => {
                        const parts = v.split("/");
                        if (parts.length > 2) return false;
                        const [addr, mask] = parts;
                        const v4 = (/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/).test(addr);
                        const v6 = !v4 && (/^[0-9a-f:.]+$/i).test(addr) && addr.split(":").length > 2 &&
                            addr.split(":").length <= 9 && (addr.match(/::/g) || []).length <= 1 &&
                            addr.split(":").every((g) => g.length <= 4 || g.indexOf(".") >= 0);
                        if (!v4 && !v6) return false;
                        if (parts.length === 1) return true;
                        const n = Number(mask);
                        return (/^\d{1,3}$/).test(mask) && n <= (v4 ? 32 : 128);
                    },
                },
                sender: {
                    label: "Sender address",
                    hint: /from|sender|mail|addr/i,
                    validate: (v) => (/^[^\s@<>]+@[^\s@<>]+$/).test(v),
                },
                domain: {
                    label: "Sender domain",
                    hint: /dom/i,
                    validate: (v) => v.length <= 253 &&
                        (/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}\.?$/i).test(v),
                },
            };
            const LIST_HINTS = {
                whitelist: /white|allow|trust|pass|good|ham/i,
                blacklist: /black|block|deny|reject|bad|spam/i,
            };

            const dialog = document.getElementById("addToMapDialog");
            const form = document.getElementById("addToMapForm");
            const input = document.getElementById("addToMapValue");
            const select = document.getElementById("addToMapSelect");
            const confirmBtn = document.getElementById("addToMapConfirm");
            const notice = document.getElementById("addToMapNotice");
            let current = null;

            function showNotice(cls, text) {
                notice.className = "alert mb-0 " + cls;
                notice.textContent = text;
            }
            function clearNotice() {
                notice.className = "alert d-none mb-0";
                notice.textContent = "";
            }
            function setBusy(busy) {
                confirmBtn.disabled = busy || !select.value;
            }

            // Entries are the first token of each line; comments start with '#'.
            function mapHasEntry(text, value) {
                const needle = value.toLowerCase();
                return text.split(/\r?\n/).some((line) => {
                    const [token] = line.replace(/#.*$/, "").trim()
                        .split(/\s+/);
                    return token !== "" && token.toLowerCase() === needle;
                });
            }

            function fillMaps(maps) {
                const {kind, list} = current;
                const scored = maps
                    .filter((m) => m.editable !== false)
                    .map((m) => {
                        const text = (m.uri || "") + " " + (m.description || "");
                        const score = (LIST_HINTS[list].test(text) ? 2 : 0) + (KINDS[kind].hint.test(text) ? 1 : 0);
                        return {m: m, score: score};
                    })
                    .sort((a, b) => b.score - a.score || String(a.m.uri).localeCompare(String(b.m.uri)));

                select.replaceChildren(common.el("option", {value: "", text: "Select a map", disabled: true}));
                scored.forEach(({m}) => {
                    const desc = m.description ? " (" + m.description + ")" : "";
                    select.append(common.el("option", {value: String(m.map), text: m.uri + desc}));
                });
                // Preselect only a confident match, otherwise make the user pick.
                select.value = (scored.length && scored[0].score >= 2) ? String(scored[0].m.map) : "";
                if (!scored.length) {
                    showNotice("alert-warning", "No writable maps found on this server.");
                }
                setBusy(false);
            }

            function open(list, kind, value) {
                current = {list: list, kind: kind, server: common.getServer()};
                document.getElementById("addToMapTitle").textContent =
                    "Add " + KINDS[kind].label.toLowerCase() + " to " + list;
                document.getElementById("addToMapValueLabel").textContent = KINDS[kind].label;
                document.getElementById("addToMapServer").textContent = "Server: " + current.server;
                input.value = value;
                input.classList.remove("is-invalid");
                clearNotice();
                select.replaceChildren(common.el("option", {value: "", text: "Loading maps…", disabled: true}));
                select.value = "";
                setBusy(true);
                bootstrap.Modal.getOrCreateInstance(dialog).show();

                common.query("maps", {
                    success: ([{data}]) => fillMaps(Array.isArray(data) ? data : []),
                    error: () => showNotice("alert-danger", "Cannot receive the list of maps."),
                    errorMessage: "Cannot receive maps list",
                    server: current.server,
                });
            }

            function submit() {
                const value = input.value.trim();
                const feedback = document.getElementById("addToMapValueFeedback");
                clearNotice();
                if (!KINDS[current.kind].validate(value)) {
                    feedback.textContent = "This is not a valid " + KINDS[current.kind].label.toLowerCase() + ".";
                    input.classList.add("is-invalid");
                    return;
                }
                input.classList.remove("is-invalid");
                const mapId = select.value;
                if (!mapId) return;
                const mapName = select.options[select.selectedIndex].textContent;

                setBusy(true);
                // Read the map fresh right before writing, so concurrent edits
                // made since the dialog opened are kept.
                common.query("getmap", {
                    headers: {Map: mapId},
                    params: {dataType: "text"},
                    server: current.server,
                    errorMessage: "Cannot receive map data",
                    error: () => setBusy(false),
                    success: ([{data}]) => {
                        const text = (typeof data === "string") ? data : "";
                        if (mapHasEntry(text, value)) {
                            showNotice("alert-info", value + " is already in " + mapName + ". Nothing was changed.");
                            setBusy(false);
                            return;
                        }
                        const updated = text + ((text === "" || text.endsWith("\n")) ? "" : "\n") + value + "\n";
                        common.query("savemap", {
                            method: "POST",
                            headers: {Map: mapId},
                            params: {data: updated, dataType: "text"},
                            server: current.server,
                            errorMessage: "Save map error",
                            error: () => setBusy(false),
                            success: () => {
                                // alertMessage renders HTML: escape the sender-controlled value.
                                common.alertMessage("alert-success",
                                    "Added " + common.escapeHTML(value) + " to " + common.escapeHTML(mapName));
                                bootstrap.Modal.getOrCreateInstance(dialog).hide();
                            },
                        });
                    },
                });
            }

            form.addEventListener("submit", (e) => {
                e.preventDefault();
                if (!confirmBtn.disabled) submit();
            });
            select.addEventListener("change", () => setBusy(false));
            input.addEventListener("input", () => input.classList.remove("is-invalid"));
            dialog.addEventListener("hidden.bs.modal", () => { current = null; });

            common.delegate(document, "click", ".history-add-map", (e, btn) => {
                e.preventDefault();
                e.stopPropagation();
                if (common.read_only) return;
                const {list, kind, value} = btn.dataset;
                if (!KINDS[kind] || !LIST_HINTS[list]) return;
                open(list, kind, value);
            });

            return {open: open};
        })();
        ui.addToMap = addToMap.open;

        return ui;
    });
