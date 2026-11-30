/* Keep a separate read cursor for each chart tab. */
function watchSamples(url, update, connectionStatus) {
    let run = null;
    let after = 0;
    let timer;
    let pending = false;

    async function poll() {
        if (pending) return;
        clearTimeout(timer);
        pending = true;
        try {
            const query = new URLSearchParams({run: run ?? '', after: String(after)});
            const response = await fetch(`${url}?${query}`, {
                cache: 'no-store', signal: AbortSignal.timeout(4000)
            });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            const data = await response.json();
            const newRun = data.run !== run;
            update(newRun, data.samples);
            run = data.run;
            after = data.samples.length ? data.samples[data.samples.length - 1].seq : (newRun ? 0 : after);
            connectionStatus(true);
        } catch (error) {
            connectionStatus(false);
        } finally {
            pending = false;
            timer = setTimeout(poll, 1000);
        }
    }

    // Background tabs may poll less often. Catch up when the user returns.
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) poll();
    });
    poll();
}
