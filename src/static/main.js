async function toggleMode() {
    await fetch('/toggle');
    location.reload();
}


async function uploadFile() {

    const files = document.getElementById("fileInput").files;
    const receiver = document.getElementById("receiver").value;
    const status = document.getElementById("status");

    if (files.length === 0 || !receiver) {
        status.className = "show err";
        status.innerText = "Please select files and enter receiver";
        return;
    }

    try {

        for (let i = 0; i < files.length; i++) {

            const formData = new FormData();
            formData.append("file", files[i]);   
            formData.append("receiver", receiver);

            await fetch("/upload", {
                method: "POST",
                body: formData
            });
        }

        status.className = "show ok";
        status.innerText = "files sent successfully";

    } catch (error) {
        status.className = "show err";
        status.innerText = "Server error";
    }
}


async function runDetection() {

    const resultBox = document.getElementById("detectResult");

    try {
        const response = await fetch("/detect");
        const result = await response.json();

        if (result.details) {

            let html = `<div class="detect-warn">⚠ Weak nonce detected!</div>`;

            result.details.forEach(item => {
                html += `
                    <div class="r-entry">
                        r: <div class="r-val">${item.r_value}</div>
                        occurrences: ${item.occurrences}
                    </div>
                `;
            });

            resultBox.innerHTML = html;

        } else {
            resultBox.innerHTML = `<div class="detect-ok">✔ ${result.message}</div>`;
        }

    } catch (error) {
        resultBox.innerHTML = `<div class="detect-warn">Error running detection</div>`;
    }
}

async function recoverKey() {
    const resultEl = document.getElementById("detectResult");
    resultEl.innerHTML = '<span style="color:var(--muted)">⟳ running key recovery attack...</span>';

    try {
        const response = await fetch("/recover");
        const result = await response.json();

        if (result.results && result.results.length > 0) {
            let html = '<div class="d-warn">🔑 private key recovered!<br><br>';
            result.results.forEach(item => {
                if (item.error) {
                    html += `<div class="d-entry"><div>r = ${item.r_value.substring(0,20)}...</div><div class="d-val" style="color:var(--red)">error: ${item.error}</div></div>`;
                } else {
                    html += `<div class="d-entry">
                        <div>shared r = ${item.r_value.substring(0,24)}...</div>
                        <div class="d-val">nonce k &nbsp;= ${item.recovered_nonce_k}</div>
                        <div class="d-val">private d = ${item.recovered_private_key}</div>
                    </div>`;
                }
            });
            html += '</div>';
            resultEl.innerHTML = html;
        } else {
            resultEl.innerHTML = '<span class="d-ok">✔ ' + result.message + '</span>';
        }

    } catch (error) {
        resultEl.innerHTML = '<span style="color:var(--red)">✕ error running key recovery</span>';
    }
}
