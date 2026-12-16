/*
 * content.js dinamik davranış testi (jsdom):
 *  1) Sayfa açıldıktan sonra eklenen parola alanı yeniden analizi tetikler.
 *  2) Riskli sayfada başka alan adına giden parola formu ilk gönderimde durdurulur,
 *     ikinci gönderimde geçer.
 *  3) Riskli olmayan sayfada form gönderimi engellenmez.
 * Kullanım: node tests/js/dynamic_test.js   -> JSON sonuç yazar
 */
"use strict";
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const contentJs = fs.readFileSync(path.join(__dirname, "..", "..", "extension", "content.js"), "utf8");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(riskLevel) {
  const html = `<!DOCTYPE html><html><head><title>Test</title></head><body>
    <div id="app"><p>Ana sayfa</p></div></body></html>`;
  const dom = new JSDOM(html, { url: "http://sahte-banka.localhost/", runScripts: "outside-only" });
  const w = dom.window;
  const sent = [];
  w.browser = {
    runtime: {
      sendMessage: (msg) => {
        sent.push(msg);
        return Promise.resolve({ state: { result: { risk_level: riskLevel, risk_score: 70, allowlisted: false,
          rules: { findings: [] } } } });
      },
      onMessage: { addListener: () => {} }
    }
  };
  w.eval(contentJs);
  await sleep(50);
  const before = sent.length;

  // 1) Sonradan açılan giriş modalı
  const form = w.document.createElement("form");
  form.setAttribute("action", "http://toplayici.localhost/kaydet");
  form.innerHTML = '<input type="password" name="sifre"><button type="submit">Giriş</button>';
  w.document.getElementById("app").appendChild(form);
  await sleep(1100);                      // content.js 800 ms bekleyip yeniden analiz eder
  const after = sent.length;
  const lastPage = sent[sent.length - 1].page;

  // 2) Gönderim koruması
  const ev1 = new w.Event("submit", { bubbles: true, cancelable: true });
  form.dispatchEvent(ev1);
  const ev2 = new w.Event("submit", { bubbles: true, cancelable: true });
  form.dispatchEvent(ev2);
  return {
    initial_messages: before,
    reanalyzed: after > before,
    password_seen_after: lastPage.password_field_count,
    first_submit_blocked: ev1.defaultPrevented,
    second_submit_blocked: ev2.defaultPrevented,
    banner_shown: !!w.document.getElementById("phishguard-ai-banner"),
  };
}

(async () => {
  const risky = await run("high");
  const safe = await run("low");
  process.stdout.write(JSON.stringify({ risky, safe }));
  process.exit(0);
})();
