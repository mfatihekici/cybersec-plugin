/*
 * content.js'i jsdom içinde çalıştırıp backend'e gönderilecek sayfa
 * özelliklerini JSON olarak yazdırır (eklenti <-> backend sözleşmesi ve
 * gerçek sayfa değerlendirmesi için GERÇEK content.js kullanılır).
 *
 * Tekil:  node tests/js/content_harness.js <html_dosyası> <sayfa_url>
 * Toplu:  node tests/js/content_harness.js --batch liste.json
 *         (liste.json: [{"file": "...", "url": "..."}, ...]; her satıra bir JSON yazar)
 * Gerekli: cd tests/js && npm install   (jsdom)
 *
 * Not: jsdom yerleşim (layout) hesaplamaz; getBoundingClientRect her öğe için 0
 * döndürür ve boyutu belirtilmemiş her iframe "görünmez" sayılırdı. Bu yüzden
 * boyut, style/hidden/width/height özniteliklerinden okunur, yoksa öğe görünür kabul edilir.
 */
"use strict";
const fs = require("fs");
const path = require("path");
const { JSDOM, VirtualConsole } = require("jsdom");

const contentJs = fs.readFileSync(path.join(__dirname, "..", "..", "extension", "content.js"), "utf8");

function extract(html, pageUrl) {
  return new Promise((resolve) => {
    const vc = new VirtualConsole();           // sayfa konsol hatalarını sustur
    const dom = new JSDOM(html, { url: pageUrl, runScripts: "outside-only", virtualConsole: vc });
    const w = dom.window;
    w.Element.prototype.getBoundingClientRect = () => ({ x: 0, y: 0, top: 0, left: 0, right: 100, bottom: 100, width: 100, height: 100 });
    let done = false;
    const finish = (val) => { if (!done) { done = true; try { w.close(); } catch (_) {} resolve(val); } };
    w.browser = {
      runtime: {
        sendMessage: (msg) => { finish(msg); return Promise.resolve({}); },
        onMessage: { addListener: () => {} }
      }
    };
    try { w.eval(contentJs); } catch (e) { finish({ error: String(e) }); }
    setTimeout(() => finish({ error: "content.js mesaj göndermedi" }), 2000);
  });
}

(async () => {
  const args = process.argv.slice(2);
  if (args[0] === "--batch") {
    const items = JSON.parse(fs.readFileSync(args[1], "utf8"));
    for (const it of items) {
      let out;
      try {
        out = await extract(fs.readFileSync(it.file, "utf8"), it.url);
      } catch (e) {
        out = { error: String(e) };
      }
      process.stdout.write(JSON.stringify({ file: it.file, url: it.url, ...out }) + "\n");
    }
    process.exit(0);
  }
  const [htmlFile, pageUrl] = args;
  const msg = await extract(fs.readFileSync(htmlFile, "utf8"), pageUrl);
  if (msg.error) { console.error(msg.error); process.exit(1); }
  process.stdout.write(JSON.stringify(msg));
  process.exit(0);
})();
