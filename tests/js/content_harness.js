/*
 * content.js'i jsdom içinde çalıştırıp backend'e gönderilecek sayfa
 * özelliklerini JSON olarak yazdırır (eklenti <-> backend sözleşme testi).
 * Kullanım: node tests/js/content_harness.js <html_dosyası> <sayfa_url>
 * Gerekli: npm install jsdom   (tests/js klasöründe)
 */
"use strict";
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const [, , htmlFile, pageUrl] = process.argv;
const html = fs.readFileSync(htmlFile, "utf8");
const contentJs = fs.readFileSync(path.join(__dirname, "..", "..", "extension", "content.js"), "utf8");

const dom = new JSDOM(html, { url: pageUrl, runScripts: "outside-only" });
const sent = [];
dom.window.browser = {
  runtime: {
    sendMessage: (msg) => { sent.push(msg); return Promise.resolve({}); },
    onMessage: { addListener: () => {} }
  }
};
dom.window.eval(contentJs);
setTimeout(() => {
  if (!sent.length) { console.error("Mesaj gönderilmedi"); process.exit(1); }
  process.stdout.write(JSON.stringify(sent[0]));
}, 50);
