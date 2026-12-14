// DEMO: Formlar işlevsizdir. Hiçbir veri gönderilmez veya saklanmaz.
document.addEventListener("submit", function (e) {
  e.preventDefault();
  var note = document.getElementById("demo-note");
  if (note) note.textContent = "Demo sayfası: form gönderilmedi, hiçbir veri toplanmadı.";
}, true);
