/*
 * foocks.js - the footer of every page foocksd serves, static or not: the
 * same links everywhere, the page one is on shown but not linked, then the
 * server's name and software, read from /pks/stats. The labels follow the
 * page's language (the lang attribute of <html>, which each page sets).
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
(function () {
  var LINKS = [
    ["/", "home"], ["/pks/", "search"], ["/pgp2vcard.html", "vcard"],
    ["/eid/", "eid"], ["/faq.html", "faq"], ["/spec.html", "spec"]
  ];
  var STRINGS = {
    en: { home: "🏠 Home", search: "🔍 Search", vcard: "🪪 PGP → vCard", eid: "🆔 Create an EID", faq: "❓ FAQ", spec: "📄 Specification" },
    fr: { home: "🏠 Accueil", search: "🔍 Rechercher", vcard: "🪪 PGP → vCard", eid: "🆔 Créer un EID", faq: "❓ FAQ", spec: "📄 Spécification" },
    de: { home: "🏠 Startseite", search: "🔍 Suchen", vcard: "🪪 PGP → vCard", eid: "🆔 EID erstellen", faq: "❓ FAQ", spec: "📄 Spezifikation" },
    es: { home: "🏠 Inicio", search: "🔍 Buscar", vcard: "🪪 PGP → vCard", eid: "🆔 Crear un EID", faq: "❓ FAQ", spec: "📄 Especificación" },
    it: { home: "🏠 Home", search: "🔍 Cerca", vcard: "🪪 PGP → vCard", eid: "🆔 Crea un EID", faq: "❓ FAQ", spec: "📄 Specifica" },
    uk: { home: "🏠 Головна", search: "🔍 Пошук", vcard: "🪪 PGP → vCard", eid: "🆔 Створити EID", faq: "❓ FAQ", spec: "📄 Специфікація" },
    pl: { home: "🏠 Strona główna", search: "🔍 Szukaj", vcard: "🪪 PGP → vCard", eid: "🆔 Utwórz EID", faq: "❓ FAQ", spec: "📄 Specyfikacja" },
    pt: { home: "🏠 Início", search: "🔍 Procurar", vcard: "🪪 PGP → vCard", eid: "🆔 Criar um EID", faq: "❓ FAQ", spec: "📄 Especificação" },
    ru: { home: "🏠 Главная", search: "🔍 Поиск", vcard: "🪪 PGP → vCard", eid: "🆔 Создать EID", faq: "❓ FAQ", spec: "📄 Спецификация" }
  };

  var path = location.pathname.replace(/index\.html$/, "");
  var footer = document.createElement("footer");
  footer.className = "fk-footer";
  var links = document.createElement("nav");
  links.className = "fk-links";
  var server = document.createElement("div");
  server.className = "fk-server";
  footer.appendChild(links);
  footer.appendChild(server);
  document.body.appendChild(footer);

  function lang() {
    var l = (document.documentElement.getAttribute("lang") || "en").slice(0, 2).toLowerCase();
    return STRINGS[l] ? l : "en";
  }

  function render() {
    var l = lang(), dict = STRINGS[l];
    links.textContent = "";
    LINKS.forEach(function (entry, i) {
      var el;
      if (entry[0] === path) {
        el = document.createElement("span");
        el.className = "here";
      } else {
        el = document.createElement("a");
        /* The EID pages read ?lang=: the choice made here follows. */
        el.href = entry[1] === "eid" ? entry[0] + "?lang=" + l : entry[0];
      }
      el.textContent = dict[entry[1]];
      if (i)
        links.appendChild(document.createTextNode("·"));
      links.appendChild(el);
    });
  }

  render();
  new MutationObserver(render).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });

  fetch("/pks/stats?keys=name,software").then(function (r) {
    return r.ok ? r.json() : null;
  }).then(function (s) {
    if (!s)
      return;
    var name = document.createElement("a");
    name.href = "/";
    name.textContent = s.name || location.hostname;
    var soft = document.createElement("a");
    soft.href = "https://github.com/foopgp/foocks";
    soft.textContent = s.software;
    server.appendChild(name);
    server.appendChild(document.createTextNode(" · "));
    server.appendChild(soft);
  }).catch(function () {});
})();
