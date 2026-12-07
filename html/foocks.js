/*
 * foocks.js - the footer of every page foocksd serves, static or not: the
 * same links everywhere, the page one is on shown but not linked, then the
 * server's name and software, read from /pks/stats, with a link to its
 * admin's certificate when /pks/conf names one (contact_fpr). The labels
 * follow the page's language (the lang attribute of <html>, which each page
 * sets).
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
(function () {
  var LINKS = [
    ["/", "home"], ["/pks/", "search"], ["/pgp2vcard.html", "vcard"],
    ["/eid/", "eid"], ["/faq.html", "faq"], ["/spec.html", "spec"]
  ];
  var STRINGS = {
    en: { home: "🏠 Home", search: "🔍 Search", vcard: "🪪 PGP → vCard", eid: "🆔 Create an EID", faq: "❓ FAQ", spec: "📄 Specification", contact: "✉️ Contact" },
    fr: { home: "🏠 Accueil", search: "🔍 Rechercher", vcard: "🪪 PGP → vCard", eid: "🆔 Créer un EID", faq: "❓ FAQ", spec: "📄 Spécification", contact: "✉️ Contact" },
    de: { home: "🏠 Startseite", search: "🔍 Suchen", vcard: "🪪 PGP → vCard", eid: "🆔 EID erstellen", faq: "❓ FAQ", spec: "📄 Spezifikation", contact: "✉️ Kontakt" },
    es: { home: "🏠 Inicio", search: "🔍 Buscar", vcard: "🪪 PGP → vCard", eid: "🆔 Crear un EID", faq: "❓ FAQ", spec: "📄 Especificación", contact: "✉️ Contacto" },
    it: { home: "🏠 Home", search: "🔍 Cerca", vcard: "🪪 PGP → vCard", eid: "🆔 Crea un EID", faq: "❓ FAQ", spec: "📄 Specifica", contact: "✉️ Contatto" },
    uk: { home: "🏠 Головна", search: "🔍 Пошук", vcard: "🪪 PGP → vCard", eid: "🆔 Створити EID", faq: "❓ FAQ", spec: "📄 Специфікація", contact: "✉️ Контакт" },
    pl: { home: "🏠 Strona główna", search: "🔍 Szukaj", vcard: "🪪 PGP → vCard", eid: "🆔 Utwórz EID", faq: "❓ FAQ", spec: "📄 Specyfikacja", contact: "✉️ Kontakt" },
    pt: { home: "🏠 Início", search: "🔍 Procurar", vcard: "🪪 PGP → vCard", eid: "🆔 Criar um EID", faq: "❓ FAQ", spec: "📄 Especificação", contact: "✉️ Contacto" },
    ru: { home: "🏠 Главная", search: "🔍 Поиск", vcard: "🪪 PGP → vCard", eid: "🆔 Создать EID", faq: "❓ FAQ", spec: "📄 Спецификация", contact: "✉️ Контакт" }
  };

  var path = location.pathname.replace(/index\.html$/, "");
  var footer = document.createElement("footer");
  footer.className = "fk-footer";
  var links = document.createElement("nav");
  links.className = "fk-links";
  var server = document.createElement("div");
  server.className = "fk-server";
  var contactLink = document.createElement("a");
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
    contactLink.textContent = dict.contact;
  }

  render();
  new MutationObserver(render).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });

  function json(url) {
    return fetch(url).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
  }
  Promise.all([json("/pks/stats?keys=name,software"), json("/pks/conf?keys=contact_fpr")]).then(function (got) {
    var s = got[0], c = got[1];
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
    if (c && /^[0-9A-F]{40,64}$/.test(c.contact_fpr)) {
      contactLink.href = "/pks/lookup?op=index&search=0x" + c.contact_fpr;
      server.appendChild(contactLink);
      server.appendChild(document.createTextNode(" · "));
    }
    server.appendChild(soft);
  });
})();
