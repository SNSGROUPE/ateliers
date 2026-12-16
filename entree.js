// Page d'entrée des ateliers : connexion par compte, puis ouverture de l'atelier demandé (ou du choix des ateliers).
// acces.json : une « porte » par compte (ceux du site de collecte, plus les comptes limités aux ateliers). Elle s'ouvre avec le nom et le mot de passe,
// et donne la clé de l'équipe, qui donne la clé des ateliers. Aucun nom ni mot de passe n'est lisible dans les fichiers publiés.
// Pendant les tests (reglages.json : "connexion": false), acces.json donne directement la clé : tout le monde entre, sans compte.
{
const S = crypto.subtle, dec = new TextDecoder(), enc = new TextEncoder(), $ = (i) => document.getElementById(i);
const ATELIER = document.body.dataset.atelier, RACINE = ATELIER ? "../" : "./", COLLECTE = "sns-collecte-cle", SEULS = "sns-ateliers-cle";
const u8 = (b) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0)), b64 = (u) => btoa(String.fromCharCode(...u));
const norm = (s) => s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().replace(/\s+/g, " ").trim();
const importer = (k) => S.importKey("raw", k, "AES-GCM", false, ["decrypt"]);
const ouvrir = async (cle, o) => new Uint8Array(await S.decrypt({ name: "AES-GCM", iv: u8(o.iv) }, cle, u8(o.ct)));
const lire = async (f) => { const r = await fetch(RACINE + f, { cache: "no-cache" }); if (!r.ok) throw new Error(f + " : " + r.status); return r; };
let acces = null; const chargerAcces = async () => (acces ||= await (await lire("acces.json")).json());

async function essayer(id, mdp) {
  const D = await chargerAcces();
  const base = await S.importKey("raw", enc.encode(norm(id) + "|" + norm(mdp).replace(/ /g, "")), "PBKDF2", false, ["deriveKey"]);
  const porte = await S.deriveKey({ name: "PBKDF2", salt: u8(D.salt), iterations: D.iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  for (const p of [...D.portes, ...D.seules]) { try { return JSON.parse(dec.decode(await ouvrir(porte, p))); } catch (e) { /* pas cette porte */ } }
  return null;
}
// p : { u: compte, k: clé de l'équipe } ou, pour un compte limité aux ateliers, { u, k: clé des ateliers, a: 1 }
async function entrer(p) {
  const D = await chargerAcces(), cle = p.a ? u8(p.k) : await ouvrir(await importer(u8(p.k)), D.cle), k = await importer(cle);
  const c = JSON.parse(dec.decode(await ouvrir(k, D.comptes)))[p.u]; if (!c) throw new Error("compte retiré");
  try { sessionStorage.setItem(p.a ? SEULS : COLLECTE, JSON.stringify(p)); } catch (e) {}
  if (!ATELIER) { $("prenom").textContent = c.invite ? "" : ", " + c.nom.split(" ")[0]; $("qui").textContent = c.nom; $("porte").hidden = true; $("choix").hidden = false; return; }
  await afficher(cle, { id: p.u, nom: c.nom, invite: !!c.invite });
}
async function afficher(cle, compte) {
  $("attente").textContent = "Ouverture de l'atelier…"; $("attente").hidden = false; $("porte").hidden = true;
  const f = new Uint8Array(await (await lire(ATELIER + "/contenu.bin")).arrayBuffer());
  const html = dec.decode(await S.decrypt({ name: "AES-GCM", iv: f.subarray(0, 12) }, await importer(cle), f.subarray(12)));
  window.SNS_SESSION = { ...compte, cle: b64(cle) };
  document.open(); document.write(html); document.close();
}
// Version d'essai : on entre sans compte. Le nom vient du site de collecte quand on arrive par son bouton « Logiciel ».
async function entrerLibre(D) {
  if (!ATELIER) { $("attente").hidden = true; $("compte").hidden = true; $("choix").hidden = false; return; }
  let qui = null; try { qui = JSON.parse(sessionStorage.getItem("sns-qui")); } catch (e) {}
  await afficher(u8(D.cle), qui?.id && qui.nom ? { id: qui.id, nom: qui.nom, libre: true } : { id: "essai", nom: "Version d'essai", libre: true, anonyme: true });
}
const panne = () => { $("attente").hidden = true; $("porte").hidden = false; const e = $("erreur"); e.textContent = "L'atelier n'a pas pu s'ouvrir. Vérifiez la connexion internet, puis réessayez."; e.hidden = false; };
const panneLibre = () => { const p = $("attente"); p.hidden = false; p.textContent = "L'atelier n'a pas pu s'ouvrir. Vérifiez la connexion internet, puis rechargez la page."; };
const oublier = () => { for (const k of [COLLECTE, SEULS]) try { sessionStorage.removeItem(k); } catch (e) {} };

// Déjà connecté dans cet onglet (ici ou sur le site de collecte) : on entre directement.
let garde = null; for (const k of [COLLECTE, SEULS]) try { garde ||= JSON.parse(sessionStorage.getItem(k)); } catch (e) {}
chargerAcces().then((D) => {
if (D.ouvert) return entrerLibre(D).catch(panneLibre);
if (garde) entrer(garde).catch((e) => { if (e instanceof TypeError) return panne(); oublier(); $("attente").hidden = true; $("porte").hidden = false; });
else { $("attente").hidden = true; $("porte").hidden = false; }
}, panneLibre);

$("formulaire").addEventListener("submit", async (e) => {
  e.preventDefault(); const b = $("bouton"), err = $("erreur"); b.disabled = true; b.textContent = "Vérification…"; err.hidden = true;
  try {
    const p = await essayer($("nom").value, $("mdp").value);
    if (p) await entrer(p); else { err.textContent = "Nom du compte ou mot de passe incorrect."; err.hidden = false; }
  } catch (x) { panne(); }
  if ($("bouton")) { b.disabled = false; b.textContent = "Entrer"; }
});
$("sortir")?.addEventListener("click", () => { oublier(); location.reload(); });
}
