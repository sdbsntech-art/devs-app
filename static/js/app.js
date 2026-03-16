/* ═══════════════════════════════════════════════════════════════════════════
   DevisApp — JavaScript principal
   Wizard multi-étapes, signature canvas, calcul totaux, génération PDF
   ═══════════════════════════════════════════════════════════════════════════ */

'use strict';

// ── État global ───────────────────────────────────────────────────────────────
let currentStep = 0;
let logoBase64  = null;
let signBase64  = null;
let lignes      = [];
let ligneCounter = 0;

// ── Initialisation ────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initLogo();
  initSignature();
  initDates();
  addLigne();          // ligne vide par défaut
  addLigne();
  initTotauxListeners();
  updateStepsBar();
  buildRecap();
});

// ── Navigation wizard ─────────────────────────────────────────────────────────
function goStep(n) {
  if (n > currentStep && !validateStep(currentStep)) return;

  document.querySelectorAll('.step-panel').forEach(p => p.classList.remove('active'));
  document.getElementById(`step-${n}`).classList.add('active');
  currentStep = n;
  updateStepsBar();
  window.scrollTo({ top: 0, behavior: 'smooth' });

  if (n === 3) buildRecap();
}

function updateStepsBar() {
  document.querySelectorAll('.step-dot').forEach((dot, i) => {
    dot.classList.remove('active', 'done');
    if (i < currentStep) dot.classList.add('done');
    if (i === currentStep) dot.classList.add('active');
  });
  document.querySelectorAll('.step-line').forEach((line, i) => {
    line.classList.toggle('active', i < currentStep);
  });
}

function validateStep(step) {
  if (step === 0) {
    const nom = document.getElementById('e_nom').value.trim();
    if (!nom) {
      highlight('e_nom', "Veuillez entrer le nom de votre entreprise");
      return false;
    }
  }
  if (step === 1) {
    const nom = document.getElementById('c_nom').value.trim();
    if (!nom) {
      highlight('c_nom', "Veuillez entrer le nom du client");
      return false;
    }
  }
  if (step === 2) {
    const filled = lignes.filter(l => l.desc.trim());
    if (!filled.length) {
      toast("Ajoutez au moins une prestation", 'error');
      return false;
    }
  }
  return true;
}

function highlight(id, msg) {
  const el = document.getElementById(id);
  el.style.borderColor = 'var(--danger)';
  el.focus();
  toast(msg, 'error');
  setTimeout(() => el.style.borderColor = '', 2000);
}

// ── Toast notifications ───────────────────────────────────────────────────────
function toast(msg, type = 'info') {
  const t = document.createElement('div');
  t.className = `toast toast-${type}`;
  t.textContent = msg;
  t.style.cssText = `
    position:fixed; bottom:24px; right:24px; z-index:9999;
    background:${type === 'error' ? 'var(--danger)' : 'var(--navy)'};
    color:#fff; padding:12px 20px; border-radius:10px;
    font-family:var(--font-body); font-size:.9rem; font-weight:500;
    box-shadow:0 8px 24px rgba(0,0,0,.2);
    animation: toastIn .3s ease;
  `;
  document.body.appendChild(t);
  setTimeout(() => {
    t.style.opacity = '0'; t.style.transition = 'opacity .3s';
    setTimeout(() => t.remove(), 300);
  }, 3000);
}

const style = document.createElement('style');
style.textContent = `@keyframes toastIn { from{opacity:0;transform:translateY(10px)} to{opacity:1;transform:none} }`;
document.head.appendChild(style);

// ── Logo ──────────────────────────────────────────────────────────────────────
function initLogo() {
  const zone     = document.getElementById('logoZone');
  const input    = document.getElementById('logoInput');
  const preview  = document.getElementById('logoPreview');
  const placeholder = document.getElementById('logoPlaceholder');
  const removeBtn   = document.getElementById('logoRemove');

  zone.addEventListener('click', (e) => {
    if (!e.target.closest('.logo-remove')) input.click();
  });

  zone.addEventListener('dragover', (e) => {
    e.preventDefault(); zone.style.borderColor = 'var(--gold)';
  });
  zone.addEventListener('dragleave', () => zone.style.borderColor = '');
  zone.addEventListener('drop', (e) => {
    e.preventDefault(); zone.style.borderColor = '';
    const file = e.dataTransfer.files[0];
    if (file) processLogoFile(file, preview, placeholder, removeBtn);
  });

  input.addEventListener('change', () => {
    if (input.files[0]) processLogoFile(input.files[0], preview, placeholder, removeBtn);
  });

  removeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    logoBase64 = null;
    preview.hidden = true;
    placeholder.hidden = false;
    removeBtn.hidden = true;
    input.value = '';
  });
}

function processLogoFile(file, preview, placeholder, removeBtn) {
  if (file.size > 5 * 1024 * 1024) {
    toast("Logo trop lourd (max 5 Mo)", 'error'); return;
  }
  const reader = new FileReader();
  reader.onload = (e) => {
    logoBase64 = e.target.result;
    preview.src = logoBase64;
    preview.hidden = false;
    placeholder.hidden = true;
    removeBtn.hidden = false;
  };
  reader.readAsDataURL(file);
}

// ── Dates auto ────────────────────────────────────────────────────────────────
function initDates() {
  const today = new Date();
  const fmt = d => d.toISOString().split('T')[0];

  document.getElementById('m_date_emission').value = fmt(today);

  const validity = new Date(today);
  validity.setDate(validity.getDate() + 30);
  document.getElementById('m_date_validite').value = fmt(validity);

  // Numéro auto
  const yr = today.getFullYear();
  const mo = String(today.getMonth() + 1).padStart(2, '0');
  const rnd = String(Math.floor(Math.random() * 900) + 100);
  document.getElementById('m_numero').value = `DEV-${yr}${mo}-${rnd}`;
}

// ── Lignes devis ──────────────────────────────────────────────────────────────
function addLigne() {
  const id = ligneCounter++;
  const obj = { id, desc: '', qty: 1, unite: 'unité', pu: 0 };
  lignes.push(obj);

  const row = document.createElement('div');
  row.className = 'ligne-row';
  row.dataset.id = id;
  row.innerHTML = `
    <input class="col-desc" type="text" placeholder="Description de la prestation ou produit" value="">
    <input class="col-qty"  type="number" placeholder="1" value="1" min="0" step="0.01" style="text-align:center">
    <input class="col-unit" type="text" placeholder="unité" value="unité">
    <input class="col-pu"   type="number" placeholder="0,00" value="" min="0" step="0.01">
    <div  class="ligne-total col-total">0,00</div>
    <button class="btn-del-ligne" onclick="removeLigne(${id})" title="Supprimer">×</button>
  `;

  document.getElementById('lignesBody').appendChild(row);
  bindLigneEvents(row, obj);
}

function bindLigneEvents(row, obj) {
  const desc = row.querySelector('.col-desc');
  const qty  = row.querySelector('.col-qty');
  const unit = row.querySelector('.col-unit');
  const pu   = row.querySelector('.col-pu');
  const tot  = row.querySelector('.col-total');

  const update = () => {
    obj.desc  = desc.value;
    obj.qty   = parseFloat(qty.value)  || 0;
    obj.unite = unit.value;
    obj.pu    = parseFloat(pu.value)   || 0;
    const total = obj.qty * obj.pu;
    tot.textContent = formatMoney(total);
    recalcTotaux();
  };

  [desc, qty, unit, pu].forEach(el => el.addEventListener('input', update));
}

function removeLigne(id) {
  if (lignes.length <= 1) { toast("Gardez au moins une ligne", 'error'); return; }
  lignes = lignes.filter(l => l.id !== id);
  const row = document.querySelector(`.ligne-row[data-id="${id}"]`);
  if (row) row.remove();
  recalcTotaux();
}

// ── Calcul totaux ─────────────────────────────────────────────────────────────
function initTotauxListeners() {
  ['t_remise', 't_tva', 't_devise'].forEach(id => {
    document.getElementById(id).addEventListener('input', recalcTotaux);
  });
}

function recalcTotaux() {
  const sousTotal = lignes.reduce((s, l) => s + l.qty * l.pu, 0);
  const remisePct = parseFloat(document.getElementById('t_remise').value) || 0;
  const tvaPct    = parseFloat(document.getElementById('t_tva').value)    || 0;
  const devise    = document.getElementById('t_devise').value;

  const remise  = sousTotal * remisePct / 100;
  const baseTva = sousTotal - remise;
  const tva     = baseTva * tvaPct / 100;
  const ttc     = baseTva + tva;

  document.getElementById('disp_st').textContent       = formatMoney(sousTotal) + ' ' + devise;
  document.getElementById('disp_remise_label').textContent = `Remise (${remisePct}%)`;
  document.getElementById('disp_remise').textContent   = '- ' + formatMoney(remise) + ' ' + devise;
  document.getElementById('disp_tva_label').textContent   = `TVA (${tvaPct}%)`;
  document.getElementById('disp_tva_val').textContent  = formatMoney(tva) + ' ' + devise;
  document.getElementById('disp_ttc').textContent      = formatMoney(ttc) + ' ' + devise;
}

function formatMoney(n) {
  return n.toLocaleString('fr-FR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

// ── Signature canvas ──────────────────────────────────────────────────────────
let signPainting = false;
let signLastX = 0, signLastY = 0;

function initSignature() {
  const canvas = document.getElementById('signCanvas');
  const ctx    = canvas.getContext('2d');
  const hint   = document.getElementById('canvasHint');

  function getPos(e) {
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width  / rect.width;
    const scaleY = canvas.height / rect.height;
    const src = e.touches ? e.touches[0] : e;
    return {
      x: (src.clientX - rect.left) * scaleX,
      y: (src.clientY - rect.top)  * scaleY
    };
  }

  function startDraw(e) {
    e.preventDefault();
    signPainting = true;
    hint.classList.add('hidden');
    const { x, y } = getPos(e);
    signLastX = x; signLastY = y;
    ctx.beginPath();
    ctx.arc(x, y, 1.2, 0, Math.PI * 2);
    ctx.fillStyle = '#1A2B4A';
    ctx.fill();
  }

  function draw(e) {
    if (!signPainting) return;
    e.preventDefault();
    const { x, y } = getPos(e);
    ctx.beginPath();
    ctx.moveTo(signLastX, signLastY);
    ctx.lineTo(x, y);
    ctx.strokeStyle = '#1A2B4A';
    ctx.lineWidth   = 2.5;
    ctx.lineCap     = 'round';
    ctx.lineJoin    = 'round';
    ctx.stroke();
    signLastX = x; signLastY = y;
  }

  function endDraw() {
    signPainting = false;
    captureSign(canvas);
  }

  canvas.addEventListener('mousedown',  startDraw);
  canvas.addEventListener('mousemove',  draw);
  canvas.addEventListener('mouseup',    endDraw);
  canvas.addEventListener('mouseleave', endDraw);
  canvas.addEventListener('touchstart', startDraw, { passive: false });
  canvas.addEventListener('touchmove',  draw,      { passive: false });
  canvas.addEventListener('touchend',   endDraw);
}

function captureSign(canvas) {
  const blank = document.createElement('canvas');
  blank.width  = canvas.width;
  blank.height = canvas.height;
  signBase64 = (canvas.toDataURL() !== blank.toDataURL()) ? canvas.toDataURL() : null;
}

function clearSignature() {
  const canvas = document.getElementById('signCanvas');
  canvas.getContext('2d').clearRect(0, 0, canvas.width, canvas.height);
  document.getElementById('canvasHint').classList.remove('hidden');
  signBase64 = null;
}

function importSignature(event) {
  const file = event.target.files[0];
  if (!file || file.size > 2 * 1024 * 1024) {
    toast("Image trop lourde (max 2 Mo)", 'error'); return;
  }
  const reader = new FileReader();
  reader.onload = (e) => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.getElementById('signCanvas');
      const ctx    = canvas.getContext('2d');
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const ratio = Math.min(canvas.width/img.width, canvas.height/img.height);
      const w = img.width * ratio, h = img.height * ratio;
      ctx.drawImage(img, (canvas.width-w)/2, (canvas.height-h)/2, w, h);
      document.getElementById('canvasHint').classList.add('hidden');
      signBase64 = canvas.toDataURL();
    };
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

// ── Récapitulatif ─────────────────────────────────────────────────────────────
function buildRecap() {
  const devise   = document.getElementById('t_devise').value;
  const tvaPct   = parseFloat(document.getElementById('t_tva').value)    || 0;
  const remisePct= parseFloat(document.getElementById('t_remise').value) || 0;
  const sousTotal= lignes.reduce((s, l) => s + l.qty * l.pu, 0);
  const remise   = sousTotal * remisePct / 100;
  const baseTva  = sousTotal - remise;
  const tva      = baseTva * tvaPct / 100;
  const ttc      = baseTva + tva;
  const nbLignes = lignes.filter(l => l.desc.trim()).length;

  const html = `
    <div class="recap-row"><span>Émetteur</span><strong>${val('e_nom') || '—'}</strong></div>
    <div class="recap-row"><span>Client</span><strong>${val('c_nom') || '—'}</strong></div>
    <div class="recap-row"><span>Numéro devis</span><strong>${val('m_numero') || '—'}</strong></div>
    <div class="recap-row"><span>Date</span><strong>${val('m_date_emission') || '—'}</strong></div>
    <div class="recap-row"><span>Prestations</span><strong>${nbLignes} ligne(s)</strong></div>
    <div class="recap-row"><span>Sous-total HT</span><strong>${formatMoney(sousTotal)} ${devise}</strong></div>
    <div class="recap-row"><span>TVA (${tvaPct}%)</span><strong>${formatMoney(tva)} ${devise}</strong></div>
    <div class="recap-total"><span>TOTAL TTC</span><strong>${formatMoney(ttc)} ${devise}</strong></div>
  `;
  document.getElementById('recapContent').innerHTML = html;
}

function val(id) {
  const el = document.getElementById(id);
  return el ? el.value.trim() : '';
}

// ── Collecte des données ──────────────────────────────────────────────────────
function collectData() {
  const devise = document.getElementById('t_devise').value;
  return {
    emetteur: {
      nom:       val('e_nom'),
      slogan:    val('e_slogan'),
      adresse:   val('e_adresse'),
      telephone: val('e_telephone'),
      email:     val('e_email'),
      siret:     val('e_siret'),
      web:       val('e_web'),
    },
    client: {
      nom:       val('c_nom'),
      adresse:   val('c_adresse'),
      telephone: val('c_telephone'),
      email:     val('c_email'),
      ref:       val('c_ref'),
    },
    meta: {
      numero:         val('m_numero'),
      date_emission:  val('m_date_emission'),
      date_validite:  val('m_date_validite'),
      delai:          val('m_delai'),
      paiement:       val('m_paiement'),
    },
    lignes: lignes
      .filter(l => l.desc.trim())
      .map(l => ({
        description:   l.desc,
        quantite:      l.qty,
        unite:         l.unite,
        prix_unitaire: l.pu,
      })),
    tva:    parseFloat(document.getElementById('t_tva').value)    || 0,
    remise: parseFloat(document.getElementById('t_remise').value) || 0,
    devise: devise,
    notes:  val('notes_text'),
    logo_base64:      logoBase64 || '',
    signature_base64: signBase64 || '',
  };
}

// ── Génération PDF ────────────────────────────────────────────────────────────
async function generateDevis() {
  const data = collectData();

  if (!data.emetteur.nom) { toast("Nom de l'entreprise manquant", 'error'); goStep(0); return; }
  if (!data.client.nom)   { toast("Nom du client manquant", 'error'); goStep(1); return; }
  if (!data.lignes.length){ toast("Aucune prestation renseignée", 'error'); goStep(2); return; }

  const btnGen = document.getElementById('btnGenerate');
  const status = document.getElementById('generateStatus');
  const success= document.getElementById('generateSuccess');
  const errBox = document.getElementById('generateError');

  btnGen.disabled = true;
  status.hidden   = false;
  success.hidden  = true;
  errBox.hidden   = true;

  try {
    const resp = await fetch('/api/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });

    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ error: 'Erreur serveur' }));
      throw new Error(err.error || `Erreur ${resp.status}`);
    }

    // Téléchargement automatique
    const blob = await resp.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `Devis_${data.meta.numero || 'nouveau'}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);

    status.hidden  = true;
    success.hidden = false;

  } catch (err) {
    console.error(err);
    document.getElementById('errorMsg').textContent = err.message || 'Erreur inconnue';
    status.hidden = true;
    errBox.hidden = false;
  } finally {
    btnGen.disabled = false;
  }
}

// ── Reset ─────────────────────────────────────────────────────────────────────
function resetAll() {
  // Vider les champs
  document.querySelectorAll('input, textarea, select').forEach(el => {
    if (el.type === 'checkbox') el.checked = false;
    else if (el.tagName === 'SELECT') el.selectedIndex = 0;
    else el.value = '';
  });

  // Reset lignes
  lignes = [];
  ligneCounter = 0;
  document.getElementById('lignesBody').innerHTML = '';

  // Reset logo/sign
  logoBase64 = null;
  signBase64 = null;
  document.getElementById('logoPreview').hidden = true;
  document.getElementById('logoPlaceholder').hidden = false;
  document.getElementById('logoRemove').hidden = true;
  clearSignature();

  // Reset états
  document.getElementById('generateSuccess').hidden = true;
  document.getElementById('generateError').hidden   = true;
  document.getElementById('btnGenerate').disabled   = false;

  // Retour étape 0
  goStep(0);
  initDates();
  addLigne(); addLigne();
  recalcTotaux();
}

// Clic sur step indicator
document.addEventListener('click', (e) => {
  const dot = e.target.closest('.step-dot');
  if (!dot) return;
  const n = parseInt(dot.dataset.step);
  if (!isNaN(n) && n <= currentStep) goStep(n);
});
