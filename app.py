"""
DevisApp - Backend Flask sécurisé
Gestion des devis : création, génération PDF/DOCX, sécurité
"""

import os
import uuid
import json
import base64
import logging
import secrets
import hashlib
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (
    Flask, request, jsonify, send_file,
    render_template, abort, make_response
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

# ── Imports génération documents ──────────────────────────────────────────────
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import cm, mm
    from reportlab.platypus import (
        SimpleDocTemplate, Table, TableStyle, Paragraph,
        Spacer, HRFlowable, Image as RLImage
    )
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_RIGHT, TA_LEFT
    from reportlab.pdfgen import canvas
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False
    logging.warning("ReportLab non installé - génération PDF désactivée")

# ── Configuration ──────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
OUTPUT_FOLDER = BASE_DIR / "output"
ALLOWED_IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"}
MAX_LOGO_SIZE = 5 * 1024 * 1024  # 5 MB
MAX_SIGN_SIZE = 2 * 1024 * 1024  # 2 MB

for d in [UPLOAD_FOLDER, OUTPUT_FOLDER]:
    d.mkdir(exist_ok=True)

# ── App Flask ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

# Rate limiting
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "60 per hour"],
    storage_uri="memory://"
)

# Logging sécurisé
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(BASE_DIR / "app.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ── Headers sécurité ──────────────────────────────────────────────────────────
@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:;"
    )
    return response

# ── Utilitaires ───────────────────────────────────────────────────────────────
def validate_devis_data(data: dict) -> tuple[bool, str]:
    """Valide les données du devis — protection injection."""
    required = ["emetteur", "client", "lignes"]
    for field in required:
        if field not in data:
            return False, f"Champ manquant : {field}"

    # Limites longueur texte
    MAX_LEN = 500
    def check_str(val, name):
        if isinstance(val, str) and len(val) > MAX_LEN:
            return False, f"{name} trop long (max {MAX_LEN} car.)"
        return True, ""

    for key, val in data.get("emetteur", {}).items():
        ok, msg = check_str(val, f"emetteur.{key}")
        if not ok: return False, msg

    for key, val in data.get("client", {}).items():
        ok, msg = check_str(val, f"client.{key}")
        if not ok: return False, msg

    lignes = data.get("lignes", [])
    if not isinstance(lignes, list) or len(lignes) > 50:
        return False, "Trop de lignes (max 50)"

    for i, ligne in enumerate(lignes):
        for key in ["description", "unite"]:
            ok, msg = check_str(ligne.get(key, ""), f"ligne[{i}].{key}")
            if not ok: return False, msg
        for key in ["quantite", "prix_unitaire"]:
            try:
                v = float(ligne.get(key, 0))
                if v < 0 or v > 9_999_999:
                    return False, f"ligne[{i}].{key} hors limites"
            except (ValueError, TypeError):
                return False, f"ligne[{i}].{key} invalide"

    return True, ""


def safe_filename(prefix="devis"):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid = uuid.uuid4().hex[:8]
    return f"{prefix}_{ts}_{uid}"


def calc_totals(lignes: list, tva_pct: float, remise_pct: float) -> dict:
    """Calcul sécurisé des totaux."""
    sous_total = sum(
        float(l.get("quantite", 0)) * float(l.get("prix_unitaire", 0))
        for l in lignes
    )
    remise = sous_total * (remise_pct / 100)
    base_tva = sous_total - remise
    tva = base_tva * (tva_pct / 100)
    total_ttc = base_tva + tva
    return {
        "sous_total_ht": round(sous_total, 2),
        "remise": round(remise, 2),
        "base_tva": round(base_tva, 2),
        "tva": round(tva, 2),
        "total_ttc": round(total_ttc, 2),
        "tva_pct": tva_pct,
        "remise_pct": remise_pct,
    }


# ── Génération PDF ────────────────────────────────────────────────────────────
NAVY   = colors.HexColor("#1A2B4A")
GOLD   = colors.HexColor("#C9A84C")
LIGHT  = colors.HexColor("#F4F6FA")
GRAY   = colors.HexColor("#7A8BA0")
WHITE  = colors.white


def generate_pdf(data: dict, output_path: Path) -> bool:
    """Génère un PDF élégant au format du devis."""
    if not HAS_REPORTLAB:
        return False

    totals = calc_totals(
        data.get("lignes", []),
        float(data.get("tva", 20)),
        float(data.get("remise", 0))
    )

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=1.5*cm, rightMargin=1.5*cm,
        topMargin=1*cm, bottomMargin=2*cm
    )

    styles = getSampleStyleSheet()
    story = []

    # ── En-tête ───────────────────────────────────────────────────────────────
    emetteur = data.get("emetteur", {})
    client   = data.get("client", {})
    meta     = data.get("meta", {})
    logo_b64 = data.get("logo_base64", "")
    sign_b64 = data.get("signature_base64", "")

    # Logo + Infos émetteur + DEVIS
    header_left = []
    if logo_b64:
        try:
            img_data = base64.b64decode(logo_b64.split(",")[-1])
            tmp_logo = UPLOAD_FOLDER / f"tmp_logo_{uuid.uuid4().hex}.png"
            tmp_logo.write_bytes(img_data)
            from PIL import Image as PILImage
            img = PILImage.open(tmp_logo)
            w, h = img.size
            ratio = min(3.5*cm / w, 2*cm / h)
            rl_img = RLImage(str(tmp_logo), width=w*ratio, height=h*ratio)
            header_left.append(rl_img)
        except Exception as e:
            logger.warning(f"Logo ignoré: {e}")

    company_style = ParagraphStyle("company", fontSize=14, fontName="Helvetica-Bold",
                                   textColor=WHITE, spaceAfter=2)
    tagline_style = ParagraphStyle("tagline", fontSize=9, fontName="Helvetica-Oblique",
                                   textColor=GOLD, spaceAfter=0)

    header_left += [
        Paragraph(emetteur.get("nom", "Votre Entreprise"), company_style),
        Paragraph(emetteur.get("slogan", ""), tagline_style),
    ]

    devis_style = ParagraphStyle("devis_title", fontSize=28, fontName="Helvetica-Bold",
                                  textColor=GOLD, alignment=TA_RIGHT)
    num_style   = ParagraphStyle("devis_num", fontSize=11, fontName="Helvetica",
                                  textColor=WHITE, alignment=TA_RIGHT)

    header_right = [
        Paragraph("DEVIS", devis_style),
        Paragraph(f"N° {meta.get('numero', '____________')}", num_style),
    ]

    page_w = A4[0] - 3*cm
    header_table = Table(
        [[header_left, header_right]],
        colWidths=[page_w * 0.6, page_w * 0.4]
    )
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING",  (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("TOPPADDING",   (0, 0), (-1, -1), 14),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 14),
        ("ROUNDEDCORNERS", [0, 0, 0, 0]),
    ]))
    story.append(header_table)
    story.append(Spacer(1, 0.5*cm))

    # ── Méta (dates, validité) ────────────────────────────────────────────────
    label_s = ParagraphStyle("meta_label", fontSize=8, fontName="Helvetica",
                              textColor=GRAY, alignment=TA_CENTER)
    val_s   = ParagraphStyle("meta_val", fontSize=10, fontName="Helvetica-Bold",
                              textColor=NAVY, alignment=TA_CENTER)

    def meta_cell(label, val):
        return [Paragraph(label, label_s), Paragraph(val or "—", val_s)]

    meta_table = Table([
        [
            meta_cell("Date d'émission", meta.get("date_emission", "")),
            meta_cell("Valide jusqu'au", meta.get("date_validite", "")),
            meta_cell("Délai livraison", meta.get("delai", "")),
            meta_cell("Paiement", meta.get("paiement", "")),
        ]
    ], colWidths=[page_w/4]*4)
    meta_table.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), LIGHT),
        ("LINEABOVE",     (0, 0), (-1, 0), 1.5, GOLD),
        ("LINEBELOW",     (0, 0), (-1, 0), 1.5, GOLD),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LINEAFTER",     (0, 0), (2, 0), 0.5, GRAY),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.4*cm))

    # ── Émetteur / Client ──────────────────────────────────────────────────────
    info_label_s = ParagraphStyle("info_label", fontSize=9, fontName="Helvetica-Bold",
                                   textColor=NAVY, spaceAfter=4)
    info_val_s   = ParagraphStyle("info_val", fontSize=9, fontName="Helvetica",
                                   textColor=GRAY, spaceAfter=2)

    def info_block(title, d: dict):
        items = [Paragraph(title, info_label_s)]
        for k, v in d.items():
            if k not in ("nom", "slogan") and v:
                items.append(Paragraph(str(v), info_val_s))
        return items

    info_table = Table(
        [[info_block("📋 ÉMETTEUR", emetteur), info_block("👤 CLIENT", client)]],
        colWidths=[page_w * 0.48, page_w * 0.48],
        spaceBefore=0
    )
    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("LINEAFTER",  (0, 0), (0, 0), 1.5, GOLD),
        ("LEFTPADDING",  (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING",   (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(info_table)
    story.append(Spacer(1, 0.5*cm))

    # ── Tableau des lignes ────────────────────────────────────────────────────
    th_s = ParagraphStyle("th", fontSize=9, fontName="Helvetica-Bold",
                           textColor=WHITE, alignment=TA_CENTER)
    td_s = ParagraphStyle("td", fontSize=9, fontName="Helvetica", textColor=NAVY)
    td_r = ParagraphStyle("td_r", fontSize=9, fontName="Helvetica",
                           textColor=NAVY, alignment=TA_RIGHT)

    rows = [[
        Paragraph("#", th_s),
        Paragraph("Description", th_s),
        Paragraph("Qté", th_s),
        Paragraph("Unité", th_s),
        Paragraph("P.U. HT", th_s),
        Paragraph("Total HT", th_s),
    ]]

    col_w = [0.5*cm, page_w*0.45, 1.5*cm, 1.5*cm, 2.5*cm, 2.8*cm]

    for i, ligne in enumerate(data.get("lignes", []), 1):
        qty   = float(ligne.get("quantite", 0))
        pu    = float(ligne.get("prix_unitaire", 0))
        total = qty * pu
        rows.append([
            Paragraph(str(i), ParagraphStyle("idx", fontSize=9, textColor=GRAY, alignment=TA_CENTER)),
            Paragraph(ligne.get("description", ""), td_s),
            Paragraph(str(qty), ParagraphStyle("num", fontSize=9, alignment=TA_CENTER)),
            Paragraph(ligne.get("unite", ""), ParagraphStyle("unit", fontSize=9, alignment=TA_CENTER)),
            Paragraph(f"{pu:,.2f}", td_r),
            Paragraph(f"{total:,.2f}", td_r),
        ])

    items_table = Table(rows, colWidths=col_w, repeatRows=1)
    ts = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR",  (0, 0), (-1, 0), WHITE),
        ("TOPPADDING",   (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E0E6EF")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for r in range(1, len(rows)):
        if r % 2 == 0:
            ts.append(("BACKGROUND", (0, r), (-1, r), LIGHT))
    items_table.setStyle(TableStyle(ts))
    story.append(items_table)
    story.append(Spacer(1, 0.3*cm))

    # ── Totaux ────────────────────────────────────────────────────────────────
    def total_row(label, val, bold=False, gold=False):
        ls = ParagraphStyle("tl", fontSize=9,
                             fontName="Helvetica-Bold" if gold else "Helvetica",
                             textColor=GOLD if gold else GRAY, alignment=TA_RIGHT)
        vs = ParagraphStyle("tv", fontSize=9,
                             fontName="Helvetica-Bold" if bold else "Helvetica",
                             textColor=NAVY, alignment=TA_RIGHT)
        return [Paragraph(""), Paragraph(label, ls), Paragraph(val, vs)]

    total_rows = [
        total_row("Sous-total HT", f"{totals['sous_total_ht']:,.2f} FCFA"),
        total_row(f"Remise ({totals['remise_pct']}%)", f"- {totals['remise']:,.2f} FCFA"),
        total_row(f"TVA ({totals['tva_pct']}%)", f"{totals['tva']:,.2f} FCFA"),
        total_row("TOTAL TTC", f"{totals['total_ttc']:,.2f} FCFA", bold=True, gold=True),
    ]
    tot_table = Table(total_rows, colWidths=[page_w*0.55, page_w*0.25, page_w*0.18])
    tot_table.setStyle(TableStyle([
        ("BACKGROUND", (1, 0), (-1, -2), LIGHT),
        ("BACKGROUND", (1, -1), (-1, -1), LIGHT),
        ("LINEABOVE",  (1, -1), (-1, -1), 1.5, GOLD),
        ("LINEBELOW",  (1, -1), (-1, -1), 1.5, GOLD),
        ("TOPPADDING",   (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(tot_table)
    story.append(Spacer(1, 0.5*cm))

    # ── Notes + Signature ─────────────────────────────────────────────────────
    note_s   = ParagraphStyle("note", fontSize=8, fontName="Helvetica",
                               textColor=GRAY, spaceAfter=4)
    note_title= ParagraphStyle("note_t", fontSize=9, fontName="Helvetica-Bold",
                                textColor=NAVY, spaceAfter=6)

    notes_content = [Paragraph("CONDITIONS & NOTES", note_title)]
    for note in [
        f"• Paiement : {meta.get('paiement', '—')}",
        f"• Délai : {meta.get('delai', '—')}",
        data.get("notes", ""),
    ]:
        if note.strip():
            notes_content.append(Paragraph(note, note_s))

    sign_content = [
        Paragraph("ACCEPTATION DU DEVIS", ParagraphStyle(
            "sign_t", fontSize=9, fontName="Helvetica-Bold",
            textColor=NAVY, alignment=TA_CENTER, spaceAfter=4)),
        Paragraph("Bon pour accord — Signature & cachet",
                  ParagraphStyle("sign_s", fontSize=8, fontName="Helvetica-Oblique",
                                 textColor=GRAY, alignment=TA_CENTER, spaceAfter=8)),
    ]
    if sign_b64:
        try:
            sign_data = base64.b64decode(sign_b64.split(",")[-1])
            tmp_sign = UPLOAD_FOLDER / f"tmp_sign_{uuid.uuid4().hex}.png"
            tmp_sign.write_bytes(sign_data)
            sign_img = RLImage(str(tmp_sign), width=4.5*cm, height=2*cm)
            sign_content.append(sign_img)
        except Exception as e:
            logger.warning(f"Signature ignorée: {e}")
            sign_content.append(Spacer(1, 2*cm))
    else:
        sign_content.append(Spacer(1, 2*cm))

    bottom_table = Table(
        [[notes_content, sign_content]],
        colWidths=[page_w * 0.58, page_w * 0.40]
    )
    bottom_table.setStyle(TableStyle([
        ("LINEABOVE",   (0, 0), (-1, 0), 1.5, GOLD),
        ("LINEABOVE",   (1, 0), (1, 0),  1.5, GOLD),
        ("LEFTPADDING",  (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING",   (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
        ("VALIGN",       (0, 0), (-1, -1), "TOP"),
        ("ALIGN",        (1, 0), (1, 0),   "CENTER"),
    ]))
    story.append(bottom_table)

    # ── Pied de page (via canvas callback) ────────────────────────────────────
    def footer_canvas(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setStrokeColor(GOLD)
        canvas_obj.setLineWidth(1)
        canvas_obj.line(1.5*cm, 1.5*cm, A4[0]-1.5*cm, 1.5*cm)
        canvas_obj.setFont("Helvetica", 7)
        canvas_obj.setFillColor(GRAY)
        footer_text = " • ".join(filter(None, [
            emetteur.get("nom", ""),
            emetteur.get("adresse", ""),
            emetteur.get("telephone", ""),
            emetteur.get("email", ""),
        ]))
        canvas_obj.drawCentredString(A4[0]/2, 1.1*cm, footer_text)
        canvas_obj.drawRightString(A4[0]-1.5*cm, 1.1*cm,
                                    f"Page {canvas_obj.getPageNumber()}")
        canvas_obj.restoreState()

    doc.build(story, onFirstPage=footer_canvas, onLaterPages=footer_canvas)

    # Nettoyage fichiers temp
    for f in UPLOAD_FOLDER.glob("tmp_*.png"):
        try: f.unlink()
        except: pass

    return True


# ── Routes API ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/generate", methods=["POST"])
@limiter.limit("20 per hour")
def generate_devis():
    """Génère un devis PDF depuis les données JSON."""
    try:
        data = request.get_json(force=True, silent=True)
        if not data:
            return jsonify({"error": "Données JSON invalides"}), 400

        ok, msg = validate_devis_data(data)
        if not ok:
            logger.warning(f"Données invalides depuis {get_remote_address()}: {msg}")
            return jsonify({"error": msg}), 422

        fname = safe_filename("devis")
        pdf_path = OUTPUT_FOLDER / f"{fname}.pdf"

        if not generate_pdf(data, pdf_path):
            return jsonify({"error": "ReportLab non disponible sur ce serveur"}), 503

        logger.info(f"Devis généré : {fname}.pdf")
        return send_file(
            str(pdf_path),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"Devis_{data.get('meta', {}).get('numero', fname)}.pdf"
        )

    except Exception as e:
        logger.error(f"Erreur génération: {e}", exc_info=True)
        return jsonify({"error": "Erreur interne"}), 500


@app.route("/api/preview", methods=["POST"])
@limiter.limit("30 per hour")
def preview_totals():
    """Calcule les totaux en temps réel (sans générer PDF)."""
    try:
        data = request.get_json(force=True, silent=True) or {}
        lignes = data.get("lignes", [])
        tva    = float(data.get("tva", 20))
        remise = float(data.get("remise", 0))
        totals = calc_totals(lignes, tva, remise)
        return jsonify(totals)
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "pdf_disponible": HAS_REPORTLAB,
        "version": "1.0.0"
    })


# ── Nettoyage automatique des fichiers anciens ────────────────────────────────
def cleanup_old_files(max_age_hours=24):
    """Supprime les PDFs générés de plus de 24h."""
    cutoff = datetime.now() - timedelta(hours=max_age_hours)
    for f in OUTPUT_FOLDER.glob("*.pdf"):
        if datetime.fromtimestamp(f.stat().st_mtime) < cutoff:
            try:
                f.unlink()
                logger.info(f"Nettoyé: {f.name}")
            except Exception as e:
                logger.warning(f"Nettoyage échoué pour {f.name}: {e}")


if __name__ == "__main__":
    cleanup_old_files()
    port = int(os.environ.get("PORT", 5000))
app.run(debug=False, host="0.0.0.0", port=port)
