"""Audit log goruntuleyici -- SADECE admin (master_prompt.md 5: "giris,
durum degisikligi, suppression, kullanici/rol/ayar/API-token degisikligi,
export audit'lenir"). Append-only, panelden SILINEMEZ/duzenlenemez."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession
from starlette.requests import Request

from app.i18n import N_
from app.deps import filter_local_date, get_db, render_page, require_admin
from core.models import AuditLog, User

router = APIRouter()

PAGE_SIZE = 100


ACTION_LABELS = {
    "login_success": N_("Oturum açıldı"), "login_failed": N_("Giriş başarısız"),
    "logout": N_("Oturum kapatıldı"), "user_created": N_("Kullanıcı oluşturuldu"),
    "api_token_created": N_("Token oluşturuldu"), "api_token_revoked": N_("Token iptal edildi"),
    "finding_status_changed": N_("Bulgu durumu değişti"), "user_resources_updated": N_("Kaynaklar güncellendi"),
    "owner_assigned": N_("Sorumlu atandı"), "user_notify_email_updated": N_("Bildirim tercihleri değişti"),
    # Geri kalan eylemler (2026-12-25): profil "Son işlemleri" ve denetim kaydi ham kod gostermesin.
    "advisory_update_requested": N_("Zafiyet veritabanı güncellemesi istendi"),
    "diagnostics_exported": N_("Tanılama paketi indirildi"),
    "diagnostics_retention_changed": N_("Tanılama saklama süresi değişti"),
    "digest_list_exported": N_("Özet listesi indirildi"),
    "digest_preview_exported": N_("Özet önizlemesi indirildi"),
    "github_connection_created": N_("GitHub bağlantısı eklendi"),
    "github_connection_deleted": N_("GitHub bağlantısı silindi"),
    "github_connection_repos_added": N_("GitHub bağlantısından repo eklendi"),
    "github_connection_selection_saved": N_("GitHub repo seçimi kaydedildi"),
    "github_connection_sync_requested": N_("GitHub eşitlemesi istendi"),
    "github_connection_token_replaced": N_("GitHub token'ı değiştirildi"),
    "github_connection_updated": N_("GitHub bağlantısı güncellendi"),
    "host_created": N_("Sunucu eklendi"),
    "host_deleted": N_("Sunucu silindi"),
    "host_enabled_changed": N_("Sunucu taraması açıldı/kapatıldı"),
    "host_inventory_accepted": N_("Sunucu envanteri onaylandı"),
    "host_kill_switch": N_("Sunucu toplama acil durdurma"),
    "host_scan_requested": N_("Sunucu taraması istendi"),
    "host_updated": N_("Sunucu güncellendi"),
    "image_deleted": N_("İmaj silindi"),
    "image_scan_excluded": N_("İmaj taramadan çıkarıldı"),
    "image_scan_included": N_("İmaj yeniden taramaya alındı"),
    "owner_assignment_settings_updated": N_("Sorumlu atama ayarları değişti"),
    "owner_github_logins_mapped": N_("GitHub hesapları eşleştirildi"),
    "owner_sync_requested": N_("Sorumlu eşitlemesi istendi"),
    "password_change_failed": N_("Parola değiştirme başarısız"),
    "password_changed": N_("Parola değiştirildi"),
    "profile_updated": N_("Profil güncellendi"),
    "remediation_brief_exported": N_("Düzeltme özeti indirildi"),
    "repo_credential_removed": N_("Repo token'ı kaldırıldı"),
    "repo_manual_trigger": N_("Repo taraması elle başlatıldı"),
    "repo_onboarding_request_dismissed": N_("Repo ekleme isteği kapatıldı"),
    "repo_onboarding_requested": N_("Repo ekleme istendi"),
    "repo_scan_excluded": N_("Repo taramadan çıkarıldı"),
    "repo_scan_included": N_("Repo yeniden taramaya alındı"),
    "repository_deleted": N_("Repo silindi"),
    "resource_owners_updated": N_("Kaynak sorumluları güncellendi"),
    "settings_digest_schedule_updated": N_("Günlük özet planı değişti"),
    "settings_github_updated": N_("GitHub ayarları değişti"),
    "settings_host_schedule_updated": N_("Sunucu tarama planı değişti"),
    "settings_netbox_test_ok": N_("NetBox bağlantı testi başarılı"),
    "settings_netbox_updated": N_("NetBox ayarları değişti"),
    "settings_notification_rules_updated": N_("Bildirim kuralları değişti"),
    "settings_notifications_updated": N_("Bildirim ayarları değişti"),
    "settings_panel_url_updated": N_("Panel adresi değişti"),
    "settings_repo_scan_policy_updated": N_("Repo tarama politikası değişti"),
    "settings_scan_schedule_updated": N_("Tarama planı değişti"),
    "settings_sla_updated": N_("SLA ayarları değişti"),
    "settings_smtp_cleared": N_("E-posta ayarları temizlendi"),
    "settings_smtp_updated": N_("E-posta ayarları değişti"),
    "settings_teams_test_sent": N_("Teams test mesajı gönderildi"),
    "settings_viewer_trigger_updated": N_("Görüntüleyici tarama izni değişti"),
    "user_active_toggled": N_("Kullanıcı etkin/devre dışı yapıldı"),
    "user_deleted": N_("Kullanıcı silindi"),
    "user_github_login_updated": N_("Kullanıcının GitHub hesabı değişti"),
    "user_password_reset": N_("Parola sıfırlandı"),
}


def audit_query(params):
    query = filter_local_date(select(AuditLog), AuditLog.created_at, params.get("date", ""))
    actor, action = params.get("actor", "").strip(), params.get("action", "").strip()
    if actor:
        query = query.where(AuditLog.actor_username.icontains(actor, autoescape=True))
    if action:
        query = query.where(AuditLog.action == action)
    return query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())


@router.get("/audit-log")
def audit_log(request: Request, page: int = 1, db: DbSession = Depends(get_db), user: User = Depends(require_admin)):
    page = max(page, 1)
    offset = (page - 1) * PAGE_SIZE
    entries = db.execute(
        audit_query(request.query_params).offset(offset).limit(PAGE_SIZE + 1)
    ).scalars().all()
    targets = {int(row.target_id) for row in entries if row.target_type == "user"
               and row.target_id and row.target_id.isdecimal() and len(row.target_id) <= 18}
    names = {str(uid): name for uid, name in db.execute(select(User.id, User.username).where(User.id.in_(targets)))}
    return render_page(
        request, "audit_log.html",
        # page_size: sira numarasi sayfalar arasinda SURER (2. sayfa 101'den
        # baslar) -- her sayfada 1'den baslamak kayitlari saymayi zorlastirirdi.
        {"entries": entries[:PAGE_SIZE], "page": page, "page_size": PAGE_SIZE, "has_more": len(entries) > PAGE_SIZE,
         "labels": ACTION_LABELS, "names": names, "params": request.query_params,
         "actions": db.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)).all()},
        user=user,
    )
