#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tryban.py — Log tabanlı, gerçek zamanlı WAF/saldırı tespit ve otomatik engelleme aracı.

NE YAPAR: Sunucunun kendi erişim log dosyasını (nginx/Apache) CANLI izler (tail -f gibi),
saldırı/tarama/bot belirtisi gösteren istekleri tespit eder ve şüpheli IP'yi sunucu
seviyesinde (iptables ile) GEÇİCİ olarak engeller.

NEREDE ÇALIŞIR: Sitenin barındığı VPS/hosting sunucusunda. Cloudflare'in YERİNE geçmez,
ona EK bir ikinci savunma katmanıdır — Cloudflare'den geçip sunucuya ulaşan istekleri görür.

DÜRÜST SINIRLAR:
  - JA3/TLS parmak izi standart erişim loglarında YOKTUR (TLS el sıkışması HTTP isteğinden
    önce olur, loga hiç yazılmaz). Bu yüzden TLS parmak izi YERİNE, User-Agent dizesinin
    kendi içindeki tutarsızlıkları ve bilinen kötü/araç imzalarını kontrol eder.
  - Cloudflare'in küresel istihbaratı (milyonlarca siteden gelen veri) yoktur; yalnızca
    BU sunucuya gelen istekleri görür.
  - İstek sunucuya ulaştıktan SONRA (loga yazıldıktan sonra) tespit eder; bir sonraki
    isteği engeller, mevcut isteği geriye dönük engelleyemez.

GÜVENLİK: Varsayılan olarak KURU ÇALIŞTIRMA modundadır (iptables komutlarını SADECE YAZAR,
ÇALIŞTIRMAZ). Gerçekten engellemesi için --gercek-uygula bayrağı açıkça verilmelidir.
127.0.0.1, özel IP aralıkları ve --beyaz-liste her zaman korunur (kendi kendini kilitlememe).
"""
import sys, os, re, time, json, ipaddress, argparse, subprocess, signal, urllib.parse
import socket, threading, urllib.request
import html as _html, unicodedata, base64
from collections import deque, defaultdict, Counter
import datetime

# ============================================================================
# Log formatı: nginx ve Apache'nin varsayılan 'combined' formatı aynıdır.
# ============================================================================
LOG_RX = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<zaman>[^\]]+)\] '
    r'"(?P<istek>[^"]*)" (?P<durum>\d{3}) (?P<boyut>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)

VARSAYILAN_LOG_YOLLARI = [
    ("nginx", "/var/log/nginx/access.log"),
    ("Apache (Debian/Ubuntu)", "/var/log/apache2/access.log"),
    ("Apache (RHEL/CentOS)", "/var/log/httpd/access_log"),
]

def log_dosyasi_bul(verilen_yol=None):
    if verilen_yol:
        if os.path.isfile(verilen_yol) and os.access(verilen_yol, os.R_OK):
            return verilen_yol, "kullanıcı tarafından verildi"
        return None, f"Verilen yol bulunamadı/okunamadı: {verilen_yol}"
    for ad, yol in VARSAYILAN_LOG_YOLLARI:
        if os.path.isfile(yol) and os.access(yol, os.R_OK):
            return yol, ad
    return None, "Bilinen hiçbir log yolu bulunamadı (nginx/apache2/httpd denendi)"

def satiri_ayristir(satir):
    m = LOG_RX.match(satir)
    if not m:
        return None
    d = m.groupdict()
    parcalar = d["istek"].split(" ")
    d["yontem"] = parcalar[0] if parcalar else "-"
    d["yol"] = parcalar[1] if len(parcalar) > 1 else d["istek"]
    try:
        d["durum"] = int(d["durum"])
    except ValueError:
        d["durum"] = 0
    return d

# ============================================================================
# Tespit imzaları (hepsi PASİF: yalnızca zaten yapılmış/loglanmış istekleri okur)
# ============================================================================
KOTU_UA_RX = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|w3af|dirbuster|"
    r"gobuster|wpscan|hydra|metasploit|havij|libwww-perl|python-requests|"
    r"python-urllib|go-http-client|HeadlessChrome|PhantomJS|^-$|^$",
    re.I)

# ---- Genişletilmiş, kategorilere ayrılmış saldırı imza kütüphanesi ----
# DÜRÜST SINIR: Standart erişim logu yalnızca istek SATIRINI (yöntem+yol+sorgu) içerir,
# POST GÖVDESİNİ (ör. bir giriş formunun alanlarını) İÇERMEZ. Bu yüzden body içinde
# gönderilen SQLi/XSS (ör. bir login formu alanına yazılan payload) bu araçla görülemez;
# yalnızca URL/sorgu dizesi üzerinden gönderilen saldırılar tespit edilebilir.
_ONCELIKLI_KATEGORILER = [
    # NOT: PUBLIC MOTOR — yalnizca temel imzalar. Tam kural kitabi --kural-dosyasi ile yuklenir.
    ('Log4Shell (JNDI enjeksiyonu)', re.compile('\\$\\{jndi:(ldap|rmi|dns|iiop)://', re.I)),
    ('SQL Enjeksiyonu', re.compile("union\\s+select|\\b(and|or)\\s+\\d+\\s*=\\s*\\d+|'\\s*or\\s*'[^']*'\\s*=\\s*'|sleep\\(\\s*\\d|benchmark\\(|waitfor\\s+delay|pg_sleep\\(|dbms_pipe\\.receive_message|;\\s*(drop|insert|update|delete|alter)\\s+(table|into)?|order\\s+by\\s+\\d+\\s*(--|#|;|\\s*$)|information_schema|sysobjects|sys\\.tables|0x[0-9a-f]{6,}|char\\(\\d+\\)|concat\\(|\\bexec(ute)?\\s*\\(|xp_cmdshell", re.I)),
    ('XSS (Siteler Arası Betik)', re.compile('<script|</script|<svg[^>]*on\\w+|<img[^>]*onerror|<iframe|<body[^>]*onload|on(error|load|click|mouseover|mouseout|focus|blur|change|submit|keyup|keydown|wheel|toggle|drag|input|pointerdown)\\s*=|javascript:|data:text/html|vbscript:|String\\.fromCharCode|document\\.cookie|document\\.location|document\\.write\\(|<svg><animate|<marquee[^>]*onstart', re.I)),
    ('Komut Enjeksiyonu', re.compile(';\\s*(cat|ls|whoami|id|uname|wget|curl|nc|bash|sh)\\s|\\|\\s*(cat|ls|whoami|id|nc)\\s|\\$\\([^)]*\\)|`[^`]*`|\\$\\{IFS\\}', re.I)),
    ('LFI/RFI/Path Traversal', re.compile('\\.\\./\\.\\./|\\.\\.%2f|%2e%2e%2f|php://(filter|input|data)|data://text|expect://|/etc/passwd|/proc/self/environ', re.I)),
    ('XXE (XML Dış Varlık)', re.compile('<!ENTITY|<!DOCTYPE[^>]*SYSTEM', re.I)),
    ('Açıkta Hassas Dosya Erişim Denemesi', re.compile('/\\.env\\b|/\\.git/|wp-config\\.php|phpmyadmin', re.I)),
]

HASSAS_UC_RX = re.compile(r"/wp-login\.php|/xmlrpc\.php|/administrator/|/admin/login", re.I)

# ============================================================================
# Bal küpü (honeypot): hiçbir meşru kullanıcının/botun BİLEREK ziyaret etmeyeceği
# gizli bir yol. robots.txt'e Disallow olarak eklenir — yasalara uyan taramacılar
# (Google dahil) bu yola hiç girmez; giren neredeyse kesin kötü niyetlidir.
# Hem log-izleme hem proxy modunda çalışır (ikisi de tek bir yol string'ini karşılaştırır).
# ============================================================================
def robots_tuzagini_ekle(robots_dosyasi, tuzak_yolu):
    """robots.txt'e Disallow satırını ekler; zaten varsa tekrar eklemez (idempotent)."""
    satir = f"Disallow: {tuzak_yolu}"
    mevcut = ""
    if os.path.exists(robots_dosyasi):
        try:
            with open(robots_dosyasi) as f:
                mevcut = f.read()
        except Exception:
            return False
    if satir in mevcut:
        return False
    try:
        with open(robots_dosyasi, "a") as f:
            if mevcut and not mevcut.endswith("\n"):
                f.write("\n")
            f.write(f"User-agent: *\n{satir}\n")
        return True
    except Exception:
        return False


# ============================================================================
# GeoIP ülke engelleme/izin. DÜRÜST NOT: ülke-IP veritabanı gerektirir (ücretsiz:
# IP2Location LITE / MaxMind GeoLite2 CSV). Dosya satır formatı: "CIDR,ÜLKE" veya
# "başlangıç_ip,bitiş_ip,ÜLKE". O(log n) aralık araması (bisect) — hızlı.
# ============================================================================
import bisect as _bisect

def geoip_yukle(dosya):
    if not dosya or not os.path.exists(dosya):
        return []
    araliklar = []
    try:
        with open(dosya, encoding="utf-8", errors="ignore") as f:
            for s in f:
                s = s.strip()
                if not s or s.startswith("#"):
                    continue
                try:
                    p = s.split(",")
                    if "/" in p[0]:
                        net = ipaddress.ip_network(p[0].strip(), strict=False)
                        araliklar.append((int(net.network_address), int(net.broadcast_address), p[1].strip().upper()))
                    else:
                        araliklar.append((int(ipaddress.ip_address(p[0])), int(ipaddress.ip_address(p[1])), p[2].strip().upper()))
                except Exception:
                    pass
    except OSError:
        return []
    araliklar.sort()
    return araliklar

def geoip_ulke(ip, araliklar):
    if not araliklar:
        return None
    try:
        n = int(ipaddress.ip_address(ip))
    except ValueError:
        return None
    i = _bisect.bisect_right(araliklar, (n, float("inf"), "")) - 1
    if 0 <= i < len(araliklar) and araliklar[i][0] <= n <= araliklar[i][1]:
        return araliklar[i][2]
    return None

def honeypot_link_enjekte(govde_bytes, tuzak_yolu):
    """HTML yanıtına GÖRÜNMEZ bir tuzak linki ekler (Cloudflare tarzı). Gerçek tarayıcı
    render etmez/tıklamaz; tüm linkleri çıkarıp izleyen bot/scanner bu yola girer → ban.
    İçerik HTML değilse veya </body> yoksa dokunmaz."""
    try:
        s = govde_bytes.decode("utf-8", "ignore")
    except Exception:
        return govde_bytes, False
    if "</body>" not in s.lower():
        return govde_bytes, False
    tuzak = (f'<a href="{tuzak_yolu}" style="display:none;position:absolute;left:-9999px;'
             f'width:0;height:0;overflow:hidden" aria-hidden="true" rel="nofollow" '
             f'tabindex="-1">admin</a>')
    # son </body> öncesine ekle (büyük/küçük harf duyarsız)
    idx = s.lower().rfind("</body>")
    yeni = s[:idx] + tuzak + s[idx:]
    return yeni.encode("utf-8"), True

def honeypot_tetiklendi_mi(yol, tuzak_yolu):
    if not tuzak_yolu:
        return False
    return yol.split("?")[0].rstrip("/").lower() == tuzak_yolu.rstrip("/").lower()

SPAM_REFERRER_RX = re.compile(
    r"semalt\.com|buttons-for-website|best-seo-offer|darodar\.com|"
    r"econom\.co|ilovevitaly|7makemoneyonline|hulfingtonpost|"
    r"free-social-buttons|trafficmonetizer|social-buttons-for-your-website|"
    r"ranksonic|sitevaluation\.org|4webmasters\.org", re.I)

def referrer_spam_mi(referrer):
    return bool(referrer and referrer != "-" and SPAM_REFERRER_RX.search(referrer))

# ============================================================================
# Bilinen kötü yol imzaları — herkese açık kaynaklardan (SecLists, nuclei vb.)
# yüzlerce/binlerce kuralı PERFORMANS KAYBI OLMADAN eklemenin doğru yolu.
# frozenset O(1) arama: 10 yol da 10.000 yol da aynı hızda. Her istekte yüzlerce
# ayrı regex çalıştırmak yerine tek bir normalize-edilmiş-yol araması yapılır.
# Yalnızca MEŞRU kullanıcının ASLA istemeyeceği, yüksek-sinyalli yollar bulunur
# (yönetim panelleri gibi belirsiz yollar burada DEĞİL — onlar puanlama/oran sınırında).
# ============================================================================
KOTU_YOLLAR = frozenset(x.lower() for x in [
    # NOT: PUBLIC MOTOR — temel yol seti. Tam 5000 yol --kotu-yol-dosyasi ile yuklenir.
    '/+cscoe+/logon.html',
    '/.dockercfg',
    '/.env.dev',
    '/.env.save',
    '/.env.vault.txt',
    '/.gitignore.bak',
    '/.pgpass',
    '/.well-known/acme-challenge/test',
    '/0byt3m1n1.phtml',
    '/1.tgz',
    '/1337.py',
    '/2.zip',
    '/_cat/indices',
    '/actuator/env',
    '/admin-console',
    '/admin.tgz',
    '/adminer.php4',
    '/alfa.phar',
    '/api/.env',
    '/app.config.copy',
    '/app/etc/env.php',
    '/application.properties.new',
    '/application.yml.2',
    '/application.yml.save',
    '/appsettings.json.3',
    '/appsettings.json.tmp',
    '/archive.tar.gz',
    '/assets.sql.zip',
    '/assets/b374k.php',
    '/assets/hack.php',
    '/assets/poc.php',
    '/assets/vuln.php',
    '/aws-key.json.swp',
    '/b374k.phtml',
    '/backdoor.pl',
    '/backup-2023.rar',
    '/backup-copy.tar.gz',
    '/backup.rar',
    '/backup2020.jar',
    '/backup2021.sql',
    '/backup2022.sql.zip',
    '/backup2023.sql.zip',
    '/backup2024.sql',
    '/backup2025.jar',
    '/backup_2023.tar.gz',
    '/backups.sql.zip',
    '/bypass.jspx',
    '/c99.phar',
    '/cache/alfa.php',
    '/cache/fox.php',
    '/cache/owned.php',
    '/cache/tools.php',
    '/cfg.php',
    '/ckeditor/samples',
    '/clone.zip',
    '/cmd.shtml',
    '/conf.php.old',
    '/config.default.php.old',
    '/config.inc.php.dev',
    '/config.js',
    '/config.json.bkp',
    '/config.json.txt',
    '/config.php.3',
    '/config.php.local',
    '/config.php.swp~',
    '/config.ru.copy',
    '/config.ru~',
    '/config.yaml.old',
    '/config.yml.3',
    '/config.yml.swo',
    '/config_backup.php.orig',
    '/configuration.php-dist.local',
    '/configuration.php._bak',
    '/configuration.php.swp',
    '/connection.php.000',
    '/connection.php.orig',
    '/constants.php.backup',
    '/context.xml.copy',
    '/copy.bz2',
    '/credentials.yml.1',
    '/credentials.yml.prod',
    '/dana-na/auth/url_default/welcome.cgi',
    '/data-2024.sql',
    '/data-final.tar.gz',
    '/data.sql.zip',
    '/data/asp.php',
    '/data/gaza.php',
    '/data/p0wny.php',
    '/data/tryag.php',
    '/data_2024.rar',
    '/database-2.sql',
    '/database-backup.zip',
    '/database.gz',
    '/database.php.new',
    '/database.sql.gz',
    '/database.war',
    '/database.yml.new',
    '/database_2023.sql',
    '/databases.sql',
    '/db-2.rar',
    '/db-backup.sql',
    '/db.bak',
    '/db.php.inc',
    '/db.rar',
    '/db_2024.sql',
    '/dbconfig.php.txt',
    '/dbconnect.php.swp',
    '/deface.pht',
    '/dev.bz2',
    '/downloader',
    '/dump-2.tar.gz',
    '/dump-backup.zip',
    '/dump.gz',
    '/dump_2023.tar.gz',
    '/dz.php3',
    '/env.js.orig',
    '/env.php.inc',
    '/evil.asp',
    '/examples/jsp/snp/snoop.jsp',
    '/exp.shtml',
    '/export.tgz',
    '/files-2.tar.gz',
    '/files-backup.zip',
    '/files.rar',
    '/files/angel.php',
    '/files/gaza.php',
    '/files/p0wny.php',
    '/files/tools.php',
    '/files_2024.rar',
    '/fox.asp',
    '/full-01.rar',
    '/full-2024.sql',
    '/full-final.sql',
    '/full.sql.zip',
    '/full_2025.rar',
    '/gaza.pl',
    '/global.asa.1',
    '/global.asa.prod',
    '/god.phar',
    '/h4x.asp',
    '/hack.aspx',
    '/hibernate.cfg.xml.2',
    '/hibernate.cfg.xml.test',
    '/home.tar.gz',
    '/htdocs.sql.gz',
    '/html.rar',
    '/httpd.conf.backup',
    '/httpd.conf~',
    '/images/asp.php',
    '/images/exp.php',
    '/images/mini.php',
    '/images/shell.php',
    '/images/x7.php',
    '/img/backdoor.php',
    '/img/hack.php',
    '/img/poc.php',
    '/img/weevely.php',
    '/includes/alfa.php',
    '/includes/evil.php',
    '/includes/o.php',
    '/includes/system.php',
    '/indoxploit.cgi',
    '/inventory.ini',
    '/k2ll33d.phar',
    '/language/en-gb/en-gb.xml',
    '/local.xml.bkp',
    '/local.xml.txt',
    '/madspot.phtml',
    '/media.rar',
    '/media/angel.php',
    '/media/gaza.php',
    '/media/panel.php',
    '/media/tryag.php',
    '/mifs/.;/services',
    '/mini.shtml',
    '/my.cnf.prod',
    '/mysql.rar',
    '/new-01.rar',
    '/new-2024.sql',
    '/new-final.tar.gz',
    '/new_2025.zip',
    '/nginx.conf.save',
    '/old-02.zip',
    '/old-backup.rar',
    '/old-site.zip',
    '/old.tgz',
    '/owa',
    '/owned.shtml',
    '/pages/createpage-entervariables.action',
    '/parameters.yml.new',
    '/persistence.xml.1',
    '/persistence.xml.test',
    '/php.ini.old',
    '/phpmyadmin/scripts/setup.php',
    '/poc.php3',
    '/priv8.php',
    '/prod-01.zip',
    '/prod-2025.rar',
    '/prod-latest.sql',
    '/prod.zip',
    '/production.jar',
    '/public/0day.php',
    '/public/deface.php',
    '/public/madspot.php',
    '/public/shell.php',
    '/public/z.php',
    '/public_html.tgz',
    '/pwn.pl',
    '/r57.py',
    '/release.war',
    '/root.php4',
    '/root.zip',
    '/secrets.yml.000',
    '/secrets.yml.orig',
    '/server.xml.000',
    '/server.xml.swo',
    '/settings.bak.php.backup',
    '/settings.ini.dev',
    '/settings.json.old',
    '/settings.php.dev',
    '/settings.php~',
    '/settings.py.old',
    '/sftp-config.json.3',
    '/sftp-config.json.tmp',
    '/shell.pht',
    '/shop.tgz',
    '/site-2023.tar.gz',
    '/site-copy.tar.gz',
    '/site.sql',
    '/site_2024.sql',
    '/sites.tar',
    '/smevk.php3',
    '/snapshot.sql.zip',
    '/sql-02.tar.gz',
    '/sql-2025.zip',
    '/sql.7z',
    '/sql.war',
    '/ssl/private.key',
    '/staging.war',
    '/static/cfg.php',
    '/static/izo.php',
    '/static/r57.php',
    '/static/wso.php',
    '/store-2.sql',
    '/store-backup.zip',
    '/store.jar',
    '/store_2024.tar.gz',
    '/struts.xml.local',
    '/swagger-ui.html',
    '/sym.pl',
    '/temp.sql.gz',
    '/temp/aspx.php',
    '/temp/god.php',
    '/temp/perl.php',
    '/temp/upload.php',
    '/test.jar',
    '/tmp.rar',
    '/tmp/0byt3m1n1.php3',
    '/tmp/1337.php3',
    '/tmp/adminer.php3',
    '/tmp/alfa.php3',
    '/tmp/b374k.phar',
    '/tmp/backdoor.php',
    '/tmp/bypass.php3',
    '/tmp/c99.php4',
    '/tmp/cmd.php3',
    '/tmp/deface.php3',
    '/tmp/dz.php4',
    '/tmp/evil.php5',
    '/tmp/exp.php7',
    '/tmp/fox.pht',
    '/tmp/gaza.phtml',
    '/tmp/god.phtml',
    '/tmp/h4x.pl',
    '/tmp/hack.py',
    '/tmp/indoxploit.shtml',
    '/tmp/k2ll33d.pl',
    '/tmp/madspot.pl',
    '/tmp/mini.phtml',
    '/tmp/owned.phtml',
    '/tmp/p0wny.pl',
    '/tmp/poc.phtml',
    '/tmp/priv8.pl',
    '/tmp/pwn.py',
    '/tmp/r57.shtml',
    '/tmp/s1.php',
    '/tmp/shell.py',
    '/tmp/sym.asp',
    '/tmp/system.php',
    '/tmp/tryag.shtml',
    '/tmp/upload.php',
    '/tmp/weevely.asp',
    '/tmp/wshell.php',
    '/tmp/x.php',
    '/tmp/xx.php',
    '/tryag.php5',
    '/up.phar',
    '/upload.php',
    '/uploads.sql',
    '/uploads/0byt3m1n1.php4',
    '/uploads/1337.php5',
    '/uploads/adminer.php5',
    '/uploads/alfa.php5',
    '/uploads/b374k.php3',
    '/uploads/backdoor.php4',
    '/uploads/bypass.php5',
    '/uploads/c99.php7',
    '/uploads/cmd.php5',
    '/uploads/deface.php5',
    '/uploads/dz.php5',
    '/uploads/evil.php7',
    '/uploads/exp.pht',
    '/uploads/fox.phtml',
    '/uploads/gaza.pl',
    '/uploads/god.py',
    '/uploads/h4x.shtml',
    '/uploads/indoxploit.asp',
    '/uploads/izo.php',
    '/uploads/k2ll33d.shtml',
    '/uploads/madspot.shtml',
    '/uploads/mini.py',
    '/uploads/owned.py',
    '/uploads/p0wny.shtml',
    '/uploads/poc.pl',
    '/uploads/priv8.py',
    '/uploads/pwn.shtml',
    '/uploads/root.asp',
    '/uploads/sh.php',
    '/uploads/smevk.asp',
    '/uploads/sym.aspx',
    '/uploads/tools.php',
    '/uploads/up.asp',
    '/uploads/vuln.asp',
    '/uploads/weevely.cgi',
    '/uploads/wso.aspx',
    '/uploads/xleet.aspx',
    '/uploads/z1.php',
    '/users.tgz',
    '/vault.yml~',
    '/vhosts.war',
    '/vuln.pht',
    '/web-2023.rar',
    '/web-copy.rar',
    '/web.bz2',
    '/web.config.old',
    '/web.sql',
    '/web_2024.rar',
    '/website.sql',
    '/weevely.cgi',
    '/wp-backup.zip',
    '/wp-config-sample.php.orig',
    '/wp-config.bak.php~',
    '/wp-config.php.bkp',
    '/wp-config.php.orig',
    '/wp-config.php.tmp',
    '/wp-content/a.php',
    '/wp-content/defacer.php',
    '/wp-content/marijuana.php',
    '/wp-content/plugins/autoptimize/readme.txt',
    '/wp-content/plugins/db-backup',
    '/wp-content/plugins/email-template-designer/readme.txt',
    '/wp-content/plugins/js-composer/readme.txt',
    '/wp-content/plugins/profile-builder',
    '/wp-content/plugins/simple-social-buttons',
    '/wp-content/plugins/under-construction-page/readme.txt',
    '/wp-content/plugins/wp-2fa/readme.txt',
    '/wp-content/plugins/wp-fileupload/readme.txt',
    '/wp-content/plugins/wp-statistics/readme.txt',
    '/wp-content/root.php',
    '/wp-content/uploads/0byt3m1n1.phar',
    '/wp-content/uploads/1337.jspx',
    '/wp-content/uploads/adminer.jsp',
    '/wp-content/uploads/alfa.jsp',
    '/wp-content/uploads/b374k.asp',
    '/wp-content/uploads/backdoor.asp',
    '/wp-content/uploads/bypass.aspx',
    '/wp-content/uploads/c99.cgi',
    '/wp-content/uploads/cgishell.php',
    '/wp-content/uploads/config2.php',
    '/wp-content/uploads/deface.shtml',
    '/wp-content/uploads/dz.shtml',
    '/wp-content/uploads/exp.asp',
    '/wp-content/uploads/fox.asp',
    '/wp-content/uploads/gaza.aspx',
    '/wp-content/uploads/god.aspx',
    '/wp-content/uploads/h4x.cgi',
    '/wp-content/uploads/hack.jsp',
    '/wp-content/uploads/indoxploit.jsp',
    '/wp-content/uploads/k2ll33d.aspx',
    '/wp-content/uploads/madspot.asp',
    '/wp-content/uploads/marijuana.php',
    '/wp-content/uploads/mini.py',
    '/wp-content/uploads/owned.py',
    '/wp-content/uploads/p0wny.shtml',
    '/wp-content/uploads/poc.phtml',
    '/wp-content/uploads/priv8.phtml',
    '/wp-content/uploads/pwn.pl',
    '/wp-content/uploads/r57.py',
    '/wp-content/uploads/root.shtml',
    '/wp-content/uploads/shell.pl',
])
KOTU_YOL_ONEKLERI = ("/.git/", "/.svn/", "/.hg/", "/.bzr/", "/.aws/", "/.ssh/", "/actuator/",
                     "/solr/", "/jolokia/", "/telescope/", "/_profiler/")
_YOL_COK_SLAS = re.compile(r"/{2,}")

def yol_normalize(path):
    p = path.split("?", 1)[0].split("#", 1)[0]
    try:
        p = urllib.parse.unquote(p)  # %2e %65 gibi kaçışları çöz (atlatmayı önler)
    except Exception:
        pass
    p = _YOL_COK_SLAS.sub("/", p).lower()
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p

def kotu_yol_dosyasi_yukle(dosya):
    """Dışarıdan (SecLists/nuclei vb.) satır satır kötü yol listesi yükler. Boş döner hata olursa."""
    if not dosya or not os.path.exists(dosya):
        return frozenset()
    try:
        with open(dosya, encoding="utf-8", errors="ignore") as f:
            return frozenset(yol_normalize(s.strip()) for s in f
                             if s.strip() and not s.startswith("#"))
    except OSError:
        return frozenset()

def kotu_yol_mu(path, ek_set=frozenset()):
    p = yol_normalize(path)
    if p in KOTU_YOLLAR or p in ek_set:
        return True
    return any(p.startswith(o) for o in KOTU_YOL_ONEKLERI)

ANORMAL_METOD = {"TRACE", "CONNECT", "PROPFIND", "TRACK"}
MAKS_ISTEK_UZUNLUGU = 2048

def ekstra_kontroller(istek, yontem):
    """Kategori imzalarına girmeyen, ayrı mantık gerektiren kontroller."""
    if yontem in ANORMAL_METOD:
        return f"Anormal HTTP metodu: {yontem} (WebDAV keşfi veya TRACE tabanlı saldırı olabilir)"
    if len(istek) > MAKS_ISTEK_UZUNLUGU:
        return f"Aşırı uzun istek ({len(istek)} karakter) — obfuscation/taşırma denemesi olabilir"
    return None

def _cozul(metin):
    """URL-encode edilmiş payload'ları çözer (çift-encode'a karşı 2 kez dener) VE
    sqlmap'in --tamper=space2comment gibi SQL-yorumuyla (/**/+) anahtar kelimeleri
    bölme tekniğini normalize eder (kelime sınırını korumak için boşlukla değiştirilir,
    yoksa 'UNION/**/SELECT' birleşip tespit edilemez hale gelirdi).
    NOT: Bu, anomali dedektörünün ÖĞRENİLMİŞ TABANLARIYLA uyumlu kalması için sade tutulur;
    imza taraması için daha derin derin_normalize_formlar() kullanılır."""
    onceki = metin
    for _ in range(2):
        sonraki = urllib.parse.unquote_plus(onceki)
        if sonraki == onceki:
            break
        onceki = sonraki
    return re.sub(r"/\*.*?\*/", " ", onceki)

# ============================================================================
# Derin normalizasyon hattı (ModSecurity'nin transformation fonksiyonları tarzı).
# İmza taraması, aşağıdaki normalize edilmiş varyantların HER BİRİNE karşı çalışır;
# böylece saldırganın çok-katmanlı kaçış teknikleri (çift/üçlü URL-encode, HTML-entity,
# tam-genişlik unicode, inline yorum, null-byte, %u/\x/\u kaçışları, alternatif boşluk)
# imzayı atlatamaz. İki yorum-varyantı üretilir çünkü yorum hem kelime-İÇİNE
# (UN/**/ION→UNION) hem kelime-ARASINA (UNION/**/SELECT→UNION SELECT) girebilir.
# ============================================================================
_NORM_YORUM_RX = re.compile(r"/\*.*?\*/", re.S)
_NORM_U_RX = re.compile(r"%u([0-9a-fA-F]{4})")
_NORM_HEX_RX = re.compile(r"\\x([0-9a-fA-F]{2})")
_NORM_UNI_RX = re.compile(r"\\u([0-9a-fA-F]{4})")
_NORM_NULL_RX = re.compile(r"\x00+")
_NORM_BOSLUK_RX = re.compile(r"[\t\n\r\f\v\u00a0\u2028\u2029\u3000]+")
_NORM_COKBOSLUK_RX = re.compile(r" {2,}")

def _norm_temel(s, maks=8192):
    s = s[:maks]
    for _ in range(4):  # çok-katmanlı URL-encode'u aç
        y = urllib.parse.unquote_plus(s)
        if y == s:
            break
        s = y
    s = _NORM_U_RX.sub(lambda m: chr(int(m.group(1), 16)), s)
    s = _NORM_HEX_RX.sub(lambda m: chr(int(m.group(1), 16)), s)
    s = _NORM_UNI_RX.sub(lambda m: chr(int(m.group(1), 16)), s)
    if "&" in s:
        try:
            s = _html.unescape(s)
        except Exception:
            pass
    if not s.isascii():                 # NFKC pahalı; yalnızca unicode varsa (nadir) çalıştır
        try:
            s = unicodedata.normalize("NFKC", s)
        except Exception:
            pass
    s = _NORM_NULL_RX.sub("", s)        # null-byte'ı SİL (kelime-içi kaçışı birleştirir)
    s = _NORM_BOSLUK_RX.sub(" ", s)     # tab/newline/alternatif boşluk → tek boşluk
    return s

# Unicode homoglyph/confusable → ascii (saldırıda görünümü gizlemek için kullanılanlar)
_CONFUS = {
    "ѕ": "s", "е": "e", "а": "a", "о": "o", "с": "c", "р": "p", "х": "x", "і": "i", "ј": "j",
    "ԁ": "d", "ⅼ": "l", "Ο": "O", "Ѕ": "S", "ο": "o", "ν": "v", "ԛ": "q", "ѡ": "w", "ɡ": "g",
    "＇": "'", "’": "'", "‘": "'", "＂": '"', "“": '"', "”": '"', "‹": "<", "›": ">", "‚": ",",
}
_CONFUS_RX = re.compile("|".join(map(re.escape, _CONFUS)))
_B64_RX = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_HEXLIT_RX = re.compile(r"0x((?:[0-9a-fA-F]{2}){2,})")
_CHAR_RX = re.compile(r"(?:chr|char)\s*\(\s*([0-9,\s]+)\)", re.I)

def _confusable_katla(s):
    return _CONFUS_RX.sub(lambda m: _CONFUS[m.group(0)], s) if _CONFUS_RX.search(s) else s

_B64_ISARET_RX = re.compile(r"[A-Za-z0-9+/]{12,}")

def _ek_cozumler(s):
    """base64 blob + SQL hex-literal (0x..) + CHAR()/CHR() çözümlerini EKLER (tarama için).
    Gizlenmiş/kodlanmış payload'ları ortaya çıkarır — sqlmap charencode/hex2char tarzı.
    PERFORMANS: pahalı çözümler yalnızca metinde ilgili İŞARET varsa çalışır; böylece
    normal trafikte (işaret yok) ek maliyet neredeyse sıfırdır."""
    sl = s.lower()
    if not ("0x" in sl or "char" in sl or "chr" in sl or _B64_ISARET_RX.search(s)):
        return ""
    ekler = []
    for m in _B64_RX.findall(s)[:20]:
        try:
            d = base64.b64decode(m + "=" * (-len(m) % 4), validate=False).decode("utf-8", "ignore")
            if d and sum(c.isprintable() for c in d) / max(len(d), 1) > 0.8:
                ekler.append(d)
        except Exception:
            pass
    for m in _HEXLIT_RX.findall(s)[:20]:
        try:
            ekler.append(bytes.fromhex(m).decode("utf-8", "ignore"))
        except Exception:
            pass
    for m in _CHAR_RX.findall(s)[:20]:
        try:
            ekler.append("".join(chr(int(x)) for x in re.findall(r"\d+", m) if 0 < int(x) < 0x110000))
        except Exception:
            pass
    return " ".join(ekler)

def derin_normalize_formlar(metin):
    t = _confusable_katla(_norm_temel(metin))
    silinmis = _NORM_COKBOSLUK_RX.sub(" ", _NORM_YORUM_RX.sub("", t))
    bosluklu = _NORM_COKBOSLUK_RX.sub(" ", _NORM_YORUM_RX.sub(" ", t))
    formlar = [silinmis] if silinmis == bosluklu else [silinmis, bosluklu]
    ek = _ek_cozumler(silinmis)   # base64/hex/CHAR çözümleri
    if ek:
        formlar.append(ek)
    return tuple(formlar)

def ua_supheli_mi(ua):
    """DÜRÜST NOT: Burada yalnızca KESİN kötü imzaları (bilinen saldırı araçları, tamamen
    boş UA) kontrol ediyoruz. Eskiden burada 'Mozilla' önekinin eksik olması da bir sebepti,
    ama bu, curl/Postman/webhook'lar/mobil uygulamalar/health-check monitörleri gibi ÇOK
    sayıda MEŞRU, tarayıcı-olmayan istemciyi de yakalayan aşırı geniş bir kuraldı — özellikle
    proxy modunda bu TEK SİNYAL tek başına isteği 403'leyebildiği için gerçek API trafiğini
    kilitleme riski taşıyordu. Kaldırıldı."""
    if not ua or ua == "-":
        return "UA boş/yok (botlarda sık görülür)"
    if KOTU_UA_RX.search(ua):
        return "Bilinen tarama/saldırı aracı imzası"
    return None

# ============================================================================
# libinjection-tarzı SQL tokenizasyonu (yapısal tespit). Regex'e EK bir katman:
# girdiyi SQL token'larına ayırır ve YAPISAL saldırı desenlerini (UNION...SELECT,
# boolean tautoloji, stacked query, yorumla sonlandırma) arar. Boşluk/yorum/büyük-küçük
# harf token'a katlandığı için atlatmaya dayanıklı; yapı araması gerektirdiği için
# tek bir anahtar kelimeden (ör. "select kutusu") daha az yanlış-alarmlıdır.
# ============================================================================
_SQL_KELIMELER = {"union","select","from","where","or","and","order","by","group","having","insert",
 "update","delete","drop","exec","execute","into","values","table","database","truncate","alter",
 "create","like","limit","offset","join","on","as","case","when","then","else","end","null","is",
 "not","in","between","sleep","benchmark","waitfor","delay","concat","substring","substr","ascii",
 "char","load_file","outfile","information_schema","user","version"}
_SQL_DML_DDL = {"select","insert","update","delete","drop","alter","create","truncate","exec","execute","union"}
_SQL_TOKEN_RX = re.compile(r"""
   (?P<ws>\s+) | (?P<comment>--[^\n]*|\#[^\n]*|/\*.*?\*/)
 | (?P<string>'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")
 | (?P<number>0x[0-9a-fA-F]+|\d+\.\d+|\d+)
 | (?P<op>>=|<=|<>|!=|\|\||&&|::|[-+*/%=<>!~&|^]) | (?P<punc>[();,])
 | (?P<name>@@?\w+|\w+) | (?P<other>.)
""", re.X | re.S)

def _sql_tokenize(s):
    toks = []
    for m in _SQL_TOKEN_RX.finditer(s[:4096]):
        t, v = m.lastgroup, m.group()
        if t == "ws":
            continue
        if t == "comment": toks.append(("c", v))
        elif t == "string": toks.append(("s", v))
        elif t == "number": toks.append(("1", v))
        elif t == "op": toks.append(("o", v))
        elif t == "punc": toks.append((v, v))
        elif t == "name": toks.append(("k", v.lower()) if v.lower() in _SQL_KELIMELER else ("n", v))
        else: toks.append(("x", v))
    return toks

def _sqli_tek_tara(s):
    toks = _sql_tokenize(s)
    if len(toks) < 2:
        return None
    tip = [t for t, _ in toks]; kel = [v for _, v in toks]
    kset = [kel[i] for i, t in enumerate(tip) if t == "k"]
    if "union" in kset and "select" in kset[kset.index("union") + 1: kset.index("union") + 4]:
        return "SQL Enjeksiyonu (tokenizasyon: UNION...SELECT)"
    for i, t in enumerate(tip[:-3]):
        if t == "k" and kel[i] in ("or", "and") and tip[i+1] in ("1","s","n") and tip[i+2] == "o" \
           and kel[i+2] in ("=","<",">","<>","!=","<=",">=","||") and tip[i+3] in ("1","s","n"):
            return "SQL Enjeksiyonu (tokenizasyon: boolean tautoloji)"
    for i, t in enumerate(tip[:-1]):
        if t == ";" and tip[i+1] == "k" and kel[i+1] in _SQL_DML_DDL:
            return "SQL Enjeksiyonu (tokenizasyon: stacked query)"
    for i, t in enumerate(tip[:-1]):
        if t in ("s", "1", ")") and tip[i+1] == "c":
            return "SQL Enjeksiyonu (tokenizasyon: yorumla sonlandırma)"
    return None

def sqli_tokenize_mi(s):
    r = _sqli_tek_tara(s)
    if r:
        return r
    tirnaksiz = s.replace("'", " ").replace('"', " ")   # string-çıkışı tautolojisi için
    if tirnaksiz != s:
        return _sqli_tek_tara(tirnaksiz)
    return None

# Özel kural motoru (sanal yama): alıcı kendi regex kurallarını JSON dosyasından ekler
_OZEL_KURALLAR = []  # [(ad, compiled_rx), ...]

def ozel_kurallari_yukle(dosya):
    if not dosya or not os.path.exists(dosya):
        return []
    try:
        with open(dosya, encoding="utf-8") as f:
            ham = json.load(f)
    except Exception:
        return []
    out = []
    for k in ham if isinstance(ham, list) else []:
        try:
            out.append((str(k.get("ad", "özel kural")), re.compile(k["desen"], re.I)))
        except Exception:
            pass
    return out

def istek_supheli_mi(istek):
    # İmzaları TÜM normalize varyantlarına karşı dene (çok-katmanlı kaçışları yakalar)
    formlar = derin_normalize_formlar(istek)
    for ad, rx in _ONCELIKLI_KATEGORILER:
        for f in formlar:
            if rx.search(f):
                return ad
    for ad, rx in _OZEL_KURALLAR:   # alıcının özel kuralları
        for f in formlar:
            if rx.search(f):
                return f"Özel kural: {ad}"
    # EK KATMAN: yapısal SQL tokenizasyonu (regex'in kaçırdığı yapısal enjeksiyonlar)
    for f in formlar:
        if (m := sqli_tokenize_mi(f)):
            return m
    return None

# ============================================================================
# Kayan pencereli oran sınırlayıcı
# ============================================================================
class OranSiniri:
    """DÜRÜST NOT: proxy modunda her istek ayrı thread'de işlenir, bu yüzden paylaşılan
    sayaçlar kilitlenmeden GIL'e güvenmek garanti doğru değildir — kilit zorunlu."""
    def __init__(self, esik, pencere_sn):
        self.esik, self.pencere = esik, pencere_sn
        self.gecmis = defaultdict(deque)
        self._kilit = threading.Lock()

    def kontrol_et(self, anahtar, zaman_damgasi):
        with self._kilit:
            d = self.gecmis[anahtar]
            d.append(zaman_damgasi)
            while d and zaman_damgasi - d[0] > self.pencere:
                d.popleft()
            return len(d) >= self.esik

class CesitlilikSiniri:
    """OranSiniri'nden farkı: istek SAYISINI değil, pencere içindeki BENZERSİZ değer
    sayısını sayar. İki kullanım: (1) bir IP'den kısa sürede çok farklı User-Agent
    görülmesi (proxy/botnet havuzu rotasyonu belirtisi), (2) bir IP'nin çok sayıda
    FARKLI yola istek atması (içerik kazıma/keşif — 404 dönmeyen 'soft-404' sitelerde
    bile çalışır, çünkü durum koduna değil YOL ÇEŞİTLİLİĞİNE bakar)."""
    def __init__(self, esik, pencere_sn):
        self.esik, self.pencere = esik, pencere_sn
        self.gecmis = defaultdict(deque)
        self._kilit = threading.Lock()

    def kontrol_et(self, anahtar, deger, zaman_damgasi):
        with self._kilit:
            d = self.gecmis[anahtar]
            d.append((zaman_damgasi, deger))
            while d and zaman_damgasi - d[0][0] > self.pencere:
                d.popleft()
            return len(set(v for _, v in d)) >= self.esik

    def benzersiz_sayi(self, anahtar, deger, zaman_damgasi):
        """Pencere içindeki BENZERSİZ değer sayısını döndürür (boolean değil sayı)."""
        with self._kilit:
            d = self.gecmis[anahtar]
            d.append((zaman_damgasi, deger))
            while d and zaman_damgasi - d[0][0] > self.pencere:
                d.popleft()
            return len(set(v for _, v in d))

# ============================================================================
# Arama motoru botu taklit tespiti: UA "Googlebot" diyor ama GERÇEKTEN Google'a mı ait?
# Çift yönlü DNS doğrulaması: önce ters-DNS (PTR), sonra o hostname'in ileri DNS'i (A kaydı)
# GERÇEKTEN aynı IP'ye dönüyor mu kontrol edilir (yalnızca PTR'a güvenmek sahteye açıktır).
# ============================================================================
IDDIA_EDEN_BOT_LISTESI = [
    ("Googlebot", "googlebot", (".googlebot.com", ".google.com")),
    ("Bingbot", "bingbot", (".search.msn.com",)),
    ("Yandex", "yandexbot", (".yandex.com", ".yandex.ru", ".yandex.net")),
]

class BotDogrulayici:
    def __init__(self):
        self._onbellek = {}  # ip -> (iddia_edilen_ad, dogrulandi_mi)

    def iddia_edilen_bot(self, ua):
        ua_kucuk = ua.lower()
        for ad, desen, sonekler in IDDIA_EDEN_BOT_LISTESI:
            if desen in ua_kucuk:
                return ad, sonekler
        return None, None

    def dogrula(self, ip, izinli_sonekler):
        if ip in self._onbellek:
            return self._onbellek[ip]
        sonuc = False
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if any(hostname.lower().endswith(s) for s in izinli_sonekler):
                ileri_ip = socket.gethostbyname(hostname)
                sonuc = (ileri_ip == ip)
        except Exception:
            sonuc = False
        self._onbellek[ip] = sonuc
        return sonuc

    def kontrol_et(self, ip, ua):
        """Döner: ('guvenilir', ad) | ('sahte', ad) | (None, None)"""
        ad, sonekler = self.iddia_edilen_bot(ua)
        if not ad:
            return None, None
        if self.dogrula(ip, sonekler):
            return "guvenilir", ad
        return "sahte", ad

# ============================================================================
# Tehdit istihbaratı: herkese açık kötü-IP listelerini periyodik indirir.
# Ağ hatasında ÇÖKMEZ, eski listeyi korur; ana döngüyü bloklamaması için
# güncelleme ayrı bir arka plan thread'inde çalıştırılır.
# ============================================================================
def _ip_satir_ayristir(satir):
    """Tek satırdan 0+ ip_network çıkarır: CIDR, düz IP veya 'a.b.c.d-a.b.c.e' aralığı.
       Yorum (# ;), sekme/boşlukla ayrılmış ek alanlar temizlenir. Hatalı satır atlanır."""
    satir = satir.strip()
    if not satir or satir[0] in "#;":
        return []
    for ayr in (";", "#", "\t", " ", ","):
        if ayr in satir:
            satir = satir.split(ayr, 1)[0].strip()
    if not satir:
        return []
    try:
        if "-" in satir and "/" not in satir and satir.count(".") >= 2:
            a, b = satir.split("-", 1)
            return list(ipaddress.summarize_address_range(
                ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())))
        return [ipaddress.ip_network(satir, strict=False)]
    except Exception:
        return []

def _liste_ayristir(metin):
    aglar = []
    for satir in metin.splitlines():
        aglar.extend(_ip_satir_ayristir(satir))
    return aglar

# Geriye dönük uyumluluk için eski adlar
_spamhaus_ayristir = _liste_ayristir
_duz_ip_ayristir = _liste_ayristir

# Herkese açık, köklü tehdit beslemeleri. Hepsi IP/CIDR listesidir; tek ayrıştırıcı
# (_liste_ayristir) hepsini işler. DÜRÜST NOT: beslemelerin kalitesi değişir — çok
# agresif bir liste yanlış-pozitif üretebilir; bu yüzden --istihbarat-kaynak-yok ve
# --istihbarat-dosyasi ile besleme kümesi tamamen özelleştirilebilir.
TEHDIT_KAYNAKLARI = [
    ("Spamhaus DROP",     "https://www.spamhaus.org/drop/drop.txt",                _liste_ayristir),
    ("Spamhaus EDROP",    "https://www.spamhaus.org/drop/edrop.txt",               _liste_ayristir),
    ("blocklist.de",      "https://lists.blocklist.de/lists/all.txt",              _liste_ayristir),
    ("FireHOL level1",    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", _liste_ayristir),
    ("Tor çıkış düğümleri","https://check.torproject.org/torbulkexitlist",          _liste_ayristir),
    ("abuse.ch Feodo C2", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", _liste_ayristir),
    ("CINS Army",         "https://cinsscore.com/list/ci-badguys.txt",             _liste_ayristir),
    ("ET compromised",    "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", _liste_ayristir),
]

class _IPEslestirici:
    """Hızlı IP eşleştirme. CIDR blokları önek-uzunluğuna göre set'lere gruplanır;
       bir IP, yalnızca MEVCUT önek uzunlukları için maskelenip set'te aranır. Böylece
       eşleştirme O(binlerce blok) yerine O(farklı önek uzunluğu sayısı ~birkaç on)
       olur. Tek-host IP'ler /32 (ya da /128) kovasında, yani zaten O(1). Bellek-dostu
       memoizasyon tekrarlı (saldırgan) IP'leri hızlandırır."""
    __slots__ = ("v4", "v6", "v4_plen", "v6_plen", "_memo")
    def __init__(self):
        self.v4 = {}; self.v6 = {}            # önek_uzunlugu -> set(ağ_adresi_int)
        self.v4_plen = (); self.v6_plen = ()  # mevcut önek uzunlukları (sıralı)
        self._memo = {}
    def ekle(self, ag):
        d = self.v4 if ag.version == 4 else self.v6
        d.setdefault(ag.prefixlen, set()).add(int(ag.network_address))
    def hazirla(self):
        self.v4_plen = tuple(sorted(self.v4)); self.v6_plen = tuple(sorted(self.v6))
    def icinde(self, ip_str):
        m = self._memo.get(ip_str)
        if m is not None:
            return m
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        ai = int(addr); hit = False
        if addr.version == 4:
            v4 = self.v4
            for p in self.v4_plen:
                if (ai & ((0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF)) in v4[p]:
                    hit = True; break
        else:
            v6 = self.v6; tam = (1 << 128) - 1
            for p in self.v6_plen:
                if (ai & ((tam << (128 - p)) & tam)) in v6[p]:
                    hit = True; break
        if len(self._memo) < 100_000:
            self._memo[ip_str] = hit
        return hit
    def sayi(self):
        return sum(len(s) for s in self.v4.values()) + sum(len(s) for s in self.v6.values())
    def ozet(self):
        host = len(self.v4.get(32, ())) + len(self.v6.get(128, ()))
        return host, self.sayi() - host

class TehditIstihbarati:
    def __init__(self, kaynaklar=TEHDIT_KAYNAKLARI, log_fn=print, yerel_dosyalar=None):
        self.kaynaklar = list(kaynaklar)
        self.log = log_fn
        self.yerel_dosyalar = list(yerel_dosyalar or [])
        self.eslestirici = _IPEslestirici()

    def guncelle(self):
        yeni = _IPEslestirici()
        toplam = 0
        # 1) Yerel dosyalar (ağ gerektirmez — offline/özel listeler; her zaman yüklenir)
        for yol in self.yerel_dosyalar:
            try:
                with open(yol, encoding="utf-8", errors="ignore") as f:
                    parcalar = _liste_ayristir(f.read())
                for ag in parcalar:
                    yeni.ekle(ag)
                toplam += len(parcalar)
                self.log(f"[İstihbarat] yerel {yol}: {len(parcalar)} ağ yüklendi")
            except Exception as e:
                self.log(f"[İstihbarat] yerel {yol} okunamadı: {e}")
        # 2) Ağ beslemeleri (hata halinde o besleme atlanır, diğerleri yüklenir)
        for ad, url, ayristirici in self.kaynaklar:
            try:
                with urllib.request.urlopen(url, timeout=20) as r:
                    metin = r.read().decode("utf-8", "ignore")
                parcalar = ayristirici(metin)
                for ag in parcalar:
                    yeni.ekle(ag)
                toplam += len(parcalar)
                self.log(f"[İstihbarat] {ad}: {len(parcalar)} ağ yüklendi")
            except Exception as e:
                self.log(f"[İstihbarat] {ad} indirilemedi, atlanıyor: {e}")
        # Atomik takas: en az bir kayıt varsa yeni listeyi yayına al
        if yeni.sayi() > 0:
            yeni.hazirla()
            self.eslestirici = yeni
            host, cidr = yeni.ozet()
            self.log(f"[İstihbarat] toplam {yeni.sayi()} benzersiz ağ aktif "
                     f"(tek-host={host}, cidr-blok={cidr})")

    def periyodik_baslat(self, aralik_sn, durdur_kontrolu):
        def dongu():
            while not durdur_kontrolu():
                self.guncelle()
                for _ in range(int(aralik_sn)):
                    if durdur_kontrolu():
                        return
                    time.sleep(1)
        threading.Thread(target=dongu, daemon=True).start()

    def kotu_mu(self, ip):
        return self.eslestirici.icinde(ip)

def istihbarat_kur(a, log_fn=print):
    """CLI argümanlarından TehditIstihbarati kurar (yerleşik + özel beslemeler + yerel dosyalar)."""
    kaynaklar = [] if a.istihbarat_kaynak_yok else list(TEHDIT_KAYNAKLARI)
    for url in (x.strip() for x in a.istihbarat_kaynak.split(",") if x.strip()):
        kaynaklar.append((url.split("//")[-1][:40], url, _liste_ayristir))
    yerel = [x.strip() for x in a.istihbarat_dosyasi.split(",") if x.strip()]
    return TehditIstihbarati(kaynaklar=kaynaklar, log_fn=log_fn, yerel_dosyalar=yerel)

# ============================================================================
# Telegram bildirimi: yapılandırılmamışsa sessizce atlanır; ağ hatası ana akışı etkilemez
# (arka plan thread'inde, hatası yutularak gönderilir).
# ============================================================================
def telegram_bildir(token, chat_id, mesaj, log_fn=print):
    if not token or not chat_id:
        return
    def _gonder():
        try:
            veri = urllib.parse.urlencode({"chat_id": chat_id, "text": mesaj}).encode()
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            urllib.request.urlopen(urllib.request.Request(url, data=veri, method="POST"), timeout=8)
        except Exception as e:
            log_fn(f"[Telegram] Bildirim gönderilemedi (engelleme işlemi etkilenmedi): {e}")
    threading.Thread(target=_gonder, daemon=True).start()

# ============================================================================
# Aktif bağlantı izleme (Slowloris/bağlantı-tüketme tarzı DoS göstergesi):
# log dosyasından değil, `ss -ant` çıktısından okunur — tek bir IP'nin aşırı sayıda
# EŞZAMANLI bağlantı tuttuğu durumları yakalar (bu, log'a yazılmadan önce olur).
# ============================================================================
_SS_PEER_RX = re.compile(r"^(ESTAB|SYN-RECV)\s+\S+\s+\S+\s+\S+\s+(\S+):(\d+)\s*$", re.M)

def baglanti_sayilarini_oku():
    try:
        r = subprocess.run(["ss", "-ant"], capture_output=True, text=True, timeout=5)
    except FileNotFoundError:
        return None  # 'ss' kurulu değil (bazı Termux/minimal kurulumlarda olabilir), zarifçe atla
    except Exception:
        return None
    sayac = Counter()
    for _, ip, _port in _SS_PEER_RX.findall(r.stdout):
        sayac[ip] += 1
    return sayac

def baglanti_izleyici_baslat(esik, aralik_sn, geri_cagri, durdur_kontrolu):
    def dongu():
        ss_yok_uyarisi_verildi = False
        while not durdur_kontrolu():
            sayac = baglanti_sayilarini_oku()
            if sayac is None:
                if not ss_yok_uyarisi_verildi:
                    geri_cagri(None, None)  # 'ss' yok uyarısı bir kez verilsin
                    ss_yok_uyarisi_verildi = True
                return
            for ip, n in sayac.items():
                if n >= esik:
                    geri_cagri(ip, n)
            for _ in range(int(aralik_sn)):
                if durdur_kontrolu():
                    return
                time.sleep(1)
    threading.Thread(target=dongu, daemon=True).start()

# ============================================================================
# Engelleme yöneticisi: KURU ÇALIŞTIRMA varsayılan, beyaz liste + özel IP koruması,
# süreli (geçici) engelleme, JSON'a kalıcı kayıt, ARTAN CEZA SÜRESİ (tekrar eden
# ihlallerde süre katlanarak artar), Telegram bildirimi.
# ============================================================================
OZEL_AGLAR = [ipaddress.ip_network(a) for a in
              ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128")]

class YasakYoneticisi:
    def __init__(self, durum_dosyasi, beyaz_liste=None, sure_sn=3600, gercek_uygula=False, log_fn=print,
                 artan_ceza=True, maks_sure_sn=7 * 24 * 3600, carpan=3,
                 telegram_token=None, telegram_chat=None):
        self.durum_dosyasi = durum_dosyasi
        self.beyaz_liste = set(beyaz_liste or [])
        self.sure_sn = sure_sn
        self.gercek_uygula = gercek_uygula
        self.log = log_fn
        self.artan_ceza = artan_ceza
        self.maks_sure_sn = maks_sure_sn
        self.carpan = carpan
        self.telegram_token = telegram_token
        self.telegram_chat = telegram_chat
        self.yasakli = {}
        self.ihlal_sayisi = {}  # IP -> kaç kez engellendi (engel kalkса BİLE kalıcı kalır)
        self._kilit = threading.Lock()
        if os.path.exists(durum_dosyasi):
            try:
                with open(durum_dosyasi) as f:
                    veri = json.load(f)
                    self.yasakli = veri.get("yasakli", veri)  # eski format (v1) ile de uyumlu
                    self.ihlal_sayisi = veri.get("ihlal_sayisi", {})
            except Exception:
                self.yasakli, self.ihlal_sayisi = {}, {}

    def _kaydet(self):
        if not self.gercek_uygula:
            return  # deneme sırasında 'engellenirdi' denenler, sonradan gerçek yasağa dönüşmesin
        try:
            with open(self.durum_dosyasi, "w") as f:
                json.dump({"yasakli": self.yasakli, "ihlal_sayisi": self.ihlal_sayisi}, f)
        except Exception as e:
            self.log(f"[HATA] Durum dosyası kaydedilemedi: {e}")

    def _sure_hesapla(self, ip):
        if not self.artan_ceza:
            return self.sure_sn, self.ihlal_sayisi.get(ip, 0) + 1
        n = self.ihlal_sayisi.get(ip, 0)
        sure = min(self.sure_sn * (self.carpan ** n), self.maks_sure_sn)
        return sure, n + 1

    def guvenli_mi(self, ip):
        if ip in self.beyaz_liste:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(addr in ag for ag in OZEL_AGLAR)

    def engelli_mi(self, ip):
        with self._kilit:
            v = self.yasakli.get(ip)
            return bool(v and v["bitis"] > time.time())

    def yasakla(self, ip, sebep):
        if self.guvenli_mi(ip):
            return False
        with self._kilit:
            if ip in self.yasakli and self.yasakli[ip]["bitis"] > time.time():
                return False
            sure, ihlal_no = self._sure_hesapla(ip)
            self.ihlal_sayisi[ip] = ihlal_no
            bitis = time.time() + sure
            self.yasakli[ip] = {"sebep": sebep, "bitis": bitis, "sure": sure, "ihlal_no": ihlal_no,
                                 "zaman": datetime.datetime.now().isoformat(timespec="seconds")}
            self._kaydet()
        saat = sure / 3600
        komut = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        if self.gercek_uygula:
            try:
                subprocess.run(komut, check=False, capture_output=True, timeout=5)
                mesaj = f"[ENGELLENDİ] {ip} — {sebep} ({ihlal_no}. ihlal, {saat:.1f} saat)"
            except Exception as e:
                mesaj = f"[HATA] iptables çalıştırılamadı: {e}"
        else:
            mesaj = (f"[KURU-ÇALIŞTIRMA] {ip} engellenirdi — {sebep} "
                     f"({ihlal_no}. ihlal, {saat:.1f} saat)  (gerçek uygulamak için --gercek-uygula)")
        self.log(mesaj)
        telegram_bildir(self.telegram_token, self.telegram_chat,
                         f"🛡 TRYBAN\n{ip} — {sebep}\n{ihlal_no}. ihlal, {saat:.1f} saat"
                         f"{'' if self.gercek_uygula else ' (KURU ÇALIŞTIRMA)'}", log_fn=self.log)
        return True

    def suresi_dolanlari_kaldir(self):
        simdi = time.time()
        with self._kilit:
            kaldirilan = [ip for ip, v in self.yasakli.items() if v["bitis"] <= simdi]
            for ip in kaldirilan:
                del self.yasakli[ip]
            if kaldirilan:
                self._kaydet()
        for ip in kaldirilan:
            if self.gercek_uygula:
                subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                                check=False, capture_output=True, timeout=5)
            self.log(f"[SÜRE DOLDU] {ip} için engel kaldırıldı")
        return kaldirilan

# ============================================================================
# PROXY MODU: tail -f yerine satır-içi (inline) ters vekil sunucu olarak çalışma.
# ModSecurity'nin yaptığı gibi: istek sunucuya ulaşmadan ÖNCE incelenir.
# DÜRÜST SINIR: Burada TLS çözülmez (düz HTTP dinler). CDN'iniz orijine HTTPS ile
# bağlanıyorsa (Cloudflare "Full/Full Strict"), önüne stunnel/nginx gibi olgun bir
# TLS sonlandırıcı koymanız gerekir — bunu kendimiz yazmak, fail-closed bir araçta
# az-test-edilmiş TLS kodunun siteyi tamamen düşürme riskini göze almak demektir.
# ============================================================================
VARSAYILAN_GUVENILIR_AGLAR = [
    # Cloudflare'in yayınladığı IPv4 aralıkları (https://www.cloudflare.com/ips/).
    # Başka bir CDN kullanıyorsanız --guvenilir-ag ile kendi aralıklarınızı EKLEYİN.
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
GERCEK_IP_BASLIKLARI = ["CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Forwarded-For"]

class GuvenilirAglar:
    def __init__(self, ekstra_cidrler=None, sadece=False):
        # sadece=True: varsayılan Cloudflare listesini ATLA, yalnızca verilen aralıklara güven
        temel = [] if sadece else list(VARSAYILAN_GUVENILIR_AGLAR)
        aglar = temel + list(ekstra_cidrler or [])
        self.aglar = []
        for a in aglar:
            try:
                self.aglar.append(ipaddress.ip_network(a.strip()))
            except ValueError:
                pass

    def guvenilir_mi(self, peer_ip):
        try:
            addr = ipaddress.ip_address(peer_ip)
        except ValueError:
            return False
        return any(addr in ag for ag in self.aglar)

def gercek_ip_belirle(peer_ip, headers, guvenilir_aglar):
    """Başlık yalnızca GERÇEK TCP bağlantısı güvenilir bir CDN IP'sindense dikkate alınır.
    Değilse (doğrudan sunucuya bağlanan biri sahte başlık uydurabilir), başlık TAMAMEN
    YOK SAYILIR ve ham peer IP kullanılır. Bu, header-spoofing saldırısına karşı korur."""
    if not guvenilir_aglar.guvenilir_mi(peer_ip):
        return peer_ip
    for ad in GERCEK_IP_BASLIKLARI:
        deger = headers.get(ad)
        if deger:
            if ad == "X-Forwarded-For":
                deger = deger.split(",")[-1].strip()
            return deger
    return peer_ip

def _json_duzlestir(veri):
    sonuc = []
    if isinstance(veri, dict):
        for v in veri.values():
            sonuc.extend(_json_duzlestir(v))
    elif isinstance(veri, list):
        for v in veri:
            sonuc.extend(_json_duzlestir(v))
    else:
        sonuc.append(veri)
    return sonuc

def smuggling_supheli_mi(headers):
    """HTTP Request Smuggling klasik göstergesi: Content-Length VE Transfer-Encoding
    aynı anda varsa (CL.TE/TE.CL atlatma tekniği), ya da Host başlığı tekrarlanmışsa
    (önbellek zehirleme/atlatma göstergesi). Proxy'ler için özellikle önemlidir."""
    anahtarlar = [k.lower() for k, _ in (headers.items() if hasattr(headers, "items") else headers)]
    if "content-length" in anahtarlar and "transfer-encoding" in anahtarlar:
        return "Content-Length VE Transfer-Encoding birlikte (HTTP Request Smuggling göstergesi)"
    if anahtarlar.count("host") > 1:
        return "Birden fazla Host başlığı (istek kaçakçılığı/önbellek zehirleme göstergesi)"
    return None

def null_byte_var_mi(metin):
    return "\x00" in metin or "%00" in metin.lower()

# ---- (Yalnızca proxy modu) Anlık eşzamanlı bağlantı sayacı ----
# DÜRÜST FARK: log modundaki `ss -ant` tabanlı izleme PERİYODİKTİR (her birkaç saniyede
# bir); bu ise proxy'nin KENDİ tuttuğu bağlantıları ANLIK sayar — tespit gecikmesi yoktur,
# ama yalnızca BU ARACA gelen bağlantıları görür (sunucudaki başka servisleri görmez).
class AnlikBaglantiSayaci:
    def __init__(self, esik):
        self.esik = esik
        self.sayac = defaultdict(int)
        self._kilit = threading.Lock()

    def baglanti_ac(self, ip):
        with self._kilit:
            self.sayac[ip] += 1
            return self.sayac[ip]

    def baglanti_kapat(self, ip):
        with self._kilit:
            self.sayac[ip] = max(0, self.sayac[ip] - 1)

    def esik_asildi_mi(self, ip):
        with self._kilit:
            return self.sayac[ip] >= self.esik

# ---- (Yalnızca proxy modu) Giden yanıta eksik güvenlik başlıklarını ekleme ----
VARSAYILAN_GUVENLIK_BASLIKLARI = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}

def eksik_guvenlik_basliklarini_ekle(yanit_basliklari, ekstra_csp=None):
    """Sunucunun ZATEN gönderdiği başlıklara dokunmaz, yalnızca EKSİK olanları ekler."""
    mevcut_kucuk = {k.lower() for k, _ in yanit_basliklari}
    eklenen = list(yanit_basliklari)
    for ad, deger in VARSAYILAN_GUVENLIK_BASLIKLARI.items():
        if ad.lower() not in mevcut_kucuk:
            eklenen.append((ad, deger))
    if ekstra_csp and "content-security-policy" not in mevcut_kucuk:
        eklenen.append(("Content-Security-Policy", ekstra_csp))
    return eklenen

# ---- (Yalnızca proxy modu) Giden yanıtta veri sızıntısı taraması (DLP tarzı) ----
# DÜRÜST SINIR: Yalnızca YÜKSEK GÜVENİLİRLİKLİ, gerçek anahtar/hata biçimlerini arar
# (genel kelimeler değil) — yanlış pozitifle sitenizin kendi normal içeriğini bloklama
# riskini en aza indirmek için. Yalnızca metin tabanlı içerik, ilk N bayt taranır
# (performans için sınırlı).
YUKSEK_GUVEN_SIZINTI_RX = re.compile(
    r"AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{20,}|AIza[0-9A-Za-z_-]{35}|"
    r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"
)
# Yanıtta SQL hata mesajları (saldırı İŞE YARADI sinyali — SQLi denemesi DB hatası ürettiyse)
SQL_HATA_RX = re.compile(
    r"You have an error in your SQL syntax|Warning: mysqli?_|supplied argument is not a valid MySQL|"
    r"ORA-\d{5}|PostgreSQL.{0,20}ERROR|PG::\w+Error|SQLite3?::|SQLiteException|"
    r"Microsoft OLE DB Provider for (ODBC Drivers|SQL Server)|Unclosed quotation mark after|"
    r"SQLSTATE\[|org\.hibernate\.|System\.Data\.SqlClient\.SqlException|"
    r"Incorrect syntax near|Conversion failed when converting", re.I)
# Stack-trace / çerçeve hata sayfaları (iç yapı sızıntısı)
STACK_HATA_RX = re.compile(
    r"Fatal error\b|Traceback \(most recent call last\)|Unhandled exception at|"
    r"Whoops.{0,30}went wrong|Symfony\\Component|Laravel.{0,10}Ignition|"
    r"at [\w.$]+\([\w.]+\.java:\d+\)|\.php on line \d+|Stack trace:|"
    r"Exception in thread|goroutine \d+ \[", re.I)
# Dizin listesi (directory listing açık — tarama başarılı)
DIZIN_LISTESI_RX = re.compile(
    r"<title>Index of /|<h1>Index of /|Directory Listing For|"
    r"\[To Parent Directory\]|<pre><a href=\"\?C=", re.I)

def yanit_sizinti_tarama(govde_metin, maks_bayt=200_000):
    parca = govde_metin[:maks_bayt]
    if YUKSEK_GUVEN_SIZINTI_RX.search(parca):
        return "Yanıtta gerçek bir API anahtarı/özel anahtar formatı tespit edildi"
    if SQL_HATA_RX.search(parca):
        return "Yanıtta SQL hata mesajı (SQLi denemesi veritabanı hatası üretmiş olabilir — saldırı başarı sinyali)"
    if DIZIN_LISTESI_RX.search(parca):
        return "Yanıtta dizin listesi (directory listing açık — bilgi sızıntısı)"
    if STACK_HATA_RX.search(parca):
        return "Yanıtta sunucu hata/stack-trace sızıntısı tespit edildi"
    return None

# ============================================================================
# Katman-7 (uygulama) bot koruması — hepsi BELLEK-İÇİ, O(1) işlemdir, ağ çağrısı
# YOKTUR (CAPTCHA doğrulaması hariç, o da yalnızca CAPTCHA SAYFASINI ÇÖZEN ender
# isteklerde tetiklenir, normal trafiğin %99.9'unu etkilemez). Bu yüzden saniyede
# binlerce istekte performans kaybı OLMAZ.
#
# TASARIM İLKESİ: Zayıf sinyaller (başlık eksikliği, zamanlama düzenliliği) TEK
# BAŞINA asla banlamaz — daha önce "Mozilla yok" kuralının curl/API/webhook gibi
# meşru trafiği yanlışlıkla banladığını gördük. Bu yüzden zayıf sinyaller bir
# PUANA toplanır; yalnızca puan yeterince yüksekse (birden fazla sinyal bir aradaysa)
# işlem yapılır (CAPTCHA'ya yönlendirme ya da ban).
# ============================================================================
import hashlib, secrets, statistics, math
from urllib.parse import urlparse

# ---- 3/6) Tarayıcı-benzeri başlık seti (zayıf sinyal, puana katkı sağlar) ----
def tarayici_baslik_eksikleri(headers):
    """DÜRÜST NOT: Sec-Fetch-Mode/Sec-CH-UA yalnızca modern Chromium tabanlı tarayıcılarda
    var; Safari/eski Firefox bunları göndermez. Bu yüzden eksikliği TEK BAŞINA değil,
    yalnızca puanlama sisteminin bir parçası olarak kullanıyoruz (ağırlığı düşük tutulur)."""
    h = {k.lower() for k, _ in (headers.items() if hasattr(headers, "items") else headers)}
    eksikler = []
    for ad in ("accept-language", "accept-encoding", "accept"):
        if ad not in h:
            eksikler.append(ad)
    if "sec-fetch-mode" not in h and "sec-ch-ua" not in h:
        eksikler.append("sec-fetch/sec-ch-ua (modern tarayıcı ipucu başlıkları)")
    return eksikler

# ---- 4) Zamanlama (davranışsal) analiz: robotik düzenlilik ----
class ZamanlamaAnalizi:
    def __init__(self, min_ornek=5, varyasyon_esigi=0.05):
        self.min_ornek, self.esik = min_ornek, varyasyon_esigi
        self.gecmis = defaultdict(lambda: deque(maxlen=10))
        self._kilit = threading.Lock()

    def robotik_mi(self, ip, zaman):
        with self._kilit:
            d = self.gecmis[ip]
            d.append(zaman)
            if len(d) < self.min_ornek:
                return False
            araliklar = [d[i + 1] - d[i] for i in range(len(d) - 1)]
            ort = statistics.mean(araliklar)
            if ort <= 0:
                return False
            return statistics.pstdev(araliklar) / ort < self.esik

# ---- 5) Hassas uçlarda Referer/Origin zorunluluğu ----
def referer_origin_tutarsiz_mi(host, headers, path, hassas_rx):
    if not hassas_rx.search(path):
        return False
    get = headers.get if hasattr(headers, "get") else (lambda k, d=None: dict(headers).get(k, d))
    referer = get("Referer", "") or get("Origin", "")
    if not referer:
        return True
    try:
        ref_host = urlparse(referer).netloc.split(":")[0]
        return bool(ref_host) and ref_host != host.split(":")[0]
    except Exception:
        return False

# ---- 1) Canary çerez tutarlılığı (yalnızca proxy modu — çerez yazma/okuma gerektirir) ----
CANARY_CEREZ_ADI = "trb_c"

class CanaryTakibi:
    def __init__(self, esik_gorulme=3):
        self.esik = esik_gorulme
        self.gorulme = defaultdict(int)
        self.dogrulandi = set()
        self._kilit = threading.Lock()

    def kontrol_et(self, ip, cerez_var_mi):
        with self._kilit:
            if cerez_var_mi:
                self.dogrulandi.add(ip)
                return False
            if ip in self.dogrulandi:
                return False
            self.gorulme[ip] += 1
            return self.gorulme[ip] >= self.esik

# ---- 2) JS bulmacası (Cloudflare "tarayıcınız kontrol ediliyor" tarzı, hafif sürüm) ----
# DÜRÜST SINIR: Bu gerçek bir "proof-of-work" değildir — yalnızca istemcinin GERÇEK bir
# JS motoru (crypto.subtle) çalıştırıp çalıştırmadığını test eder. Kararlı bir saldırgan
# bu JS mantığını kopyalayıp taklit edebilir; amaç basit/orta seviye bot kütüphanelerini
# (requests/Scrapy/vb., JS çalıştırmaz) eleyip gerçek tarayıcıları sorunsuz geçirmektir.
JS_DOGRULAMA_TUZU = secrets.token_hex(16)  # süreç başına sabit, yeniden başlatınca değişir
JS_CEREZ_ADI = "trb_js"

def js_nonce_uret():
    return secrets.token_hex(12)

def js_beklenen_token(nonce):
    return hashlib.sha256((nonce + JS_DOGRULAMA_TUZU).encode()).hexdigest()[:24]

def js_pow_gecerli_mi(nonce, counter, zorluk):
    if zorluk <= 0:
        return True
    try:
        return hashlib.sha256((nonce + str(counter)).encode()).hexdigest().startswith("0" * zorluk)
    except Exception:
        return False

def js_dogrulamasi_gecerli_mi(nonce, token, zorluk=0):
    """token format: hash:hb:counter
       - hash: crypto.subtle SHA-256(nonce+tuz)[:24] — 'gerçekten JS çalıştı' kanıtı
       - hb: headless bayrağı (1 ise headless tarayıcı tespit edildi → reddet)
       - counter: proof-of-work çözümü (zorluk>0 ise doğrulanır)
       Döner: (gecerli_mi, sebep)."""
    if not nonce or not token:
        return False, "token yok"
    p = token.split(":")
    if len(p) != 3:
        return False, "token formatı geçersiz"
    h, hb, counter = p
    if h != js_beklenen_token(nonce):
        return False, "JS çalışmadı (hash yanlış)"
    if hb == "1":
        return False, "headless/otomasyon tarayıcısı tespit edildi"
    if not js_pow_gecerli_mi(nonce, counter, zorluk):
        return False, "proof-of-work geçersiz"
    return True, "ok"

def js_bulmaca_sayfasi(nonce, hedef_yol, zorluk=0):
    # crypto.subtle TÜM modern tarayıcılarda yerleşiktir, HARİCİ KÜTÜPHANE GEREKMEZ.
    # Headless tespiti + (zorluk>0 ise) proof-of-work. Tüm hesap yerleşik SHA-256 ile.
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Kontrol ediliyor...</title></head>
<body><p>Tarayıcınız kontrol ediliyor, lütfen bekleyin...</p>
<script>
(async () => {{
  const nonce = "{nonce}";
  const tuz = "{JS_DOGRULAMA_TUZU}";
  const zorluk = {zorluk};
  const enc = (s) => new TextEncoder().encode(s);
  const sha = async (s) => {{
    const h = await crypto.subtle.digest("SHA-256", enc(s));
    return Array.from(new Uint8Array(h)).map(b => b.toString(16).padStart(2, "0")).join("");
  }};
  // 1) 'JS çalıştı' kanıtı
  const hex = (await sha(nonce + tuz)).slice(0, 24);
  // 2) Headless/otomasyon tespiti — YALNIZCA neredeyse-sifir-yanlis-pozitif sinyaller.
  // (navigator.plugins / window.chrome gibi zayif sinyaller modern gercek Chrome'da da
  //  tetiklenebildiginden, hb=1 dogrudan BAN oldugu icin KULLANILMAZ.)
  let hb = "0";
  try {{
    const bayrak =
      navigator.webdriver === true                      // Selenium/Puppeteer/Playwright
      || /HeadlessChrome/.test(navigator.userAgent)     // acik headless Chrome
      || (window.outerWidth === 0 && window.outerHeight === 0); // penceresiz
    if (bayrak) hb = "1";
  }} catch (e) {{ /* tespit basarisiz -> suclamiyoruz, hb=0 kalir */ }}
  // 3) Proof-of-work (yalnızca saldırı modunda zorluk>0)
  let counter = 0;
  if (zorluk > 0) {{
    const hedef = "0".repeat(zorluk);
    while (true) {{
      const hx = await sha(nonce + counter);
      if (hx.startsWith(hedef)) break;
      counter++;
    }}
  }}
  document.cookie = "{JS_CEREZ_ADI}=" + nonce + ":" + hex + ":" + hb + ":" + counter + "; path=/; max-age=3600; SameSite=Lax";
  location.href = "{hedef_yol}";
}})();
</script></body></html>"""

def js_cerezini_coz(cookie_header):
    if not cookie_header:
        return None, None
    for parca in cookie_header.split(";"):
        if "=" in parca:
            ad, deger = parca.strip().split("=", 1)
            if ad == JS_CEREZ_ADI and ":" in deger:
                nonce, token = deger.split(":", 1)
                return nonce, token
    return None, None

# ---- 7) CAPTCHA yönlendirmesi (hCaptcha/Cloudflare Turnstile uyumlu doğrulama API'si) ----
def captcha_dogrula(gizli_anahtar, yanit_tokeni, dogrulama_url, http_cagiri=None):
    """DÜRÜST NOT: tek ağ çağrısı içerir, ama YALNIZCA CAPTCHA sayfasını çözüp geri dönen
    ender istekte çalışır — normal trafiğin neredeyse tamamını etkilemez."""
    try:
        cagir = http_cagiri or _captcha_http_cagiri_gercek
        sonuc = cagir(dogrulama_url, {"secret": gizli_anahtar, "response": yanit_tokeni})
        return bool(sonuc.get("success"))
    except Exception:
        return False  # doğrulama servisine ulaşılamazsa fail-closed: geçirme

def _captcha_http_cagiri_gercek(url, veri):
    gov = urllib.parse.urlencode(veri).encode()
    with urllib.request.urlopen(urllib.request.Request(url, data=gov, method="POST"), timeout=8) as r:
        return json.loads(r.read().decode())

CAPTCHA_SAYFA_SABLONU = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Doğrulama</title>
<script src="https://js.hcaptcha.com/1/api.js" async defer></script></head>
<body><form action="/__tryban_captcha_dogrula" method="POST">
<div class="h-captcha" data-sitekey="{site_anahtari}"></div>
<input type="hidden" name="trb_hedef" value="{hedef_yol}">
<button type="submit">Doğrula</button></form></body></html>"""

class CaptchaGecenler:
    """CAPTCHA'yı başarıyla çözmüş IP'leri bir süre (varsayılan 1 saat) hatırlar,
    böylece aynı ziyaretçiye her istekte tekrar CAPTCHA gösterilmez."""
    def __init__(self, sure_sn=3600):
        self.sure = sure_sn
        self.gecenler = {}
        self._kilit = threading.Lock()

    def gecti_say(self, ip):
        with self._kilit:
            self.gecenler[ip] = time.time() + self.sure

    def gecti_mi(self, ip):
        with self._kilit:
            bitis = self.gecenler.get(ip)
            return bool(bitis and bitis > time.time())

# ---- Puanlama: zayıf sinyaller birlikte anlam kazanır ----
def l7_bot_supheli_puani(tarayici_eksikleri, zamanlama_robotik_mi, ua_boş_ya_da_mozilla_yok):
    puan = len(tarayici_eksikleri)
    puan += 2 if zamanlama_robotik_mi else 0
    puan += 1 if ua_boş_ya_da_mozilla_yok else 0
    return puan

# ---- Gemini'nin önerdiği ek sertleştirmeler (dosya yükleme, zincirleme çalıştırma, entropi) ----
PHP_ETIKET_RX = re.compile(rb"<\?php|<\?=|<%\s|<script\s+language\s*=\s*[\"']?php", re.I)
CALISTIRILABILIR_MAGIC = (b"\x7fELF", b"MZ", b"#!/")
CIFT_UZANTI_RX = re.compile(r"\.(php\d?|phtml|asp|aspx|jsp)\.(jpg|jpeg|png|gif|pdf|txt|docx?)$", re.I)

def dosya_adi_supheli_mi(dosya_adi):
    if "\x00" in dosya_adi or "%00" in dosya_adi.lower():
        return "Dosya adında null-byte (uzantı atlatma denemesi)"
    if CIFT_UZANTI_RX.search(dosya_adi):
        return f"Çift uzantı deseni (uzantı atlatma denemesi): {dosya_adi}"
    return None

def dosya_icerigi_supheli_mi(icerik_bytes, beyan_edilen_ad):
    if PHP_ETIKET_RX.search(icerik_bytes[:4096]):
        return f"'{beyan_edilen_ad}' içinde PHP kodu etiketi var (web-shell şüphesi, uzantı önemsiz)"
    for magic in CALISTIRILABILIR_MAGIC:
        if icerik_bytes[:len(magic)] == magic:
            return f"'{beyan_edilen_ad}' çalıştırılabilir dosya imzası taşıyor (uzantı yanıltıcı)"
    return None

def multipart_parcalarini_ayikla(govde, sinir):
    try:
        parcalar = govde.split(b"--" + sinir.encode())
    except Exception:
        return []
    sonuc = []
    for p in parcalar:
        if b"Content-Disposition" not in p:
            continue
        m = re.search(rb'filename="([^"]*)"', p)
        if not m:
            continue
        dosya_adi = m.group(1).decode("utf-8", "ignore")
        idx = p.find(b"\r\n\r\n")
        icerik = p[idx + 4:].rstrip(b"\r\n") if idx != -1 else b""
        sonuc.append((dosya_adi, icerik))
    return sonuc

def multipart_govde_supheli_mi(govde_bytes, content_type):
    m = re.search(r"boundary=([^\s;]+)", content_type or "")
    if not m:
        return None
    sinir = m.group(1).strip('"')
    for dosya_adi, icerik in multipart_parcalarini_ayikla(govde_bytes, sinir):
        if (s := dosya_adi_supheli_mi(dosya_adi)):
            return s
        if icerik and (s := dosya_icerigi_supheli_mi(icerik, dosya_adi)):
            return s
    return None

GIZLEME_FONK_RX = re.compile(r"base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|gzuncompress\s*\(", re.I)
CALISTIRMA_FONK_RX = re.compile(
    r"\beval\s*\(|\bassert\s*\(|\bsystem\s*\(|\bpassthru\s*\(|\bshell_exec\s*\(|"
    r"preg_replace\s*\([^)]*[\"']/.*e[\"']", re.I)
DEGISKEN_FONK_CAGRISI_RX = re.compile(r"\$_(POST|GET|REQUEST)\[[^\]]+\]\s*\(", re.I)

def zincirleme_saldiri_mi(metin):
    """Tek başına 'eval(' aramak yanlış-pozitife açıktır (meşru kodda/yorumda geçebilir);
    bunun yerine GİZLEME + ÇALIŞTIRMA fonksiyonlarının BİRLİKTE görülmesini arıyoruz —
    bu kombinasyon web-shell'lerin neredeyse imzasıdır."""
    if GIZLEME_FONK_RX.search(metin) and CALISTIRMA_FONK_RX.search(metin):
        return "Gizleme (base64/gzinflate) + çalıştırma fonksiyonu birlikte (web-shell imzası)"
    if DEGISKEN_FONK_CAGRISI_RX.search(metin):
        return "Değişken fonksiyon çağrısı ($_POST['x']($_POST['y']) tarzı dinamik RCE deseni)"
    return None

def shannon_entropi(veri):
    if not veri:
        return 0.0
    sayac = Counter(veri)
    uzunluk = len(veri)
    return -sum((n / uzunluk) * math.log2(n / uzunluk) for n in sayac.values())

# ============================================================================
# İSTATİSTİKSEL ANOMALİ TESPİTİ (yapay zeka/derin öğrenme DEĞİLDİR)
# Sitenin temiz trafiğindeki değerlerin yapısını (uzunluk, özel karakter, en uzun
# kesintisiz parça, kod benzeri kelime) öğrenir, belirgin sapmayı puanlar.
# Yol, sorgu ve gövde için ayrı istatistik tutulur. Yalnızca imzalara takılmamış,
# başarılı (<400) ve anormal bulunmamış istekler öğrenilir (zehirlenmeye karşı).
# ============================================================================
_ANOMALI_OZEL = frozenset("'\"`;()<>=|&${}[]*\\^~-/")
_ANOMALI_KELIME_RX = re.compile(
    r"\b(?:select|union|from|where|having|insert|update|delete|drop|exec|system|passthru|eval|"
    r"script|alert|fetch|cookie|constructor|substring|substr|ascii|bash|wget|curl|passwd|"
    r"or|and|sleep|benchmark|waitfor|information_schema|concat|char|hex|onerror|onload|onmouseover|"
    r"javascript|svg|iframe|img|document|location|atob|chmod|whoami|nc|nmap|base64_decode|"
    r"gzinflate|str_rot13|etc|bin|proc)\b", re.I)
_ANOMALI_PARCA_RX = re.compile(r"[A-Za-z0-9+/=_-]+")
ANOMALI_MAKS_DEGER = 4096
ANOMALI_MAKS_KANAL = 20000  # ad bazlı keying'de rastgele parametre adıyla bellek şişirmeyi önler
ANOMALI_MAKS_ADET = 60

def anomali_ozellikleri(metin):
    m = metin[:ANOMALI_MAKS_DEGER]
    n = max(len(m), 8)
    ozel = sum(1 for c in m if c in _ANOMALI_OZEL)
    parca = max((len(x) for x in _ANOMALI_PARCA_RX.findall(m)), default=0)
    alpha = sum(1 for c in m if c.isalpha())
    bosluk = sum(1 for c in m if c.isspace())
    return (math.log1p(len(m)), math.log1p(ozel), ozel / n,
            math.log1p(parca), float(len(_ANOMALI_KELIME_RX.findall(m))),
            alpha / n, float(bosluk))

class AnomaliDedektoru:
    # "harf oranı" ve "boşluk": yapısal alanlarda (id, sayısal) enjeksiyonu keskinleştirir;
    # sayısal bir alana gelen harf/boşluk, o alanın öğrenilmiş normalinden çok sapar.
    ADLAR = ("uzunluk", "özel karakter sayısı", "özel karakter oranı", "kesintisiz uzun parça",
             "kod kelimesi", "harf oranı", "boşluk")
    # Sapma tabanı: normal trafikte hep aynı kalan bir özellikte std=0 olur; taban
    # olmazsa ya hiç tetiklenmez ya da en ufak farkta patlar.
    TABAN = (0.5, 0.4, 0.05, 0.5, 0.30, 0.08, 0.5)

    def __init__(self, isinma=500, esik=6.0, dosya=None):
        self.isinma, self.esik, self.dosya = isinma, esik, dosya
        self.model = {}   # kanal -> [n, [ortalama], [M2]]
        self._kilit = threading.Lock()
        self._sayac = 0
        if dosya and os.path.exists(dosya):
            try:
                with open(dosya, encoding="utf-8") as f:
                    v = json.load(f)
                self.model = {k: [int(n), [float(x) for x in o], [float(x) for x in m2]]
                              for k, (n, o, m2) in v.items() if len(o) == len(m2) == len(self.ADLAR)}
            except Exception:
                self.model = {}

    def puanla(self, degerler):
        """(en_yüksek_puan, açıklama). Isınması bitmemiş kanal puan üretmez."""
        en, neden = 0.0, ""
        for kanal, metin in degerler:
            with self._kilit:
                k = self.model.get(kanal)
                if not k or k[0] < self.isinma:
                    continue
                n, ort, m2 = k[0], list(k[1]), list(k[2])
            puan, asan = 0.0, []
            for i, x in enumerate(anomali_ozellikleri(metin)):
                z = (x - ort[i]) / max(math.sqrt(m2[i] / n), self.TABAN[i])
                if z > 3:
                    puan += min(z - 2, 5)
                    asan.append(f"{self.ADLAR[i]} z={z:.1f}")
            # Tek özellik yetmez: uzun bir yorum ya da tek bir kelime saldırı değildir.
            if len(asan) >= 2 and puan > en:
                en, neden = puan, f"{kanal}: " + ", ".join(asan)
        return en, neden

    def ogren(self, degerler):
        with self._kilit:
            for kanal, metin in degerler:
                # Kanal sayısı tavana ulaştıysa YENİ kanal açma (rastgele parametre adıyla
                # bellek şişirme saldırısına karşı); mevcut kanalları öğrenmeye devam et.
                if kanal not in self.model and len(self.model) >= ANOMALI_MAKS_KANAL:
                    continue
                oz = anomali_ozellikleri(metin)
                k = self.model.setdefault(kanal, [0, [0.0] * len(oz), [0.0] * len(oz)])
                k[0] += 1
                for i, x in enumerate(oz):
                    d = x - k[1][i]
                    k[1][i] += d / k[0]
                    k[2][i] += d * (x - k[1][i])
            self._sayac += 1
            if self.dosya and self._sayac % 200 == 0:
                try:
                    with open(self.dosya + ".tmp", "w", encoding="utf-8") as f:
                        json.dump(self.model, f)
                    os.replace(self.dosya + ".tmp", self.dosya)
                except OSError:
                    pass

def _json_duzlestir_adli(veri, onek=""):
    """(anahtar_yolu, değer) çiftleri üretir — anomali için alan adı bazlı öğrenme sağlar."""
    out = []
    if isinstance(veri, dict):
        for k, v in veri.items():
            out += _json_duzlestir_adli(v, f"{onek}.{k}" if onek else str(k))
    elif isinstance(veri, list):
        for v in veri:
            out += _json_duzlestir_adli(v, onek)  # liste elemanları aynı ada toplanır
    else:
        out.append((onek or "_", veri))
    return out

def multipart_alanlari_adli(govde, content_type):
    """(alan_adı, değer) çiftleri — dosya alanları hariç."""
    m = re.search(r"boundary=([^\s;]+)", content_type or "", re.I)
    if not m:
        return []
    out = []
    for p in govde.split(b"--" + m.group(1).strip('"').encode()):
        bas, ayrac, icerik = p.partition(b"\r\n\r\n")
        if ayrac and b"filename" not in bas.lower():
            am = re.search(rb'name="([^"]*)"', bas)
            ad = am.group(1).decode("utf-8", "ignore") if am else "_"
            out.append((ad, icerik.rstrip(b"\r\n").decode("utf-8", "ignore")))
    return out

def anomali_degerleri(yol, govde=b"", content_type=""):
    """Her değeri KENDİ parametre adıyla ayrı bir kanala yazar (yol / q:<ad> / b:<ad>).
    Böylece normalde hep sayısal olan bir 'id' alanına gelen küçük bir enjeksiyon bile,
    o alanın öğrenilmiş normalinden keskin biçimde sapar."""
    p, _, q = yol.partition("?")
    d = [("yol", _cozul(p))]
    d += [(f"q:{ad}", _cozul(v)) for ad, v in urllib.parse.parse_qsl(q, keep_blank_values=False)]
    ct = (content_type or "").lower()
    if govde:
        ciftler = []
        if "multipart/form-data" in ct:
            ciftler = multipart_alanlari_adli(govde, content_type)
        else:
            metin = govde.decode("utf-8", "ignore")
            try:
                if "json" in ct:
                    ciftler = [(k, str(v)) for k, v in _json_duzlestir_adli(json.loads(metin))]
                elif "x-www-form-urlencoded" in ct:
                    ciftler = list(urllib.parse.parse_qsl(metin))
                else:
                    ciftler = [("_", metin)]
            except ValueError:
                ciftler = [("_", metin)]
        d += [(f"b:{ad}", _cozul(v)) for ad, v in ciftler]
    return d[:ANOMALI_MAKS_ADET]

def multipart_metin_alanlari(govde, content_type):
    m = re.search(r"boundary=([^\s;]+)", content_type or "", re.I)
    if not m:
        return []
    out = []
    for p in govde.split(b"--" + m.group(1).strip('"').encode()):
        bas, ayrac, icerik = p.partition(b"\r\n\r\n")
        if ayrac and b"filename" not in bas.lower():
            out.append(icerik.rstrip(b"\r\n").decode("utf-8", "ignore"))
    return out

def _cerez_ciftleri(cookie_basligi):
    """'Cookie: a=1; b=2' başlığını (ad, değer) çiftlerine ayırır."""
    ciftler = []
    for parca in (cookie_basligi or "").split(";"):
        ad, ayrac, deger = parca.strip().partition("=")
        if ayrac:
            ciftler.append((ad.strip(), deger.strip()))
    return ciftler

def _sorgu_ciftleri(istek_satiri):
    """İstek satırından ('GET /yol?a=1&b=2 HTTP/1.1') sorgu (ad, değer) çiftlerini çıkarır."""
    parcalar = istek_satiri.split(" ")
    yol = parcalar[1] if len(parcalar) > 1 else ""
    _, _, sorgu = yol.partition("?")
    if not sorgu:
        return []
    try:
        return urllib.parse.parse_qsl(sorgu, keep_blank_values=True)
    except Exception:
        return []

def arguman_bazli_denetim(ciftler, konum, maks_arg=0, maks_uzunluk=0):
    """Her (ad, değer) çiftini AYRI AYRI imza motorundan geçirir — her değer kendi
    normalizasyonundan geçer (alan-sınırı atlatmalarını ve alan-bazlı raporu sağlar).
    Ayrıca parametre sayısı/boyutu limitlerini uygular (HPP + aşırı-alan DoS). ADLAR da
    incelenir (parametre adına enjeksiyon). Döner: sebep | None."""
    if maks_arg and len(ciftler) > maks_arg:
        return f"{konum}: aşırı parametre sayısı ({len(ciftler)} > {maks_arg}) — HPP/DoS şüphesi"
    for ad, deger in ciftler:
        if maks_uzunluk and len(deger) > maks_uzunluk:
            return f"{konum} '{ad}': aşırı uzun değer ({len(deger)} > {maks_uzunluk} bayt)"
        for hedef in (deger, ad):
            if not hedef:
                continue
            if (m := istek_supheli_mi(hedef)):
                return f"{konum} '{ad}': {m}"
            if (m := zincirleme_saldiri_mi(hedef)):
                return f"{konum} '{ad}': {m}"
    return None

def muafiyet_ayristir(satir):
    """'yol_regex=kategori1,kategori2' | 'yol_regex=*' | 'yol_regex' (tüm kurallar).
       Döner: (derlenmiş_regex, kategori_kümesi | None) ya da None (geçersiz/yorum)."""
    satir = satir.strip()
    if not satir or satir.startswith("#"):
        return None
    if "=" in satir:
        yol, kat = satir.split("=", 1)
        kat = kat.strip()
        kats = {k.strip().lower() for k in kat.split(",") if k.strip() and k.strip() != "*"}
        kategoriler = None if (not kats or kat == "*") else kats
    else:
        yol, kategoriler = satir, None
    try:
        return (re.compile(yol.strip()), kategoriler)
    except re.error:
        return None

def muafiyetleri_yukle(dosya, satirlar=None):
    sonuc = []
    for s in (satirlar or []):
        m = muafiyet_ayristir(s)
        if m:
            sonuc.append(m)
    if dosya:
        try:
            with open(dosya, encoding="utf-8") as f:
                for satir in f:
                    m = muafiyet_ayristir(satir)
                    if m:
                        sonuc.append(m)
        except OSError:
            pass
    return sonuc

def muaf_mi(yol, sebep, muafiyetler):
    """yol bir muafiyet desenine uyuyor VE (kategori '*' ya da sebepte geçiyorsa) True."""
    low = (sebep or "").lower()
    for rx, kategoriler in muafiyetler:
        if rx.search(yol):
            if kategoriler is None or any(k in low for k in kategoriler):
                return True
    return False

def tam_paket_denetimi(istek_satiri, headers, govde_bytes, content_type, maks_arg=0, maks_uzunluk=0):
    """ModSecurity tarzı tam kapsamlı denetim: URL + sorgu parametreleri (alan-bazlı) +
    TÜM header değerleri + Cookie (çerez-bazlı) + POST/JSON/multipart gövdesi (alan-bazlı).
    Mevcut, test edilmiş imza kütüphanesini (istek_supheli_mi) yeniden kullanır; hem 'blob'
    hem alan-bazlı tarar (blob = çapraz-alan yedeği, alan-bazlı = kesin normalizasyon+rapor)."""
    if (m := smuggling_supheli_mi(headers)):
        return m
    if null_byte_var_mi(istek_satiri):
        return "İstek içinde null-byte (\\x00/%00) — enjeksiyon/filtre atlatma denemesi olabilir"
    if (m := istek_supheli_mi(istek_satiri)):
        return f"URL: {m}"
    if (m := zincirleme_saldiri_mi(istek_satiri)):
        return f"URL: {m}"
    if (m := ekstra_kontroller(istek_satiri, istek_satiri.split(" ")[0] if istek_satiri else "")):
        return f"URL: {m}"
    # Sorgu parametreleri — alan-bazlı (her değer kendi normalizasyonundan geçer) + limitler
    if (m := arguman_bazli_denetim(_sorgu_ciftleri(istek_satiri), "Sorgu parametresi", maks_arg, maks_uzunluk)):
        return m
    for ad, deger in (headers.items() if hasattr(headers, "items") else headers):
        if ad.lower() == "host":
            continue
        if ad.lower() == "user-agent" and (m := ua_supheli_mi(deger)):
            return f"Şüpheli User-Agent: {m} (UA='{deger[:60]}')"
        # Cookie: çerez-bazlı incele (her çerez değeri kendi normalizasyonundan geçer)
        if ad.lower() == "cookie":
            if (m := arguman_bazli_denetim(_cerez_ciftleri(deger), "Çerez", maks_arg, maks_uzunluk)):
                return m
            continue
        if (m := istek_supheli_mi(deger)):
            return f"Header '{ad}': {m}"
        if (m := zincirleme_saldiri_mi(deger)):
            return f"Header '{ad}': {m}"
    if govde_bytes:
        if content_type and "multipart/form-data" in content_type:
            if (m := multipart_govde_supheli_mi(govde_bytes, content_type)):
                return f"Dosya yükleme: {m}"
            for alan in multipart_metin_alanlari(govde_bytes, content_type):
                if (m := istek_supheli_mi(alan) or zincirleme_saldiri_mi(alan)):
                    return f"Form alanı (multipart): {m}"
            return None
        govde_metin = govde_bytes.decode("utf-8", "ignore")
        if content_type and "application/json" in content_type:
            try:
                degerler = _json_duzlestir(json.loads(govde_metin))
                for v in degerler:
                    if (m := istek_supheli_mi(str(v))):
                        return f"JSON gövde: {m}"
                    if (m := zincirleme_saldiri_mi(str(v))):
                        return f"JSON gövde: {m}"
            except Exception:
                if (m := istek_supheli_mi(govde_metin)):
                    return f"Gövde (ham): {m}"
        elif content_type and "x-www-form-urlencoded" in content_type:
            # Alan-bazlı: her form değeri kendi normalizasyonundan geçer + limitler
            try:
                ciftler = urllib.parse.parse_qsl(govde_metin, keep_blank_values=True)
            except Exception:
                ciftler = []
            if (m := arguman_bazli_denetim(ciftler, "Form alanı", maks_arg, maks_uzunluk)):
                return m
            # Blob yedeği (çapraz-alan / ayrıştırılamayan durumlar)
            cozulmus_govde = urllib.parse.unquote_plus(govde_metin)
            if (m := istek_supheli_mi(cozulmus_govde)):
                return f"Form gövde: {m}"
            if (m := zincirleme_saldiri_mi(cozulmus_govde)):
                return f"Form gövde: {m}"
        else:
            cozulmus_govde = urllib.parse.unquote_plus(govde_metin)
            if (m := istek_supheli_mi(cozulmus_govde)):
                return f"Gövde: {m}"
            if (m := zincirleme_saldiri_mi(cozulmus_govde)):
                return f"Gövde: {m}"
            # DÜRÜST SINIR: entropi TEK BAŞINA bir atak kanıtı değildir (JWT/base64 resim/
            # şifreli meşru veri de yüksek entropili olabilir). Bu yüzden yalnızca Content-Type
            # BOŞ/BİLİNMEYEN olup PHP benzeri bir sayfaya gönderilen, şüpheli derecede yüksek
            # entropili, UZUN gövdelerde ek bir uyarı sinyali olarak kullanılır — tek başına
            # bloklamaz, ayrı bir log kaydı olarak düşünülmelidir.
    return None

# ============================================================================
# Canlı log izleme (tail -f + logrotate desteği)
# ============================================================================
def canli_izle(yol, satir_islemci, durdur_kontrolu):
    f = open(yol, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    while not durdur_kontrolu():
        satir = f.readline()
        if satir:
            satir_islemci(satir.rstrip("\n"))
            continue
        try:
            guncel_inode = os.stat(yol).st_ino
        except FileNotFoundError:
            guncel_inode = None
        if guncel_inode is not None and guncel_inode != inode:
            try:
                f.close()
            except Exception:
                pass
            time.sleep(0.1)
            try:
                f = open(yol, "r", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                time.sleep(0.5)
        else:
            time.sleep(0.2)

# ============================================================================
# Ana olay günlüğü (JSON satırları - sonradan analiz için)
# ============================================================================
def olay_yaz(olay_dosyasi, kayit):
    try:
        with open(olay_dosyasi, "a") as f:
            f.write(json.dumps(kayit, ensure_ascii=False) + "\n")
    except Exception:
        pass

import http.server, socketserver, ssl, struct

class Istatistik:
    """Thread-güvenli WAF istatistikleri (gözlemlenebilirlik): toplam istek, engellenen,
    kategoriye göre dağılım, en çok engellenen IP'ler, çalışma süresi. Bellek sınırlı."""
    _KATEGORILER = ("SQL", "XSS", "Komut", "LFI", "SSTI", "NoSQL", "SSRF", "XXE", "XPath",
                    "LDAP", "Webshell", "honeypot", "exploit yolu", "metod", "override",
                    "HPP", "aşırı parametre", "aşırı uzun", "bot", "anomali", "istihbarat",
                    "GeoIP", "JS challenge", "parmak izi", "Referer", "smuggling",
                    "null-byte", "Host", "bağlantı", "WebSocket")
    def __init__(self):
        self.k = threading.Lock(); self.baslangic = time.time()
        self.toplam = 0; self.engellenen = 0
        self.kategori = {}; self.ip_sayac = {}
    def istek(self):
        with self.k:
            self.toplam += 1
    def _kat(self, s):
        sl = (s or "").lower()
        for key in self._KATEGORILER:
            if key.lower() in sl:
                return key
        return "diğer"
    def engel(self, ip, sebep):
        kat = self._kat(sebep)
        with self.k:
            self.engellenen += 1
            self.kategori[kat] = self.kategori.get(kat, 0) + 1
            self.ip_sayac[ip] = self.ip_sayac.get(ip, 0) + 1
            if len(self.ip_sayac) > 20000:   # bellek sınırı: en çok engelleneni tut
                self.ip_sayac = dict(sorted(self.ip_sayac.items(), key=lambda x: -x[1])[:2000])
    def ozet(self):
        with self.k:
            top = sorted(self.ip_sayac.items(), key=lambda x: -x[1])[:10]
            return {"uptime_sn": int(time.time() - self.baslangic),
                    "toplam_istek": self.toplam, "engellenen": self.engellenen,
                    "engelleme_orani": round(self.engellenen / self.toplam, 4) if self.toplam else 0,
                    "kategoriler": dict(sorted(self.kategori.items(), key=lambda x: -x[1])),
                    "en_cok_engellenen_ip": [{"ip": i, "sayi": c} for i, c in top]}


class _ProxyIsleyici(http.server.BaseHTTPRequestHandler):
    # Bu sınıf düzeyindeki alanlar main()'de proxy_ana_dongu tarafından doldurulur.
    # DÜRÜST NOT: Bunların hepsi BELLEK-İÇİ işlemdir (dict/deque sorgusu), ağ çağrısı
    # YOKTUR — bu yüzden istek başına eklenen gecikme ölçülemeyecek kadar küçüktür.
    ic_host = "127.0.0.1"
    ic_port = 8000
    guvenilir_aglar = None
    yasak = None
    govde_maks_boyut = 2 * 1024 * 1024
    fail_kapali = True
    olay_dosyasi = "tryban_olaylar.log"
    protocol_version = "HTTP/1.1"
    istihbarat = None
    bot_dogrulayici = None
    genel_oran = None
    tarama_oran = None
    brute_oran = None
    ua_rotasyon = None
    yol_patlama = None
    referrer_spam_kontrol = True
    tarama_esik_metin = ""
    brute_esik_metin = ""
    genel_esik_metin = ""
    honeypot_yolu = None
    honeypot_enjekte = True
    izinli_hostlar = None
    geoip_araliklar = []
    geoip_engelli_ulkeler = None
    geoip_izinli_ulkeler = None
    dagitik_takip = None
    dagitik_esik = 50
    maks_baslik_sayisi = 60
    baglanti_sayaci = None
    guvenlik_basligi_ekle = True
    csp_degeri = None
    sizinti_tarama_ac = True
    ek_kotu_yollar = frozenset()
    js_dogrulama_ac = True
    js_pow_zorluk = 0
    ja_engelli = None            # engellenecek JA3/JA4 parmak izleri (frozenset)
    ja_tutarsizlik_engelle = False  # tarayıcı-UA + TLS'te GREASE yok -> sert engel mi
    ja_logla = False             # JA parmak izlerini kayda yaz (CDN başlığı dahil)
    cf_ja_header = ""            # CDN'in gerçek-istemci JA3/JA4 ilettiği başlık adı
    cf_bot_header = ""           # CDN'in bot skorunu ilettiği başlık adı
    cf_bot_esik = 30             # bu skorun altı (≤) bot-benzeri sayılır (CF: 1-99, düşük=bot)
    cf_bot_engelle = False       # düşük bot skorunda sert engel mi (varsayılan: puana katkı)
    ws_ac = True                 # WebSocket tünelleme açık mı
    ws_denetim = True            # client->origin WS metin karelerini imza taramasından geçir
    ws_maks_mesaj = 1_048_576    # yeniden birleştirilen tek mesaj üst sınırı (bayt)
    ws_maks_cerceve = 10_485_760 # tek çerçeve payload üst sınırı (bayt) — bellek-tüketme DoS'a karşı
    ws_bosta_zaman_asimi = 300   # tünelde boşta kalma zaman aşımı (sn)
    maks_arg_sayisi = 512        # tek istekteki azami parametre sayısı (HPP/DoS; 0=kapalı)
    maks_arg_uzunluk = 0         # tek parametre değeri azami uzunluğu (bayt; 0=kapalı, FP riski)
    izinli_metodlar = frozenset({"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"})
    metod_override_engelle = True  # X-HTTP-Method-Override ile metod gizleme atlatmasını engelle
    muafiyetler = None           # yanlış-pozitif istisnaları: [(yol_regex, kategori_kümesi|None)]
    ic_ssl_ctx = None            # origin'e HTTPS için SSL bağlamı (None = düz HTTP)
    timeout = 20                 # Slowloris: istemci soketi okuma zaman aşımı (sn); setup()'ta uygulanır
    istatistik = None            # Istatistik örneği (gözlemlenebilirlik)
    saglik_yolu = "/healthz"     # LB sağlık ucu (origin'e gitmez)
    istatistik_yolu = ""         # istatistik/metrik ucu (boş = kapalı)
    istatistik_token = ""        # istatistik ucu için X-Tryban-Token (boş = yalnız localhost)
    canary_takibi = None
    zamanlama_analizi = None
    referer_zorunlu_ac = True
    l7_ban_esik = 4
    l7_captcha_esik = 2
    captcha_site_anahtari = None
    captcha_gizli_anahtar = None
    captcha_dogrulama_url = None
    captcha_gecenler = None
    anomali = None
    anomali_engelle = False
    _temiz, _loglandi = True, False

    def _captcha_gecti_mi(self, ip):
        if self.captcha_gecenler is None:
            return False
        return self.captcha_gecenler.gecti_mi(ip)

    def _captcha_sayfasini_goster(self):
        sayfa = CAPTCHA_SAYFA_SABLONU.format(
            site_anahtari=self.captcha_site_anahtari, hedef_yol=self.path
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(sayfa)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(sayfa)

    def _captcha_geri_donus_isle(self, ip):
        govde, _ = self._govdeyi_oku()
        alanlar = urllib.parse.parse_qs((govde or b"").decode("utf-8", "ignore"))
        yanit_tokeni = (alanlar.get("h-captcha-response") or alanlar.get("cf-turnstile-response") or [""])[0]
        hedef = (alanlar.get("trb_hedef") or ["/"])[0]
        basarili = captcha_dogrula(self.captcha_gizli_anahtar, yanit_tokeni, self.captcha_dogrulama_url)
        if basarili and self.captcha_gecenler is not None:
            self.captcha_gecenler.gecti_say(ip)
            self.send_response(302)
            self.send_header("Location", hedef)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._captcha_sayfasini_goster()

    def log_message(self, *a):
        pass  # kendi olay günlüğümüzü tutuyoruz, http.server'ın varsayılan stderr loguna gerek yok

    def setup(self):
        super().setup()
        self._baglanti_ip = self.client_address[0]
        if self.baglanti_sayaci is not None:
            self.baglanti_sayaci.baglanti_ac(self._baglanti_ip)

    def finish(self):
        if self.baglanti_sayaci is not None:
            self.baglanti_sayaci.baglanti_kapat(self._baglanti_ip)
        try:
            super().finish()
        except Exception:
            pass

    def _gercek_ip(self):
        peer_ip = self.client_address[0]
        return gercek_ip_belirle(peer_ip, self.headers, self.guvenilir_aglar)

    def _govdeyi_oku(self):
        uzunluk = int(self.headers.get("Content-Length", 0) or 0)
        if uzunluk > self.govde_maks_boyut:
            return None, "COK_BUYUK"
        if uzunluk <= 0:
            return b"", None
        return self.rfile.read(uzunluk), None

    def _reddet(self, kod, mesaj):
        govde = mesaj.encode("utf-8")
        self.send_response(kod)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(govde)))
        self.end_headers()
        try:
            self.wfile.write(govde)
        except Exception:
            pass

    def _isle(self):
        ip = self._gercek_ip()
        simdi = time.time()
        self._temiz, self._loglandi = True, False
        try:
            yol_temiz = self.path.split("?", 1)[0]
            # Sağlık ucu: LB için — tüm kontrolleri atlar, origin'e gitmez, ban'dan etkilenmez
            if self.saglik_yolu and yol_temiz == self.saglik_yolu:
                self._reddet(200, "OK")
                return
            # İstatistik ucu: erişim-kontrollü (token varsa token; yoksa yalnız localhost)
            if self.istatistik_yolu and yol_temiz == self.istatistik_yolu and self.istatistik is not None:
                peer = self.client_address[0] if self.client_address else ""
                if self.istatistik_token:
                    yetkili = self.headers.get("X-Tryban-Token", "") == self.istatistik_token
                else:
                    yetkili = peer in ("127.0.0.1", "::1")
                if not yetkili:
                    self._reddet(403, "Yetkisiz.")
                    return
                self._reddet(200, json.dumps(self.istatistik.ozet(), ensure_ascii=False))
                return
            if self.istatistik is not None:
                self.istatistik.istek()

            if self.yasak.gercek_uygula and self.yasak.engelli_mi(ip):
                self._reddet(403, "Erişim engellendi.")
                return

            # ---- HTTP metod/protokol sertleştirmesi (O(1), zaman-aşımsız) ----
            # Beyaz-liste dışı metod (TRACE/TRACK/CONNECT/DEBUG/çöp) → engelle (XST, proxy
            # kötüye kullanımı, keşif). Meşru hiçbir tarayıcı/istemci bunları kullanmaz.
            if self.izinli_metodlar and self.command not in self.izinli_metodlar:
                if self._reddet_ve_yasakla(ip, f"İzin verilmeyen HTTP metodu: {self.command} (XST/proxy kötüye kullanımı/keşif şüphesi)"):
                    return
            # Metod-override: WAF/kural atlatma için gerçek metodu gizleme tekniği. Override
            # değeri de beyaz-listeye tabidir; değilse engellenir (varsayılan açık).
            if self.metod_override_engelle:
                for h in ("X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"):
                    ov = (self.headers.get(h, "") or "").strip().upper()
                    if ov and self.izinli_metodlar and ov not in self.izinli_metodlar:
                        if self._reddet_ve_yasakla(ip, f"Metod-override atlatması: {h}: {ov} (WAF/kural bypass şüphesi)"):
                            return

            # HTTP protokol doğrulama: Host beyaz-liste (cache-poisoning/host-header injection),
            # başlık sayısı sınırı (header-flood). Erken ve ucuz kontroller.
            if self.izinli_hostlar:
                host = (self.headers.get("Host", "") or "").split(":")[0].lower()
                if host and host not in self.izinli_hostlar:
                    if self._reddet_ve_yasakla(ip, f"İzin verilmeyen Host başlığı: '{host}' (cache-poisoning/host-header injection şüphesi)"):
                        return
            if len(self.headers) > self.maks_baslik_sayisi:
                if self._reddet_ve_yasakla(ip, f"Aşırı başlık sayısı ({len(self.headers)} > {self.maks_baslik_sayisi}) — protokol anomalisi"):
                    return
            if self.geoip_araliklar:
                _u = geoip_ulke(ip, self.geoip_araliklar)
                if _u and ((self.geoip_engelli_ulkeler and _u in self.geoip_engelli_ulkeler) or
                           (self.geoip_izinli_ulkeler and _u not in self.geoip_izinli_ulkeler)):
                    if self._reddet_ve_yasakla(ip, f"GeoIP ülke engeli: {_u}"):
                        return

            # EN YÜKSEK ÖNCELİK: bal küpü tuzağı. Meşru hiç kimse buraya girmez.
            if self.honeypot_yolu and honeypot_tetiklendi_mi(self.path, self.honeypot_yolu):
                if self._reddet_ve_yasakla(ip, f"Bal küpü (honeypot) tuzağına girdi: {self.path}"):
                    return

            # Bilinen kötü yol (O(1) set araması) — gizli dosya/exploit/tarayıcı probu
            if kotu_yol_mu(self.path, self.ek_kotu_yollar):
                if self._reddet_ve_yasakla(ip, f"Bilinen kötü/exploit yolu: {self.path[:120]}"):
                    return

            # Anlık eşzamanlı bağlantı sınırı (Slowloris/bağlantı-tüketme DoS'a karşı)
            if self.baglanti_sayaci is not None and self.baglanti_sayaci.esik_asildi_mi(ip):
                if self._reddet_ve_yasakla(ip, "Tek IP'den aşırı sayıda eşzamanlı bağlantı (Slowloris/DoS şüphesi)"):
                    return

            ua = self.headers.get("User-Agent", "")

            # ---- TLS parmak izi (JA3/JA4) — yalnızca doğrudan-TLS modunda dolu olur ----
            ja = getattr(self.connection, "_ja", None)
            ja_tutarsiz = False
            if ja:
                # 1) Açıkça engellenen parmak izi (bilinen bot/araç imzası) -> sert engel
                if self.ja_engelli and (ja["ja4"] in self.ja_engelli or ja["ja3"] in self.ja_engelli):
                    if self._reddet_ve_yasakla(ip, f"Engellenen TLS parmak izi (ja4={ja['ja4']})"):
                        return
                # 2) Tutarlılık: UA 'tarayıcı' diyor ama TLS'te GREASE yok (modern tarayıcılar
                #    her zaman GREASE gönderir; python/go/curl göndermez) -> UA sahteciliği şüphesi
                ja_tutarsiz = (not ja["grease"]) and bool(_TARAYICI_UA_RX.search(ua))
                if ja_tutarsiz and self.ja_tutarsizlik_engelle:
                    if self._reddet_ve_yasakla(
                        ip, f"TLS/UA tutarsızlığı: UA tarayıcı iddiasında ama TLS parmak izi "
                            f"tarayıcı değil (ja4={ja['ja4']}, GREASE yok) — UA sahteciliği şüphesi"):
                        return

            # ---- CDN (Cloudflare vb.) tarafından iletilen JA / bot-skoru başlıkları ----
            # CF arkasında tryban gerçek istemcinin TLS'ini GÖREMEZ; CF kendi edge'inde
            # hesaplayıp başlıkla geçirir. Bu başlıklara YALNIZCA bağlantı güvenilir bir
            # CDN IP'sinden geldiyse güvenilir (yoksa doğrudan bağlanan biri uydurabilir).
            cf_bot_supheli = False
            if (self.cf_ja_header or self.cf_bot_header):
                peer = self.client_address[0] if self.client_address else ""
                if self.guvenilir_aglar is not None and self.guvenilir_aglar.guvenilir_mi(peer):
                    if self.cf_ja_header:
                        cf_ja = self.headers.get(self.cf_ja_header, "").strip()
                        if cf_ja:
                            if self.ja_logla:
                                self.log(f"[JA/CDN] {ip} {self.cf_ja_header}={cf_ja}")
                            if self.ja_engelli and cf_ja in self.ja_engelli:
                                if self._reddet_ve_yasakla(ip, f"Engellenen TLS parmak izi (CDN başlığı: {cf_ja})"):
                                    return
                    if self.cf_bot_header:
                        try:
                            skor = int((self.headers.get(self.cf_bot_header, "") or "").strip())
                        except ValueError:
                            skor = -1
                        # CF bot skoru 1-99 (düşük = bot-benzeri). Eşik altı → şüpheli.
                        if 0 <= skor <= self.cf_bot_esik:
                            if self.cf_bot_engelle:
                                if self._reddet_ve_yasakla(ip, f"CDN bot skoru düşük ({skor} ≤ {self.cf_bot_esik})"):
                                    return
                            else:
                                cf_bot_supheli = True

            # Doğrulanmış arama motoru botu mu? Öyleyse hiçbir kurala takılmadan geç.
            if self.bot_dogrulayici is not None:
                durum, bot_adi = self.bot_dogrulayici.kontrol_et(ip, ua)
                if durum == "guvenilir":
                    self._ilet(b"" if self.command in ("GET", "HEAD") else (self._govdeyi_oku()[0] or b""))
                    return
                if durum == "sahte":
                    if self._reddet_ve_yasakla(ip, f"UA '{bot_adi}' iddia ediyor ama DNS doğrulaması BAŞARISIZ (sahte bot)"):
                        return

            # ---- CAPTCHA geri-dönüş uç noktası: kendi iç yolumuz, saldırı taramasından önce ----
            if self.path.startswith("/__tryban_captcha_dogrula") and self.command == "POST":
                self._captcha_geri_donus_isle(ip)
                return

            # ---- Hassas uçlarda Referer/Origin zorunluluğu (GÜÇLÜ, TEK BAŞINA yeterli sinyal) ----
            if self.referer_zorunlu_ac and self.command == "POST" and referer_origin_tutarsiz_mi(
                    self.headers.get("Host", ""), self.headers, self.path, HASSAS_UC_RX):
                if self._reddet_ve_yasakla(ip, f"Hassas uca ({self.path}) Referer/Origin uyuşmuyor veya yok "
                                             "(formu atlayıp doğrudan uca saldırı şüphesi)"):
                    return

            # ---- CAPTCHA'yı daha önce geçmiş mi? Geçtiyse tüm zayıf-sinyal katmanını atla ----
            captcha_gecti = self._captcha_gecti_mi(ip)

            # ---- JS bulmacası: yalnızca SAYFA GEZİNME istekleri için (API/JSON çağrılarını BOZMAZ) ----
            kabul = self.headers.get("Accept", "")
            navigasyon_istegi = (self.command == "GET" and "text/html" in kabul)
            js_dogrulandi = True
            if self.yasak.gercek_uygula and self.js_dogrulama_ac and navigasyon_istegi and not captcha_gecti:
                nonce, token = js_cerezini_coz(self.headers.get("Cookie", ""))
                js_dogrulandi, js_sebep = js_dogrulamasi_gecerli_mi(nonce, token, self.js_pow_zorluk)
                if not js_dogrulandi:
                    # Headless/otomasyon tespit edildiyse: yeniden challenge değil, doğrudan ENGELLE
                    if "headless" in js_sebep:
                        if self._reddet_ve_yasakla(ip, f"JS challenge: {js_sebep} (otomasyon tarayıcısı)"):
                            return
                    yeni_nonce = js_nonce_uret()
                    sayfa = js_bulmaca_sayfasi(yeni_nonce, self.path, self.js_pow_zorluk).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(sayfa)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(sayfa)
                    return

            # ---- Zayıf sinyal puanlaması (JS zaten doğrulandıysa ya da CAPTCHA geçildiyse atlanır) ----
            if not captcha_gecti and (not navigasyon_istegi or js_dogrulandi):
                eksikler = tarayici_baslik_eksikleri(self.headers) if not navigasyon_istegi else []
                robotik = (self.zamanlama_analizi.robotik_mi(ip, simdi)
                           if self.zamanlama_analizi is not None else False)
                ua_mozilla_yok = "Mozilla" not in ua
                canary_supheli = (self.canary_takibi.kontrol_et(ip, CANARY_CEREZ_ADI in self.headers.get("Cookie", ""))
                                   if self.canary_takibi is not None and not navigasyon_istegi else False)
                puan = l7_bot_supheli_puani(eksikler, robotik, ua_mozilla_yok) + (2 if canary_supheli else 0) + (2 if ja_tutarsiz else 0) + (3 if cf_bot_supheli else 0)

                if puan >= self.l7_ban_esik:
                    if self._reddet_ve_yasakla(
                        ip, f"L7 bot şüphe puanı eşiği aşıldı ({puan}/{self.l7_ban_esik}): "
                            f"eksik_başlık={eksikler}, robotik_zamanlama={robotik}, canary_şüpheli={canary_supheli}"):
                        return
                if self.yasak.gercek_uygula and puan >= self.l7_captcha_esik and self.captcha_site_anahtari:
                    self._captcha_sayfasini_goster()
                    return

            sebep = None
            if self.istihbarat is not None and self.istihbarat.kotu_mu(ip):
                sebep = "IP, herkese açık tehdit istihbaratı listesinde (Spamhaus DROP / blocklist.de)"
            elif (m := ua_supheli_mi(ua)):
                sebep = f"Şüpheli User-Agent: {m} (UA='{ua[:60]}')"
            elif self.referrer_spam_kontrol and referrer_spam_mi(self.headers.get("Referer", "")):
                sebep = f"Bilinen spam-referrer trafiği (referrer='{self.headers.get('Referer', '')[:80]}')"
            elif self.ua_rotasyon is not None and self.ua_rotasyon.kontrol_et(ip, ua, simdi):
                sebep = "Kısa sürede çok farklı User-Agent (proxy/botnet rotasyonu şüphesi)"
            elif self.yol_patlama is not None and self.yol_patlama.kontrol_et(ip, self.path, simdi):
                sebep = "Kısa sürede çok sayıda farklı yol (içerik kazıma/keşif davranışı)"
            elif (HASSAS_UC_RX.search(self.path) and self.command == "POST"
                  and self.brute_oran is not None and self.brute_oran.kontrol_et(ip, simdi)):
                sebep = f"Hassas uca ({self.path}) kısa sürede çok fazla POST (brute-force şüphesi)"
            elif self.genel_oran is not None and self.genel_oran.kontrol_et(ip, simdi):
                sebep = "Genel oran sınırı aşıldı (olası DoS/bot trafiği)"

            if sebep:
                if self._reddet_ve_yasakla(ip, sebep):
                    return

            govde, govde_hata = self._govdeyi_oku()
            if govde_hata == "COK_BUYUK":
                self._reddet(413, "İstek gövdesi çok büyük.")
                return

            istek_satiri = f"{self.command} {self.path} HTTP/1.1"
            content_type = self.headers.get("Content-Type", "")
            sebep = tam_paket_denetimi(istek_satiri, self.headers, govde, content_type,
                                       self.maks_arg_sayisi, self.maks_arg_uzunluk)

            # Yanlış-pozitif ayarı: bu yolda bu kural muaf tutulmuşsa engelleme (sadece logla).
            # ModSecurity'nin SecRuleRemoveById'sinin karşılığı — üretimde kalabilmenin şartı.
            if sebep and self.muafiyetler and muaf_mi(self.path, sebep, self.muafiyetler):
                olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                              "ip": ip, "sebep": f"MUAF (yanlış-pozitif istisnası): {sebep}",
                                              "yol": self.path, "kaynak": "proxy-muaf"})
                sebep = None

            if sebep:
                if self._reddet_ve_yasakla(ip, sebep):
                    return

            # Entropi: TEK BAŞINA bloklamaz (JWT/base64 resim gibi meşru şeyler de yüksek
            # entropili olabilir) — yalnızca generic/boş Content-Type ile gelen, uzun ve
            # anormal derecede rastgele gövdeler için BİLGİ amaçlı log kaydı düşer.
            if govde and len(govde) > 200 and not content_type:
                entropi = shannon_entropi(govde[:4096])
                if entropi > 7.2:
                    olay_yaz(self.olay_dosyasi, {
                        "zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                        "ip": ip, "sebep": f"BİLGİ: Yüksek entropili ({entropi:.2f}) gövde, "
                                           "Content-Type belirtilmemiş (şifreli/gizlenmiş veri olabilir, engellenmedi)",
                        "yol": self.path, "kaynak": "proxy-entropi"})

            # İstatistiksel anomali: varsayılan yalnızca kayıt. --anomali-engelle ile bu İSTEK
            # reddedilir ama IP yasaklanmaz (istatistik, imza kadar kesin değildir).
            a_deger = None
            if self.anomali is not None:
                a_deger = anomali_degerleri(self.path, govde, content_type)
                a_puan, a_neden = self.anomali.puanla(a_deger)
                if a_puan >= self.anomali.esik:
                    self._temiz = False
                    engelle = self.anomali_engelle and self.yasak.gercek_uygula
                    olay_yaz(self.olay_dosyasi, {
                        "zaman": datetime.datetime.now().isoformat(timespec="seconds"), "ip": ip,
                        "sebep": f"Anomali (puan {a_puan:.1f}, {'engellendi' if engelle else 'yalnızca kayıt'}) → {a_neden}",
                        "yol": self.path, "kaynak": "proxy-anomali"})
                    if engelle:
                        self._reddet(403, "İstek güvenlik kuralları tarafından engellendi.")
                        return

            # ---- WebSocket upgrade: el sıkışması WAF'tan geçti; çift yönlü tünel aç ----
            if (self.command == "GET"
                    and "upgrade" in self.headers.get("Connection", "").lower()
                    and self.headers.get("Upgrade", "").lower() == "websocket"):
                if not self.ws_ac:
                    self._reddet(400, "WebSocket desteği kapalı.")
                    return
                self._ws_tunel(ip)
                return

            durum_kodu = self._ilet(govde)
            if a_deger and self._temiz and durum_kodu and durum_kodu < 400:
                self.anomali.ogren(a_deger)

            # Orijinden 404 geldi: tarama (dizin kazıma) davranışını yakala — bu istek
            # zaten iletildiği için engellenemez, ama aynı IP'nin SONRAKİ istekleri engellenir.
            if durum_kodu == 404 and self.tarama_oran is not None and self.tarama_oran.kontrol_et(ip, simdi):
                olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                              "ip": ip, "sebep": "404 tarama davranışı", "yol": self.path, "kaynak": "proxy"})
                self.yasak.yasakla(ip, "Kısa sürede çok sayıda 404 (dizin/dosya tarama davranışı)")

        except Exception as e:
            # FAIL-CLOSED: inceleme sırasında BEKLENMEYEN bir hata olursa istek asla
            # incelenmeden orijine iletilmez; güvenli tarafta kalınır (503 döner).
            try:
                self.log(f"[HATA/fail-closed] {ip if 'ip' in dir() else '?'} — {e}")
            except Exception:
                pass
            self._reddet(503, "Geçici olarak hizmet verilemiyor (güvenlik denetimi hatası).")

    def log(self, mesaj):
        print(mesaj)

    def _reddet_ve_yasakla(self, ip, sebep):
        """True: istek reddedildi. False: kuru çalıştırma, yalnızca loglandı, istek devam eder."""
        self._temiz = False
        if not self.yasak.gercek_uygula and self._loglandi:
            return False
        self._loglandi = True
        if self.istatistik is not None:
            self.istatistik.engel(ip, sebep)
        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "ip": ip, "sebep": sebep, "yol": self.path, "kaynak": "proxy"})
        self.yasak.yasakla(ip, sebep)
        if not self.yasak.gercek_uygula:
            return False
        self._reddet(403, "İstek güvenlik kuralları tarafından engellendi.")
        return True

    # ========================================================================
    #  WebSocket tüneli
    #  - Handshake WAF'tan geçtikten sonra origin'e ham TCP bağlanılır.
    #  - 101 Switching Protocols ise çift yönlü tünel açılır.
    #  - client->origin yönünde WS çerçeveleri ayrıştırılır; text mesajları
    #    mevcut imza motorundan (istek_supheli_mi) geçirilir. Saldırı → tünel
    #    kapatılır + IP yasaklanır. Çerçeve/mesaj boyutu sınırlıdır (DoS'a karşı).
    #  - İletim BAYT-BİREBİR (ham) yapılır; denetim paralel tampondan işler, bu
    #    yüzden tünel bozulmaz (sağlamlık), saldırıda bağlantı yırtılır (güç).
    # ========================================================================
    @staticmethod
    def _ws_bir_cerceve(buf, maks_cerceve):
        """buf (bytearray) başındaki TAM bir WS çerçevesini ayrıştırır.
           Döner: "COK_BUYUK" (bildirilen uzunluk sınırı aşıyor — gövde BEKLENMEDEN
           reddedilir, bellek-tüketme DoS'a karşı), None (çerçeve eksik) ya da
           (fin, opcode, payload, tuketilen)."""
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        fin = bool(b0 & 0x80); opcode = b0 & 0x0f
        masked = bool(b1 & 0x80); ln = b1 & 0x7f
        p = 2
        if ln == 126:
            if len(buf) < 4: return None
            ln = struct.unpack(">H", bytes(buf[2:4]))[0]; p = 4
        elif ln == 127:
            if len(buf) < 10: return None
            ln = struct.unpack(">Q", bytes(buf[2:10]))[0]; p = 10
        if ln > maks_cerceve:               # gövdeyi beklemeden reddet
            return "COK_BUYUK"
        if masked:
            if len(buf) < p + 4: return None
            mask = bytes(buf[p:p+4]); p += 4
        if len(buf) < p + ln:
            return None
        payload = bytes(buf[p:p+ln])
        if masked:
            payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        return fin, opcode, payload, p + ln

    def _ws_cerceveleri_denetle(self, durum, ip):
        """durum: {'buf':bytearray,'msg':bytearray,'metin':bool}. Tampondaki tam
           çerçeveleri tüketir, text mesajlarını birleştirip tarar.
           Döner: True (temiz/eksik) / False (saldırı → yasaklandı)."""
        buf = durum["buf"]
        while True:
            sonuc = self._ws_bir_cerceve(buf, self.ws_maks_cerceve)
            if sonuc is None:
                return True  # tam çerçeve yok, sonraki recv'i bekle
            if sonuc == "COK_BUYUK":
                self._ws_yasakla(ip, f"WS aşırı büyük çerçeve (> {self.ws_maks_cerceve} bayt)")
                return False
            fin, opcode, payload, tuketilen = sonuc
            del buf[:tuketilen]
            if opcode in (0x8, 0x9, 0xa):   # close/ping/pong — denetim yok
                continue
            if opcode == 0x1:               # text (yeni mesaj)
                durum["metin"] = True; durum["msg"] = bytearray(payload)
            elif opcode == 0x2:             # binary (yeni mesaj) — taranmaz
                durum["metin"] = False; durum["msg"] = bytearray()
            elif opcode == 0x0:             # continuation
                if durum["metin"]:
                    durum["msg"].extend(payload)
            if len(durum["msg"]) > self.ws_maks_mesaj:
                self._ws_yasakla(ip, f"WS aşırı büyük mesaj (> {self.ws_maks_mesaj} bayt)")
                return False
            if fin and durum["metin"] and durum["msg"]:
                try:
                    metin = bytes(durum["msg"]).decode("utf-8", "ignore")
                except Exception:
                    metin = ""
                durum["msg"] = bytearray()
                if metin:
                    m = istek_supheli_mi(metin)
                    if m:
                        self._ws_yasakla(ip, f"WebSocket mesajında saldırı imzası: {m}")
                        return False
        # erişilmez

    def _ws_yasakla(self, ip, sebep):
        self._temiz = False
        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "ip": ip, "sebep": sebep, "yol": self.path, "kaynak": "proxy-ws"})
        self.log(f"[WS/ENGEL] {ip} — {sebep}")
        if self.yasak.gercek_uygula:
            self.yasak.yasakla(ip, sebep)

    def _ws_tunel(self, ip):
        import select
        try:
            origin = socket.create_connection((self.ic_host, self.ic_port), timeout=15)
            if self.ic_ssl_ctx is not None:   # origin'e TLS (wss arka uç)
                origin = self.ic_ssl_ctx.wrap_socket(origin, server_hostname=self.ic_host)
        except Exception:
            self._reddet(502, "Yukarı akış WebSocket sunucusuna bağlanılamadı.")
            return
        try:
            # Handshake'i origin'e ilet (Upgrade/Connection başlıkları korunur)
            satirlar = [f"{self.command} {self.path} HTTP/1.1"]
            for k, v in self.headers.items():
                satirlar.append(f"{k}: {v}")
            origin.sendall(("\r\n".join(satirlar) + "\r\n\r\n").encode("latin1", "ignore"))
            # Origin yanıt başlıklarını oku
            origin.settimeout(15)
            yanit = bytearray()
            while b"\r\n\r\n" not in yanit:
                ch = origin.recv(4096)
                if not ch: break
                yanit.extend(ch)
                if len(yanit) > 65536: break
            ilk_satir = bytes(yanit).split(b"\r\n", 1)[0]
            if b" 101 " not in ilk_satir:
                # WebSocket değil / reddedildi → origin yanıtını aynen ilet
                self.connection.sendall(bytes(yanit))
                return
            self.connection.sendall(bytes(yanit))   # 101'i istemciye ilet
            self.log(f"[WS] tünel açıldı {ip} → {self.path}")
            # rfile'da tamponlanmış olası istemci baytlarını kurtar (genelde boş)
            durum = {"buf": bytearray(), "msg": bytearray(), "metin": False}
            try:
                tampon = self.rfile.peek()
                if tampon:
                    veri = self.rfile.read(len(tampon))
                    if veri:
                        if self.ws_denetim:
                            durum["buf"].extend(veri)
                            if not self._ws_cerceveleri_denetle(durum, ip):
                                return
                        origin.sendall(veri)
            except Exception:
                pass
            # Çift yönlü pompalama
            origin.settimeout(None)
            self.connection.settimeout(None)
            soketler = [self.connection, origin]
            while True:
                r, _, x = select.select(soketler, [], soketler, self.ws_bosta_zaman_asimi)
                if x or not r:
                    break   # hata ya da boşta zaman aşımı
                kapandi = False
                for s in r:
                    try:
                        veri = s.recv(65536)
                    except Exception:
                        kapandi = True; break
                    if not veri:
                        kapandi = True; break
                    if s is self.connection:         # client → origin (denetlenen yön)
                        if self.ws_denetim:
                            durum["buf"].extend(veri)
                            if not self._ws_cerceveleri_denetle(durum, ip):
                                return
                        origin.sendall(veri)
                    else:                            # origin → client (ham geçiş)
                        self.connection.sendall(veri)
                if kapandi:
                    break
        except Exception as e:
            try: self.log(f"[WS/hata] {ip} — {e}")
            except Exception: pass
        finally:
            try: origin.close()
            except Exception: pass
            self.close_connection = True

    def _ilet(self, govde):
        import http.client
        try:
            if self.ic_ssl_ctx is not None:   # origin'e HTTPS (yukarı-akış TLS)
                conn = http.client.HTTPSConnection(self.ic_host, self.ic_port, timeout=15,
                                                   context=self.ic_ssl_ctx)
            else:
                conn = http.client.HTTPConnection(self.ic_host, self.ic_port, timeout=15)
            yonlendirilecek_basliklar = {k: v for k, v in self.headers.items()
                                         if k.lower() not in ("connection", "keep-alive")}
            conn.request(self.command, self.path, body=govde or None, headers=yonlendirilecek_basliklar)
            r = conn.getresponse()
            yanit_govde = r.read()
            yanit_content_type = r.getheader("Content-Type", "")

            # (Yalnızca proxy modu) Giden yanıtta yüksek-güvenilirlikli sızıntı taraması.
            # Yalnızca metin tabanlı içerik taranır, performans için boyut sınırlıdır.
            if self.sizinti_tarama_ac and yanit_content_type and (
                    "text/" in yanit_content_type or "json" in yanit_content_type):
                sizinti = yanit_sizinti_tarama(yanit_govde[:200_000].decode("utf-8", "ignore"))
                if sizinti:
                    olay_yaz(self.olay_dosyasi, {
                        "zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                        "ip": self._gercek_ip(), "sebep": f"GİDEN YANITTA SIZINTI: {sizinti}",
                        "yol": self.path, "kaynak": "proxy-yanit"})
                    self.log(f"[SIZINTI {'ENGELLENDİ' if self.yasak.gercek_uygula else 'tespit edildi, kuru çalıştırma'}] {self.path} — {sizinti}")
                    if self.yasak.gercek_uygula:
                        self._reddet(502, "Sunucu yanıtında bir sorun tespit edildi, yanıt engellendi.")
                        conn.close()
                        return 502

            # (Yalnızca proxy modu) HTML yanıta görünmez honeypot tuzak linki enjekte et
            if (self.honeypot_enjekte and self.honeypot_yolu and yanit_content_type
                    and "text/html" in yanit_content_type.lower() and len(yanit_govde) < 2_000_000):
                yanit_govde, degisti = honeypot_link_enjekte(yanit_govde, self.honeypot_yolu)

            yanit_basliklari = [(k, v) for k, v in r.getheaders()
                                 if k.lower() not in ("connection", "transfer-encoding", "content-length")]
            yanit_basliklari.append(("Content-Length", str(len(yanit_govde))))  # gövde değişmiş olabilir
            if self.guvenlik_basligi_ekle:
                yanit_basliklari = eksik_guvenlik_basliklarini_ekle(yanit_basliklari, self.csp_degeri)
            if self.canary_takibi is not None and CANARY_CEREZ_ADI not in self.headers.get("Cookie", ""):
                yanit_basliklari.append(("Set-Cookie", f"{CANARY_CEREZ_ADI}=1; path=/; max-age=31536000; SameSite=Lax"))

            # Dağıtık brute-force/credential-stuffing: hassas uçta (login) 401/403 yanıtı
            # FARKLI IP'lerden çok gelirse → dağıtık saldırı (tek IP eşiği tetiklenmez).
            if (self.dagitik_takip is not None and r.status in (401, 403)
                    and HASSAS_UC_RX.search(self.path) and self.command == "POST"):
                n = self.dagitik_takip.benzersiz_sayi(self.path, self._gercek_ip(), time.time())
                if n >= self.dagitik_esik:
                    olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                        "ip": self._gercek_ip(), "sebep": f"DAĞITIK brute-force: {self.path} ucuna {n} farklı IP'den başarısız giriş",
                        "yol": self.path, "kaynak": "proxy-dagitik"})
                    self.log(f"[DAĞITIK BRUTE-FORCE] {self.path} — {n} farklı IP (credential-stuffing şüphesi)")

            self.send_response(r.status)
            for k, v in yanit_basliklari:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(yanit_govde)
            conn.close()
            return r.status
        except Exception as e:
            self._reddet(502, f"İç sunucuya ulaşılamadı: {e}")
            return None

    # Kötü/olağandışı metodlar da _isle'ye yönlenir ki metod beyaz-listesi onları
    # sessizce 501 yerine açıkça engelleyip loglasın/yasaklasın (TRACE→XST, CONNECT→proxy).
    def do_TRACE(self): self._isle()
    def do_TRACK(self): self._isle()
    def do_CONNECT(self): self._isle()
    def do_DEBUG(self): self._isle()
    def do_GET(self): self._isle()
    def do_POST(self): self._isle()
    def do_PUT(self): self._isle()
    def do_DELETE(self): self._isle()
    def do_PATCH(self): self._isle()
    def do_HEAD(self): self._isle()
    def do_OPTIONS(self): self._isle()

# ============================================================================
#  TLS PARMAK İZİ (JA3 / JA4)
#  ClientHello'yu el sıkışmadan ÖNCE ham baytlardan ayrıştırır. Python'ın ssl
#  modülü ClientHello'yu bize vermediğinden, soketi sarmadan önce MSG_PEEK ile
#  baytları okuyup kendimiz parse ederiz (peek tüketmez; gerçek el sıkışma aynı
#  baytları tekrar okur). YALNIZCA doğrudan-TLS modunda çalışır; nginx/stunnel
#  arkasındaysak TLS yukarıda sonlanır ve ClientHello buraya hiç ulaşmaz.
#  DÜRÜST NOT: JA3/JA4 kararlı ve güçlü bir bot sinyalidir ama MUTLAK DEĞİLDİR —
#  gelişmiş saldırganlar tarayıcı TLS yığınını taklit edebilir (utls vb.). Bu
#  yüzden varsayılan olarak SERT engel değil, PUANA katkı veren bir sinyaldir.
# ============================================================================
_JA_GREASE = {0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,0x5a5a,0x6a6a,0x7a7a,
              0x8a8a,0x9a9a,0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa}

def tls_clienthello_ayristir(data):
    """TLS ClientHello ham baytlarından alanları çıkarır. None = ayrıştırılamadı."""
    try:
        if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:
            return None  # 0x16=handshake kaydı, 0x01=ClientHello
        p = 9                                      # record(5)+hs tip(1)+hs uzunluk(3)
        client_ver = struct.unpack(">H", data[p:p+2])[0]; p += 2
        p += 32                                    # random
        sid_len = data[p]; p += 1 + sid_len        # session_id
        cs_len = struct.unpack(">H", data[p:p+2])[0]; p += 2
        ciphers = [struct.unpack(">H", data[p+i:p+i+2])[0] for i in range(0, cs_len, 2)]; p += cs_len
        comp_len = data[p]; p += 1 + comp_len      # compression yöntemleri
        if p + 2 > len(data):
            return dict(ver=client_ver, ciphers=ciphers, exts=[], curves=[], pf=[],
                        sni=False, alpn=[], sigalgs=[], sup_ver=[])
        ext_total = struct.unpack(">H", data[p:p+2])[0]; p += 2
        son = min(len(data), p + ext_total)
        exts=[]; curves=[]; pf=[]; sni=False; alpn=[]; sigalgs=[]; sup_ver=[]
        while p + 4 <= son:
            etype = struct.unpack(">H", data[p:p+2])[0]
            elen = struct.unpack(">H", data[p+2:p+4])[0]; p += 4
            ebody = data[p:p+elen]; p += elen
            exts.append(etype)
            if etype == 0x000a and len(ebody) >= 2:            # supported_groups (curves)
                gl = struct.unpack(">H", ebody[0:2])[0]
                curves = [struct.unpack(">H", ebody[2+i:4+i])[0] for i in range(0, gl, 2)]
            elif etype == 0x000b and len(ebody) >= 1:          # ec_point_formats
                pl = ebody[0]; pf = list(ebody[1:1+pl])
            elif etype == 0x0000:                              # SNI
                sni = True
            elif etype == 0x0010 and len(ebody) >= 2:          # ALPN
                al = struct.unpack(">H", ebody[0:2])[0]; q = 2
                while q < 2 + al and q < len(ebody):
                    ln = ebody[q]; q += 1
                    alpn.append(ebody[q:q+ln].decode("latin1")); q += ln
            elif etype == 0x000d and len(ebody) >= 2:          # signature_algorithms
                sl = struct.unpack(">H", ebody[0:2])[0]
                sigalgs = [struct.unpack(">H", ebody[2+i:4+i])[0] for i in range(0, sl, 2)]
            elif etype == 0x002b and len(ebody) >= 1:          # supported_versions
                vl = ebody[0]
                sup_ver = [struct.unpack(">H", ebody[1+i:3+i])[0] for i in range(0, vl, 2)]
        return dict(ver=client_ver, ciphers=ciphers, exts=exts, curves=curves, pf=pf,
                    sni=sni, alpn=alpn, sigalgs=sigalgs, sup_ver=sup_ver)
    except Exception:
        return None

def _ja_ng(xs):
    return [x for x in xs if x not in _JA_GREASE]

def ja3_hesapla(h):
    s = "%d,%s,%s,%s,%s" % (
        h["ver"],
        "-".join(str(x) for x in _ja_ng(h["ciphers"])),
        "-".join(str(x) for x in _ja_ng(h["exts"])),
        "-".join(str(x) for x in _ja_ng(h["curves"])),
        "-".join(str(x) for x in h["pf"]))
    return hashlib.md5(s.encode()).hexdigest()

def ja4_hesapla(h, proto="t"):
    sv = _ja_ng(h["sup_ver"]) or [h["ver"]]
    ver_map = {0x0304:"13",0x0303:"12",0x0302:"11",0x0301:"10"}
    verc = ver_map.get(max(sv), "00")
    sni = "d" if h["sni"] else "i"
    nc = min(len(_ja_ng(h["ciphers"])), 99)
    ne = min(len(_ja_ng(h["exts"])), 99)
    if h["alpn"]:
        a0 = h["alpn"][0]
        alpn = (a0[0] + a0[-1]) if len(a0) >= 2 else ((a0 + a0) if a0 else "00")
    else:
        alpn = "00"
    ja4_a = "%s%s%s%02d%02d%s" % (proto, verc, sni, nc, ne, alpn)
    cips = sorted(_ja_ng(h["ciphers"]))
    ja4_b = hashlib.sha256(",".join("%04x" % c for c in cips).encode()).hexdigest()[:12]
    exts = sorted(e for e in _ja_ng(h["exts"]) if e not in (0x0000, 0x0010))
    sa = ",".join("%04x" % s for s in h["sigalgs"])
    c_src = ",".join("%04x" % e for e in exts) + (("_" + sa) if sa else "")
    ja4_c = hashlib.sha256(c_src.encode()).hexdigest()[:12]
    return "%s_%s_%s" % (ja4_a, ja4_b, ja4_c)

# Tarayıcı UA iddiası için düzenli ifade (JA tutarlılık kontrolünde kullanılır)
_TARAYICI_UA_RX = re.compile(r"(Chrome|Firefox|Safari|Edg|OPR)/", re.I)


class _ProxySunucu(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    tls_ctx = None       # TLS aktifse burada; set ise bağlantı-başına sarılır (JA için)
    ja_logla = False

    def get_request(self):
        sock, addr = self.socket.accept()
        if self.tls_ctx is None:
            return sock, addr
        # --- El sıkışmadan ÖNCE ClientHello'yu peek'le, JA3/JA4 hesapla ---
        ja = None
        try:
            sock.settimeout(5.0)
            peek = sock.recv(16384, socket.MSG_PEEK)
            h = tls_clienthello_ayristir(peek)
            if h:
                grease = any(c in _JA_GREASE for c in h["ciphers"]) or \
                         any(e in _JA_GREASE for e in h["exts"])
                ja = {"ja3": ja3_hesapla(h), "ja4": ja4_hesapla(h),
                      "grease": grease, "alpn": list(h["alpn"])}
                if self.ja_logla:
                    print("[JA] %s ja4=%s ja3=%s grease=%s alpn=%s" %
                          (addr[0], ja["ja4"], ja["ja3"], grease, ja["alpn"]))
        except Exception:
            ja = None
        finally:
            try: sock.settimeout(None)
            except Exception: pass
        # --- Gerçek TLS el sıkışması (aynı baytları tekrar okur) ---
        try:
            ssock = self.tls_ctx.wrap_socket(sock, server_side=True)
        except Exception:
            try: sock.close()
            except Exception: pass
            raise  # FAIL-CLOSED: el sıkışma başarısızsa düz HTTP'ye düşme
        try:
            ssock._ja = ja
        except Exception:
            pass
        return ssock, addr

def proxy_ana_dongu(a):
    global _OZEL_KURALLAR
    if not _OZEL_KURALLAR and getattr(a, 'kural_dosyasi', None):
        _OZEL_KURALLAR = ozel_kurallari_yukle(a.kural_dosyasi)
    guvenilir_ekstra = [x.strip() for x in (a.guvenilir_ag or "").split(",") if x.strip()]
    guvenilir_aglar = GuvenilirAglar(guvenilir_ekstra, sadece=a.guvenilir_ag_sadece)
    if a.guvenilir_ag_sadece and not guvenilir_ekstra:
        print("UYARI: --guvenilir-ag-sadece verildi ama --guvenilir-ag boş; HİÇBİR proxy başlığına "
              "güvenilmeyecek (gerçek istemci IP'si her zaman ham bağlantı IP'si olarak alınır).")
    yasak = YasakYoneticisi(a.durum_dosyasi, set(x.strip() for x in a.beyaz_liste.split(",") if x.strip()),
                            a.sure, a.gercek_uygula, artan_ceza=not a.artan_ceza_yok,
                            maks_sure_sn=a.maks_sure, telegram_token=a.telegram_token,
                            telegram_chat=a.telegram_chat)

    _ProxyIsleyici.ic_host = a.ic_host
    _ProxyIsleyici.ic_port = a.ic_port
    _ProxyIsleyici.guvenilir_aglar = guvenilir_aglar
    _ProxyIsleyici.yasak = yasak
    _ProxyIsleyici.govde_maks_boyut = a.govde_maks_boyut
    _ProxyIsleyici.olay_dosyasi = a.olay_dosyasi
    _ProxyIsleyici.referrer_spam_kontrol = not a.referrer_spam_yok
    _ProxyIsleyici.genel_oran = OranSiniri(a.genel_esik, a.genel_pencere)
    _ProxyIsleyici.tarama_oran = OranSiniri(a.tarama_esik, a.tarama_pencere)
    _ProxyIsleyici.brute_oran = OranSiniri(a.brute_esik, a.brute_pencere)
    if not a.ua_rotasyon_yok:
        _ProxyIsleyici.ua_rotasyon = CesitlilikSiniri(a.ua_rotasyon_esik, a.ua_rotasyon_pencere)
    if not a.yol_patlama_yok:
        _ProxyIsleyici.yol_patlama = CesitlilikSiniri(a.yol_patlama_esik, a.yol_patlama_pencere)
    if not a.bot_dogrulama_yok:
        _ProxyIsleyici.bot_dogrulayici = BotDogrulayici()
    if not a.istihbarat_yok:
        _ProxyIsleyici.istihbarat = istihbarat_kur(a, log_fn=print)
        durdu_erken = {"deger": False}
        _ProxyIsleyici.istihbarat.periyodik_baslat(a.istihbarat_araligi, lambda: durdu_erken["deger"])
    if not a.honeypot_yok:
        _ProxyIsleyici.honeypot_yolu = a.honeypot_yol
        _ProxyIsleyici.honeypot_enjekte = not a.honeypot_enjekte_yok
    _ProxyIsleyici.baglanti_sayaci = AnlikBaglantiSayaci(a.baglanti_anlik_esik)
    _ProxyIsleyici.guvenlik_basligi_ekle = not a.guvenlik_basligi_yok
    _ProxyIsleyici.csp_degeri = a.csp_ekle
    _ProxyIsleyici.sizinti_tarama_ac = not a.sizinti_tarama_yok
    _ProxyIsleyici.ek_kotu_yollar = kotu_yol_dosyasi_yukle(a.kotu_yol_dosyasi)
    _ProxyIsleyici.izinli_hostlar = set(h.strip().lower() for h in (a.izinli_host or '').split(',') if h.strip()) or None
    _ProxyIsleyici.maks_baslik_sayisi = a.maks_baslik_sayisi
    _ProxyIsleyici.geoip_araliklar = geoip_yukle(a.geoip_dosyasi)
    _ProxyIsleyici.geoip_engelli_ulkeler = set(x.strip().upper() for x in (a.geoip_engelle or "").split(",") if x.strip()) or None
    _ProxyIsleyici.geoip_izinli_ulkeler = set(x.strip().upper() for x in (a.geoip_izin or "").split(",") if x.strip()) or None
    if _ProxyIsleyici.geoip_araliklar:
        print(f"GeoIP yüklendi: {len(_ProxyIsleyici.geoip_araliklar)} aralık")
    if not a.dagitik_yok:
        _ProxyIsleyici.dagitik_takip = CesitlilikSiniri(10**9, a.dagitik_pencere)  # esik puanlamada degil asagida
        _ProxyIsleyici.dagitik_esik = a.dagitik_esik
    if _ProxyIsleyici.ek_kotu_yollar:
        print(f"Kötü yol listesi: {len(KOTU_YOLLAR)} hazır + {len(_ProxyIsleyici.ek_kotu_yollar)} dosyadan "
              f"= {len(KOTU_YOLLAR) + len(_ProxyIsleyici.ek_kotu_yollar)} yol (O(1) arama)")
    _ProxyIsleyici.js_dogrulama_ac = not a.js_dogrulama_yok
    _ProxyIsleyici.js_pow_zorluk = a.saldiri_pow_zorluk if a.saldiri_modu else 0
    _ProxyIsleyici.ja_engelli = frozenset(x.strip() for x in a.ja_engelle.split(",") if x.strip()) or None
    _ProxyIsleyici.ja_tutarsizlik_engelle = a.ja_tutarsizlik_engelle
    _ProxyIsleyici.ja_logla = a.ja_logla
    _ProxyIsleyici.cf_ja_header = a.cf_ja_header
    _ProxyIsleyici.cf_bot_header = a.cf_bot_skor_header
    _ProxyIsleyici.cf_bot_esik = a.cf_bot_skor_esik
    _ProxyIsleyici.cf_bot_engelle = a.cf_bot_skor_engelle
    _ProxyIsleyici.ws_ac = not a.ws_yok
    _ProxyIsleyici.ws_denetim = not a.ws_denetim_yok
    _ProxyIsleyici.ws_maks_mesaj = a.ws_maks_mesaj
    _ProxyIsleyici.ws_maks_cerceve = a.ws_maks_cerceve
    _ProxyIsleyici.ws_bosta_zaman_asimi = a.ws_bosta_zaman_asimi
    _ProxyIsleyici.maks_arg_sayisi = a.maks_arg_sayisi
    _ProxyIsleyici.maks_arg_uzunluk = a.maks_arg_uzunluk
    _ProxyIsleyici.izinli_metodlar = frozenset(x.strip().upper() for x in a.izinli_metod.split(",") if x.strip())
    _ProxyIsleyici.metod_override_engelle = not a.metod_override_engelleme_yok
    _ProxyIsleyici.muafiyetler = muafiyetleri_yukle(getattr(a, "muaf_dosyasi", ""), getattr(a, "muaf", [])) or None
    _ProxyIsleyici.timeout = a.okuma_zaman_asimi if a.okuma_zaman_asimi > 0 else None
    _ProxyIsleyici.istatistik = Istatistik()
    _ProxyIsleyici.saglik_yolu = a.saglik_yolu
    _ProxyIsleyici.istatistik_yolu = a.istatistik_yolu
    _ProxyIsleyici.istatistik_token = a.istatistik_token
    if a.ic_tls:
        _oc = ssl.create_default_context()
        if a.ic_tls_ca:
            _oc.load_verify_locations(a.ic_tls_ca)
        if a.ic_tls_dogrulama_yok:
            _oc.check_hostname = False
            _oc.verify_mode = ssl.CERT_NONE
        _ProxyIsleyici.ic_ssl_ctx = _oc
        print(f"Origin bağlantısı: HTTPS (TLS){' — sertifika doğrulama KAPALI' if a.ic_tls_dogrulama_yok else ''}")
    _ProxyIsleyici.referer_zorunlu_ac = not a.referer_zorunlu_yok
    _ProxyIsleyici.l7_ban_esik = a.l7_ban_esik
    _ProxyIsleyici.l7_captcha_esik = a.l7_captcha_esik
    _ProxyIsleyici.captcha_site_anahtari = a.captcha_site_anahtari
    _ProxyIsleyici.captcha_gizli_anahtar = a.captcha_gizli_anahtar
    _ProxyIsleyici.captcha_dogrulama_url = a.captcha_dogrulama_url
    if a.captcha_site_anahtari:
        _ProxyIsleyici.captcha_gecenler = CaptchaGecenler()
    if not a.canary_yok:
        _ProxyIsleyici.canary_takibi = CanaryTakibi()
    if not a.zamanlama_analizi_yok:
        _ProxyIsleyici.zamanlama_analizi = ZamanlamaAnalizi()
    if not a.anomali_yok:
        _ProxyIsleyici.anomali = AnomaliDedektoru(a.anomali_isinma, a.anomali_esik, a.anomali_dosyasi)
        _ProxyIsleyici.anomali_engelle = a.anomali_engelle

    print("=" * 60)
    print("  TRYBAN - PROXY MODU (satır-içi WAF)")
    print("=" * 60)
    print(f"Dinlenen port: {a.dinle_port}  →  İç sunucu: {a.ic_host}:{a.ic_port}")
    print(f"Mod: {'GERÇEK ENGELLEME' if a.gercek_uygula else 'KURU ÇALIŞTIRMA'}  |  Hata modu: FAIL-CLOSED "
          "(denetim hatasında istek orijine İLETİLMEZ, 503 döner)")
    print(f"Güvenilir ağ sayısı: {len(guvenilir_aglar.aglar)} (CDN IP doğrulaması olmadan "
          "X-Forwarded-For/CF-Connecting-IP gibi başlıklara GÜVENİLMEZ)")
    print("Durdurmak için Ctrl+C\n")

    srv = _ProxySunucu(("0.0.0.0", a.dinle_port), _ProxyIsleyici)

    if a.tls_sertifika and a.tls_anahtar:
        # DÜRÜST NOT: TLS protokolünü biz İMPLEMENTE ETMİYORUZ — Python'ın ssl modülü
        # OpenSSL'i çağırır (tıpkı nginx/Apache/stunnel'in de altyapıda yaptığı gibi).
        # Sertifika/anahtar geçersizse FAIL-CLOSED: sunucu hiç başlamaz, sessizce düz
        # HTTP'ye düşmez (bu, beklenmedik bir şekilde şifresiz servis vermek olurdu).
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # eski/zayıf TLS 1.0/1.1 reddedilir
            ctx.load_cert_chain(a.tls_sertifika, a.tls_anahtar)
        except Exception as e:
            print(f"HATA: TLS sertifikası/anahtarı yüklenemedi, sunucu GÜVENLİK GEREĞİ başlatılmıyor: {e}")
            sys.exit(1)
        # Dinleme soketini SARMA: JA3/JA4 için her bağlantıyı get_request içinde tek tek
        # sararız (önce ClientHello'yu peek'leyebilmek için). İşlev olarak eşdeğerdir.
        srv.tls_ctx = ctx
        srv.ja_logla = a.ja_logla
        print(f"TLS: AKTİF (sertifika: {a.tls_sertifika}) — araç doğrudan HTTPS dinliyor; "
              f"JA3/JA4 TLS parmak izi {'AÇIK' if (a.ja_logla or a.ja_engelle or a.ja_tutarsizlik_engelle) else 'pasif (yalnızca hesaplanır)'}\n")
    else:
        print("TLS: KAPALI — düz HTTP dinleniyor (CDN'iniz orijine HTTPS ile bağlanıyorsa "
              "--tls-sertifika/--tls-anahtar verin ya da önüne stunnel koyun)\n")

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    print("\nTryban proxy durduruldu.")

def ozet_goster(olay_dosyasi):
    ip_sayac, kategori_sayac, toplam = Counter(), Counter(), 0
    try:
        with open(olay_dosyasi) as f:
            for satir in f:
                try:
                    k = json.loads(satir)
                except Exception:
                    continue
                toplam += 1
                ip_sayac[k["ip"]] += 1
                kategori_sayac[k["sebep"].split("→")[0].split("(")[0].strip()] += 1
    except FileNotFoundError:
        print(f"Olay dosyası bulunamadı: {olay_dosyasi}")
        return
    print(f"\nToplam tespit: {toplam}\n")
    print("En çok tespit edilen IP'ler:")
    for ip, n in ip_sayac.most_common(10):
        print(f"  {ip:20s} {n}")
    print("\nEn çok görülen saldırı kategorileri:")
    for kat, n in kategori_sayac.most_common(10):
        print(f"  {kat:45s} {n}")

def main():
    ap = argparse.ArgumentParser(description="tryban.py - log tabanlı pasif WAF/IDS ve otomatik engelleme")
    ap.add_argument("--log-dosyasi", help="İzlenecek erişim log dosyası (verilmezse otomatik aranır)")
    ap.add_argument("--beyaz-liste", default="", help="Virgülle ayrılmış, ASLA engellenmeyecek IP'ler")
    ap.add_argument("--sure", type=int, default=3600, help="Taban engelleme süresi (saniye), varsayılan 3600")
    ap.add_argument("--artan-ceza-yok", action="store_true", help="Tekrar ihlalde süreyi katlayarak artırmayı kapat")
    ap.add_argument("--maks-sure", type=int, default=7 * 24 * 3600, help="Artan cezanın ulaşabileceği tavan (sn)")
    ap.add_argument("--genel-esik", type=int, default=120, help="Genel oran sınırı: pencere içinde bu kadar istek")
    ap.add_argument("--genel-pencere", type=int, default=60, help="Genel oran sınırı penceresi (saniye)")
    ap.add_argument("--tarama-esik", type=int, default=15, help="404 tarama sınırı: pencere içinde bu kadar 404")
    ap.add_argument("--tarama-pencere", type=int, default=30, help="404 tarama penceresi (saniye)")
    ap.add_argument("--brute-esik", type=int, default=6, help="Hassas uç (login vb.) için pencerede istek eşiği")
    ap.add_argument("--brute-pencere", type=int, default=120, help="Hassas uç penceresi (saniye)")
    ap.add_argument("--gercek-uygula", action="store_true",
                    help="GERÇEKTEN iptables ile engelle (verilmezse yalnızca kuru çalıştırma/log)")
    ap.add_argument("--durum-dosyasi", default="tryban_yasakli.json", help="Engel durumunun kaydedileceği dosya")
    ap.add_argument("--olay-dosyasi", default="tryban_olaylar.log", help="Tüm tespitlerin JSON log dosyası")
    ap.add_argument("--istihbarat-yok", action="store_true", help="Spamhaus/blocklist.de tehdit listesi kontrolünü kapat")
    ap.add_argument("--istihbarat-araligi", type=int, default=6 * 3600, help="Tehdit listesini yenileme aralığı (sn)")
    ap.add_argument("--istihbarat-dosyasi", default="", help="Yerel tehdit listesi dosya(ları) (virgülle; IP/CIDR/aralık satırları — ağsız/offline ve özel listeler için)")
    ap.add_argument("--istihbarat-kaynak", default="", help="Ek tehdit beslemesi URL'leri (virgülle; yerleşik listelere eklenir)")
    ap.add_argument("--istihbarat-kaynak-yok", action="store_true", help="Yerleşik ağ beslemelerini kullanma (yalnızca --istihbarat-dosyasi / --istihbarat-kaynak)")
    ap.add_argument("--bot-dogrulama-yok", action="store_true", help="Googlebot/Bing taklit tespitini kapat")
    ap.add_argument("--baglanti-izleme-yok", action="store_true", help="Eşzamanlı bağlantı (Slowloris) izlemeyi kapat")
    ap.add_argument("--baglanti-esik", type=int, default=50, help="Tek IP'den eşzamanlı bağlantı eşiği")
    ap.add_argument("--baglanti-araligi", type=int, default=10, help="Bağlantı kontrolü aralığı (sn)")
    ap.add_argument("--telegram-token", default=None, help="Telegram bot token'ı (verilmezse bildirim kapalı)")
    ap.add_argument("--telegram-chat", default=None, help="Telegram chat ID (verilmezse bildirim kapalı)")
    ap.add_argument("--ua-rotasyon-yok", action="store_true", help="IP başına UA rotasyonu (proxy/botnet) tespitini kapat")
    ap.add_argument("--ua-rotasyon-esik", type=int, default=5, help="Pencerede bu kadar FARKLI UA görülürse şüpheli")
    ap.add_argument("--ua-rotasyon-pencere", type=int, default=60, help="UA rotasyon penceresi (saniye)")
    ap.add_argument("--yol-patlama-yok", action="store_true", help="Benzersiz yol patlaması (kazıma) tespitini kapat")
    ap.add_argument("--yol-patlama-esik", type=int, default=30, help="Pencerede bu kadar FARKLI yol görülürse şüpheli")
    ap.add_argument("--yol-patlama-pencere", type=int, default=30, help="Yol patlaması penceresi (saniye)")
    ap.add_argument("--ozet", action="store_true", help="Taramayı başlatmaz; mevcut olay günlüğünün özetini gösterir ve çıkar")
    ap.add_argument("--referrer-spam-yok", action="store_true", help="Bilinen spam referrer tespitini kapat")
    ap.add_argument("--proxy-modu", action="store_true",
                    help="Log izlemek yerine satır-içi (inline) ters vekil/WAF olarak çalış (ModSecurity tarzı)")
    ap.add_argument("--dinle-port", type=int, default=8080, help="Proxy'nin dinleyeceği port (CDN buraya bağlanır)")
    ap.add_argument("--okuma-zaman-asimi", type=int, default=20, help="Slowloris koruması: istemci isteğini gönderirken bu kadar sn sessiz kalırsa bağlantı kapatılır (meşru trafiği etkilemez; 0=kapalı)")
    ap.add_argument("--saglik-yolu", default="/healthz", help="Load balancer sağlık ucu (origin'e gitmez, 200 OK döner; boş=kapalı)")
    ap.add_argument("--istatistik-yolu", default="", help="İstatistik/metrik ucu yolu (ör. /__tryban_stats; boş=kapalı)")
    ap.add_argument("--istatistik-token", default="", help="İstatistik ucu için gizli token (X-Tryban-Token başlığı); boşsa uca yalnızca localhost erişebilir")
    ap.add_argument("--ic-tls", action="store_true", help="Origin'e HTTPS ile bağlan (WAF→sunucu arası şifreli — gov/güvenlik-hassas kurulumlar)")
    ap.add_argument("--ic-tls-dogrulama-yok", action="store_true", help="Origin sertifikasını DOĞRULAMA (kendinden-imzalı arka uç için; aynı makine/özel ağda)")
    ap.add_argument("--ic-tls-ca", default="", help="Origin sertifikasını doğrulamak için CA paketi dosyası")
    ap.add_argument("--ic-host", default="127.0.0.1", help="Gerçek web sunucusunun adresi")
    ap.add_argument("--ic-port", type=int, default=8000, help="Gerçek web sunucusunun portu")
    ap.add_argument("--guvenilir-ag", default="", help="Varsayılan Cloudflare listesine ek CIDR ağları (virgülle ayrılmış; Akamai/Gcore/vb için)")
    ap.add_argument("--guvenilir-ag-sadece", action="store_true", help="Varsayılan Cloudflare listesini KULLANMA; yalnızca --guvenilir-ag ile verilen aralıklara güven (CF kullanmayan Akamai/Gcore kurulumları için doğru seçim)")
    ap.add_argument("--cf-ja-header", default="", help="CDN'in gerçek-istemci JA3/JA4 hash'ini ilettiği başlık adı (ör. CF Transform Rule ile eklenen). Değeri --ja-engelle listesindeyse engellenir. Yalnızca güvenilir CDN IP'sinden gelen isteklerde dikkate alınır")
    ap.add_argument("--cf-bot-skor-header", default="", help="CDN'in bot skorunu ilettiği başlık adı (ör. Cloudflare bot yönetimi skoru)")
    ap.add_argument("--cf-bot-skor-esik", type=int, default=30, help="Bot skoru bu değerin altındaysa (≤) bot-benzeri (CF skoru 1-99, düşük=bot; varsayılan 30)")
    ap.add_argument("--cf-bot-skor-engelle", action="store_true", help="Düşük bot skorunda SERT engelle (varsayılan: yalnızca şüphe puanına katkı)")
    ap.add_argument("--govde-maks-boyut", type=int, default=2 * 1024 * 1024, help="İncelenecek maksimum istek gövdesi (bayt), varsayılan 2MB")
    ap.add_argument("--tls-sertifika", default=None, help="TLS sertifika dosyası (.pem) — verilirse araç doğrudan HTTPS dinler, stunnel gerekmez")
    ap.add_argument("--tls-anahtar", default=None, help="TLS özel anahtar dosyası (.pem) — --tls-sertifika ile birlikte verilmeli")
    ap.add_argument("--honeypot-yol", default="/gizli-tuzak-x7k2", help="Bal küpü (honeypot) tuzak yolu; girilirse IP anında engellenir")
    ap.add_argument("--honeypot-yok", action="store_true", help="Bal küpü tuzağını kapat")
    ap.add_argument("--honeypot-enjekte-yok", action="store_true", help="HTML yanıtlara görünmez honeypot tuzak linki enjekte etmeyi kapat")
    ap.add_argument("--honeypot-robots-dosyasi", default=None, help="Verilirse tuzak yolu bu robots.txt dosyasına Disallow olarak otomatik eklenir")
    ap.add_argument("--baglanti-anlik-esik", type=int, default=40, help="(Yalnızca proxy modu) Tek IP'den anlık eşzamanlı bağlantı eşiği")
    ap.add_argument("--guvenlik-basligi-yok", action="store_true", help="(Yalnızca proxy modu) Eksik güvenlik başlıklarını yanıta ekleme özelliğini kapat")
    ap.add_argument("--csp-ekle", default=None, help="(Yalnızca proxy modu) Sunucu CSP göndermiyorsa eklenecek Content-Security-Policy değeri")
    ap.add_argument("--sizinti-tarama-yok", action="store_true", help="(Yalnızca proxy modu) Giden yanıtta sızıntı taramasını kapat")
    ap.add_argument("--muaf", action="append", default=[], help="Yanlış-pozitif istisnası: 'yol_regex=kategori' (ör. '/admin/rapor=sql'), 'yol_regex=*' (tüm kurallar) ya da 'yol_regex'. Birden çok kez verilebilir")
    ap.add_argument("--muaf-dosyasi", default="", help="Muafiyet kuralları dosyası (satır başına bir kural, # yorum)")
    ap.add_argument("--izinli-metod", default="GET,POST,HEAD,PUT,DELETE,PATCH,OPTIONS", help="İzin verilen HTTP metodları (virgülle); dışındakiler (TRACE/CONNECT/vb) engellenir")
    ap.add_argument("--metod-override-engelleme-yok", action="store_true", help="X-HTTP-Method-Override atlatma kontrolünü kapat (bazı eski API'ler bu başlığı meşru kullanır)")
    ap.add_argument("--maks-arg-sayisi", type=int, default=512, help="Tek istekteki azami parametre sayısı (sorgu+form+çerez; HPP/DoS; 0=kapalı)")
    ap.add_argument("--maks-arg-uzunluk", type=int, default=0, help="Tek parametre değeri azami uzunluğu (bayt; 0=kapalı — meşru uzun değerler olabileceğinden varsayılan kapalı)")
    ap.add_argument("--ws-yok", action="store_true", help="WebSocket tünellemeyi kapat (WS upgrade istekleri 400 alır)")
    ap.add_argument("--ws-denetim-yok", action="store_true", help="WS metin karelerini imza taramasından geçirme (yalnızca tünelle)")
    ap.add_argument("--ws-maks-mesaj", type=int, default=1_048_576, help="WS tek mesaj üst sınırı (bayt, varsayılan 1MB)")
    ap.add_argument("--ws-maks-cerceve", type=int, default=10_485_760, help="WS tek çerçeve üst sınırı (bayt, varsayılan 10MB; DoS'a karşı)")
    ap.add_argument("--ws-bosta-zaman-asimi", type=int, default=300, help="WS tünelinde boşta kalma zaman aşımı (sn)")
    ap.add_argument("--ja-logla", action="store_true", help="Her bağlantının JA3/JA4 TLS parmak izini kayda yaz (yalnızca doğrudan-TLS modunda)")
    ap.add_argument("--ja-engelle", default="", help="Engellenecek JA3/JA4 parmak izleri (virgülle; bilinen bot/araç imzaları)")
    ap.add_argument("--ja-tutarsizlik-engelle", action="store_true", help="UA 'tarayıcı' deyip TLS'te GREASE yoksa SERT engelle (varsayılan: yalnızca puana katkı)")
    ap.add_argument("--saldiri-modu", action="store_true", help="Saldırı anı modu: JS challenge'a proof-of-work ekler (botlara CPU maliyeti; kullanıcıya ~1sn)")
    ap.add_argument("--saldiri-pow-zorluk", type=int, default=3, help="Proof-of-work zorluğu (öncül sıfır sayısı; 3≈0.5-1sn, 4≈birkaç sn)")
    ap.add_argument("--js-dogrulama-yok", action="store_true", help="(Yalnızca proxy modu) JS bulmacasını (tarayıcı doğrulama) kapat")
    ap.add_argument("--canary-yok", action="store_true", help="(Yalnızca proxy modu) Canary çerez tutarlılık kontrolünü kapat")
    ap.add_argument("--zamanlama-analizi-yok", action="store_true", help="Robotik (düzenli aralıklı) istek zamanlaması tespitini kapat")
    ap.add_argument("--referer-zorunlu-yok", action="store_true", help="Hassas uçlarda Referer/Origin zorunluluğunu kapat")
    ap.add_argument("--l7-ban-esik", type=int, default=4, help="(Yalnızca proxy modu) Zayıf sinyal toplamı bu eşiğe ulaşırsa engellenir")
    ap.add_argument("--l7-captcha-esik", type=int, default=2, help="(Yalnızca proxy modu) Zayıf sinyal toplamı bu eşiğe ulaşırsa (ban eşiğinin altında) CAPTCHA gösterilir")
    ap.add_argument("--captcha-site-anahtari", default=None, help="hCaptcha/Turnstile site anahtarı (verilmezse CAPTCHA aşaması atlanır, doğrudan karara geçilir)")
    ap.add_argument("--captcha-gizli-anahtar", default=None, help="hCaptcha/Turnstile gizli (secret) anahtarı")
    ap.add_argument("--captcha-dogrulama-url", default="https://hcaptcha.com/siteverify", help="CAPTCHA doğrulama API adresi (Turnstile için https://challenges.cloudflare.com/turnstile/v0/siteverify)")
    ap.add_argument("--anomali-yok", action="store_true", help="İstatistiksel anomali tespitini kapat")
    ap.add_argument("--anomali-isinma", type=int, default=500, help="Kanal başına (yol/sorgu/gövde) öğrenilecek değer sayısı; bitmeden uyarı üretmez")
    ap.add_argument("--anomali-esik", type=float, default=6.0, help="Anomali puan eşiği (yükseltirseniz daha az uyarı)")
    ap.add_argument("--anomali-engelle", action="store_true", help="(Proxy, --gercek-uygula ile) Anormal isteği 403'le; IP yasaklanmaz")
    ap.add_argument("--anomali-dosyasi", default="tryban_anomali.json", help="Öğrenilen istatistiklerin saklandığı dosya")
    ap.add_argument("--dagitik-yok", action="store_true", help="Dağıtık brute-force/credential-stuffing tespitini kapat")
    ap.add_argument("--dagitik-esik", type=int, default=50, help="Hassas uca kaç FARKLI IP başarısız giriş yaparsa dağıtık saldırı uyarısı")
    ap.add_argument("--dagitik-pencere", type=int, default=300, help="Dağıtık brute-force penceresi (saniye)")
    ap.add_argument("--geoip-dosyasi", default=None, help="Ülke-IP veritabanı (CSV: CIDR,ÜLKE). IP2Location LITE / GeoLite2")
    ap.add_argument("--geoip-engelle", default="", help="Engellenecek ülke kodları (virgülle; ör. RU,CN,KP)")
    ap.add_argument("--geoip-izin", default="", help="YALNIZCA izin verilecek ülke kodları (verilirse diğer tüm ülkeler engellenir)")
    ap.add_argument("--izinli-host", default="", help="İzin verilen Host başlıkları (virgülle; verilirse başka Host reddedilir — cache-poisoning koruması)")
    ap.add_argument("--maks-baslik-sayisi", type=int, default=60, help="Bir istekte izin verilen azami başlık sayısı")
    ap.add_argument("--kural-dosyasi", default=None, help="Özel kural dosyası (JSON: [{\"ad\":..., \"desen\":regex}]) — sanal yama, kod düzenlemeden kural ekleme")
    ap.add_argument("--kotu-yol-dosyasi", default=None, help="Ek bilinen-kötü-yol listesi (satır başına bir yol; SecLists/nuclei vb.). O(1) yüklenir, performansı etkilemez")
    a = ap.parse_args()
    global _OZEL_KURALLAR
    _OZEL_KURALLAR = ozel_kurallari_yukle(getattr(a, "kural_dosyasi", None))
    if _OZEL_KURALLAR:
        print(f"Özel kural yüklendi: {len(_OZEL_KURALLAR)} kural")

    if a.ozet:
        ozet_goster(a.olay_dosyasi)
        return

    if not a.honeypot_yok and a.honeypot_robots_dosyasi:
        if robots_tuzagini_ekle(a.honeypot_robots_dosyasi, a.honeypot_yol):
            print(f"[Honeypot] Tuzak yolu robots.txt'e eklendi: {a.honeypot_robots_dosyasi}")

    if a.proxy_modu:
        proxy_ana_dongu(a)
        return

    yol, kaynak = log_dosyasi_bul(a.log_dosyasi)
    if not yol:
        print(f"HATA: {kaynak}")
        print("Log dosyasının tam yolunu --log-dosyasi ile verin.")
        sys.exit(1)

    print("=" * 60)
    print("  TRYBAN - Log tabanlı pasif WAF/IDS")
    print("=" * 60)
    print(f"İzlenen log: {yol}  ({kaynak})")
    print(f"Mod: {'GERÇEK ENGELLEME' if a.gercek_uygula else 'KURU ÇALIŞTIRMA (iptables çalıştırılmayacak)'}")
    print(f"Taban engelleme süresi: {a.sure} saniye"
          f"{' (artan ceza AKTİF)' if not a.artan_ceza_yok else ''}")
    print("Durdurmak için Ctrl+C\n")

    beyaz = set(x.strip() for x in a.beyaz_liste.split(",") if x.strip())
    yasak = YasakYoneticisi(a.durum_dosyasi, beyaz, a.sure, a.gercek_uygula,
                             artan_ceza=not a.artan_ceza_yok, maks_sure_sn=a.maks_sure,
                             telegram_token=a.telegram_token, telegram_chat=a.telegram_chat)
    genel_oran = OranSiniri(a.genel_esik, a.genel_pencere)
    tarama_oran = OranSiniri(a.tarama_esik, a.tarama_pencere)
    brute_oran = OranSiniri(a.brute_esik, a.brute_pencere)
    ua_rotasyon = CesitlilikSiniri(a.ua_rotasyon_esik, a.ua_rotasyon_pencere)
    yol_patlama = CesitlilikSiniri(a.yol_patlama_esik, a.yol_patlama_pencere)
    bot_dogrulayici = BotDogrulayici()
    zamanlama_analizi = None if a.zamanlama_analizi_yok else ZamanlamaAnalizi()
    ek_kotu_yollar = kotu_yol_dosyasi_yukle(a.kotu_yol_dosyasi)
    anomali = None if a.anomali_yok else AnomaliDedektoru(a.anomali_isinma, a.anomali_esik, a.anomali_dosyasi)

    durdu = {"deger": False}
    def durdur(sig, frame):
        durdu["deger"] = True
    signal.signal(signal.SIGINT, durdur)
    signal.signal(signal.SIGTERM, durdur)
    durdu_kontrolu = lambda: durdu["deger"]

    if not a.istihbarat_yok:
        istihbarat = istihbarat_kur(a, log_fn=print)
        istihbarat.periyodik_baslat(a.istihbarat_araligi, durdu_kontrolu)
    else:
        istihbarat = None

    if not a.baglanti_izleme_yok:
        def baglanti_geri_cagri(ip, n):
            if ip is None:
                print("[Bağlantı İzleme] 'ss' komutu bulunamadı, bu kontrol atlanıyor "
                      "(Termux: pkg install iproute2)")
                return
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": f"{n} eşzamanlı bağlantı (Slowloris/DoS şüphesi)"})
            yasak.yasakla(ip, f"{n} eşzamanlı bağlantı (Slowloris/bağlantı-tüketme DoS şüphesi)")
        baglanti_izleyici_baslat(a.baglanti_esik, a.baglanti_araligi, baglanti_geri_cagri, durdu_kontrolu)

    son_temizlik = [time.time()]

    def satir_isle(satir):
        d = satiri_ayristir(satir)
        if not d:
            return
        ip, simdi = d["ip"], time.time()
        sebep = None

        # EN YÜKSEK ÖNCELİK: bal küpü (honeypot) tuzağı. Meşru hiç kimse buraya girmez.
        if not a.honeypot_yok and honeypot_tetiklendi_mi(d["yol"], a.honeypot_yol):
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": "Honeypot tuzağına girdi", "yol": d["yol"]})
            yasak.yasakla(ip, f"Bal küpü (honeypot) tuzağına girdi: {d['yol']} (neredeyse kesin kötü niyetli)")
            return

        # Bilinen kötü/exploit yolu (O(1) set araması)
        if kotu_yol_mu(d["yol"], ek_kotu_yollar):
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": f"Bilinen kötü/exploit yolu: {d['yol'][:120]}", "yol": d["yol"]})
            yasak.yasakla(ip, f"Bilinen kötü/exploit yolu: {d['yol'][:120]}")
            return

        # Önce: gerçekten doğrulanmış arama motoru botu mu? Öyleyse HİÇBİR kurala takılmadan geç.
        if not a.bot_dogrulama_yok:
            durum, bot_adi = bot_dogrulayici.kontrol_et(ip, d["ua"])
            if durum == "guvenilir":
                return
            if durum == "sahte":
                sebep = f"UA '{bot_adi}' iddia ediyor ama ters/ileri DNS doğrulaması BAŞARISIZ (sahte arama motoru botu)"

        if sebep:
            pass
        elif istihbarat is not None and istihbarat.kotu_mu(ip):
            sebep = "IP, herkese açık tehdit istihbaratı listesinde (Spamhaus DROP / blocklist.de)"
        elif (m := ua_supheli_mi(d["ua"])):
            sebep = f"Şüpheli User-Agent: {m} (UA='{d['ua'][:60]}')"
        elif (m := istek_supheli_mi(d["istek"])):
            sebep = f"{m} → {d['istek'][:120]}"
        elif (m := ekstra_kontroller(d["istek"], d["yontem"])):
            sebep = m
        elif d["durum"] == 404 and tarama_oran.kontrol_et(ip, simdi):
            sebep = f"{a.tarama_esik}+ adet 404 / {a.tarama_pencere}sn (dizin/dosya tarama davranışı)"
        elif not a.ua_rotasyon_yok and ua_rotasyon.kontrol_et(ip, d["ua"], simdi):
            sebep = f"{a.ua_rotasyon_esik}+ farklı User-Agent / {a.ua_rotasyon_pencere}sn (proxy/botnet rotasyonu şüphesi)"
        elif not a.yol_patlama_yok and yol_patlama.kontrol_et(ip, d["yol"], simdi):
            sebep = f"{a.yol_patlama_esik}+ farklı yol / {a.yol_patlama_pencere}sn (içerik kazıma/keşif davranışı)"
        elif HASSAS_UC_RX.search(d["yol"]) and d["yontem"] == "POST" and brute_oran.kontrol_et(ip, simdi):
            sebep = f"Hassas uca ({d['yol']}) {a.brute_esik}+ POST / {a.brute_pencere}sn (brute-force şüphesi)"
        elif (not a.referer_zorunlu_yok and HASSAS_UC_RX.search(d["yol"]) and d["yontem"] == "POST"
              and d.get("referer", "-") == "-"):
            # DÜRÜST NOT: Log modunda Host başlığı loglanmadığı için yalnızca Referer'ın VAR
            # olup olmadığına bakılır (proxy modundaki tam host-eşleşmesi burada yapılamaz).
            sebep = f"Hassas uca ({d['yol']}) Referer'sız POST (formu atlayıp doğrudan saldırı şüphesi)"
        elif zamanlama_analizi is not None and zamanlama_analizi.robotik_mi(ip, simdi):
            sebep = "İstekler arasında robotik derecede düzenli zamanlama (bot/otomasyon şüphesi)"
        elif genel_oran.kontrol_et(ip, simdi):
            sebep = f"{a.genel_esik}+ istek / {a.genel_pencere}sn (genel oran sınırı aşıldı)"
        elif not a.referrer_spam_yok and referrer_spam_mi(d["referer"]):
            sebep = f"Bilinen spam-referrer trafiği (analitik/istatistik kirletme amaçlı, referrer='{d['referer'][:80]}')"

        if sebep:
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": sebep, "yol": d["yol"], "ua": d["ua"]})
            yasak.yasakla(ip, sebep)
        elif anomali is not None:
            hedef = d["istek"].partition(" ")[2].rsplit(" HTTP/", 1)[0]
            a_deger = anomali_degerleri(hedef)
            a_puan, a_neden = anomali.puanla(a_deger)
            if a_puan >= anomali.esik:  # log modunda yalnızca kayıt, yasak yok
                olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "ip": ip,
                                           "sebep": f"Anomali (puan {a_puan:.1f}, yalnızca kayıt) → {a_neden}", "yol": hedef})
            elif 0 < d["durum"] < 400:
                anomali.ogren(a_deger)

        if simdi - son_temizlik[0] > 30:
            yasak.suresi_dolanlari_kaldir()
            son_temizlik[0] = simdi

    try:
        canli_izle(yol, satir_isle, durdu_kontrolu)
    except KeyboardInterrupt:
        pass
    print("\nTryban durduruldu.")

if __name__ == "__main__":
    main()
