# Foxy UI catalog (Persian). Same ids as en/ui.ftl. Lines marked "# new" are newer translations that need review.

## Main screen: top bar and status
ui-add = افزودن
ui-add-label = افزودن سرور یا اشتراک
ui-settings = تنظیمات
ui-connection = اتصال
ui-status-empty = هنوز سروری نیست
ui-status-disconnected = قطع
ui-status-connecting = در حال اتصال…
ui-status-connected = متصل
ui-status-error = اتصال برقرار نشد
ui-connect = اتصال
ui-disconnect = قطع اتصال
ui-cancel = لغو
# new
ui-retry = تلاش دوباره
ui-add-server = افزودن سرور
ui-disconnect-from = قطع اتصال از { $name }
ui-change-server = تغییر سرور، فعلی: { $name }
ui-share-server = اشتراک‌گذاری { $name }
ui-share = اشتراک‌گذاری
ui-copy = کپی
# new
ui-copy-address = کپی کامل نشانی { $what }
# new
ui-not-built = هنوز ساخته نشده
## Main screen: no servers yet
ui-empty-title = اولین سرورتان را اضافه کنید
ui-empty-body = اشتراک ارائه‌دهنده، لینک یک سرور یا فایل کانفیگ. همه‌ی پروتکل‌ها به یک شکل اضافه می‌شوند.
ui-add-paste = چسباندن لینک
ui-add-paste-hint = آدرس اشتراک، vless://، ss://، hy2://… · Ctrl+V
ui-add-qr = اسکن کد QR
ui-add-qr-hint = با دوربین یا از روی صفحه
ui-add-file = وارد کردن فایل
ui-add-file-hint = .conf، .ovpn، .json، .yaml، .mobileconfig، .vpn
ui-add-manual = ساختن دستی
ui-add-manual-hint = پروتکل را انتخاب کنید و فرم را پر کنید
ui-add-login = ورود به حساب ارائه‌دهنده
ui-add-login-hint = با حساب ارائه‌دهنده، در مرورگر

## Main screen: stats and addresses
ui-stat-up = ↑ ارسال
ui-stat-ping = پینگ
ui-stat-down = ↓ دریافت
ui-unit-mbps = م‌ب/ث
ui-unit-ms = م‌ث

## Main screen: error
ui-error-server = به سرور دسترسی نشد.
ui-error-local = اتصال شروع نشد.
ui-error-permission = اجازه لازم است.
ui-error-service = به سرویس Foxy دسترسی نیست.
ui-error-blocked = ترافیک مسدود است.
ui-service-lost = ارتباط با سرویس Foxy قطع شد.
ui-details-logs = جزئیات و گزارش‌ها

## Have a problem?
ui-problem-link = مشکلی دارید؟ گزارش‌ها پایین‌تر
ui-problem-title = مشکلی دارید؟
ui-diag-empty-title = هنوز سروری نیست.
# new
ui-diag-empty = برای شروع یک اشتراک، لینک سرور یا فایل کانفیگ اضافه کنید.
ui-diag-off-title = متصل نیستید.
ui-diag-off = برای بررسی وصل شوید، یا گزارش نشست قبلی را پایین ببینید.
ui-diag-connecting-title = در حال اتصال…
# new
ui-diag-on-title = متصل.
# new
ui-diag-on = ترافیک از تانل می‌گذرد.
# new
ui-diag-error-title = اتصال برقرار نشد.
ui-speed-title = تست سرعت
ui-speed-note-tunnel = اندازه‌گیری از طریق تانل
ui-speed-note-direct = اتصال مستقیم، بدون VPN
ui-speed-check = سرعتتان را بسنجید
ui-speed-start = شروع تست سرعت
# new
ui-speed-unavailable = هنوز در دسترس نیست: سرور تستی انتخاب نشده است.
ui-info-title = اطلاعات زنده
ui-info-server = سرور
ui-info-protocol = پروتکل
ui-info-public-ip = IP عمومی
ui-info-interface = رابط
ui-info-mtu = MTU
ui-info-dns = DNS
# new
ui-info-traffic-mode = حالت ترافیک
# new
ui-info-routing = مسیریابی
ui-info-latency = تأخیر / افت
ui-info-session = نشست
# new
ui-traffic-tun = TUN · کل سیستم
ui-logs-view = دیدن گزارش‌ها
ui-logs-export = خروجی گزارش‌ها

## Countries
# Generated: every ISO 3166-1 alpha-2 code from CLDR via Windows' ICU (C:\Windows\System32\icu.dll,
# uloc_getISOCountries + uloc_getDisplayCountry("und_XX", "en"/"fa") through Python ctypes); Persian with the
# hamza above (U+0654) dropped. LAN is hand-written.
ui-country-ad = آندورا
ui-country-ae = امارات متحده عربی
ui-country-af = افغانستان
ui-country-ag = آنتیگوا و باربودا
ui-country-ai = آنگویلا
ui-country-al = آلبانی
ui-country-am = ارمنستان
ui-country-ao = آنگولا
ui-country-aq = جنوبگان
ui-country-ar = آرژانتین
ui-country-as = ساموآی امریکا
ui-country-at = اتریش
ui-country-au = استرالیا
ui-country-aw = آروبا
ui-country-ax = جزایر آلاند
ui-country-az = جمهوری آذربایجان
ui-country-ba = بوسنی و هرزگوین
ui-country-bb = باربادوس
ui-country-bd = بنگلادش
ui-country-be = بلژیک
ui-country-bf = بورکینافاسو
ui-country-bg = بلغارستان
ui-country-bh = بحرین
ui-country-bi = بوروندی
ui-country-bj = بنین
ui-country-bl = سن بارتلمی
ui-country-bm = برمودا
ui-country-bn = برونئی
ui-country-bo = بولیوی
ui-country-bq = جزایر کارائیب هلند
ui-country-br = برزیل
ui-country-bs = باهاما
ui-country-bt = بوتان
ui-country-bv = جزیره بووه
ui-country-bw = بوتسوانا
ui-country-by = بلاروس
ui-country-bz = بلیز
ui-country-ca = کانادا
ui-country-cc = جزایر کوکوس
ui-country-cd = کنگو - کینشاسا
ui-country-cf = جمهوری افریقای مرکزی
ui-country-cg = کنگو - برازویل
ui-country-ch = سوئیس
ui-country-ci = ساحل عاج
ui-country-ck = جزایر کوک
ui-country-cl = شیلی
ui-country-cm = کامرون
ui-country-cn = چین
ui-country-co = کلمبیا
ui-country-cr = کاستاریکا
ui-country-cu = کوبا
ui-country-cv = کیپ‌ورد
ui-country-cw = کوراسائو
ui-country-cx = جزیره کریسمس
ui-country-cy = قبرس
ui-country-cz = جمهوری چک
ui-country-de = آلمان
ui-country-dj = جیبوتی
ui-country-dk = دانمارک
ui-country-dm = دومینیکا
ui-country-do = جمهوری دومینیکن
ui-country-dz = الجزایر
ui-country-ec = اکوادور
ui-country-ee = استونی
ui-country-eg = مصر
ui-country-eh = EH
ui-country-er = اریتره
ui-country-es = اسپانیا
ui-country-et = اتیوپی
ui-country-fi = فنلاند
ui-country-fj = فیجی
ui-country-fk = جزایر فالکلند
ui-country-fm = میکرونزی
ui-country-fo = جزایر فارو
ui-country-fr = فرانسه
ui-country-ga = گابن
ui-country-gb = بریتانیا
ui-country-gd = گرنادا
ui-country-ge = گرجستان
ui-country-gf = گویان فرانسه
ui-country-gg = گرنزی
ui-country-gh = غنا
ui-country-gi = جبل‌الطارق
ui-country-gl = گرینلند
ui-country-gm = گامبیا
ui-country-gn = گینه
ui-country-gp = گوادلوپ
ui-country-gq = گینه استوایی
ui-country-gr = یونان
ui-country-gs = جزایر جورجیای جنوبی و ساندویچ جنوبی
ui-country-gt = گواتمالا
ui-country-gu = گوام
ui-country-gw = گینه بیسائو
ui-country-gy = گویان
ui-country-hk = هنگ‌کنگ، منطقۀ ویژۀ اداری چین
ui-country-hm = جزیره هرد و جزایر مک‌دونالد
ui-country-hn = هندوراس
ui-country-hr = کرواسی
ui-country-ht = هائیتی
ui-country-hu = مجارستان
ui-country-id = اندونزی
ui-country-ie = ایرلند
ui-country-il = اسرائیل
ui-country-im = جزیره من
ui-country-in = هند
ui-country-io = قلمرو بریتانیا در اقیانوس هند
ui-country-iq = عراق
ui-country-ir = ایران
ui-country-is = ایسلند
ui-country-it = ایتالیا
ui-country-je = جرزی
ui-country-jm = جامائیکا
ui-country-jo = اردن
ui-country-jp = ژاپن
ui-country-ke = کنیا
ui-country-kg = قرقیزستان
ui-country-kh = کامبوج
ui-country-ki = کیریباتی
ui-country-km = کومور
ui-country-kn = سنت کیتس و نویس
ui-country-kp = کره شمالی
ui-country-kr = کره جنوبی
ui-country-kw = کویت
ui-country-ky = جزایر کِیمن
ui-country-kz = قزاقستان
ui-country-la = لائوس
ui-country-lb = لبنان
ui-country-lc = سنت لوسیا
ui-country-li = لیختن‌اشتاین
ui-country-lk = سری‌لانکا
ui-country-lr = لیبریا
ui-country-ls = لسوتو
ui-country-lt = لیتوانی
ui-country-lu = لوکزامبورگ
ui-country-lv = لتونی
ui-country-ly = لیبی
ui-country-ma = مراکش
ui-country-mc = موناکو
ui-country-md = مولداوی
ui-country-me = مونته‌نگرو
ui-country-mf = سنت مارتین
ui-country-mg = ماداگاسکار
ui-country-mh = جزایر مارشال
ui-country-mk = مقدونیه شمالی
ui-country-ml = مالی
ui-country-mm = میانمار (برمه)
ui-country-mn = مغولستان
ui-country-mo = ماکائو، منطقۀ ویژۀ اداری چین
ui-country-mp = جزایر ماریانای شمالی
ui-country-mq = مارتینیک
ui-country-mr = موریتانی
ui-country-ms = مونت‌سرات
ui-country-mt = مالت
ui-country-mu = موریس
ui-country-mv = مالدیو
ui-country-mw = مالاوی
ui-country-mx = مکزیک
ui-country-my = مالزی
ui-country-mz = موزامبیک
ui-country-na = نامیبیا
ui-country-nc = کالدونیای جدید
ui-country-ne = نیجر
ui-country-nf = جزیره نورفولک
ui-country-ng = نیجریه
ui-country-ni = نیکاراگوئه
ui-country-nl = هلند
ui-country-no = نروژ
ui-country-np = نپال
ui-country-nr = نائورو
ui-country-nu = نیوئه
ui-country-nz = نیوزیلند
ui-country-om = عمان
ui-country-pa = پاناما
ui-country-pe = پرو
ui-country-pf = پلی‌نزی فرانسه
ui-country-pg = پاپوا گینه نو
ui-country-ph = فیلیپین
ui-country-pk = پاکستان
ui-country-pl = لهستان
ui-country-pm = سن پیر و میکلن
ui-country-pn = جزایر پیت‌کرن
ui-country-pr = پورتوریکو
ui-country-ps = دولت خودمختار فلسطین
ui-country-pt = پرتغال
ui-country-pw = پالائو
ui-country-py = پاراگوئه
ui-country-qa = قطر
ui-country-re = رئونیون
ui-country-ro = رومانی
ui-country-rs = صربستان
ui-country-ru = روسیه
ui-country-rw = رواندا
ui-country-sa = عربستان سعودی
ui-country-sb = جزایر سلیمان
ui-country-sc = سیشل
ui-country-sd = سودان
ui-country-se = سوئد
ui-country-sg = سنگاپور
ui-country-sh = سنت هلن
ui-country-si = اسلوونی
ui-country-sj = اسوالبارد و جان‌ماین
ui-country-sk = اسلواکی
ui-country-sl = سیرالئون
ui-country-sm = سان‌مارینو
ui-country-sn = سنگال
ui-country-so = سومالی
ui-country-sr = سورینام
ui-country-ss = سودان جنوبی
ui-country-st = سائوتومه و پرینسیپ
ui-country-sv = السالوادور
ui-country-sx = سنت مارتن
ui-country-sy = سوریه
ui-country-sz = اسواتینی
ui-country-tc = جزایر تورکس و کایکوس
ui-country-td = چاد
ui-country-tf = سرزمین‌های جنوب فرانسه
ui-country-tg = توگو
ui-country-th = تایلند
ui-country-tj = تاجیکستان
ui-country-tk = توکلائو
ui-country-tl = تیمور-لسته
ui-country-tm = ترکمنستان
ui-country-tn = تونس
ui-country-to = تونگا
ui-country-tr = ترکیه
ui-country-tt = ترینیداد و توباگو
ui-country-tv = تووالو
ui-country-tw = تایوان
ui-country-tz = تانزانیا
ui-country-ua = اوکراین
ui-country-ug = اوگاندا
ui-country-um = جزایر دورافتاده ایالات متحده
ui-country-us = ایالات متحده
ui-country-uy = اروگوئه
ui-country-uz = ازبکستان
ui-country-va = واتیکان
ui-country-vc = سنت وینسنت و گرنادین
ui-country-ve = ونزوئلا
ui-country-vg = جزایر ویرجین بریتانیا
ui-country-vi = جزایر ویرجین ایالات متحده
ui-country-vn = ویتنام
ui-country-vu = وانواتو
ui-country-wf = والیس و فوتونا
ui-country-ws = ساموآ
ui-country-ye = یمن
ui-country-yt = مایوت
ui-country-za = افریقای جنوبی
ui-country-zm = زامبیا
ui-country-zw = زیمبابوه
ui-country-lan = شبکه‌ی شما

## Add sheet
ui-add-title = افزودن
ui-back = بازگشت
ui-close = بستن
ui-add-intro = اشتراک ارائه‌دهنده، لینک یک سرور یا فایل کانفیگ. همه‌ی پروتکل‌ها به یک شکل اضافه می‌شوند.
ui-add-paste-menu-hint = آدرس اشتراک، لینک اشتراک‌گذاری یا متن کانفیگ
ui-paste-label = لینک، آدرس اشتراک یا متن کانفیگ
ui-paste-placeholder = اینجا بچسبانید (Ctrl+V)
ui-paste-clipboard = چسباندن از کلیپ‌بورد
ui-paste-waiting = منتظر چیزی برای چسباندن
# new
ui-paste-detecting = در حال تشخیص…
ui-paste-sub-found = لینک اشتراک · { $count } سرور پیدا شد
ui-paste-links-found = { $count } لینک اشتراک‌گذاری · { $servers } سرور
# new
ui-paste-link-one = لینک { $proto } · ۱ سرور
# new
ui-paste-config-one = کانفیگ { $proto } · ۱ سرور
ui-paste-unknown = شناخته نشد
ui-paste-unknown-title = این شبیه سرور یا اشتراک نیست
# new
ui-paste-unknown-body = Foxy آدرس‌های اشتراک (فهرست base64، Clash، sing-box، SIP008، Foxy JSON)، لینک‌های اشتراک‌گذاری (vless، vmess، trojan، ss، hy2، tuic) و متن کانفیگ (WireGuard، AmneziaWG، OpenVPN) را می‌خواند.
ui-sub-found = اشتراک پیدا شد
ui-sub-badge = اشتراک
ui-sub-servers = سرورها
ui-sub-data-left = حجم باقی‌مانده
# new
ui-sub-expires = انقضا تا
ui-sub-name = نام
ui-sub-update = به‌روزرسانی

# USUB: login, links, provider notices, account, server display
usub-login-address = نشانی ارائه‌دهنده
usub-login-address-ph = example.com یا پیوند ورود
usub-login-address-hint = فاکسی از ارائه‌دهنده می‌پرسد چطور وارد شوید، سپس صفحهٔ آن را در مرورگر باز می‌کند. گذرواژهٔ شما هرگز از فاکسی نمی‌گذرد.
usub-login-next = بعدی
usub-login-checking = در حال بررسی ارائه‌دهنده…
usub-login-confirm = ورود شما در این نشانی است
usub-login-ascii = نوشته‌شده به شکل { $host }
usub-login-key = کلید ارائه‌دهنده { $fp }
usub-login-label = نامی برای این ورود
usub-login-label-ph = اختیاری، مثلاً کار
usub-login-continue = ادامه در مرورگر
usub-login-waiting = ورود را در مرورگر کامل کنید
usub-login-waiting-d = پس از پایان، فاکسی به اینجا برمی‌گردد. انتظار پس از ۱۰ دقیقه تمام می‌شود.
usub-login-finishing = در حال گرفتن سرورها…
usub-login-failed = ورود انجام نشد: { $error }
usub-login-timeout = ورود بیش از حد طول کشید.
usub-login-cancelled = ورود لغو شد.
usub-login-retry = تلاش دوباره
usub-login-host-q = به‌جای آن به { $host } وارد می‌شوید؟
usub-import-from = از { $host }
usub-import-key = امضاشده با کلید ارائه‌دهنده { $fp }
usub-logged-out = خارج شده
usub-logged-out-d = سرورها می‌مانند، اما تا دوباره وارد نشوید به‌روز نمی‌شوند.
usub-login-again = ورود دوباره
usub-logout = خروج از حساب
usub-logout-d = این ورود را نزد ارائه‌دهنده پایان می‌دهد. سرورها تا حذف اشتراک می‌مانند.
usub-key-changed = کلید ارائه‌دهنده عوض شد
usub-key-changed-d = ارائه‌دهنده اکنون با کلید دیگری امضا می‌کند و به‌روزرسانی‌ها متوقف شده‌اند. فقط اگر انتظارش را داشتید تأیید کنید.
usub-key-old = قبلی: { $fp }
usub-key-new = جدید: { $fp }
usub-key-confirm = تأیید کلید جدید
usub-moved = منتقل شد به { $host }
usub-undo = برگرداندن
usub-plan = طرح
usub-state = وضعیت
usub-state-active = فعال
usub-state-expired = منقضی شده
usub-state-limited = حجم تمام شده
usub-state-disabled = غیرفعال
usub-devices = دستگاه‌ها
usub-devices-n = { $used } از { $total }
usub-renew = تمدید
usub-panel = صفحهٔ حساب
usub-support = پشتیبانی
usub-dismiss = بستن
usub-status-recommended = پیشنهادی
usub-status-deprecated = در حال کنار رفتن
usub-status-maintenance = در دست تعمیر
usub-status-new = جدید
usub-load = ٪{ $p }
usub-load-a11y = بار سرور { $p } درصد
usub-members = { $n ->
        [one] { $n } سرور
       *[other] { $n } سرور
    }
usub-unusable = اتصال ممکن نیست: { $reason }
usub-tags-all = همه
usub-entry-exit = ورود از { $entry }، خروج از { $exit }
usub-filter-tag = برچسب
usub-all-tags = همه برچسب‌ها
usub-login-return = وارد شدید. به Foxy برگردید.
ui-update-provider = هر { $hours } ساعت (ارائه‌دهنده)
# new
ui-update-default = زمان‌بندی ارائه‌دهنده
ui-update-hourly = هر ساعت
ui-update-6h = هر ۶ ساعت
ui-update-daily = روزانه
ui-update-manual = دستی
ui-servers-found = سرورهای پیدا شده
ui-links-later = نام، آدرس و تنظیمات را بعداً با ویرایش سرور می‌توانید تغییر دهید.
ui-add-to = افزودن به
ui-my-servers = سرورهای من
ui-add-subscription = افزودن اشتراک
# new
ui-add-n-servers = افزودن { $count } سرور
ui-add-one-server = افزودن سرور
# new
ui-adding = در حال افزودن…
ui-days = { $count } روز
ui-new-group = گروه جدید…
ui-file-drop = فایل کانفیگ را اینجا رها کنید
ui-or = یا
ui-file-choose = انتخاب فایل
ui-file-change = تغییر
ui-file-read = فایل خوانده شد
# new
ui-file-summary = { $size } · { $protocol } · { $count } سرور
# new
ui-file-too-big = این فایل بزرگ‌تر از { $limit } است؛ برای فایل کانفیگ خیلی بزرگ است.
# new
ui-file-not-text = این فایل متنی نیست، پس نمی‌تواند فایل کانفیگ باشد.
# new
ui-file-signin = اطلاعات ورود در اولین اتصال پرسیده و در پایگاه‌داده‌ی Foxy نگه داشته می‌شود.
ui-manual-intro = یک پروتکل انتخاب کنید. مرحله‌ی بعد فرمی با همه‌ی امکانات آن پروتکل است.
ui-proto-proxy = پروتکل‌های پراکسی
ui-proto-vpn = تانل‌های VPN
ui-proto-system = VPNهای سیستمی
ui-proto-l2tp-desc = کلید مشترک · نه روی اپل
ui-proto-pptp-desc = قدیمی · نه روی اپل
ui-proto-choose = یک پروتکل انتخاب کنید
ui-proto-continue = ادامه با { $protocol }
ui-size-b = { $n } ب
ui-size-kb = { $n } ک‌ب
ui-size-mb = { $n } م‌ب

## Server sheet
ui-servers-title = سرورها
ui-servers-dialog = انتخاب سرور
ui-groups = گروه‌ها
ui-filter-protocol = پروتکل
ui-filter-country = کشور
ui-all-protocols = همه‌ی پروتکل‌ها
ui-all-countries = همه‌ی کشورها
ui-test-latency = تست تأخیر
ui-test-latency-with = تست تأخیر با
ui-lat-tcp = TCP connect
ui-lat-tcp-hint = سریع؛ نه برای پروتکل‌های فقط UDP (WireGuard، Hysteria2، TUIC)
ui-lat-icmp = ICMP ping
ui-lat-icmp-hint = رفت‌وبرگشت خام شبکه
# new
ui-lat-http = تأخیر واقعی (HTTP)
ui-lat-http-hint = درخواست کامل از طریق تانل
ui-sort-servers = مرتب‌سازی سرورها
ui-sort-by = مرتب‌سازی بر اساس
ui-sort-provider = ترتیب ارائه‌دهنده
ui-sort-lat-up = تأخیر، کم به زیاد
ui-sort-lat-down = تأخیر، زیاد به کم
ui-sort-name-up = نام، الف تا ی
ui-sort-name-down = نام، ی تا الف
ui-sort-load-up = بار، کم به زیاد
ui-no-match = هیچ سروری با این فیلترها جور نیست.
ui-clear-filters = پاک کردن فیلترها
# new
ui-server-options = گزینه‌های { $name }
# new
ui-group-options = گزینه‌های گروه { $name }
ui-server-actions = { $name } · کارهای سرور
ui-group-actions = کارهای گروه
ui-act-test = تست تأخیر
ui-act-edit = ویرایش
ui-act-dup-edit = تکثیر و ویرایش
ui-act-dup = تکثیر
ui-act-move = انتقال به گروه
ui-act-delete = حذف
ui-act-update = به‌روزرسانی اکنون
ui-act-share-group = اشتراک‌گذاری گروه
ui-act-share-sub = اشتراک‌گذاری اشتراک
ui-act-delete-group = حذف گروه
ui-act-delete-sub = حذف اشتراک
# new
ui-delete-server-q = { $name } حذف شود؟ این کار برگشت‌پذیر نیست.
# new
ui-delete-sub-q = { $name } و سرورهایش حذف شوند؟ این کار برگشت‌پذیر نیست.
# new
ui-disconnect-first = اول قطع کنید
# new
ui-lat-testing = در حال تست…
# new
ui-lat-timeout = بدون پاسخ
ui-lat-tag-tcp = TCP
ui-lat-tag-icmp = ICMP
ui-lat-tag-http = HTTP
ui-lat-queued = در صف
ui-lat-engine-failed = خطای موتور
ui-lat-stop = توقف تست
# a footnote under the server list while a row shows a TCP* or ICMP* result
ui-lat-partial-note = * TCP/ICMP: سرور پاسخ می‌دهد؛ تست کامل پروکسی نیست
# a TCP* / ICMP* result for screen readers; $method is ui-lat-tag-tcp or ui-lat-tag-icmp
ui-lat-partial-a11y = { $ms } میلی‌ثانیه، فقط { $method }: سرور پاسخ می‌دهد؛ تست کامل پروکسی نیست
# new
ui-current = سرور فعلی
# new
ui-busy = در حال انجام…
# new
ui-updating = در حال به‌روزرسانی { $name }…
# new
ui-fail-dup = کپی { $name } ساخته نشد.
# new
ui-fail-delete = { $name } حذف نشد.
# new
ui-fail-update = { $name } به‌روزرسانی نشد.
# new
ui-fail-lat-method = روش تست تأخیر ذخیره نشد.

## More settings
# new
ui-set-connection = اتصال
# new
ui-set-strict-route = مسیریابی سخت‌گیرانه
    .help = همهٔ درخواست‌های DNS و کل ترافیک را داخل تانل نگه می‌دارد. فقط وقتی خاموشش کنید که برنامهٔ دیگری (VirtualBox یا ابزار هات‌اسپات) کار نکند: آن‌وقت ویندوز از DNS شبکهٔ شما هم می‌پرسد، پس ارائه‌دهندهٔ اینترنت نام‌هایی را که جست‌وجو می‌کنید می‌بیند، و IPv6 ممکن است بیرون از تانل برود.
# new
notice-server-removed = ارائه‌دهنده { $name } را در به‌روزرسانی اخیر حذف کرد.
    .connected = ارائه‌دهنده { $name } را در به‌روزرسانی اخیر حذف کرد. تا وقتی قطع نکنید متصل می‌مانید.
# new
ui-set-server-resolver = پیدا کردن آدرس سرور
# new
ui-set-server-resolver-hint = Foxy پیش از اتصال، آدرس IP سرورها را این‌طور پیدا می‌کند. حالت رمزنگاری‌شده نام سرورها را از شبکهٔ شما پنهان می‌کند؛ اگر کار نکند، Foxy از DNS سیستم استفاده می‌کند و به شما خبر می‌دهد.
# new
ui-set-resolver-system = DNS سیستم
# new
ui-set-resolver-encrypted = DNS رمزنگاری‌شده (DoH)
# new
ui-set-resolver-url = آدرس DoH
# new
error-doh-url = یک آدرس https:// وارد کنید، مثلاً https://1.1.1.1/dns-query.
# new
notice-server-dns-fallback = DNS رمزنگاری‌شده جواب نداد، پس آدرس سرور با DNS سیستم پیدا شد.
# new
diag-dns-failed = آدرس سرور پیدا نشد. اتصال اینترنت را بررسی کنید یا در تنظیمات، «پیدا کردن آدرس سرور» را عوض کنید.

## Server editor
# new
ui-ed-edit = ویرایش سرور
ui-ed-new = سرور جدید
ui-ed-copy-of = کپی { $name }
ui-ed-copy-name = { $name } (کپی)
ui-ed-copy-banner = کپی یک سرور اشتراکی. تغییرات با { $sub } همگام نمی‌شوند.
ui-ed-copy-group = گروه‌های اشتراکی فقط‌خواندنی‌اند، پس کپی به یکی از گروه‌های شما می‌رود.
ui-ed-no-form = این پروتکل در این نسخه ویرایش‌پذیر نیست.
ui-ed-protocols = پروتکل‌ها
ui-ed-back-to = بازگشت به { $page }
ui-ed-more = کارهای بیشتر
ui-ed-actions = کارهای سرور
ui-ed-breadcrumb = مسیر
ui-ed-server = سرور
ui-ed-name = نام
ui-ed-name-ph = مثلاً Frankfurt 1
ui-ed-unnamed = سرور بی‌نام
ui-ed-group = گروه
ui-ed-connection = اتصال
ui-ed-overrides = تنظیمات اختصاصی
ui-ed-reference = مرجع:
ui-ed-generate-uuid = ساخت UUID
ui-ed-generate-keys = ساخت جفت کلید
ui-ed-keys-made = جفت کلید تازه ساخته شد. کلید عمومی زیر را برای مدیر سرور بفرستید. کلید خصوصی روی همین دستگاه می‌ماند.
ui-ed-public-key = کلید عمومی
ui-ed-clear = پاک کردن { $field }
ui-ed-secret-ph = تنظیم نشده
ui-ed-masked = پنهان است. برای نمایش و ویرایش Enter را بزنید.
ui-ed-show = نمایش { $field }
ui-ed-hide = پنهان کردن { $field }
ui-ed-copy-field = کپی { $field }
ui-ed-required = { $field } لازم است.
ui-ed-remove = حذف { $item }
ui-ed-add-item = افزودن
ui-ed-add-rule = افزودن قانون
ui-ed-rule = قانون { $n }
ui-ed-match = نوع تطبیق
ui-ed-value = مقدار
ui-ed-action = اقدام
ui-ed-everything-else = بقیهٔ ترافیک
ui-ed-global = تنظیمات کلی
ui-ed-override = تنظیم اختصاصی برای این سرور
ui-ed-override-d = خاموش کنید تا دوباره از { $from } استفاده شود.
ui-ed-override-note = از { $from } شروع شد. تغییرات شما فقط روی این سرور اعمال می‌شود و تغییرات بعدی آن‌جا را دنبال نمی‌کند.
ui-ed-overridden = اختصاصی
ui-ed-from-global = از تنظیمات کلی
ui-ed-from-group = از { $group }
ui-ed-n-rules = { $n } قانون
ui-ed-n-servers = { $n } سرور
ui-ed-ctx-hint = برای باز کردن و بازنشانی Shift+F10 را بزنید.
ui-ed-to-fill = { $n } فیلد برای پر کردن
ui-ed-issues = { $n } مشکل
ui-ed-test = تست
ui-ed-testing = تست تنظیمات ذخیره‌نشده…
ui-ed-test-ok = { $ms } م‌ث
ui-ed-test-failed = تست ناموفق
ui-ed-save = ذخیره
ui-ed-add = افزودن سرور
ui-ed-dismiss = بستن
ui-ed-why = چرا؟
ui-ed-hide-why = پنهان کردن جزئیات
ui-ed-open-section = باز کردن تنظیمات { $section }
ui-ed-open = باز کردن
ui-ed-reset = بازنشانی { $section }
ui-ed-reset-d = بازگشت به پیش‌فرض‌های پروتکل
ui-ed-duplicate = تکثیر
ui-ed-delete = حذف سرور
ui-ed-discard-q = تغییرات کنار گذاشته شود؟
ui-ed-discard-d = تغییرات { $name } ذخیره نشده‌اند و از دست می‌روند.
ui-ed-discard = کنار گذاشتن
ui-ed-keep = ادامهٔ ویرایش

## Group editor
# new
ui-grp-new = گروه جدید
# new
ui-grp-edit = ویرایش گروه
# new
ui-grp-edit-sub = ویرایش اشتراک
# new
ui-grp-badge = گروه
# new
ui-grp-badge-sub = اشتراک
# new
ui-grp-name-ph = مثلاً کار
# new
ui-grp-name-sub-hint = در ابتدا عنوان ارائه‌دهنده است.
# new
ui-grp-builtin-hint = گروه داخلی برای سرورهای بی‌گروه. می‌شود نامش را عوض کرد، نه حذفش.
# new
ui-grp-name-required = نام لازم است.
# new
ui-grp-url = آدرس
# new
ui-grp-url-hint = معمولاً توکن حساب شما را دارد.
# new
ui-grp-url-https = از آدرس https:// استفاده کنید.
# new
ui-grp-ms = یک عدد صحیح به میلی‌ثانیه وارد کنید.
# new
ui-grp-update = به‌روزرسانی
# new
ui-grp-every-h = هر { $hours } ساعت
# new
ui-grp-upd-provider = ارائه‌دهنده ({ $hours } ساعت)
# new
ui-grp-fetch = دریافت از طریق
# new
ui-grp-fetch-direct = مستقیم
# new
ui-grp-fetch-current = اتصال فعلی
# new
ui-grp-fetch-server = یک سرور مشخص…
# new
ui-grp-fetch-server-l = سرور
# new
ui-grp-fetch-pick = یک سرور انتخاب کنید
# new
ui-grp-last-error = آخرین به‌روزرسانی ناموفق بود: { $error }
# new
ui-grp-updating = در حال به‌روزرسانی…
# new
ui-grp-update-failed = به‌روزرسانی ناموفق بود.
# new
ui-grp-servers = سرورها
# new
ui-grp-managed = { $n } · مدیریت با { $name }
# new
ui-grp-no-servers = بدون سرور
# new
ui-grp-auto = خودکار (کمترین تأخیر)
# new
ui-grp-auto-show = نمایش «خودکار» در این گروه
# new
ui-grp-auto-show-d = شبه‌سروری که به سریع‌ترین سرور این گروه وصل می‌شود.
# new
ui-auto-fastest = سریع‌ترین الان: { $name }
# new
ui-auto-through = از طریق { $name }
# new
ui-auto-untested = برای رتبه‌بندی سرورها، تأخیر را تست کنید
# new
ui-grp-retest = تست دوباره
# new
ui-grp-retest-5 = هر ۵ دقیقه
# new
ui-grp-retest-15 = هر ۱۵ دقیقه
# new
ui-grp-retest-30 = هر ۳۰ دقیقه
# new
ui-grp-retest-connect = فقط هنگام اتصال
# new
ui-grp-switch = تعویض اگر سریع‌تر بود (م‌ث)
# new
ui-grp-danger = منطقهٔ خطر
# new
ui-grp-delete = حذف گروه
# new
ui-grp-delete-sub = حذف اشتراک
# new
ui-grp-used-of = { $used } از { $total } گ‌ب مصرف شده
# new
ui-grp-used = { $used } گ‌ب مصرف شده
# new
ui-grp-left = { $left } گ‌ب مانده
# new
ui-grp-data-used = حجم مصرفی
# new
ui-grp-expires = انقضا
# new
ui-grp-updated = به‌روزرسانی
# new
ui-grp-expires-in = { $days } روز دیگر ·
# new
ui-grp-mins-ago = { $n } دقیقه پیش
# new
ui-gb = { $n } گ‌ب
# new
ui-grp-hours-ago = { $n } ساعت پیش
# new
ui-grp-days-ago = { $n } روز پیش
# new
ui-usage-of = { $used } از { $total } گ‌ب
# new
ui-usage-days-left = { $days } روز مانده
# new
ui-usage-until = تا { $date }
# new
ui-usage-expired = منقضی شد { $date }
# new
ui-usage-updated = { $ago } به‌روز شد
# new
ui-usage-failed = آخرین به‌روزرسانی ناموفق بود
# new
ui-grp-updated-n = { $ago } · { $n } سرور
# new
ui-grp-provider-page = صفحهٔ ارائه‌دهنده ↗
# new
ui-grp-support = پشتیبانی ↗
# new
ui-grp-provider = { $name } (ارائه‌دهنده)
# new
ui-grp-override = تنظیم اختصاصی برای این گروه
# new
ui-grp-override-d = خاموش کنید تا از { $from } استفاده شود. سرورها هنوز می‌توانند تنظیم خودشان را داشته باشند.
# new
ui-grp-override-note = از { $from } شروع شد. برای همهٔ سرورهای این گروه اعمال می‌شود مگر سروری تنظیم خودش را داشته باشد. تغییرات بعدی { $from } را دنبال نمی‌کند.
# new
ui-grp-members-note = برای جابه‌جایی بکشید یا از { $menu } استفاده کنید. فهرست سرورها با «ترتیب ارائه‌دهنده» همین ترتیب را نشان می‌دهد.
# new
ui-grp-members-menu = منوی ردیف
# new
ui-grp-members-sub = این فهرست را ارائه‌دهنده مدیریت می‌کند و با به‌روزرسانی اشتراک عوض می‌شود.
# new
ui-grp-row-actions = گزینه‌های { $name }
# new
ui-grp-add-server = افزودن سرور
# new
ui-grp-move-up = بالا بردن
# new
ui-grp-move-down = پایین بردن
# new
ui-grp-move-to = انتقال به گروه…
# new
ui-grp-remove = حذف از گروه
# new
ui-grp-remove-d = به «سرورهای من» منتقل می‌شود.
# new
ui-grp-create = ساختن گروه
# new
ui-grp-del-q = { $name } حذف شود؟
# new
ui-grp-del-what = { $n ->
        [1] با سرورش چه شود؟
       *[other] با { $n } سرورش چه شود؟
    }
# new
ui-grp-del-sub-q = اشتراک { $name } حذف شود؟
# new
ui-grp-del-sub-d = { $n ->
        [1] سرور آن پاک می‌شود.
       *[other] { $n } سرور آن پاک می‌شوند.
    } می‌توانید اشتراک را دوباره با آدرسش اضافه کنید.
# new
ui-grp-move-mine = انتقال به «سرورهای من»
# new
ui-grp-del-too = آن‌ها هم حذف شوند
# new
ui-grp-del-both = حذف گروه و سرورها
# new
ui-fail-move = { $name } منتقل نشد.
# new
ui-grp-fetch-pick-req = سروری را برای دریافت انتخاب کنید.

## Settings
# new
ui-set-search = جست‌وجوی تنظیمات
# new
ui-set-search-clear = پاک کردن جست‌وجو
# new
ui-set-matches = { $count } نتیجه
# new
ui-set-no-match = تنظیمی با این پیدا نشد. جست‌وجو نام گزینه‌ها را هم می‌گردد، مثل { $a } یا { $b }.
# new
ui-set-off = خاموش
# new
ui-set-auto-connect = اتصال خودکار هنگام اجرا
# new
ui-set-ac-last = آخرین سرور
# new
ui-set-ac-auto = خودکار (کمترین تأخیر)
# new
ui-set-ac-server = یک سرور مشخص…
# new
ui-set-ac-server-pick = سرور
# new
ui-set-start-on-login = اجرا هنگام ورود
# new
ui-set-failover = جایگزینی خودکار
# new
ui-set-fo-group = همان گروه
# new
ui-set-fo-anywhere = هر جا
# new
ui-set-failover-hint = وقتی اتصال قطع شد، به بهترین سرور بعدی برو.
# new
ui-set-failover-after = پس از تلاش ناموفق
# new
ui-set-kill-switch = کلید قطع
# new
ui-set-kill-switch-hint = وقتی VPN قطع شد، همه‌ی ترافیک را مسدود کن.
# new
ui-set-ks-lan = اجازه‌ی LAN هنگام مسدودی
# new
ui-set-ks-lan-hint = چاپگر، NAS و مودم در دسترس می‌مانند.
# new
ui-set-ks-boot = مسدود کردن پیش از اولین اتصال
# new
ui-set-ks-boot-hint = از ورود تا بالا آمدن VPN. هیچ چیز بی‌حفاظ خارج نمی‌شود.
# new
ui-set-strict-route-hint = همه‌ی پرس‌وجوهای DNS و همه‌ی ترافیک را در تانل نگه می‌دارد. فقط وقتی برنامه‌ی دیگری کار نکرد خاموشش کنید.
# new
ui-set-ks-on = کلید قطع روشن است. هر وقت VPN قطع باشد ترافیک مسدود می‌شود.
# new
ui-set-mode-now = حالت ترافیک اکنون { $mode } است.
# new
ui-set-mode-now-reconnect = حالت ترافیک اکنون { $mode } است. اتصال دوباره به { $name }.
# new
ui-set-undo = واگرد
# new
ui-set-dismiss = بستن
# new
ui-set-network = پیش‌فرض‌های شبکه
# new
ui-set-network-note = گروه‌ها و سرورها می‌توانند این‌ها را جایگزین کنند.
# new
ui-set-dns-system = DNS سیستم
# new
ui-set-dns-more = { $first } + { $n } مورد دیگر
# new
ui-set-routing-sum = { $rules } قانون · { $sets } مجموعه قانون
# new
ui-set-rule-sets = مجموعه‌های قانون
# new
ui-set-rule-sets-hint = مجموعه‌های قانون فقط این‌جا مدیریت می‌شوند. قانون‌های گروه و سرور با نوع «مجموعه قانون» به نامشان اشاره می‌کنند.
# new
ui-set-rs-name = نام
# new
ui-set-rs-url = آدرس
# new
ui-set-rs-update = به‌روزرسانی
# new
ui-set-rs-import = وارد کردن مجموعه قانون از آدرس
# new
ui-set-rs-hours = هر { $n } ساعت
# new
ui-set-rs-hourly = ساعتی
# new
ui-set-rs-daily = روزانه
# new
ui-set-rs-weekly = هفتگی
# new
ui-set-rs-manual = دستی
# new
ui-set-rs-sum = { $url } · { $update }
# new
ui-set-rs-used = استفاده در
# new
ui-set-rs-used-n = { $n } قانون
# new
ui-set-rs-fetch = دانلود
# new
ui-set-rs-fetch-v = با sing-box هنگام شروع اتصال، سپس طبق بازه‌ی به‌روزرسانی
# new
ui-set-rs-update-now = به‌روزرسانی اکنون
# new
ui-set-rs-update-now-d = همین حالا برای بررسی دانلود می‌شود. sing-box در اتصال بعدی نسخه‌ی خودش را دانلود می‌کند.
# new
ui-set-rs-updated = آخرین بررسی
# new
ui-set-rs-contents = محتوا
# new
ui-set-rs-rules = { $n } قانون
# new
ui-set-rs-never = هنوز دانلود نشده
# new
ui-set-rs-updating = در حال دانلود…
# new
ui-set-rs-remove = حذف
# new
ui-set-rs-new = new-rule-set
# new
ui-set-proxy = پراکسی محلی
# new
ui-set-ports = پورت‌ها
# new
ui-set-ports-mixed = ترکیبی
# new
ui-set-ports-separate = جدا
# new
ui-set-ports-hint = SOCKS5 و HTTP هر کدام پورت خودشان را دارند.
# new
ui-set-ports-hint-Mixed = یک پورت هم به SOCKS5 و هم به HTTP پاسخ می‌دهد.
# new
ui-set-mixed-port = پورت ترکیبی
# new
ui-set-socks-port = پورت SOCKS5
# new
ui-set-http-port = پورت HTTP
# new
ui-set-allow-lan = اجازه‌ی اتصال از LAN
# new
ui-set-allow-lan-hint = فقط همین دستگاه می‌تواند از پورت‌ها استفاده کند.
# new
ui-set-allow-lan-on = از شبکه‌ی شما در { $addr } در دسترس است.
# new
ui-lan-proxy = پراکسی LAN
# new
ui-lan-protocols = SOCKS5 · HTTP
# new
ui-lan-no-network = پورت { $port } · بدون Wi-Fi یا اترنت
# new
ui-set-proxy-user = نام کاربری
# new
ui-set-proxy-password = گذرواژه
# new
ui-set-optional = اختیاری
# new
ui-set-interface = رابط
# new
ui-set-theme = پوسته
# new
ui-set-theme-system = سیستم
# new
ui-set-theme-dark = تیره
# new
ui-set-theme-light = روشن
# new
ui-set-language = زبان
# new
ui-set-language-hint = ترجمه‌ها از جامعه می‌آیند. درصد یعنی چه مقدار ترجمه شده.
# new
ui-set-lang-system = سیستم ({ $name })
# new
ui-set-keep-on-top = همیشه رو
# new
ui-set-latency = تست تأخیر
# new
ui-set-lat-tcp = TCP
# new
ui-set-lat-icmp = ICMP
# new
ui-set-lat-real = تأخیر واقعی
# new
ui-set-lat-hint = زمان یک درخواست HTTP از طریق سرور.
# new
ui-set-lat-hint-TcpConnect = زمان باز کردن یک اتصال TCP به سرور.
# new
ui-set-lat-hint-Icmp = پینگ. برخی سرورها به آن پاسخ نمی‌دهند.
# new
ui-set-lat-hint-RealDelay = زمان یک درخواست HTTP از طریق سرور.
# new
ui-set-latency-url = آدرس تست
# new
ui-set-keyboard = صفحه‌کلید
# new
ui-set-kb-sum = { $keys } پالت فرمان را باز می‌کند
# new
ui-set-kb-sum-none = میان‌بری تنظیم نشده
# new
ui-set-kb-note = روی یک کار بزنید و کلیدها را فشار دهید تا میان‌برش تنظیم شود. Esc لغو می‌کند.
# new
ui-set-kb-global = سراسری
# new
ui-set-kb-sheet = فهرست سرورها
# new
ui-set-kb-editor = ویرایشگر سرور
# new
ui-kb-palette = پالت فرمان
# new
ui-kb-connect = اتصال / قطع
# new
ui-kb-add = افزودن سرور
# new
ui-kb-settings = باز کردن تنظیمات
# new
ui-kb-speed = اجرای تست سرعت
# new
ui-kb-logs = دیدن گزارش‌ها
# new
ui-kb-latency = تست تأخیر
# new
ui-kb-sort = مرتب‌سازی سرورها
# new
ui-kb-save = ذخیره
# new
ui-kb-test = تست سرور
# new
ui-kb-press = کلیدها را بزنید…
# new
ui-kb-unset = تنظیم نشده
# new
ui-kb-used = { $keys } قبلاً گرفته شده برای: { $name }.
# new
ui-kb-swap = جابه‌جایی
# new
ui-kb-clear = پاک کردن میان‌بر { $name }
# new
ui-kb-aria = { $name }، میان‌بر { $keys }. برای تغییر بزنید.
# new
ui-set-logs = گزارش‌ها
# new
ui-set-log-level = سطح گزارش
ui-set-log-level-hint = یک سطح برای Foxy و همهٔ هسته‌ها: Xray و sing-box هر کدام سطح متناظر خودشان را می‌گیرند.
# new
ui-set-log-error = خطا
# new
ui-set-log-warn = هشدار
# new
ui-set-log-info = اطلاعات
# new
ui-set-log-debug = اشکال‌زدایی
# new
ui-set-log-trace = ردیابی
# new
ui-set-keep-logs = نگه‌داری گزارش‌ها
# new
ui-set-keep-session = فقط نشست
# new
ui-set-keep-day = ۱ روز
# new
ui-set-keep-week = ۷ روز
# new
ui-set-mask-ips = پوشاندن IPها در خروجی
# new
ui-set-mask-ips-hint = آدرس‌های عمومی در گزارش‌های خروجی به 203.0.x.x تبدیل می‌شوند.
# new
ui-set-view-logs = دیدن گزارش‌ها
# new
ui-set-export-logs = خروجی گزارش‌ها
# new
ui-set-logs-folder = پوشه‌ی گزارش‌ها
# new
ui-set-logs-fallback = پوشه‌ی جایگزین
# new
ui-set-logs-fallback-desc = وقتی سرویس Foxy در دسترس نیست و برای گزارش‌های خرابی استفاده می‌شود.
# new
ui-set-logs-hint = فایل‌های این پوشه رمزها را پنهان می‌کنند، اما نشانی سرورها و سایت‌هایی که باز می‌کنید را نه. فقط مدیران سیستم و حساب‌هایی که Foxy را روی این رایانه اجرا کرده‌اند می‌توانند آن‌ها را بخوانند. برای فرستادن گزارش، از «خروجی گزارش‌ها» استفاده کنید.
# new
ui-set-logs-hint-portable = فایل‌های این پوشه رمزها را پنهان می‌کنند، اما نشانی سرورها و سایت‌هایی که باز می‌کنید را نه. هر کسی که بتواند این پوشه را باز کند می‌تواند آن‌ها را بخواند. برای فرستادن گزارش، از «خروجی گزارش‌ها» استفاده کنید.
# new
ui-set-portable = نسخه‌ی قابل‌حمل. داده‌ها در { $path } نگه‌داری می‌شوند.
# new
ui-portable-declined = Foxy برای اتصال به اجازه‌ی مدیر سیستم نیاز دارد. درخواست اجازه رد شد.
# new
ui-portable-no-agent = Foxy برای اتصال به اجازه‌ی مدیر سیستم نیاز دارد، اما پنجره‌ی درخواست اجازه باز نمی‌شود: هیچ عامل polkit در حال اجرا نیست. یکی را اجرا کنید (مثلاً lxqt-policykit یا polkit-gnome) و دوباره وصل شوید، یا به‌جای آن بسته‌ی نصبی Foxy را نصب کنید.
# new
ui-portable-failed = سرویس Foxy اجرا نشد. مطمئن شوید پوشه‌ی نسخه‌ی قابل‌حمل کامل است و روی یک درایو محلی قرار دارد، سپس دوباره امتحان کنید.
# new
ui-portable-installed-busy = Foxy نصب‌شده متصل است. اول اتصال آن را قطع کنید.
# new
ui-set-lookups = جست‌وجوهای خودکار
# new
ui-set-speed-test = تست سرعت
# new
ui-set-speed-test-hint = کارت تست سرعت داده‌ی آزمایشی را از این سرورها دانلود و آپلود می‌کند.
# new
ui-set-speed-targets = سرورهای تست سرعت
# new
ui-set-speed-targets-hint = به ترتیب امتحان می‌شوند؛ فقط https. اندازه به جای جای‌نگهدار bytes در آدرس دانلود می‌نشیند.
# new
ui-set-speed-down = آدرس دانلود
# new
ui-set-speed-up = آدرس آپلود
# new
ui-set-cores = تنظیمات هسته‌ها
# new
ui-set-cores-note = گزینه‌های سراسری موتورهای داخل Foxy. سرورها از این‌ها استفاده می‌کنند مگر فرم خودشان چیز دیگری بگوید.
# new
ui-set-xray = Xray
# new
ui-set-xray-sum = گزارش { $level }
# new
ui-set-xray-sniff = شنود فعال
# new
ui-set-x-log = گزارش
# new
ui-set-x-dns-log = گزارش پرس‌وجوی DNS
# new
ui-set-x-sniffing = شنود
# new
ui-set-x-sniff = شنود مقصد
# new
ui-set-x-sniff-hint = دامنه را از TLS/HTTP/QUIC بخوان تا قانون‌های دامنه کار کنند.
# new
ui-set-x-dest = destOverride
# new
ui-set-x-route-only = فقط مسیریابی
# new
ui-set-x-route-only-hint = دامنه‌ی شنودشده را برای مسیریابی به کار ببر ولی به IP اصلی وصل شو.
# new
ui-set-x-domain-hint = همان تنظیم مسیریابی › راهبرد دامنه است: تغییر یکی، دیگری را هم تغییر می‌دهد.
# new
ui-set-x-policy = سیاست (ثانیه)
# new
ui-set-x-handshake = handshake
# new
ui-set-x-conn-idle = connIdle
# new
ui-set-x-uplink = uplinkOnly
# new
ui-set-x-downlink = downlinkOnly
# new
ui-set-x-buffer = bufferSize (KB)
# new
ui-set-sing-box = sing-box
# new
ui-set-sb-sum = stack { $stack }
# new
ui-set-sb-stack = پشته‌ی TUN
# new
ui-set-sb-stack-hint = mixed: پشته‌ی سیستم برای TCP و gVisor برای UDP.
# new
ui-set-sb-cache = فایل کش
# new
ui-set-sb-cache-hint = نگاشت‌های FakeIP و مجموعه‌قانون‌های دانلودشده پس از راه‌اندازی دوباره می‌مانند.
# new
ui-set-sb-ntp = سرور NTP
# new
ui-set-sb-ntp-hint = پروتکل‌هایی که زمان را بررسی می‌کنند (VMess، Reality) وقتی ساعت درست نباشد شکست می‌خورند.
# new
ui-set-about = درباره
# new
ui-set-version = نسخه
# new
ui-set-source = کد منبع
# new
ui-set-licences = مجوزها
# new
ui-set-notices = اطلاعیه‌های شخص ثالث
# new
ui-nt-intro = Foxy نرم‌افزار آزاد تحت GNU GPL نسخه‌ی ۳ است و این اجزا را با مجوزهای خودشان دربر دارد. برای خواندن مجوز هر کدام، آن را انتخاب کنید.
# new
ui-nt-foxy = همین برنامه
# new
ui-nt-engine = موتور تانل
# new
ui-nt-lib = کتابخانه
# new
ui-nt-driver = درایور آداپتور شبکه
# new
ui-nt-ui = ابزار رابط کاربری
# new
ui-nt-font = قلم‌ها
# new
ui-nt-osm = مرز کشورها روی کره: © مشارکت‌کنندگان OpenStreetMap
# new
ui-nt-crates = کتابخانه‌های کوچک‌تر Rust، هر کدام با مجوز آزاد خودش (بیشتر MIT یا Apache 2.0)
# new
ui-nt-gomods = کتابخانه‌های درون موتورهای تانل، هر کدام با مجوز خودش
# new
ui-nt-online = مجوز به‌صورت آنلاین
# new
ui-nt-opens-browser = در مرورگر باز می‌شود
# new
ui-nt-filter = فیلتر بر اساس نام یا مجوز
# new
ui-nt-none = چیزی پیدا نشد.
# new
ui-set-danger = منطقه‌ی خطر
# new
ui-set-reset = بازنشانی همه‌ی تنظیمات
# new
ui-set-reset-title = همه‌ی تنظیمات بازنشانی شود؟
# new
ui-set-reset-body = همه‌ی تنظیمات به پیش‌فرض برمی‌گردند. سرورها، گروه‌ها و اشتراک‌هایتان می‌مانند.
# new
ui-set-reset-yes = بازنشانی تنظیمات
# new
ui-set-delete-all = حذف همه‌ی داده‌ها
# new
ui-set-delete-title = همه‌ی داده‌ها حذف شود؟
# new
ui-set-delete-body = همه‌ی سرورها، گروه‌ها، اشتراک‌ها، قوانین و تنظیمات، به‌همراه گذرواژه‌ها و کلیدهایی که در پایگاه‌داده‌ی Foxy ذخیره شده‌اند، پاک می‌شوند. این کار برگشت‌پذیر نیست.
# new
ui-set-delete-yes = حذف همه‌چیز
# new
ui-set-reset-section = بازگشت به پیش‌فرض
# new
ui-set-saved-fail = ذخیره نشد: { $error }
# new
ui-set-default = پیش‌فرض
# new
ui-sh-copied = کپی شد
# new
ui-sh-saved = ذخیره شد
# new
ui-sh-copy = کپی
# new
ui-sh-save = ذخیره…
# new
ui-sh-foxy = لینک Foxy
# new
ui-sh-foxy-desc = همه‌ی تنظیمات، برای Foxy روی هر دستگاهی
# new
ui-sh-foxy-only = لینک Foxy: فقط در Foxy باز می‌شود. برای برنامه‌های دیگر از فایل پایین استفاده کنید.
# new
ui-sh-sub-note = از اشتراک { $name }. ممکن است ارائه‌دهنده تعداد دستگاه‌ها را محدود کند.
# new
ui-sh-link-label = لینک اشتراک‌گذاری { $proto }
# new
ui-sh-conf-label = کانفیگ { $proto }
# new
ui-sh-link = لینک اشتراک‌گذاری
# new
ui-sh-link-desc = { $scheme }://‎ · در بیشتر برنامه‌های پروکسی کار می‌کند
# new
ui-sh-copy-link = کپی لینک
# new
ui-sh-qr-image = تصویر کد QR
# new
ui-sh-qr-image-desc = PNG با نشان Foxy
# new
ui-sh-save-image = ذخیره‌ی تصویر…
# new
ui-sh-copy-as-row = کپی به شکل…
# new
ui-sh-wg-desc = wg-quick .conf · برنامه‌های رسمی WireGuard
# new
ui-sh-awg-desc = AmneziaWG .conf · برنامه‌های AmneziaVPN و AmneziaWG
# new
ui-sh-ovpn-desc = پروفایل OpenVPN · گواهی‌ها و کلیدها درون فایل · { $size }
# new
ui-sh-amnezia = کلید Amnezia
# new
ui-sh-amnezia-desc = vpn://‎ · در برنامه‌ی AmneziaVPN وارد می‌شود
# new
ui-sh-apple = پروفایل اپل · iPhone، iPad، Mac
# new
ui-sh-sswan = پروفایل strongSwan · اندروید
# new
ui-sh-details = جزئیات
# new
ui-sh-details-desc = برای راه‌اندازی دستی در تنظیمات VPN سیستم
# new
ui-sh-copy-all = کپی همه
# new
ui-sh-group-meta = { $n } سرور · گروه شما
# new
ui-sh-group-note = به شکل فهرست سرورهایش به اشتراک گذاشته می‌شود. تنظیمات گروه (DNS، مسیریابی، جایگزینی‌ها) همراهش نیست.
# new
ui-sh-item-label = { $name } · { $proto } · { $i } از { $n }
# new
ui-sh-all = { $n ->
        [1] تنها سرور
       *[other] همه‌ی { $n } سرور
    }
# new
ui-sh-list-desc = هر خط یک لینک · foxy://‎ جایی که استاندارد یک‌خطی ندارد
# new
ui-sh-copy-list = کپی فهرست
# new
ui-sh-save-txt = ذخیره‌ی ‎.txt‏…
# new
ui-sh-sub-meta = اشتراک · { $n } سرور
# new
ui-sh-sub-warn = هر کس این لینک را داشته باشد از طرح { $name } شما استفاده می‌کند.
# new
ui-sh-sub-url = آدرس اشتراک
# new
ui-sh-sub-url-desc = در هر برنامه‌ای که اشتراک می‌خواند کار می‌کند
# new
ui-sh-copy-url = کپی آدرس
# new
ui-sh-copy-as = کپی به شکل
# new
ui-sh-os = اشتراک‌گذاری…
# new
ui-sh-os-list = اشتراک‌گذاری فهرست…
# new
ui-sh-os-url = اشتراک‌گذاری آدرس…
# new
ui-sh-hide = پنهان کردن رازها
# new
ui-sh-show = نمایش رازها
# new
ui-sh-too-big = برای یک کد QR خیلی بزرگ است: گواهی‌ها به‌تنهایی چند کیلوبایت‌اند. از فایل پایین استفاده کنید.
# new
ui-sh-full-hint = برای بستن هر جا بزنید یا Esc را فشار دهید
# new
ui-sh-back = بازگشت به اشتراک‌گذاری
# new
ui-sh-prev = سرور قبلی
# new
ui-sh-next = سرور بعدی
# new
ui-sh-format = قالب
# new
ui-sh-open-full = نمایش تمام‌صفحه‌ی کد QR: { $what }
# new
ui-sh-close-full = بستن کد QR تمام‌صفحه
# new
ui-sh-preview = پیش‌نمایش { $format }، فقط خواندنی
# new
ui-sh-save-ext = ذخیره‌ی { $ext }…
# new
ui-sh-hint-clash = یک مورد برای فهرست proxies:‎.
# new
ui-sh-hint-outbound = یک شیء برای آرایه‌ی outbounds.
# new
ui-sh-hint-endpoint = یک شیء برای آرایه‌ی endpoints.
# new
ui-sh-fmt-clash = Clash / mihomo YAML
# new
ui-sh-fmt-singbox = sing-box JSON
# new
ui-sh-fmt-xray = Xray JSON
# new
ui-sh-fail = اشتراک‌گذاری نشد: { $error }
# new
ui-sh-m-copy-link = کپی لینک اشتراک‌گذاری
# new
ui-sh-m-copy-foxy = کپی لینک Foxy
# new
ui-sh-m-show-qr = نمایش کد QR
# new
ui-sh-m-save-qr = ذخیره‌ی تصویر QR…
# new
ui-sh-m-copy-as = کپی به شکل { $format }
# new
ui-sh-m-all = همه‌ی گزینه‌های اشتراک‌گذاری…
# new
ui-sh-qr-too-big = برای یک کد QR خیلی بزرگ است
# new
ui-sh-awg-no-singbox = sing-box از AmneziaWG پشتیبانی نمی‌کند. از Clash / mihomo یا فایل .conf استفاده کنید.
# new
ui-pal-ph = فرمان، سرور یا تنظیمی را بنویسید
# new
ui-pal-results = نتیجه‌ها
# new
ui-pal-actions = کارها
# new
ui-pal-servers = سرورها
# new
ui-pal-connected = متصل
# new
ui-pal-disconnected = قطع
# new
ui-pal-add = افزودن سرور یا اشتراک
# new
ui-pal-add-sub = چسباندن، QR، فایل یا دستی
# new
ui-pal-speed = اجرای تست سرعت
# new
ui-pal-speed-sub = از طریق { $name }
# new
ui-pal-latency = تست تأخیر همه‌ی سرورها
# new
ui-pal-logs = دیدن گزارش‌ها
# new
ui-pal-logs-sub = گزارش زنده
# new
ui-pal-settings = باز کردن تنظیمات
# new
ui-pal-settings-sub = یا نام یک تنظیم را اینجا بنویسید تا به آن بروید
# new
ui-pal-on = روشن
# new
ui-pal-off = خاموش
# new
ui-pal-nothing = چیزی با «{ $q }» جور نیست.
# new
ui-pal-move = جابه‌جایی
# new
ui-pal-run = اجرا
# new
ui-pal-close = بستن
# new
ui-pal-anywhere = هر جا
# new
ui-pal-done-disconnected = اتصال از { $name } قطع شد.
# new
ui-pal-done-connecting = در حال اتصال به { $name }…
# new
ui-pal-done-already = از قبل به { $name } وصل هستید.
# new
ui-pal-done-speed = تست سرعت شروع شد.
# new
ui-pal-done-latency = تست { $n } سرور…
# new
ui-pal-done-on = { $name } روشن شد. واگرد در تنظیمات.
# new
ui-pal-done-off = { $name } خاموش شد. واگرد در تنظیمات.
# new
ui-pal-no-server = هنوز سروری نیست · افزودن باز می‌شود

# new
ui-log-title = گزارش زنده
# new
ui-log-paused = متوقف
# new
ui-log-level = سطح گزارش
# new
ui-log-all = همه‌ی سطح‌ها
# new
ui-log-info-up = اطلاعات و بالاتر
# new
ui-log-warn-up = هشدار و بالاتر
# new
ui-log-errors = فقط خطاها
# new
ui-log-clear = پاک کردن گزارش
# new
ui-log-pause = توقف گزارش
# new
ui-log-follow = پیمایش خودکار
# new
ui-log-open-folder = باز کردن پوشه‌ی گزارش‌ها
# new
ui-log-folder-fail = پوشه‌ی گزارش‌ها باز نشد: { $error }
# new
ui-log-close = بستن گزارش
# new
ui-log-cleared = گزارش پاک شد. خط‌های تازه اینجا می‌آیند.
# new
ui-log-nothing = هنوز چیزی در این سطح نیست.
# new
ui-log-copy-hint = Ctrl+C خط‌های نمایش‌داده‌شده را کپی می‌کند.
# new
ui-log-fail = گزارش خوانده نشد:
# new
ui-log-none = سرویس Foxy اجرا نمی‌شود، پس گزارشی برای نمایش نیست.
# new
ui-log-exported = گزارش با نام { $file } ذخیره شد. رمزها و میزبان سرورها پنهان‌اند.
# new
ui-log-export-fail = خروجی گزارش ساخته نشد: { $error }
ui-log-clear-fail = گزارش پاک نشد: { $error }
# new
ui-log-copied = { $count } خط کپی شد.
# new
ui-speed-sub-tunnel = دریافت، ارسال، پینگ و جیتر، از طریق تانل.
# new
ui-speed-sub-direct = دریافت، ارسال، پینگ و جیتر روی اتصال مستقیم شما.
# new
ui-speed-phase-ping = اندازه‌گیری پینگ
# new
ui-speed-phase-down = دریافت
# new
ui-speed-phase-up = ارسال
# new
ui-speed-legend-down = دریافت
# new
ui-speed-legend-up = ارسال
# new
ui-speed-retest = تست دوباره‌ی سرعت
# new
ui-speed-res-down = ↓ دریافت
# new
ui-speed-res-up = ↑ ارسال
# new
ui-speed-res-ping = پینگ
# new
ui-speed-res-jitter = جیتر
# new
ui-speed-fail-title = سرور تست در دسترس نیست
# new
ui-speed-fail-sub = تست قبلی به پایان زمان رسید. شاید شبکه‌ی شما میزبان تست را مسدود کرده باشد. دوباره امتحان کنید.
# new
ui-speed-off-title = تست سرعت خاموش است
# new
ui-speed-failed = تست سرعت ناموفق بود
# new
ui-speed-note-through = از طریق { $name } · { $when }
# new
ui-speed-note-direct-done = مستقیم، بدون VPN · { $when }
# new
ui-speed-now = همین حالا
# new
ui-speed-min-ago = { $n } دقیقه پیش
# new
ui-asset-pending = در حال اتصال، هم‌زمان با دانلود مجموعه‌قانون…
# new
ui-speed-not-measured = اندازه‌گیری نشد
# new
ui-speed-results = نتیجه‌ی تست سرعت
# new
ui-speed-h-ago = { $n } ساعت پیش

## Add › Scan a QR code
ui-qr-source = منبع QR
ui-qr-screen = صفحه
ui-qr-camera = دوربین
ui-qr-hint-screen = بخشی از صفحه را که کد QR را نشان می‌دهد انتخاب کنید.
ui-qr-hint-camera = کد QR را داخل کادر نگه دارید.
# new
ui-qr-hint-auto = کد QR را هر جای صفحه‌هایتان نشان دهید.
# new
ui-qr-not-in-set = آن کد جزو این مجموعه نیست. بخش بعدی را نشان دهید یا دوباره شروع کنید.
ui-qr-looking = در جست‌وجوی کد QR…
ui-qr-pick = بخشی از صفحه را انتخاب کنید
# new
ui-qr-scan-area = اسکن این بخش
# new
ui-qr-pick-help = روی کد بکشید، یا انتخاب را با کلیدهای جهت جابه‌جا کنید (Shift اندازه را تغییر می‌دهد، Ctrl دقیق‌تر است) و Enter را بزنید. Escape از انتخاب بیرون می‌آید.
ui-qr-local = فقط روی همین دستگاه اسکن می‌شود.
ui-qr-paste-instead = به‌جایش متن کد را بچسبانید
# new
ui-qr-frame-screen = محدوده‌ی اسکن صفحه
# new
ui-qr-frame-camera = پیش‌نمایش دوربین
# new
ui-qr-selection = محدوده‌ی انتخاب، { $x }، { $y }، { $w } در { $h }
# new
ui-qr-monitor = صفحه
# new
ui-qr-camera-pick = دوربین
# new
ui-qr-starting = در حال روشن کردن دوربین…
# new
ui-qr-denied = ویندوز دسترسی Foxy به دوربین را بسته است.
# new
ui-qr-open-settings = باز کردن تنظیمات دوربین
# new
ui-qr-nocam = دوربینی پیدا نشد. از زبانه‌ی صفحه استفاده کنید یا متن کد را بچسبانید.
# new
ui-qr-camera-failed = دوربین متوقف شد: { $error }
# new
ui-qr-capture-failed = گرفتن تصویر صفحه ممکن نشد: { $error }
# new
ui-qr-none-in-area = در این بخش کد QR نیست. بخش بزرگ‌تری انتخاب کنید.
# new
ui-qr-part-progress = بخش { $have } از { $n } اسکن شد. بخش بعدی را نشان دهید.
# new
ui-qr-new-set = این بخش‌ها از کد دیگری هستند، پس بخش‌های قبلی کنار گذاشته شدند. بخش { $have } از { $n } اسکن شد.
# new
ui-qr-part-done = بخش { $i }، اسکن شد
# new
ui-qr-part-todo = بخش { $i }، هنوز اسکن نشده
# new
ui-qr-parts = بخش‌ها
# new
ui-qr-start-over = شروع دوباره
# new
ui-qr-mismatch = این بخش‌ها با هم جور نیستند. دوباره اسکن کنید.
# new
ui-qr-newer = این کد به نسخه‌ی جدیدتر Foxy نیاز دارد.
# new
ui-qr-scanned = کد QR اسکن شد.
# new
ui-sh-part = لینک Foxy · بخش { $i } از { $n }
# new
ui-sh-prev-part = بخش قبلی
# new
ui-sh-next-part = بخش بعدی
# new
ui-sh-pause = توقف بخش‌ها
# new
ui-sh-play = پخش بخش‌ها
# new
ui-sh-parts-note = همه‌ی بخش‌ها را با Foxy اسکن کنید: افزودن › اسکن کد QR آن‌ها را به هم وصل می‌کند.

# new
ui-ed-none = هیچ‌کدام
# new
ui-ed-missing-server = سرور پیدا نشد
# new
ui-ed-defaults = پیش‌فرض‌ها
# new
ui-stat-stale = قدیمی
# new
ui-log-copied-sel = انتخاب کپی شد
# new
ui-speed-bar-ping = پینگ
# new
ui-speed-left = { $n } ثانیه مانده
# new
ui-speed-progress = { $phase }، { $n } ثانیه مانده
# new
ui-speed-progress-label = پیشرفت تست سرعت

# L3 routing (engine per server)
ui-set-l3-routing = قانون‌ها روی این تانل‌ها
ui-set-l3-all = همه‌ی قانون‌ها
ui-set-l3-ip = فقط قانون‌های IP
ui-set-l3-routing-hint = همه‌ی قانون‌ها: همه‌ی قانون‌ها کار می‌کنند و Foxy خودش همه‌ی بسته‌های این تانل‌ها را مسیریابی می‌کند که حدود ۳ برابر CPU می‌گیرد. فقط قانون‌های IP: بدون بار اضافه روی CPU، قانون‌های IP مسیرهای تانل می‌شوند؛ قانون‌های دامنه، برنامه و مسدودسازی نادیده گرفته می‌شوند و اطلاعات زنده این را می‌گوید.
ui-set-tun-core = موتوری که اجرایشان می‌کند
ui-set-tun-core-hint = با «همه‌ی قانون‌ها»، sing-box یا Xray بسته‌های این تانل‌ها را مسیریابی می‌کند. با «فقط قانون‌های IP» استفاده نمی‌شود.
notice-l3-ip-only = فقط قانون‌های IP: قانون‌های دامنه، برنامه و مسدودسازی روی این سرور نادیده گرفته می‌شوند.
notice-traffic-mode-local = حالت ترافیک روی «فقط پورت‌های پراکسی محلی» است، اما این سرور همیشه همهٔ ترافیک سیستم را از تونل می‌گذراند.
notice-traffic-mode-system = حالت ترافیک روی «پراکسی سیستم» است، اما این سرور همیشه همهٔ ترافیک سیستم را از تونل می‌گذراند.
notice-ovpn-skipped = برخی گزینه‌های این پروفایل OpenVPN هنوز پشتیبانی نمی‌شوند و نادیده گرفته شدند.
notice-l3-ip-coarse = قانون‌های IP این سرور بازه‌های کوچک زیادی دارند: کوچک‌ترین بازه‌های مستقیم از تانل می‌روند، چون سیستم تعداد محدودی مسیر می‌پذیرد.
l3q-title = قانون‌های مسیریابی روی AmneziaWG و VPNهای سیستمی اعمال شوند؟
l3q-body = این تانل‌ها می‌توانند بدون بار اضافه روی CPU از قانون‌های IP پیروی کنند. قانون‌های دامنه، برنامه و مسدودسازی نیاز دارند Foxy خودش همه‌ی بسته‌ها را مسیریابی کند که حدود ۳ برابر CPU می‌گیرد.
l3q-all = همه‌ی قانون‌ها
l3q-all-sub = قانون‌های دامنه، برنامه، IP و مسدودسازی. حدود ۳ برابر CPU.
l3q-ip = فقط قانون‌های IP
l3q-ip-sub = بدون بار اضافه روی CPU. قانون‌های دامنه، برنامه و مسدودسازی نادیده گرفته می‌شوند.
ui-set-l3-heading = AmneziaWG، IKEv2، L2TP و SSTP
l3q-foot = یک بار پرسیده می‌شود. بستن یعنی «فقط قانون‌های IP». بعداً می‌توانید در تنظیمات › مسیریابی تغییرش دهید.
l3q-dismiss = بستن (فقط قانون‌های IP)
l3q-saved = قانون‌ها روی این تانل‌ها: { $choice }.
l3q-change = تغییر
ui-set-l3-saved = ذخیره شد. تانل متصل الان دوباره وصل می‌شود.
ui-info-engine = موتور
usub-answer-expired = اشتراک منقضی شده
usub-answer-expired-d = ارائه‌دهنده می‌گوید باید تمدید شود. سرورهایتان می‌مانند.
usub-answer-disabled = اشتراک غیرفعال شده
usub-answer-disabled-d = ارائه‌دهنده آن را غیرفعال کرده است. Foxy هر ۶ ساعت دوباره بررسی می‌کند.
usub-answer-not-found = اشتراک پیدا نشد
usub-answer-not-found-d = ارائه‌دهنده این پیوند را نمی‌شناسد. پس از سه تلاش، Foxy به‌روزرسانی آن را متوقف می‌کند.
usub-answer-gone = اشتراک حذف شده
usub-answer-gone-d = ارائه‌دهنده آن را برای همیشه حذف کرده است. سرورهایتان می‌مانند؛ می‌توانید اشتراک را در تنظیماتش حذف کنید.
usub-answer-maintenance-d = به‌روزرسانی‌ها با بازگشت ارائه‌دهنده ادامه می‌یابند. سرورهایتان کار می‌کنند.
usub-answer-open = جزئیات
usub-answer-update = اکنون به‌روزرسانی شود
usub-answer-maintenance = ارائه‌دهنده در حال نگهداری است
# foxyctl
cli-unreachable = به Foxy دسترسی نشد. آن را اجرا کنید یا مطمئن شوید foxyctl کنار foxy.exe است.
cli-not-running = Foxy در حال اجرا نیست (--no-start).
cli-no-app = Foxy کنار foxyctl نصب نیست ({ $path }).
cli-not-foxy = کانال کنترل را این Foxy ارائه نمی‌دهد، پس foxyctl با آن کار نمی‌کند.
cli-version-mismatch = این foxyctl با Foxy در حال اجرا هم‌خوان نیست. Foxy را دوباره اجرا کنید (از سینی خارج شوید و دوباره باز کنید).
cli-lost = ارتباط با Foxy قطع شد.
cli-unexpected = Foxy پاسخ نامنتظره‌ای داد.
cli-not-found = چیزی با «{ $query }» جور نیست.
cli-group-not-found = هیچ گروه یا اشتراکی با «{ $query }» جور نیست.
cli-ambiguous = «{ $query }» با بیش از یک مورد جور است. شماره‌ی فهرست یا id:<id> را بدهید:
cli-group-needs-server = --group نام سرور را محدود می‌کند؛ نام سرور را هم بدهید.
cli-nothing-selected = هنوز سروری انتخاب نشده. یکی را نام ببرید: foxyctl connect <server>
cli-timeout = پس از { $secs } ثانیه منصرف شدم (Foxy همچنان تلاش می‌کند).
cli-connecting = در حال اتصال به { $name }…
cli-connected = به { $name } وصل شد.
cli-connect-failed = اتصال برقرار نشد: { $reason }
cli-disconnected = قطع شد.
cli-none-reachable = هیچ سروری از این اشتراک به تست تأخیر پاسخ نداد.
cli-state-disconnected = قطع
cli-state-connecting = در حال اتصال
cli-state-connected = وصل
cli-state-error = ناموفق
cli-k-state = وضعیت
cli-k-error = خطا
cli-k-service = سرویس
cli-k-server = سرور
cli-k-protocol = پروتکل
cli-k-group = گروه
cli-k-exit-ip = IP خروجی
cli-k-traffic = ترافیک
cli-k-uptime = مدت اتصال
cli-k-latency = تأخیر
cli-k-app = Foxy
cli-col-latency = تأخیر
cli-col-protocol = پروتکل
cli-col-group = گروه
cli-col-name = نام
cli-col-servers = سرورها
cli-col-data = حجم
cli-failed-short = ناموفق
cli-no-servers = سروری نیست.
cli-no-subs = هنوز اشتراکی نیست. یکی اضافه کنید: foxyctl subscription add <url>
cli-no-logs = این نسخه گزارش زنده ندارد.
cli-https-only = نشانی اشتراک با https:// شروع می‌شود.
cli-not-subscription = این نشانی اشتراک نیست. برای لینک‌های اشتراک‌گذاری از foxyctl import استفاده کنید.
cli-sub-added = { $name } اضافه شد ({ $n } سرور).
cli-sub-updated = { $name } به‌روز شد.
cli-sub-removed = { $name } حذف شد.
cli-confirm-remove = { $name } و { $n } سرور آن حذف شوند؟ [y/N]
cli-remove-needs-yes = حذف نشد: وقتی ورودی ترمینال نیست با --yes تأیید کنید.
cli-cancelled = لغو شد.
cli-imported = { $n } سرور به { $group } اضافه شد.
cli-import-what = یک لینک، یک فایل یا - (برای خواندن از ورودی) بدهید.
cli-speed-ping = پینگ
cli-speed-download = دانلود
cli-speed-upload = آپلود
cli-secs-left = { $n } ثانیه مانده
cli-speed-result = پینگ { $ping } ms (نوسان { $jitter } ms) · دانلود { $down } · آپلود { $up }
cli-qr-too-big = این لینک برای یک کد QR بلند است؛ خود لینک را به اشتراک بگذارید.
cli-qr-no-room = کد QR ترمینالی به پهنای کد و با رنگ می‌خواهد؛ فقط لینک چاپ شد.
cli-update-failed = { $n } از { $total } اشتراک به‌روز نشد.
cli-busy = Foxy مشغول همین کار است؛ وقتی تمام شد دوباره امتحان کنید.

# Share via scan (receive from / send to another device)
ui-add-receive = دریافت از دستگاه دیگر
ui-add-receive-hint = از Foxy روی گوشی بفرستید
ui-rx-how = در Foxy روی گوشی، «فرستادن به دستگاه دیگر» را باز کنید و این کد QR را اسکن کنید یا کد زیر را وارد کنید.
ui-rx-qr-label = کد QR برای فرستادن لینک به این دستگاه
ui-rx-or-open = یا این کد را وارد کنید:
ui-rx-waiting = در انتظار… کد تا { $time } دیگر منقضی می‌شود
ui-rx-expired = این کد منقضی شده است
ui-rx-new-code = نمایش کد جدید
ui-rx-same-wifi = هر دو دستگاه باید روی یک وای‌فای باشند. چیزی از اینترنت نمی‌گذرد و آنچه می‌فرستید رمزنگاری می‌شود.
ui-rx-confirm = تا روی همین صفحه تأیید نکنید چیزی اضافه نمی‌شود.
ui-rx-no-lan = برای دریافت به وای‌فای یا اترنت وصل شوید
ui-rx-no-lan-hint = دستگاه دیگر باید روی همان شبکه‌ی این دستگاه باشد.
ui-rx-firewall = اگر ویندوز پرسید Foxy از شبکه استفاده کند یا نه، شبکه‌های خصوصی را مجاز کنید تا دستگاه دیگر به این رایانه برسد.
ui-tx-title = فرستادن به یک دستگاه
ui-tx-row-desc = به Foxy روی تلویزیون یا رایانه‌ای در وای‌فای شما
ui-tx-how = روی دستگاه دیگر افزودن › دریافت از دستگاه دیگر را باز کنید و کدی را که نشان می‌دهد اسکن کنید.
ui-tx-not-code = این کد دریافت Foxy نیست یا به بیرون از شبکه‌ی شما اشاره می‌کند. چیزی فرستاده نشد.
ui-tx-ask = { $name } به این دستگاه فرستاده شود؟
ui-tx-sealed = فقط برای همان دستگاه رمزنگاری می‌شود و از وای‌فای شما می‌رود. آن دستگاه پیش از افزودن تأیید می‌گیرد.
ui-tx-send = فرستادن
ui-tx-sending = در حال فرستادن…
ui-tx-sent = فرستاده شد
ui-tx-sent-hint = برای افزودن، روی دستگاه دیگر تأیید کنید.
ui-tx-failed = به دستگاه دسترسی نشد
ui-tx-failed-hint = بررسی کنید هر دو روی همان وای‌فای باشند و کد هنوز روی صفحه‌اش باشد.
ui-tx-scan-again = اسکن دوباره
ui-tx-done = تمام
ui-rx-code-label = کد: { $code }
ui-add-send-hint = کدی را که دستگاه دیگر نشان می‌دهد وارد یا اسکن کنید
ui-tx-how-type = روی دستگاه دیگر افزودن › دریافت از دستگاه دیگر را باز کنید و کدی را که نشان می‌دهد وارد کنید.
ui-tx-code-or = یا کد دستگاه دیگر را وارد کنید
ui-tx-code = کد دستگاه دیگر
ui-tx-code-ph = 8 رقم
ui-tx-searching = در جست‌وجوی Foxy روی این وای‌فای…
ui-tx-found = { $count } دستگاه Foxy روی این وای‌فای منتظر است
ui-tx-none = هنوز دستگاه Foxy پیدا نشد. روی آن «دریافت از دستگاه دیگر» را باز کنید.
ui-tx-not-found = هیچ دستگاهی روی این وای‌فای این کد را نشان نمی‌دهد. رقم‌ها را بررسی کنید و اینکه هر دو روی یک وای‌فای باشند.
ui-tx-unconfirmed = شاید رسیده باشد. پیش از ارسال دوباره، دستگاه دیگر را بررسی کنید.
ui-tx-too-long = این برای ارسال به دستگاه دیگر خیلی طولانی است. به‌جای آن آدرس اشتراک یا لینک کوتاه‌تری بفرستید.
ui-tx-what = چه چیزی فرستاده شود
ui-tx-what-ph = آدرس اشتراک، لینک سرور یا متن کانفیگ
ui-tx-ask-any = به این دستگاه فرستاده شود؟
ui-lat-na = نامشخص
ui-geo-title = فایل‌های مسیریابی ارائه‌دهنده
ui-geo-waiting = در انتظار
ui-geo-done = انجام شد
ui-geo-mb = { $done } / { $total } مگابایت
ui-geo-close-note = می‌توانید این صفحه را ببندید: دانلود ادامه دارد و اتصال منتظر آن می‌ماند.
ui-geo-failed = دانلود { $file } ممکن نشد: { $why }
ui-geo-default-note = با فایل‌های geo پیش‌فرض، قانون‌هایی که برچسبشان در آن‌ها نیست نادیده گرفته می‌شوند.
ui-geo-getting = در حال دریافت فایل‌های مسیریابی…
ui-geo-processing = در حال پردازش…
ui-geo-updating = در حال به‌روزرسانی فایل‌های مسیریابی…
ui-geo-update-failed = به‌روزرسانی فایل‌های مسیریابی انجام نشد؛ همان فایل‌های قبلی استفاده می‌شوند.
ui-geo-retry = تلاش دوباره برای دانلود
ui-geo-use-default = استفاده از فایل‌های پیش‌فرض
ui-geo-update-title = فایل‌های مسیریابی به‌روز نشدند
ui-geo-update-body = دانلود { $file } از { $provider } ممکن نشد: { $why }. سرورها با فایل‌های { $date } کار می‌کنند.
ui-geo-keep = نگه داشتن فایل‌های { $date }
ui-geo-keep-hint = Foxy در بررسی هفتگی بعدی دوباره تلاش می‌کند.
ui-geo-default = استفاده از فایل‌های geo پیش‌فرض
ui-geo-default-hint = قانون‌هایی که برچسبشان در فایل‌های پیش‌فرض نیست نادیده گرفته می‌شوند.
ui-geo-first-title = فایل‌های مسیریابی دانلود نشدند
ui-geo-first-body = دانلود { $file } از { $provider } ممکن نشد: { $why }. سرورهای آن تا وقتی دانلود نشود یا فایل‌های پیش‌فرض را انتخاب نکنید وصل نمی‌شوند.
ui-upd-check = بررسی به‌روزرسانی
ui-upd-checking = در حال بررسی…
ui-upd-latest = به‌روز است
ui-upd-available = نسخهٔ { $version } موجود است
ui-upd-install = به‌روزرسانی
ui-upd-downloading = در حال دانلود { $version }…
ui-upd-uac = ویندوز برای نصب به‌روزرسانی اجازهٔ مدیر سیستم را می‌خواهد.
ui-upd-package = Foxy را با مدیر بسته‌های سیستم به‌روز کنید.
ui-upd-release-page = صفحهٔ انتشار
ui-upd-failed = بررسی به‌روزرسانی ممکن نشد: { $why }
ui-upd-apply-failed = به‌روزرسانی نصب نشد: { $why }. Foxy { $version } تغییری نکرد.
ui-upd-unsigned = این انتشار امضا نشده است، پس Foxy آن را نصب نمی‌کند.
ui-upd-bad-signature = امضای این انتشار مطابقت ندارد، پس Foxy آن را نصب نمی‌کند.
ui-upd-bad-hash = فایل دانلودشده با چک‌سام انتشار مطابقت ندارد، پس Foxy آن را نصب نمی‌کند.
ui-upd-updated = به نسخهٔ { $version } به‌روز شد.
