# Foxy core catalog (Persian). Ids missing here fall back to English in the shell.
# Started with the forms the Settings screen shows, the routing pages and the validation errors.

## Validation
# new
error-required = لازم است.
# new
error-port = یک پورت از ۱ تا ۶۵۵۳۵ وارد کنید.
# new
error-range = خارج از محدوده است.
# new
error-choice = یکی از گزینه‌ها را انتخاب کنید.
# new
error-data = تنظیمات این سرور خوانده نمی‌شود.
# new
error-ip = آدرس‌های IP وارد کنید.
# new
error-cidr = آدرس‌ها را به شکل CIDR وارد کنید، مثل 10.0.0.2/32.
# new
error-https-only = فقط لینک‌های اشتراک https:// پذیرفته می‌شوند.
# new
error-fetch-self = اشتراک را نمی‌شود از طریق یکی از سرورهای خودش گرفت.
# new
error-fetch-current = این دریافت از مسیر فعلی می‌گذرد و پراکسی نمی‌خواهد.
# new
error-vless-id = یک UUID وارد کنید (یا ۱ تا ۳۰ نویسه).
# new
error-vless-flow-transport = جریان Vision به TCP با TLS یا REALITY نیاز دارد.
# new
error-reality-public-key = کلید عمومی ۴۳ نویسه‌ی base64url است.
# new
error-reality-short-id = شناسه‌ی کوتاه حداکثر ۱۶ رقم هگز است.
# new
error-sha256-hex = هر پین ۶۴ رقم هگز است.
# new
error-wg-key = کلیدها ۴۴ نویسه‌ی base64 هستند (۳۲ بایت).
# new
error-port-range = پورت یا بازه وارد کنید، مثل 20000-30000.
# new
error-uuid = یک UUID وارد کنید.
# new
error-pem = بلوک PEM را با خط‌های BEGIN و END بچسبانید.
# new
error-ovpn-cert-key = گواهی کاربر کلیدش را می‌خواهد و برعکس.
# new
error-ovpn-auth = نام کاربری و گذرواژه یا گواهی کاربر وارد کنید.
# new
error-ss2022-key = رمزهای 2022 کلید base64 با ۱۶ (AES-128) یا ۳۲ بایت می‌خواهند.
# new
error-asset-http = دانلود ناموفق بود.
# new
error-asset-size = فایل خیلی بزرگ است.
# new
error-asset-format = فایل یک فایل geo یا مجموعه قانون معتبر نیست.
error-asset-hash = این فایل همانی نیست که ارائه‌دهنده منتشر کرده (SHA-256 آن فرق دارد).
# new
error-host = نام میزبان یا آدرس IP وارد کنید.
# new
error-awg-junk = بیشینه‌ی اندازه‌ی junk باید دست‌کم برابر کمینه باشد.
# new
error-awg-padding = S2 نمی‌تواند S1 + 56 باشد: هر دو بسته هم‌اندازه می‌شوند.
# new
error-awg-header = یک عدد یا بازه وارد کنید، مثل 100-200.
# new
error-awg-header-overlap = سرآیندها نباید هم‌پوشانی داشته باشند.
# new
error-awg-signature = بسته‌های امضا یک خط از برچسب‌ها هستند.
# new
error-ovpn-line = شکستن خط و نویسه‌های کنترلی این‌جا مجاز نیست.
# new
error-ovpn-proxy-tcp = پراکسی HTTP فقط TCP را می‌برد: یک remote با TCP اضافه کنید.
# new
error-port-same = پورت‌های SOCKS5 و HTTP باید متفاوت باشند.
# new
error-url = یک آدرس http:// یا https:// وارد کنید.
# new
error-https = فقط آدرس‌های https:// پذیرفته می‌شوند.
# new
error-rule-set-name = فقط حروف کوچک لاتین، رقم، - _ و . و هر نام یک بار.
# new
error-rule-set-missing = این قانون به مجموعه قانونی اشاره می‌کند که وجود ندارد.

## Network pages (Settings, group and server overrides)
# new
section-dns = DNS
# new
section-routing = مسیریابی
# new
section-traffic-mode = حالت ترافیک
# new
section-ipv6 = IPv6
# new
field-dns-servers = سرورهای DNS
# new
field-domain-strategy = راهبرد دامنه
# new
field-rules = قانون‌ها، از بالا به پایین
# new
field-traffic-mode = حالت ترافیک
# new
field-ipv6 = IPv6
# new
traffic-tun = کل دستگاه (TUN)
# new
traffic-proxy = پراکسی سیستم
# new
traffic-local-proxy = فقط پورت‌های پراکسی محلی
# new
hint-dns-servers = IP ساده، یا آدرس‌های https:// و tls://. به ترتیب پرسیده می‌شوند.
hint-traffic-mode = WireGuard، AmneziaWG، OpenVPN و VPNهای سیستمی (SSTP، L2TP، PPTP، IKEv2) همیشه همهٔ ترافیک سیستم را از تونل می‌گذرانند، هر چه اینجا انتخاب شود.
# new
hint-rules = یک دامنه، IP-CIDR، کشور، برنامه یا فهرست قانون را تطبیق بده و آن را به پراکسی، مستقیم یا مسدود بفرست. بقیه از پراکسی می‌روند.
# new
ipv6-route = از طریق تانل
# new
ipv6-block = مسدود هنگام اتصال
# new
ipv6-leave = دست نزن
# new
domain-as-is = AsIs
# new
domain-ip-if-non-match = IPIfNonMatch
# new
domain-ip-on-demand = IPOnDemand
# new
rule-domain = دامنه
# new
rule-full-domain = دامنه‌ی دقیق
# new
rule-keyword = کلیدواژه
# new
rule-regex = عبارت باقاعده
# new
rule-cidr = IP-CIDR
# new
rule-geoip = کشور (IP)
# new
rule-geosite = فهرست سایت
# new
rule-app = برنامه
# new
rule-rule-set = مجموعه قانون
# new
action-proxy = پراکسی
# new
action-direct = مستقیم
# new
action-block = مسدود

## Protocol forms, notices and diagnoses (names of protocols, ciphers and engine options stay as written)
# new
protocol-vless = VLESS
# new
protocol-wireguard = WireGuard
# new
protocol-trojan = Trojan
# new
protocol-vmess = VMess
# new
protocol-shadowsocks = Shadowsocks
# new
protocol-hysteria2 = Hysteria2
# new
protocol-tuic = TUIC
# new
protocol-openvpn = OpenVPN
# new
section-server = سرور
# new
section-transport = انتقال
# new
section-security = امنیت
# new
section-mux = چندگانه‌سازی
# new
section-xhttp-extra = گزینه‌های XHTTP
# new
section-xmux = XMUX
# new
section-interface = رابط
# new
section-peer = همتا
# new
field-address = آدرس
# new
field-port = پورت
# new
field-uuid = UUID
# new
field-password = گذرواژه
# new
field-ss-method = رمز
# new
field-ss-uot = UDP روی TCP
# new
field-vmess-cipher = رمز
# new
field-hop-ports = بازه‌های پرش پورت
# new
field-up-mbps = پهنای باند آپلود (Mbps)
# new
field-down-mbps = پهنای باند دانلود (Mbps)
# new
field-obfs-password = گذرواژه‌ی مبهم‌سازی (Salamander)
# new
field-congestion = کنترل ازدحام
# new
field-udp-relay = حالت رله‌ی UDP
# new
field-zero-rtt = دست‌دهی 0-RTT
# new
field-username = نام کاربری
# new
field-ovpn-proto = انتقال
# new
field-ovpn-remote-random = انتخاب تصادفی remote
# new
field-ovpn-ca = گواهی CA
# new
field-ovpn-cert = گواهی کلاینت
# new
field-ovpn-key = کلید کلاینت
# new
field-ovpn-remote-cert-tls = گواهی سرور الزامی باشد
# new
field-ovpn-cipher = رمز
# new
field-ovpn-data-ciphers = رمزهای داده
# new
field-ovpn-auth = چکیده‌ی HMAC
# new
field-ovpn-mssfix = اصلاح MSS
# new
field-flow = Flow
# new
field-vless-encryption = رمزگذاری
# new
field-transport = انتقال
# new
field-path = مسیر
# new
field-host-header = سرآیند Host
# new
field-xhttp-mode = حالت XHTTP
# new
field-xhttp-extra = گزینه‌های XHTTP
# new
field-xhttp-padding = بایت‌های پرکننده
# new
field-xhttp-max-post-bytes = بیشینه‌ی بایت در هر POST
# new
field-xhttp-min-post-interval = کمینه‌ی فاصله‌ی POST (ms)
# new
field-xhttp-max-buffered-posts = بیشینه‌ی POSTهای در صف
# new
field-xhttp-stream-up-secs = نگه‌داری stream-up (ثانیه)
# new
field-xhttp-uplink-chunk = اندازه‌ی تکه‌ی آپلود
# new
field-xhttp-no-grpc-header = بدون سرآیند gRPC
# new
field-xhttp-no-sse-header = بدون سرآیند SSE
# new
field-xmux = XMUX
# new
field-xmux-max-concurrency = بیشینه‌ی هم‌زمانی
# new
field-xmux-max-connections = بیشینه‌ی اتصال‌ها
# new
field-xmux-max-reuse = بیشینه‌ی استفاده‌ی دوباره از هر اتصال
# new
field-xmux-max-requests = بیشینه‌ی درخواست در هر اتصال
# new
field-xmux-reusable-secs = قابل استفاده‌ی دوباره تا (ثانیه)
# new
field-xmux-keepalive = دوره‌ی keep-alive (ثانیه)
# new
field-grpc-service = نام سرویس
# new
field-grpc-authority = Authority
# new
field-grpc-multi = حالت Multi
# new
field-mptcp = TCP چندمسیره
# new
field-security = امنیت
# new
field-sni = نام سرور (SNI)
# new
field-fingerprint = اثر انگشت TLS
# new
field-alpn = ALPN
# new
field-pinned-sha256 = SHA-256 گواهی سنجاق‌شده
# new
field-allow-insecure = پذیرش گواهی‌های ناامن
# new
field-reality-public-key = کلید عمومی
# new
field-reality-short-id = شناسه‌ی کوتاه
# new
field-reality-spider-x = مسیر Spider
# new
field-reality-mldsa65 = کلید تأیید ML-DSA-65
# new
field-mux-enabled = چندگانه‌سازی
# new
field-mux-concurrency = هم‌زمانی
# new
field-mux-xudp-concurrency = هم‌زمانی XUDP
# new
field-mux-xudp-udp443 = UDP 443 روی XUDP
# new
field-private-key = کلید خصوصی
# new
field-addresses = آدرس‌ها
# new
field-dns = سرورهای DNS
# new
field-mtu = MTU
# new
field-public-key = کلید عمومی
# new
field-preshared-key = کلید از پیش مشترک
# new
field-allowed-ips = IPهای مجاز
# new
field-keepalive = keep-alive پایدار (ثانیه)
# new
transport-tcp = TCP (خام)
# new
transport-ws = WebSocket
# new
transport-grpc = gRPC
# new
transport-httpupgrade = HTTPUpgrade
# new
transport-xhttp = XHTTP
# new
xhttp-mode-auto = خودکار
# new
xhttp-mode-packet-up = Packet up
# new
xhttp-mode-stream-up = Stream up
# new
xhttp-mode-stream-one = Stream one
# new
security-none = هیچ
# new
security-tls = TLS
# new
security-reality = REALITY
# new
fingerprint-none = هیچ (Go TLS)
# new
fingerprint-chrome = Chrome
# new
fingerprint-firefox = Firefox
# new
fingerprint-safari = Safari
# new
fingerprint-ios = iOS
# new
fingerprint-edge = Edge
# new
fingerprint-random = تصادفی
# new
fingerprint-randomized = تصادفی‌شده
# new
flow-none = هیچ
# new
flow-vision = Vision
# new
flow-vision-udp443 = Vision (UDP 443)
# new
mux-udp443-reject = رد
# new
mux-udp443-allow = اجازه
# new
mux-udp443-skip = بدون mux
# new
ss-method-2022-aes-128 = 2022-blake3-aes-128-gcm
# new
ss-method-2022-aes-256 = 2022-blake3-aes-256-gcm
# new
ss-method-2022-chacha20 = 2022-blake3-chacha20-poly1305
# new
ss-method-aes-128-gcm = aes-128-gcm
# new
ss-method-aes-256-gcm = aes-256-gcm
# new
ss-method-chacha20 = chacha20-ietf-poly1305
# new
ss-method-xchacha20 = xchacha20-ietf-poly1305
# new
ss-method-none = هیچ
# new
vmess-cipher-auto = خودکار
# new
vmess-cipher-aes-128-gcm = AES-128-GCM
# new
vmess-cipher-chacha20 = ChaCha20-Poly1305
# new
vmess-cipher-none = هیچ
# new
vmess-cipher-zero = Zero
# new
cc-cubic = CUBIC
# new
cc-new-reno = NewReno
# new
cc-bbr = BBR
# new
udp-relay-native = بومی
# new
udp-relay-quic = QUIC
# new
transport-udp = UDP
# new
transport-tcp-plain = TCP
# new
notice-import-skipped = بعضی موارد وارد نشدند.
# new
notice-import-adapted = بعضی تنظیمات هنگام ورود تطبیق داده شدند.
# new
cap-engine-missing = این برنامه نمی‌تواند موتور این پروتکل را روی این دستگاه اجرا کند.
# new
cap-traffic-mode = این پروتکل نمی‌تواند از حالت ترافیک انتخاب‌شده استفاده کند؛ حالت دیگری به کار می‌رود.
# new
cap-custom-dns = DNS سفارشی برای این پروتکل اعمال نمی‌شود.
# new
cap-routing-rules = قانون‌های مسیریابی برای این پروتکل اعمال نمی‌شوند.
# new
cap-app-rules = قانون‌های برنامه‌ها اینجا اعمال نمی‌شوند.
# new
cap-ipv6 = IPv6 از این پروتکل عبور داده نمی‌شود.
# new
cap-kill-switch = کلید قطع روی این دستگاه در دسترس نیست.
# new
diag-no-server = سروری برای اتصال نیست.
diag-plan-failed = اتصال با تنظیمات این سرور آماده نشد.
# new
diag-asset-failed = یک فایل مسیریابی دانلود یا بررسی نشد. دوباره تلاش کنید یا منبع مجموعه قانون را بررسی کنید.
# new
diag-engine-start = موتور اتصال با تنظیمات این سرور اجرا نشد.
# new
diag-unreachable = سرور پاسخ نداد.
# new
diag-udp-blocked = این پروتکل از UDP استفاده می‌کند و پاسخی برنگشت. ممکن است UDP اینجا مسدود باشد، یا کلید یا کلید از پیش مشترک سرور اشتباه باشد (سرورها به کلید اشتباه پاسخ نمی‌دهند). یک سرور TCP (VLESS، Trojan) را امتحان کنید، یا کلید را بررسی کنید.
# new
diag-tunnel-lost = اتصال قطع شد.
# new
diag-server-certificate = گواهی امنیتی سرور پذیرفته نشد: منقضی شده، هنوز معتبر نیست، برای نام دیگری صادر شده یا مورد اعتماد نیست. برای حفظ امنیت گذرواژه‌ی شما اتصال متوقف شد. مدیر سرور باید گواهی را درست کند. اگر تاریخ یا ساعت این دستگاه اشتباه باشد هم همین خطا رخ می‌دهد.
# new
protocol-amneziawg = AmneziaWG
# new
protocol-ikev2 = IKEv2 / IPsec
# new
protocol-l2tp = L2TP / IPsec
# new
protocol-sstp = SSTP
# new
protocol-pptp = PPTP
# new
section-awg-obfuscation = مبهم‌سازی
# new
field-awg-jc = تعداد بسته‌های بی‌مصرف (Jc)
# new
field-awg-jmin = کمینه‌ی اندازه‌ی بسته‌ی بی‌مصرف (Jmin)
# new
field-awg-jmax = بیشینه‌ی اندازه‌ی بسته‌ی بی‌مصرف (Jmax)
# new
field-awg-s1 = پرکننده‌ی بسته‌ی آغاز (S1)
# new
field-awg-s2 = پرکننده‌ی بسته‌ی پاسخ (S2)
# new
field-awg-s3 = پرکننده‌ی بسته‌ی کوکی (S3)
# new
field-awg-s4 = پرکننده‌ی بسته‌ی انتقال (S4)
# new
field-awg-h1 = سرآیند آغاز (H1)
# new
field-awg-h2 = سرآیند پاسخ (H2)
# new
field-awg-h3 = سرآیند کوکی (H3)
# new
field-awg-h4 = سرآیند انتقال (H4)
# new
field-awg-i1 = بسته‌ی امضای ۱ (I1)
# new
field-awg-i2 = بسته‌ی امضای ۲ (I2)
# new
field-awg-i3 = بسته‌ی امضای ۳ (I3)
# new
field-awg-i4 = بسته‌ی امضای ۴ (I4)
# new
field-awg-i5 = بسته‌ی امضای ۵ (I5)
# new
section-ikev2 = IKEv2
# new
section-l2tp = L2TP
# new
field-ikev2-auth = احراز هویت
# new
auth-eap-mschapv2 = نام کاربری و گذرواژه (EAP-MSCHAPv2)
# new
auth-psk = کلید از پیش مشترک
# new
field-psk = کلید از پیش مشترک
# new
field-remote-id = هویت سرور (remote ID)
# new
field-local-id = هویت محلی (local ID)
# new
field-ppp-auth = احراز هویت PPP
# new
auth-mschapv2 = MS-CHAPv2
# new
auth-chap = CHAP
# new
auth-pap = PAP (گذرواژه‌ی رمزنشده)
# new
speed-off = تست سرعت در تنظیمات خاموش است.
# new
speed-unreachable = سرور تست در دسترس نیست.
# new
section-ovpn-remotes = Remoteها
# new
field-ovpn-remotes = سرورها، به ترتیب امتحان می‌شوند
# new
section-ovpn-auth = احراز هویت
# new
section-ovpn-tls = TLS
# new
section-ovpn-data = کانال داده
# new
section-ovpn-network = شبکه
# new
section-ppp = گزینه‌های PPP
# new
hint-transport = فیلدهای زیر با شبکه تغییر می‌کنند.
# new
hint-sni = نامی که دست‌دهی TLS نشان می‌دهد. با REALITY، سایتی واقعی که سرور از آن تقلید می‌کند.
# new
hint-reality-public-key = pbk در لینک‌های اشتراک.
# new
hint-private-key = یک جفت کلید بسازید و کلید عمومی زیر را برای مدیر سرور بفرستید. کلید خصوصی روی همین دستگاه می‌ماند.
# new
hint-ppp-auth = این‌که لایه‌ی PPP درون تانل IPsec چطور هویت شما را ثابت می‌کند.
# new
hint-pptp-fixed = PPTP همیشه از MS-CHAPv2 با رمزگذاری ۱۲۸ بیتی الزامی استفاده می‌کند؛ سیستم چیز ضعیف‌تری پیشنهاد نمی‌دهد.
# new
hint-ovpn-remotes = از بالا به پایین امتحان می‌شوند، یا وقتی آن گزینه روشن است به ترتیب تصادفی.
# new
hint-ovpn-cert-key = فقط با گواهی کلاینت؛ برای فقط نام کاربری و گذرواژه هر دو را خالی بگذارید.
# new
hint-ovpn-data-ciphers = ترتیب، اولویت است. خالی یعنی پیش‌فرض کتابخانه.
# new
diag-draft-reality = دست‌دهی REALITY ناموفق بود. سرور پاسخ داد ولی دست‌دهی را رد کرد: احتمالاً کلید عمومی یا شناسه‌ی کوتاه نمی‌خواند.
# new
diag-draft-tls = دست‌دهی TLS ناموفق بود. نام سرور (SNI)، اثر انگشت و تنظیمات گواهی را بررسی کنید.
# new
diag-draft-rejected = سرور پاسخ داد ولی اتصال را نپذیرفت. شناسه‌ی کاربر، گذرواژه یا کلید را بررسی کنید.
# new
diag-draft-failed = تست ناموفق بود: با این تنظیمات هیچ ترافیکی عبور نکرد.
# new
field-ovpn-family = خانواده‌ی آدرس
# new
ovpn-family-any = هر کدام
# new
ovpn-family-ipv4 = فقط IPv4
# new
ovpn-family-ipv6 = فقط IPv6
# new
field-ovpn-server-poll-timeout = مهلت اتصال برای هر remote (ثانیه)
# new
field-ovpn-float = آدرس سرور بتواند تغییر کند
# new
hint-ovpn-float = برای سرورهای پشت NAT متغیر. بسته‌ها همچنان احراز هویت می‌شوند.
# new
section-ovpn-proxy = پراکسی HTTP
# new
hint-ovpn-proxy = خالی یعنی بدون پراکسی. با پراکسی، همه‌ی remoteها از طریق آن دیده می‌شوند (فقط TCP).
# new
field-ovpn-proxy-auth = احراز هویت پراکسی
# new
ovpn-proxy-auth-default = پیش‌فرض
# new
ovpn-proxy-auth-none = هیچ
# new
ovpn-proxy-auth-basic = Basic
# new
ovpn-proxy-auth-digest = Digest
# new
ovpn-proxy-auth-ntlm = NTLM
# new
ovpn-proxy-auth-auto = خودکار
# new
ovpn-proxy-auth-auto-nct = خودکار، بدون متن آشکار
# new
field-ovpn-proxy-version = نسخه‌ی HTTP
# new
field-ovpn-proxy-agent = User agent
# new
field-ovpn-proxy-headers = سرآیندهای اضافه
# new
hint-ovpn-proxy-headers = هر خط یکی: نام سرآیند، یک فاصله، سپس مقدارش.
# new
field-ovpn-key-password = گذرواژه‌ی کلید
# new
hint-ovpn-key-password = فقط برای کلید کلاینت رمزگذاری‌شده. در فایل‌های .ovpn اشتراکی نوشته نمی‌شود.
# new
field-ovpn-extra-certs = گواهی‌های اضافه
# new
hint-ovpn-ca = لازم است، مگر این‌که سرور را با اثر انگشت‌های زیر سنجاق کنید.
# new
field-ovpn-peer-fingerprint = اثر انگشت‌های سرور (SHA-256)
# new
field-ovpn-crl = فهرست ابطال (CRL)
# new
field-ovpn-remote-cert-ku = کاربرد کلید سرور (hex)
# new
field-ovpn-remote-cert-eku = کاربرد گسترده‌ی کلید سرور
# new
field-ovpn-verify-x509-name = نام گواهی سرور
# new
field-ovpn-verify-x509-type = تطبیق نام
# new
ovpn-x509-subject = کل subject
# new
ovpn-x509-name = Common name
# new
ovpn-x509-name-prefix = پیشوند Common name
# new
field-ovpn-tls-version-min = پایین‌ترین نسخه‌ی TLS
# new
hint-ovpn-tls-version-min = ۱٫۰ تا ۱٫۳؛ با افزودن "or-highest" به بالاترین نسخه‌ای که کتابخانه دارد برمی‌گردد.
# new
field-ovpn-tls-cert-profile = نمایه‌ی گواهی
# new
ovpn-profile-default = پیش‌فرض
# new
ovpn-profile-legacy = قدیمی
# new
ovpn-profile-preferred = ترجیحی
# new
ovpn-profile-suiteb = Suite B
# new
ovpn-profile-insecure = ناامن
# new
field-ovpn-tls-cipher = رمزهای TLS 1.2
# new
field-ovpn-tls-ciphersuites = مجموعه‌رمزهای TLS 1.3
# new
field-ovpn-tls-groups = گروه‌های تبادل کلید
# new
section-ovpn-control = کلید کانال کنترل
# new
field-ovpn-control-kind = محافظت
# new
hint-ovpn-control = باید با سرور یکی باشد: tls-auth امضا می‌کند، tls-crypt دست‌دهی را امضا و رمزگذاری می‌کند.
# new
ovpn-control-none = هیچ
# new
ovpn-control-tls-auth = tls-auth
# new
ovpn-control-tls-crypt = tls-crypt
# new
ovpn-control-tls-crypt-v2 = tls-crypt-v2
# new
field-ovpn-control-key = کلید
# new
field-ovpn-key-direction = جهت کلید
# new
hint-ovpn-key-direction = کلاینت‌ها از ۱ استفاده می‌کنند. خالی یعنی یک کلید برای هر دو جهت.
# new
field-ovpn-data-ciphers-fallback = رمز جایگزین
# new
field-ovpn-compression = فشرده‌سازی
# new
hint-ovpn-compression = با سرور یکی کنید. این برنامه فقط آنچه سرور می‌فرستد را باز می‌کند؛ هرگز فشرده نمی‌کند.
# new
ovpn-comp-off = خاموش
# new
ovpn-comp-lzo = comp-lzo
# new
ovpn-comp-lzo-no = comp-lzo no
# new
ovpn-comp-stub = فقط قاب‌بندی
# new
ovpn-comp-stub-v2 = فقط قاب‌بندی (v2)
# new
ovpn-comp-lzo-framed = LZO
# new
ovpn-comp-lz4 = LZ4
# new
ovpn-comp-lz4-v2 = LZ4 (v2)
# new
section-ovpn-timers = زمان‌سنج‌ها
# new
field-ovpn-reneg-sec = مذاکره‌ی دوباره‌ی کلیدها هر (ثانیه)
# new
field-ovpn-hand-window = پنجره‌ی دست‌دهی (ثانیه)
# new
field-ovpn-tran-window = پنجره‌ی گذار کلید (ثانیه)
# new
field-ovpn-tls-timeout = مهلت ارسال دوباره‌ی TLS (ثانیه)
# new
section-ovpn-routing = مسیرها
# new
field-ovpn-redirect-gateway = همه‌ی ترافیک از سرور عبور کند
# new
hint-ovpn-front-router = وقتی قانون‌های مسیریابی روشن‌اند، قانون‌ها تصمیم می‌گیرند و این تنظیمات مسیر به کار نمی‌روند.
# new
field-ovpn-redirect-gateway-flags = گزینه‌ها
# new
field-ovpn-routes = مسیرهای IPv4
# new
hint-ovpn-routes = هر خط یکی: شبکه، سپس در صورت نیاز netmask، gateway و metric.
# new
field-ovpn-routes-ipv6 = مسیرهای IPv6
# new
field-ovpn-route-nopull = نادیده گرفتن مسیرهای سرور
# new
field-ovpn-pull-filters = فیلترهای گزینه‌های ارسالی
# new
hint-ovpn-pull-filters = به ترتیب بررسی می‌شوند؛ اولین فیلتری که متنش آغاز گزینه‌ی ارسالی باشد تصمیم می‌گیرد.
# new
field-ovpn-pull-action = اقدام
# new
ovpn-pull-accept = پذیرش
# new
ovpn-pull-ignore = نادیده گرفتن
# new
ovpn-pull-reject = رد
# new
field-ovpn-pull-text = متن گزینه
# new
field-ovpn-block-ipv6 = مسدود کردن IPv6 بیرون از تانل
# new
field-ovpn-push-peer-info = فرستادن مشخصات دستگاه به سرور
# new
lvl-none = none
# new
lvl-error = error
# new
lvl-warning = warning
# new
lvl-warn = warn
# new
lvl-info = info
# new
lvl-debug = debug
# new
lvl-trace = trace
# new
lvl-fatal = fatal
# new
lvl-panic = panic
# new
lvl-http = http
# new
lvl-tls = tls
# new
lvl-quic = quic
# new
lvl-fakedns = fakedns
# new
lvl-system = system
# new
lvl-gvisor = gvisor
# new
lvl-mixed = mixed
# new
share-type = نوع
# new
share-remote-id = Remote ID
# new
share-sign-in = ورود
# new
share-encryption = رمزنگاری

# new
section-socket = سوکت
# new
field-sockopt = Sockopt
# new
section-sockopt = Sockopt
# new
field-dialer-proxy = dialerProxy
# new
hint-dialer-proxy = اتصال این سرور را از راه یکی دیگر از سرورهایتان می‌فرستد. Xray مشکلاتی مثل حلقه را هنگام اتصال گزارش می‌دهد.
# new
ds-as-is = AsIs
# new
ds-use-ip = UseIP
# new
ds-use-ipv4 = UseIPv4
# new
ds-use-ipv6 = UseIPv6
# new
ds-use-ipv4v6 = UseIPv4v6
# new
ds-use-ipv6v4 = UseIPv6v4
# new
ds-force-ip = ForceIP
# new
ds-force-ipv4 = ForceIPv4
# new
ds-force-ipv6 = ForceIPv6
# new
field-so-mark = SO_MARK
# new
hint-so-mark = فقط لینوکس: ویندوز آن را نادیده می‌گیرد.
# new
field-tcp-keep-alive = Keep-alive (ثانیه)
# new
field-bind-interface = اتصال به رابط شبکه
# new
field-tcp-fast-open = TCP Fast Open
# new
error-dialer-loop = حلقهٔ dialerProxy: { $name } در آخر از راه خودش وصل می‌شود.
# new
error-dialer-missing = سرور dialerProxy برای { $name } دیگر وجود ندارد.
# new
error-dialer-unsupported = { $dialer } نمی‌تواند dialerProxy باشد: فقط پروتکل‌های Xray می‌توانند.
# new
error-dialer-depth = زنجیرهٔ dialerProxy بیشتر از ۳ سرور است.
# new
section-ovpn-connection = اتصال
# new
field-ovpn-dev = دستگاه
# new
ovpn-dev-tun = tun
# new
ovpn-dev-tap = tap
# new
error-ovpn-tap = TAP پشتیبانی نمی‌شود: Foxy بسته‌های IP را تانل می‌کند و TAP فریم‌های اترنت را می‌برد. tun را انتخاب کنید.

# new
ph-zero = 0
ph-port-443 = 443
# new
ph-system = سیستم
# new
ph-interface = مثلاً wlan0

## TLS options (USUB Tls)
field-tls-verify-names = نام‌های پذیرفته گواهی
field-tls-ech = Encrypted Client Hello
hint-tls-ech = یک ECHConfigList با base64، یا یک منبع DNS مانند example.com+https://1.1.1.1/dns-query
field-tls-ca = گواهی‌های CA اضافه (PEM)
field-tls-disable-system-root = فقط به همین گواهی‌های CA اعتماد شود
field-tls-min-version = کمترین نسخه TLS
field-tls-max-version = بیشترین نسخه TLS
tls-version-default = پیش‌فرض موتور
tls-version-12 = TLS 1.2
tls-version-13 = TLS 1.3
field-tls-cipher-suites = مجموعه‌های رمز
field-tls-curves = ترجیح منحنی‌ها
field-tls-session-resumption = ازسرگیری نشست
protocol-socks = SOCKS5
field-socks-udp = پروکسی UDP را می‌پذیرد
hint-socks-udp = خاموش: هیچ UDPای از این سرور فرستاده نمی‌شود.
error-too-long = بیش از حد طولانی
protocol-http = پروکسی HTTP / HTTPS
field-http-headers = سرآیندهای اضافه
field-header-name = نام
field-header-value = مقدار
error-header = سرآیند باید نام داشته باشد و شکست خط نداشته باشد
protocol-anytls = AnyTLS
section-tls = TLS
field-anytls-check-interval = بررسی نشست بیکار (ثانیه)
field-anytls-idle-timeout = مهلت نشست بیکار (ثانیه)
field-anytls-min-idle = نشست‌های بیکار باز
error-sing-box-tls = sing-box نمی‌تواند این گزینه‌های TLS را دقیقاً به کار ببرد
protocol-hysteria = Hysteria (نسخه ۱)
field-hop-interval = فاصله پرش (ثانیه)
field-recv-window-conn = پنجره اتصال QUIC (بایت)
field-recv-window = پنجره جریان QUIC (بایت)
field-disable-mtu-discovery = خاموش کردن کشف MTU
protocol-ssh = SSH
field-ssh-private-key = کلید خصوصی (PEM)
field-key-password = گذرواژه کلید
field-ssh-host-keys = کلیدهای میزبان سرور
hint-ssh-host-keys = خطوط authorized_keys. خالی یعنی هر کلید سروری پذیرفته می‌شود.
section-ssh-algorithms = الگوریتم‌ها
field-ssh-host-key-algorithms = الگوریتم‌های کلید میزبان
field-ssh-ciphers = رمزها
field-ssh-macs = MACها
field-ssh-kex = تبادل کلید
field-ssh-client-version = رشته نسخه کلاینت
error-ssh-auth = گذرواژه یا کلید خصوصی را وارد کنید
protocol-snell = Snell
field-snell-version = نسخه
field-snell-userkey = کلید کاربر
field-snell-obfs = مبهم‌سازی
obfs-none = هیچ
obfs-http = HTTP
obfs-tls = TLS
field-snell-obfs-host = میزبان مبهم‌سازی
field-snell-reuse = استفاده دوباره از اتصال‌ها
field-snell-mode = حالت (نسخه ۶)
snell-mode-default = پیش‌فرض
snell-mode-unshaped = بدون شکل‌دهی
snell-mode-unsafe-raw = خام ناامن
error-snell-options = این گزینه‌ها با این نسخه Snell جور نیستند
section-shadow-tls = ShadowTLS
field-shadow-tls-version = نسخه ShadowTLS
hint-shadow-tls-version = ۰ یعنی ۳.
field-shadow-tls-sni = سایت پوششی
protocol-naive = NaiveProxy
field-naive-quic = HTTP/3 (QUIC)
field-naive-quic-cc = کنترل ازدحام QUIC
field-udp-over-tcp = UDP روی TCP
field-naive-concurrency = اتصال‌های موازی
hint-naive-concurrency = بیش از ۱ ترافیک را شناسایی‌پذیرتر می‌کند.
error-naive-tls = NaiveProxy فقط نام سرور، CA و ECH را می‌گیرد
protocol-masque = MASQUE
field-host = میزبان
hint-masque-path = یک الگوی URI که با / شروع می‌شود و می‌تواند {target} و {ipproto} داشته باشد.
field-masque-http-version = نسخه HTTP
hint-masque-http-version = ۳ (۰ یعنی ۳) یا ۲.
field-masque-remote-dns = سرورهای DNS درون تونل
section-masque-warp = Cloudflare WARP
error-masque-path = مسیر با / شروع می‌شود
error-masque-options = MASQUE در Xray نمی‌تواند این گزینه‌ها را اجرا کند
protocol-openconnect = OpenConnect
field-oc-flavor = نوع سرور
oc-flavor-anyconnect = AnyConnect / ocserv
oc-flavor-gp = GlobalProtect
oc-flavor-fortinet = Fortinet
oc-flavor-f5 = F5
oc-flavor-pulse = Pulse Secure
oc-flavor-nc = Juniper Network Connect
field-oc-auth-group = گروه احراز هویت
section-oc-certificate = گواهی‌ها
field-client-cert = گواهی کلاینت (PEM)
field-client-key = کلید کلاینت (PEM)
field-oc-peer-fingerprints = گواهی‌های سنجاق‌شده سرور
section-oc-token = رمز یک‌بارمصرف و فرم ورود
field-oc-token-mode = نوع توکن (totp، hotp، stoken، oidc)
field-oc-token-secret = راز توکن
field-oc-token-pin = PIN توکن
field-oc-token-counter = شمارنده بعدی HOTP
field-oc-form-entries = پاسخ‌های فرم ورود
field-oc-form-id = فرم
field-oc-submission-key = کلید ارسال
field-oc-promote = ارتقا
section-oc-session = نشست
field-oc-reported-os = سیستم‌عامل گزارش‌شده
field-oc-user-agent = User agent
field-oc-version = نسخه گزارش‌شده
field-oc-no-udp = بدون DTLS (فقط TCP)
field-oc-compression = حالت فشرده‌سازی
field-oc-no-compression = بدون فشرده‌سازی
field-oc-pfs = الزام محرمانگی پیشرو کامل
field-oc-dpd = تشخیص همتای مرده (ثانیه)
protocol-tailscale = Tailscale
field-ts-control-url = سرور کنترل
hint-ts-control-url = خالی: سرور خود Tailscale. نشانی Headscale هم کار می‌کند.
field-ts-auth-key = کلید پیش‌احراز
field-ts-exit-node = گره خروجی
field-ts-exit-lan = دسترسی به شبکه محلی از گره خروجی
field-ts-accept-routes = پذیرش مسیرهای زیرشبکه
field-ts-ephemeral = گره موقت
protocol-tailcat = Tailcat
field-tailcat-server-key = کلید عمومی سرور
field-tailcat-disco-key = کلید disco سرور
field-tailcat-derp-map = نشانی نقشه DERP
field-tailcat-derp-region = منطقه DERP
protocol-balancer = متعادل‌کننده
error-login-origin = اشتراکی که با ورود گرفته‌اید روی نشانی همان ارائه‌دهنده می‌ماند
section-xray-extra = گزینه‌های بیشتر Xray
field-xray-extra = گزینه‌های بیشتر Xray
field-target-strategy = راهبرد مقصد
hint-target-strategy = مقصدها چگونه به سرور می‌رسند: به‌صورت نام، یا تبدیل‌شده به نشانی IP روی همین دستگاه.
ds-force-ipv4v6 = ForceIPv4v6
ds-force-ipv6v4 = ForceIPv6v4
field-ws-headers = سرآیندهای درخواست
field-ws-heartbeat = پینگ WebSocket (ثانیه)
field-grpc-user-agent = عامل کاربر
field-grpc-idle-timeout = مهلت بیکاری (ثانیه)
field-grpc-health-timeout = مهلت بررسی سلامت (ثانیه)
field-grpc-permit-without-stream = بررسی سلامت بدون جریان
field-grpc-window = اندازه پنجره آغازین
heading-raw-http = پوشش HTTP
field-raw-http-hosts = میزبان‌ها
field-raw-http-paths = مسیرها
field-raw-http-headers = فیلدهای سرآیند
hint-raw-http = پر کردن هر کدام، TCP خام را شبیه HTTP/1.1 می‌کند.
heading-kcp = mKCP
hint-kcp = تنظیم هر گزینه mKCP، TCP خام را با mKCP (UDP) جایگزین می‌کند.
field-kcp-header = پوشش سرآیند
field-kcp-domain = دامنه سرآیند
field-kcp-seed = بذر
field-kcp-mtu = MTU
field-kcp-tti = TTI (میلی‌ثانیه)
field-kcp-uplink = بالارو (مگابایت بر ثانیه)
field-kcp-downlink = پایین‌رو (مگابایت بر ثانیه)
kcp-header-none = هیچ
kcp-header-srtp = SRTP (تماس تصویری)
kcp-header-utp = uTP (بیت‌تورنت)
kcp-header-wechat = تماس تصویری WeChat
kcp-header-dtls = DTLS 1.2
kcp-header-wireguard = WireGuard
kcp-header-dns = DNS
heading-tcp = TCP
field-tcp-congestion = کنترل ازدحام
field-keep-alive-interval = فاصله زنده‌نگه‌داشتن (ثانیه)
field-user-timeout = مهلت کاربر (میلی‌ثانیه)
heading-happy-eyeballs = Happy Eyeballs
field-he-try-delay = فاصله بین تلاش‌ها (میلی‌ثانیه)
field-he-prefer-ipv6 = اول IPv6
field-he-interleave = درهم‌سازی
field-he-max-tries = تلاش‌های هم‌زمان
heading-fragment = قطعه‌قطعه‌سازی و نویز
field-fragment-packets = بسته‌های قطعه‌شده
field-fragment-length = طول قطعه
field-fragment-interval = فاصله قطعه‌ها (میلی‌ثانیه)
field-noises = نویز UDP
field-noise-type = نوع
field-noise-packet = بسته
field-noise-delay = تأخیر (میلی‌ثانیه)
noise-rand = بایت‌های تصادفی
noise-str = متن
noise-base64 = Base64
noise-hex = Hex
ph-hop-interval = ۳۰
field-tuic-heartbeat = ضربان (ثانیه)
ph-tuic-heartbeat = ۱۰
field-udp-over-stream = UDP روی جریان
field-disable-sni = SNI فرستاده نشود
field-vmess-experiments = آزمایشی‌ها
hint-vmess-experiments = برای نمونه AuthenticatedLength|NoTerminationSignal. فقط Xray.
field-uot-version = نسخه UDP روی TCP
uot-version-1 = نسخه ۱
uot-version-2 = نسخه ۲
ph-uot-version = نسخه ۲
error-shadow-tls-stream = ShadowTLS فقط TCP ساده را حمل می‌کند
field-vmess-alter-id = Alter ID
hint-vmess-alter-id = فقط برای سرورهای قدیمی؛ بیشتر از ۰، اتصال روی sing-box اجرا می‌شود.
