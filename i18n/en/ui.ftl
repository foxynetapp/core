# Foxy UI catalog (English): screen text shared by every shell. Ids start with `ui-`.

## Main screen: top bar and status
ui-add = Add
ui-add-label = Add server or subscription
ui-settings = Settings
ui-connection = Connection
ui-status-empty = No servers yet
ui-status-disconnected = Disconnected
ui-status-connecting = Connecting…
ui-status-connected = Connected
ui-status-error = Couldn’t connect
ui-connect = Connect
ui-disconnect = Disconnect
ui-cancel = Cancel
ui-retry = Retry
ui-add-server = Add server
ui-disconnect-from = Disconnect from { $name }
ui-change-server = Change server, current: { $name }
ui-share-server = Share { $name }
ui-share = Share
ui-copy = Copy
ui-copy-address = Copy full { $what } address
ui-not-built = Not built yet

## Main screen: no servers yet
ui-empty-title = Add your first server
ui-empty-body = A subscription from your provider, a single server link or a config file. Every protocol is added the same way.
ui-add-paste = Paste a link
ui-add-paste-hint = Subscription URL, vless://, ss://, hy2://… · Ctrl+V
ui-add-qr = Scan a QR code
ui-add-qr-hint = From your camera or the screen
ui-add-file = Import a file
ui-add-file-hint = .conf, .ovpn, .json, .yaml, .mobileconfig, .vpn
ui-add-manual = Create manually
ui-add-manual-hint = Pick a protocol and fill in a form
ui-add-login = Log in to a provider
ui-add-login-hint = With your provider account, in the browser

## Main screen: stats and addresses
ui-stat-up = ↑ UP
ui-stat-ping = PING
ui-stat-down = ↓ DOWN
ui-unit-mbps = Mb/s
ui-unit-ms = ms

## Main screen: error
# The error card's heading, chosen by core's session::error_heading from the cause
ui-error-server = Couldn't reach the server.
ui-error-local = Couldn't start the connection.
ui-error-permission = Permission needed.
ui-error-service = Can't reach Foxy's service.
ui-error-blocked = Traffic is blocked.
ui-service-lost = Lost contact with the Foxy service.
ui-details-logs = Details & logs

## Have a problem?
ui-problem-link = Have a problem? Logs below
ui-problem-title = Have a problem?
ui-diag-empty-title = No servers yet.
ui-diag-empty = Add a subscription, a server link or a config file to get started.
ui-diag-off-title = Not connected.
ui-diag-off = Connect to run checks, or look at the last session’s log below.
ui-diag-connecting-title = Connecting…
ui-diag-on-title = Connected.
ui-diag-on = Traffic goes through the tunnel.
ui-diag-error-title = Couldn’t connect.
ui-speed-title = Speed test
ui-speed-note-tunnel = Measured through the tunnel
ui-speed-note-direct = Direct connection, no VPN
ui-speed-check = Check your speed
ui-speed-start = Start speed test
ui-speed-unavailable = Not available yet: no test server has been chosen.
ui-info-title = Live information
ui-info-server = Server
ui-info-protocol = Protocol
ui-info-public-ip = Public IP
ui-info-interface = Interface
ui-info-mtu = MTU
ui-info-dns = DNS
ui-info-traffic-mode = Traffic mode
ui-info-routing = Routing
ui-info-latency = Latency / loss
ui-info-session = Session
ui-traffic-tun = TUN · whole system
ui-logs-view = View logs
ui-logs-export = Export logs

## Countries (names next to flags and on the pin)
# Generated: every ISO 3166-1 alpha-2 code from CLDR via Windows' ICU (C:\Windows\System32\icu.dll,
# uloc_getISOCountries + uloc_getDisplayCountry("und_XX", "en"/"fa") through Python ctypes); Persian with the
# hamza above (U+0654) dropped. LAN is hand-written.
ui-country-ad = Andorra
ui-country-ae = United Arab Emirates
ui-country-af = Afghanistan
ui-country-ag = Antigua & Barbuda
ui-country-ai = Anguilla
ui-country-al = Albania
ui-country-am = Armenia
ui-country-ao = Angola
ui-country-aq = Antarctica
ui-country-ar = Argentina
ui-country-as = American Samoa
ui-country-at = Austria
ui-country-au = Australia
ui-country-aw = Aruba
ui-country-ax = Åland Islands
ui-country-az = Azerbaijan
ui-country-ba = Bosnia & Herzegovina
ui-country-bb = Barbados
ui-country-bd = Bangladesh
ui-country-be = Belgium
ui-country-bf = Burkina Faso
ui-country-bg = Bulgaria
ui-country-bh = Bahrain
ui-country-bi = Burundi
ui-country-bj = Benin
ui-country-bl = St. Barthélemy
ui-country-bm = Bermuda
ui-country-bn = Brunei
ui-country-bo = Bolivia
ui-country-bq = Bonaire, Sint Eustatius and Saba
ui-country-br = Brazil
ui-country-bs = Bahamas
ui-country-bt = Bhutan
ui-country-bv = Bouvet Island
ui-country-bw = Botswana
ui-country-by = Belarus
ui-country-bz = Belize
ui-country-ca = Canada
ui-country-cc = Cocos (Keeling) Islands
ui-country-cd = Congo (DRC)
ui-country-cf = Central African Republic
ui-country-cg = Congo
ui-country-ch = Switzerland
ui-country-ci = Côte d’Ivoire
ui-country-ck = Cook Islands
ui-country-cl = Chile
ui-country-cm = Cameroon
ui-country-cn = China
ui-country-co = Colombia
ui-country-cr = Costa Rica
ui-country-cu = Cuba
ui-country-cv = Cabo Verde
ui-country-cw = Curaçao
ui-country-cx = Christmas Island
ui-country-cy = Cyprus
ui-country-cz = Czechia
ui-country-de = Germany
ui-country-dj = Djibouti
ui-country-dk = Denmark
ui-country-dm = Dominica
ui-country-do = Dominican Republic
ui-country-dz = Algeria
ui-country-ec = Ecuador
ui-country-ee = Estonia
ui-country-eg = Egypt
ui-country-eh = EH
ui-country-er = Eritrea
ui-country-es = Spain
ui-country-et = Ethiopia
ui-country-fi = Finland
ui-country-fj = Fiji
ui-country-fk = Falkland Islands
ui-country-fm = Micronesia
ui-country-fo = Faroe Islands
ui-country-fr = France
ui-country-ga = Gabon
ui-country-gb = United Kingdom
ui-country-gd = Grenada
ui-country-ge = Georgia
ui-country-gf = French Guiana
ui-country-gg = Guernsey
ui-country-gh = Ghana
ui-country-gi = Gibraltar
ui-country-gl = Greenland
ui-country-gm = Gambia
ui-country-gn = Guinea
ui-country-gp = Guadeloupe
ui-country-gq = Equatorial Guinea
ui-country-gr = Greece
ui-country-gs = South Georgia & South Sandwich Islands
ui-country-gt = Guatemala
ui-country-gu = Guam
ui-country-gw = Guinea-Bissau
ui-country-gy = Guyana
ui-country-hk = Hong Kong SAR
ui-country-hm = Heard & McDonald Islands
ui-country-hn = Honduras
ui-country-hr = Croatia
ui-country-ht = Haiti
ui-country-hu = Hungary
ui-country-id = Indonesia
ui-country-ie = Ireland
ui-country-il = Israel
ui-country-im = Isle of Man
ui-country-in = India
ui-country-io = British Indian Ocean Territory
ui-country-iq = Iraq
ui-country-ir = Iran
ui-country-is = Iceland
ui-country-it = Italy
ui-country-je = Jersey
ui-country-jm = Jamaica
ui-country-jo = Jordan
ui-country-jp = Japan
ui-country-ke = Kenya
ui-country-kg = Kyrgyzstan
ui-country-kh = Cambodia
ui-country-ki = Kiribati
ui-country-km = Comoros
ui-country-kn = St. Kitts & Nevis
ui-country-kp = North Korea
ui-country-kr = Korea
ui-country-kw = Kuwait
ui-country-ky = Cayman Islands
ui-country-kz = Kazakhstan
ui-country-la = Laos
ui-country-lb = Lebanon
ui-country-lc = St. Lucia
ui-country-li = Liechtenstein
ui-country-lk = Sri Lanka
ui-country-lr = Liberia
ui-country-ls = Lesotho
ui-country-lt = Lithuania
ui-country-lu = Luxembourg
ui-country-lv = Latvia
ui-country-ly = Libya
ui-country-ma = Morocco
ui-country-mc = Monaco
ui-country-md = Moldova
ui-country-me = Montenegro
ui-country-mf = St. Martin
ui-country-mg = Madagascar
ui-country-mh = Marshall Islands
ui-country-mk = North Macedonia
ui-country-ml = Mali
ui-country-mm = Myanmar
ui-country-mn = Mongolia
ui-country-mo = Macao SAR
ui-country-mp = Northern Mariana Islands
ui-country-mq = Martinique
ui-country-mr = Mauritania
ui-country-ms = Montserrat
ui-country-mt = Malta
ui-country-mu = Mauritius
ui-country-mv = Maldives
ui-country-mw = Malawi
ui-country-mx = Mexico
ui-country-my = Malaysia
ui-country-mz = Mozambique
ui-country-na = Namibia
ui-country-nc = New Caledonia
ui-country-ne = Niger
ui-country-nf = Norfolk Island
ui-country-ng = Nigeria
ui-country-ni = Nicaragua
ui-country-nl = Netherlands
ui-country-no = Norway
ui-country-np = Nepal
ui-country-nr = Nauru
ui-country-nu = Niue
ui-country-nz = New Zealand
ui-country-om = Oman
ui-country-pa = Panama
ui-country-pe = Peru
ui-country-pf = French Polynesia
ui-country-pg = Papua New Guinea
ui-country-ph = Philippines
ui-country-pk = Pakistan
ui-country-pl = Poland
ui-country-pm = St. Pierre & Miquelon
ui-country-pn = Pitcairn Islands
ui-country-pr = Puerto Rico
ui-country-ps = Palestinian Authority
ui-country-pt = Portugal
ui-country-pw = Palau
ui-country-py = Paraguay
ui-country-qa = Qatar
ui-country-re = Réunion
ui-country-ro = Romania
ui-country-rs = Serbia
ui-country-ru = Russia
ui-country-rw = Rwanda
ui-country-sa = Saudi Arabia
ui-country-sb = Solomon Islands
ui-country-sc = Seychelles
ui-country-sd = Sudan
ui-country-se = Sweden
ui-country-sg = Singapore
ui-country-sh = St Helena, Ascension, Tristan da Cunha
ui-country-si = Slovenia
ui-country-sj = Svalbard & Jan Mayen
ui-country-sk = Slovakia
ui-country-sl = Sierra Leone
ui-country-sm = San Marino
ui-country-sn = Senegal
ui-country-so = Somalia
ui-country-sr = Suriname
ui-country-ss = South Sudan
ui-country-st = São Tomé & Príncipe
ui-country-sv = El Salvador
ui-country-sx = Sint Maarten
ui-country-sy = Syria
ui-country-sz = Eswatini
ui-country-tc = Turks & Caicos Islands
ui-country-td = Chad
ui-country-tf = French Southern Territories
ui-country-tg = Togo
ui-country-th = Thailand
ui-country-tj = Tajikistan
ui-country-tk = Tokelau
ui-country-tl = Timor-Leste
ui-country-tm = Turkmenistan
ui-country-tn = Tunisia
ui-country-to = Tonga
ui-country-tr = Turkey
ui-country-tt = Trinidad & Tobago
ui-country-tv = Tuvalu
ui-country-tw = Taiwan
ui-country-tz = Tanzania
ui-country-ua = Ukraine
ui-country-ug = Uganda
ui-country-um = U.S. Outlying Islands
ui-country-us = United States
ui-country-uy = Uruguay
ui-country-uz = Uzbekistan
ui-country-va = Vatican City
ui-country-vc = St. Vincent & Grenadines
ui-country-ve = Venezuela
ui-country-vg = British Virgin Islands
ui-country-vi = U.S. Virgin Islands
ui-country-vn = Vietnam
ui-country-vu = Vanuatu
ui-country-wf = Wallis & Futuna
ui-country-ws = Samoa
ui-country-ye = Yemen
ui-country-yt = Mayotte
ui-country-za = South Africa
ui-country-zm = Zambia
ui-country-zw = Zimbabwe
ui-country-lan = Your network

## Add sheet
ui-add-title = Add
ui-back = Back
ui-close = Close
ui-add-intro = A subscription from your provider, a single server link or a config file. Every protocol is added the same way.
ui-add-paste-menu-hint = Subscription URL, share link or config text
ui-paste-label = Link, subscription URL or config text
ui-paste-placeholder = Paste here (Ctrl+V)
ui-paste-clipboard = Paste from clipboard
ui-paste-waiting = Waiting for something to paste
ui-paste-detecting = Detecting…
ui-paste-sub-found = Subscription link · { $count ->
        [one] { $count } server found
       *[other] { $count } servers found
    }
ui-paste-links-found = { $count ->
        [one] { $count } share link
       *[other] { $count } share links
    } · { $servers ->
        [one] { $servers } server
       *[other] { $servers } servers
    }
ui-paste-link-one = { $proto } link · 1 server
ui-paste-config-one = { $proto } config · 1 server
ui-paste-unknown = Not recognised
ui-paste-unknown-title = This doesn't look like a server or subscription
ui-paste-unknown-body = Foxy reads subscription URLs (base64 lists, Clash, sing-box, SIP008, Foxy JSON), share links (vless, vmess, trojan, ss, hy2, tuic) and config text (WireGuard, AmneziaWG, OpenVPN).
ui-sub-found = Subscription found
ui-sub-badge = Subscription
ui-sub-servers = Servers
ui-sub-data-left = Data left
ui-sub-expires = Expires in
ui-sub-name = Name
ui-sub-update = Update

# USUB: login, links, provider notices, account, server display
usub-login-address = Provider address
usub-login-address-ph = example.com or a login link
usub-login-address-hint = Foxy asks the provider how to log in, then opens its page in your browser. Your password never goes through Foxy.
usub-login-next = Next
usub-login-checking = Checking the provider…
usub-login-confirm = You'll log in at
usub-login-ascii = Written as { $host }
usub-login-key = Provider key { $fp }
usub-login-label = Name this login
usub-login-label-ph = Optional, for example Work
usub-login-continue = Continue in browser
usub-login-waiting = Finish logging in in the browser
usub-login-waiting-d = Foxy comes back here when you're done. It stops waiting after 10 minutes.
usub-login-finishing = Getting your servers…
usub-login-failed = Couldn't log in: { $error }
usub-login-timeout = The login took too long.
usub-login-cancelled = The login was cancelled.
usub-login-retry = Try again
usub-login-host-q = Log in to { $host } instead?
usub-import-from = From { $host }
usub-import-key = Signed by provider key { $fp }
usub-logged-out = Logged out
usub-logged-out-d = The servers are kept but won't update until you log in again.
usub-login-again = Log in again
usub-logout = Log out
usub-logout-d = Ends this login at the provider. The servers stay until you delete the subscription.
usub-key-changed = Provider key changed
usub-key-changed-d = The provider now signs with another key, and updates are paused. Confirm only if you expected this.
usub-key-old = Old: { $fp }
usub-key-new = New: { $fp }
usub-key-confirm = Confirm new key
usub-moved = Moved to { $host }
usub-undo = Undo
usub-plan = Plan
usub-state = State
usub-state-active = Active
usub-state-expired = Expired
usub-state-limited = Data used up
usub-state-disabled = Disabled
usub-devices = Devices
usub-devices-n = { $used } of { $total }
usub-renew = Renew
usub-panel = Account page
usub-support = Support
usub-dismiss = Dismiss
usub-status-recommended = Recommended
usub-status-deprecated = Being retired
usub-status-maintenance = Maintenance
usub-status-new = New
usub-load = { $p }%
usub-load-a11y = Server load { $p } percent
usub-members = { $n ->
        [one] { $n } server
       *[other] { $n } servers
    }
usub-unusable = Can't connect: { $reason }
usub-tags-all = All
usub-entry-exit = Enters in { $entry }, exits in { $exit }
usub-filter-tag = Tag
usub-all-tags = All tags
usub-login-return = You're logged in. Return to Foxy.
ui-update-provider = Every { $hours } h (provider)
ui-update-default = Provider's schedule
ui-update-hourly = Every hour
ui-update-6h = Every 6 h
ui-update-daily = Daily
ui-update-manual = Manually
ui-servers-found = Servers found
ui-links-later = Name, address and settings can be changed later by editing a server.
ui-add-to = ADD TO
ui-my-servers = My servers
ui-add-subscription = Add subscription
ui-add-n-servers = Add { $count ->
        [one] { $count } server
       *[other] { $count } servers
    }
ui-add-one-server = Add server
ui-adding = Adding…
ui-days = { $count ->
        [one] { $count } day
       *[other] { $count } days
    }
ui-new-group = New group…
ui-file-drop = Drop a config file here
ui-or = or
ui-file-choose = Choose file
ui-file-change = Change
ui-file-read = File read
ui-file-summary = { $size } · { $protocol } · { $count ->
        [one] { $count } server
       *[other] { $count } servers
    }
ui-file-too-big = This file is larger than { $limit }, which is too big for a config file.
ui-file-not-text = This file isn't text, so it can't be a config file.
ui-file-signin = Sign-in details are asked on first connect and kept in Foxy's database.
ui-manual-intro = Pick a protocol. The next step is a form with everything that protocol supports.
ui-proto-proxy = PROXY PROTOCOLS
ui-proto-vpn = VPN TUNNELS
ui-proto-system = SYSTEM VPNS
ui-proto-l2tp-desc = Pre-shared key · not on Apple
ui-proto-pptp-desc = Legacy · not on Apple
ui-proto-choose = Choose a protocol
ui-proto-continue = Continue with { $protocol }
ui-size-b = { $n } B
ui-size-kb = { $n } KB
ui-size-mb = { $n } MB

## Server sheet
ui-servers-title = Servers
ui-servers-dialog = Choose a server
ui-groups = Groups
ui-filter-protocol = Protocol
ui-filter-country = Country
ui-all-protocols = All protocols
ui-all-countries = All countries
ui-test-latency = Test latency
ui-test-latency-with = Test latency with
ui-lat-tcp = TCP connect
ui-lat-tcp-hint = Fast; not for UDP-only protocols (WireGuard, Hysteria2, TUIC)
ui-lat-icmp = ICMP ping
ui-lat-icmp-hint = Raw network round trip
ui-lat-http = Real delay (HTTP)
ui-lat-http-hint = Full request through the tunnel
ui-sort-servers = Sort servers
ui-sort-by = Sort by
ui-sort-provider = Provider order
ui-sort-lat-up = Latency, low to high
ui-sort-lat-down = Latency, high to low
ui-sort-name-up = Name, A to Z
ui-sort-name-down = Name, Z to A
ui-sort-load-up = Load, low to high
ui-no-match = No servers match these filters.
ui-clear-filters = Clear filters
ui-server-options = { $name } options
ui-group-options = { $name } group options
ui-server-actions = { $name } · Server actions
ui-group-actions = Group actions
ui-act-test = Test latency
ui-act-edit = Edit
ui-act-dup-edit = Duplicate & edit
ui-act-dup = Duplicate
ui-act-move = Move to group
ui-act-delete = Delete
ui-act-update = Update now
ui-act-share-group = Share group
ui-act-share-sub = Share subscription
ui-act-delete-group = Delete group
ui-act-delete-sub = Delete subscription
ui-delete-server-q = Delete { $name }? This can't be undone.
ui-delete-sub-q = Delete { $name } and its servers? This can't be undone.
ui-disconnect-first = Disconnect first
ui-lat-testing = testing…
ui-lat-timeout = timeout
ui-lat-tag-tcp = TCP
ui-lat-tag-icmp = ICMP
ui-lat-tag-http = HTTP
ui-lat-queued = queued
ui-lat-engine-failed = engine failed
ui-lat-stop = Stop the test
# a footnote under the server list while a row shows a TCP* or ICMP* result
ui-lat-partial-note = * TCP/ICMP: the server answers; not a full proxy test
# a TCP* / ICMP* result for screen readers; $method is ui-lat-tag-tcp or ui-lat-tag-icmp
ui-lat-partial-a11y = { $ms } ms, { $method } only: the server answers; not a full proxy test
ui-current = current server
ui-busy = Working…
ui-updating = Updating { $name }…
ui-fail-dup = Couldn't duplicate { $name }.
ui-fail-delete = Couldn't delete { $name }.
ui-fail-update = Couldn't update { $name }.
ui-fail-lat-method = Couldn't save the latency method.

## More settings
ui-set-connection = Connection
ui-set-strict-route = Strict routing
    .help = Keeps every DNS query and all traffic in the tunnel. Turn off only if another program (VirtualBox, a hotspot tool) stops working: Windows then also asks your network's DNS, so your provider can see the names you look up, and IPv6 can leave outside the tunnel.
notice-server-removed = { $name } was removed by the provider in the last update.
    .connected = { $name } was removed by the provider in the last update. You stay connected until you disconnect.
ui-set-server-resolver = Server address lookup
ui-set-server-resolver-hint = How Foxy finds your servers' IP addresses before it connects. Encrypted hides the server names from your network; if it fails, Foxy uses your system's DNS and tells you.
ui-set-resolver-system = System DNS
ui-set-resolver-encrypted = Encrypted DNS (DoH)
ui-set-resolver-url = DoH address
error-doh-url = Enter an https:// address, such as https://1.1.1.1/dns-query.
notice-server-dns-fallback = Encrypted DNS didn't answer, so your system's DNS looked up the server address.
diag-dns-failed = The server's address couldn't be looked up. Check your internet connection, or switch Server address lookup in Settings.

## Server editor

ui-ed-edit = Edit server
ui-ed-new = New server
ui-ed-copy-of = Copy of { $name }
ui-ed-copy-name = { $name } (copy)
ui-ed-copy-banner = Copy of a subscription server. Changes won't sync with { $sub }.
ui-ed-copy-group = Subscription groups are read-only, so the copy goes to one of your groups.
ui-ed-no-form = This protocol can't be edited in this build.
ui-ed-protocols = protocols
ui-ed-back-to = Back to { $page }
ui-ed-more = More actions
ui-ed-actions = Server actions
ui-ed-breadcrumb = Breadcrumb
ui-ed-server = Server
ui-ed-name = Name
ui-ed-name-ph = e.g. Frankfurt 1
ui-ed-unnamed = Unnamed server
ui-ed-group = Group
ui-ed-connection = Connection
ui-ed-overrides = Overrides
ui-ed-reference = Reference:
ui-ed-generate-uuid = Generate UUID
ui-ed-generate-keys = Generate key pair
ui-ed-keys-made = New key pair generated. Send the public key below to the server's admin. The private key stays on this device.
ui-ed-public-key = Public key
ui-ed-clear = Clear { $field }
ui-ed-secret-ph = Not set
ui-ed-masked = Hidden. Press Enter to show and edit.
ui-ed-show = Show { $field }
ui-ed-hide = Hide { $field }
ui-ed-copy-field = Copy { $field }
ui-ed-required = { $field } is required.
ui-ed-remove = Remove { $item }
ui-ed-add-item = Add
ui-ed-add-rule = Add rule
ui-ed-rule = Rule { $n }
ui-ed-match = Match type
ui-ed-value = Value
ui-ed-action = Action
ui-ed-everything-else = Everything else
ui-ed-global = Global settings
ui-ed-override = Override for this server
ui-ed-override-d = Turn off to use { $from } again.
ui-ed-override-note = Started from { $from }. Your edits apply to this server only and won't follow later changes there.
ui-ed-overridden = Overridden
ui-ed-from-global = from Global
ui-ed-from-group = from { $group }
ui-ed-n-rules = { $n ->
        [one] { $n } rule
       *[other] { $n } rules
    }
ui-ed-n-servers = { $n ->
        [one] { $n } server
       *[other] { $n } servers
    }
ui-ed-ctx-hint = Shift+F10 for Open and Reset.
ui-ed-to-fill = { $n ->
        [one] { $n } field to fill
       *[other] { $n } fields to fill
    }
ui-ed-issues = { $n ->
        [one] { $n } issue
       *[other] { $n } issues
    }
ui-ed-test = Test
ui-ed-testing = Testing unsaved settings…
ui-ed-test-ok = { $ms } ms
ui-ed-test-failed = Test failed
ui-ed-save = Save
ui-ed-add = Add server
ui-ed-dismiss = Dismiss
ui-ed-why = Why?
ui-ed-hide-why = Hide details
ui-ed-open-section = Open { $section } settings
ui-ed-open = Open
ui-ed-reset = Reset { $section }
ui-ed-reset-d = Back to protocol defaults
ui-ed-duplicate = Duplicate
ui-ed-delete = Delete server
ui-ed-discard-q = Discard changes?
ui-ed-discard-d = Your changes to { $name } haven't been saved. They will be lost.
ui-ed-discard = Discard
ui-ed-keep = Keep editing

## Group editor
ui-grp-new = New group
ui-grp-edit = Edit group
ui-grp-edit-sub = Edit subscription
ui-grp-badge = Group
ui-grp-badge-sub = Subscription
ui-grp-name-ph = e.g. Work
ui-grp-name-sub-hint = Starts as the provider's title.
ui-grp-builtin-hint = The built-in group for servers without one. It can be renamed, not deleted.
ui-grp-name-required = Name is required.
ui-grp-url = URL
ui-grp-url-hint = Usually contains your account token.
ui-grp-url-https = Use an https:// address.
ui-grp-ms = Enter a whole number of milliseconds.
ui-grp-update = Update
ui-grp-every-h = Every { $hours } h
ui-grp-upd-provider = Provider ({ $hours } h)
ui-grp-fetch = Fetch through
ui-grp-fetch-direct = Direct
ui-grp-fetch-current = Current connection
ui-grp-fetch-server = A specific server…
ui-grp-fetch-server-l = Server
ui-grp-fetch-pick = Pick a server
ui-grp-last-error = Last update failed: { $error }
ui-grp-updating = Updating…
ui-grp-update-failed = The update failed.
ui-grp-servers = Servers
ui-grp-managed = { $n } · managed by { $name }
ui-grp-no-servers = no servers
ui-grp-auto = Auto (lowest latency)
ui-grp-auto-show = Show Auto in this group
ui-grp-auto-show-d = A pseudo-server that connects to the fastest server here.
ui-auto-fastest = Fastest now: { $name }
ui-auto-through = Through { $name }
ui-auto-untested = Test latency to rank the servers
ui-grp-retest = Re-test
ui-grp-retest-5 = Every 5 min
ui-grp-retest-15 = Every 15 min
ui-grp-retest-30 = Every 30 min
ui-grp-retest-connect = Only when connecting
ui-grp-switch = Switch if faster by (ms)
ui-grp-danger = Danger zone
ui-grp-delete = Delete group
ui-grp-delete-sub = Delete subscription
ui-grp-used-of = { $used } GB of { $total } GB used
ui-grp-used = { $used } GB used
ui-grp-left = { $left } GB left
ui-grp-data-used = Data used
ui-grp-expires = Expires
ui-grp-updated = Updated
ui-grp-expires-in = in { $days } days ·
ui-grp-mins-ago = { $n } min ago
ui-gb = { $n } GB
ui-grp-hours-ago = { $n } h ago
ui-grp-days-ago = { $n ->
        [one] { $n } day ago
       *[other] { $n } days ago
    }
ui-usage-of = { $used } of { $total } GB
ui-usage-days-left = { $days } days left
ui-usage-until = until { $date }
ui-usage-expired = expired { $date }
ui-usage-updated = updated { $ago }
ui-usage-failed = last update failed
ui-grp-updated-n = { $ago } · { $n ->
        [one] { $n } server
       *[other] { $n } servers
    }
ui-grp-provider-page = Provider page ↗
ui-grp-support = Support ↗
ui-grp-provider = { $name } (provider)
ui-grp-override = Override for this group
ui-grp-override-d = Turn off to use { $from }. Servers can still override it.
ui-grp-override-note = Started from { $from }. Applies to every server in this group unless a server overrides it. Won't follow later changes to { $from }.
ui-grp-members-menu = the row menu
ui-grp-members-note = Drag to reorder, or use { $menu }. This is the order the server sheet shows under "Provider order".
ui-grp-members-sub = The provider manages this list; it changes when the subscription updates.
ui-grp-row-actions = { $name } options
ui-grp-add-server = Add server
ui-grp-move-up = Move up
ui-grp-move-down = Move down
ui-grp-move-to = Move to group…
ui-grp-remove = Remove from group
ui-grp-remove-d = Moves it to My servers.
ui-grp-create = Create group
ui-grp-del-q = Delete { $name }?
ui-grp-del-what = { $n ->
        [one] What should happen to its server?
       *[other] What should happen to its { $n } servers?
    }
ui-grp-del-sub-q = Delete the { $name } subscription?
ui-grp-del-sub-d = { $n ->
        [one] Its server is removed.
       *[other] Its { $n } servers are removed.
    } You can add the subscription again with its URL.
ui-grp-move-mine = Move them to My servers
ui-grp-del-too = Delete them too
ui-grp-del-both = Delete group and servers
ui-fail-move = Couldn't move { $name }.
ui-grp-fetch-pick-req = Pick the server to fetch through.
## Settings
ui-set-search = Search settings
ui-set-search-clear = Clear search
ui-set-matches = { $count ->
        [one] { $count } match
       *[other] { $count } matches
    }
ui-set-no-match = No setting matches that. Search also looks at option names like { $a } or { $b }.
ui-set-off = Off
ui-set-auto-connect = Auto-connect on launch
ui-set-ac-last = Last server
ui-set-ac-auto = Auto (lowest latency)
ui-set-ac-server = A specific server…
ui-set-ac-server-pick = Server
ui-set-start-on-login = Start on login
ui-set-failover = Failover
ui-set-fo-group = Same group
ui-set-fo-anywhere = Anywhere
ui-set-failover-hint = Switch to the next best server when the connection fails.
ui-set-failover-after = After failed attempts
ui-set-kill-switch = Kill switch
ui-set-kill-switch-hint = Block all traffic when the VPN drops.
ui-set-ks-lan = Allow LAN while blocked
ui-set-ks-lan-hint = Printers, NAS and the router stay reachable.
ui-set-ks-boot = Block before the first connect
ui-set-ks-boot-hint = From login until a VPN is up. Nothing gets out unprotected.
ui-set-strict-route-hint = Keeps every DNS query and all traffic in the tunnel. Turn off only if another program stops working.
ui-set-ks-on = Kill switch is on. Traffic is blocked whenever the VPN is down.
ui-set-mode-now = Traffic mode is now { $mode }.
ui-set-mode-now-reconnect = Traffic mode is now { $mode }. Reconnecting { $name }.
ui-set-undo = Undo
ui-set-dismiss = Dismiss
ui-set-network = Network defaults
ui-set-network-note = Groups and servers can override these.
ui-set-dns-system = System DNS
ui-set-dns-more = { $first } + { $n } more
ui-set-routing-sum = { $rules ->
        [one] { $rules } rule
       *[other] { $rules } rules
    } · { $sets ->
        [one] { $sets } rule set
       *[other] { $sets } rule sets
    }
ui-set-rule-sets = Rule sets
ui-set-rule-sets-hint = Rule sets are managed only here. Group and server rules refer to them by name with the "Rule set" match type.
ui-set-rs-name = Name
ui-set-rs-url = URL
ui-set-rs-update = Update
ui-set-rs-import = Import rule set from URL
ui-set-rs-hours = Every { $n } h
ui-set-rs-hourly = Hourly
ui-set-rs-daily = Daily
ui-set-rs-weekly = Weekly
ui-set-rs-manual = Manually
ui-set-rs-sum = { $url } · { $update }
ui-set-rs-used = Used by
ui-set-rs-used-n = { $n ->
        [one] { $n } rule
       *[other] { $n } rules
    }
ui-set-rs-fetch = Downloads
ui-set-rs-fetch-v = By sing-box when a connection starts, then on the update interval
ui-set-rs-update-now = Update now
ui-set-rs-update-now-d = Downloads it now to check it. sing-box downloads its own copy at the next connect.
ui-set-rs-updated = Last checked
ui-set-rs-contents = Contents
ui-set-rs-rules = { $n ->
        [one] { $n } rule
       *[other] { $n } rules
    }
ui-set-rs-never = Not downloaded yet
ui-set-rs-updating = Downloading…
ui-set-rs-remove = Remove
ui-set-rs-new = new-rule-set
ui-set-proxy = Local proxy
ui-set-ports = Ports
ui-set-ports-mixed = Mixed
ui-set-ports-separate = Separate
ui-set-ports-hint = SOCKS5 and HTTP each get their own port.
ui-set-ports-hint-Mixed = One port answers both SOCKS5 and HTTP.
ui-set-mixed-port = Mixed port
ui-set-socks-port = SOCKS5 port
ui-set-http-port = HTTP port
ui-set-allow-lan = Allow LAN connections
ui-set-allow-lan-hint = Only this device can use the ports.
ui-set-allow-lan-on = Reachable at { $addr } from your network.
ui-lan-proxy = LAN PROXY
ui-lan-protocols = SOCKS5 · HTTP
ui-lan-no-network = Port { $port } · no Wi-Fi or Ethernet
ui-set-proxy-user = Username
ui-set-proxy-password = Password
ui-set-optional = Optional
ui-set-interface = Interface
ui-set-theme = Theme
ui-set-theme-system = System
ui-set-theme-dark = Dark
ui-set-theme-light = Light
ui-set-language = Language
ui-set-language-hint = Translations come from the community. Percent is how much is translated.
ui-set-lang-system = System ({ $name })
ui-set-keep-on-top = Keep on top
ui-set-latency = Latency test
ui-set-lat-tcp = TCP
ui-set-lat-icmp = ICMP
ui-set-lat-real = Real delay
ui-set-lat-hint = Time for an HTTP request through the server.
ui-set-lat-hint-TcpConnect = Time to open a TCP connection to the server.
ui-set-lat-hint-Icmp = Ping. Some servers don't answer it.
ui-set-lat-hint-RealDelay = Time for an HTTP request through the server.
ui-set-latency-url = Test URL
ui-set-keyboard = Keyboard
ui-set-kb-sum = { $keys } opens the command palette
ui-set-kb-sum-none = No shortcuts set
ui-set-kb-note = Click an action and press keys to set its shortcut. Esc cancels.
ui-set-kb-global = Global
ui-set-kb-sheet = Server sheet
ui-set-kb-editor = Server editor
ui-kb-palette = Command palette
ui-kb-connect = Connect / disconnect
ui-kb-add = Add server
ui-kb-settings = Open settings
ui-kb-speed = Run speed test
ui-kb-logs = View logs
ui-kb-latency = Test latency
ui-kb-sort = Sort servers
ui-kb-save = Save
ui-kb-test = Test server
ui-kb-press = Press keys…
ui-kb-unset = Not set
ui-kb-used = { $keys } is already used by { $name }.
ui-kb-swap = Swap
ui-kb-clear = Clear the shortcut of { $name }
ui-kb-aria = { $name }, shortcut { $keys }. Press to change.
ui-set-logs = Logs
ui-set-log-level = Log level
ui-set-log-level-hint = One level for Foxy and every core: Xray and sing-box each get the matching level of their own.
ui-set-log-error = Error
ui-set-log-warn = Warning
ui-set-log-info = Info
ui-set-log-debug = Debug
ui-set-log-trace = Trace
ui-set-keep-logs = Keep logs
ui-set-keep-session = Session only
ui-set-keep-day = 1 day
ui-set-keep-week = 7 days
ui-set-mask-ips = Mask IPs in exports
ui-set-mask-ips-hint = Public addresses become 203.0.x.x in exported logs.
ui-set-view-logs = View logs
ui-set-export-logs = Export logs
ui-set-logs-folder = Logs folder
ui-set-logs-fallback = Fallback folder
ui-set-logs-fallback-desc = Used when the Foxy service can’t be reached, and for crash reports.
ui-set-logs-hint = Files in this folder hide secrets but not server addresses or the sites you visit. Only administrators and the accounts that have run Foxy on this PC can read them. To share a log, use Export logs.
ui-set-logs-hint-portable = Files in this folder hide secrets but not server addresses or the sites you visit. Anyone who can open this folder can read them. To share a log, use Export logs.
ui-set-portable = Portable version. Data is kept in { $path }.
ui-portable-declined = Foxy needs administrator permission to connect. The permission prompt was declined.
ui-portable-no-agent = Foxy needs administrator permission to connect, but no permission prompt can open: no polkit agent is running. Start one (for example lxqt-policykit or polkit-gnome) and connect again, or install the Foxy package instead.
ui-portable-failed = Foxy’s service did not start. Check that the portable folder is complete and on a local drive, then try again.
ui-portable-installed-busy = The installed Foxy is connected. Disconnect it first.
ui-set-lookups = Automatic lookups
ui-set-speed-test = Speed test
ui-set-speed-test-hint = The speed test card downloads and uploads test data from these servers.
ui-set-speed-targets = Speed test servers
ui-set-speed-targets-hint = Tried in order; https only. The download URL gets the size in place of its bytes placeholder.
ui-set-speed-down = Download URL
ui-set-speed-up = Upload URL
ui-set-cores = Core settings
ui-set-cores-note = Global options of the engines inside Foxy. Servers use these unless their own form sets them.
ui-set-xray = Xray
ui-set-xray-sum = log { $level }
ui-set-xray-sniff = sniffing on
ui-set-x-log = Log
ui-set-x-dns-log = DNS query log
ui-set-x-sniffing = Sniffing
ui-set-x-sniff = Sniff destination
ui-set-x-sniff-hint = Read the domain from TLS/HTTP/QUIC so domain rules work.
ui-set-x-dest = destOverride
ui-set-x-route-only = Route only
ui-set-x-route-only-hint = Use the sniffed domain for routing but connect to the original IP.
ui-set-x-domain-hint = The same setting as Routing › Domain strategy: changing one changes both.
ui-set-x-policy = Policy (seconds)
ui-set-x-handshake = handshake
ui-set-x-conn-idle = connIdle
ui-set-x-uplink = uplinkOnly
ui-set-x-downlink = downlinkOnly
ui-set-x-buffer = bufferSize (KB)
ui-set-sing-box = sing-box
ui-set-sb-sum = stack { $stack }
ui-set-sb-stack = TUN stack
ui-set-sb-stack-hint = mixed: system stack for TCP, gVisor for UDP.
ui-set-sb-cache = Cache file
ui-set-sb-cache-hint = Keep FakeIP mappings and downloaded rule sets across restarts.
ui-set-sb-ntp = NTP server
ui-set-sb-ntp-hint = Protocols with time checks (VMess, Reality) fail when the clock is off.
ui-set-about = About
ui-set-version = Version
ui-set-source = Source code
ui-set-licences = Licences
ui-set-notices = Third-party notices
ui-nt-intro = Foxy is free software under the GNU GPL v3. It includes these components under their own licences. Select one to read its licence.
ui-nt-foxy = This app
ui-nt-engine = Tunnel engine
ui-nt-lib = Library
ui-nt-driver = Network adapter driver
ui-nt-ui = User interface toolkit
ui-nt-font = Fonts
ui-nt-osm = Country boundaries on the globe: © OpenStreetMap contributors
ui-nt-crates = Smaller Rust libraries, each under its own permissive licence (mostly MIT or Apache 2.0)
ui-nt-gomods = Libraries inside the tunnel engines, each under its own licence
ui-nt-online = Licence online
ui-nt-opens-browser = opens in your browser
ui-nt-filter = Filter by name or licence
ui-nt-none = Nothing matches.
ui-set-danger = Danger zone
ui-set-reset = Reset all settings
ui-set-reset-title = Reset all settings?
ui-set-reset-body = Every setting goes back to its default. Your servers, groups and subscriptions stay.
ui-set-reset-yes = Reset settings
ui-set-delete-all = Delete all data
ui-set-delete-title = Delete all data?
ui-set-delete-body = Removes every server, group, subscription, rule and setting, with the passwords and keys stored in Foxy's database. This can't be undone.
ui-set-delete-yes = Delete everything
ui-set-reset-section = Back to defaults
ui-set-saved-fail = Couldn't save: { $error }
ui-set-default = Default

# Share sheet and the row menu's Share submenu
ui-sh-copied = Copied
ui-sh-saved = Saved
ui-sh-copy = Copy
ui-sh-save = Save…
ui-sh-foxy = Foxy link
ui-sh-foxy-desc = Every setting, for Foxy on any device
ui-sh-foxy-only = Foxy link: opens in Foxy only. For other apps use the file below.
ui-sh-sub-note = From the { $name } subscription. Your provider may limit devices.
ui-sh-link-label = { $proto } share link
ui-sh-conf-label = { $proto } config
ui-sh-link = Share link
ui-sh-link-desc = { $scheme }:// · works in most proxy apps
ui-sh-copy-link = Copy link
ui-sh-qr-image = QR code image
ui-sh-qr-image-desc = PNG with the Foxy logo
ui-sh-save-image = Save image…
ui-sh-copy-as-row = Copy as…
ui-sh-wg-desc = wg-quick .conf · official WireGuard apps
ui-sh-awg-desc = AmneziaWG .conf · AmneziaVPN and AmneziaWG apps
ui-sh-ovpn-desc = OpenVPN profile · certificates and keys inline · { $size }
ui-sh-amnezia = Amnezia key
ui-sh-amnezia-desc = vpn:// · imports in the AmneziaVPN app
ui-sh-apple = Apple profile · iPhone, iPad, Mac
ui-sh-sswan = strongSwan profile · Android
ui-sh-details = Details
ui-sh-details-desc = For setting it up by hand in the system VPN settings
ui-sh-copy-all = Copy all
ui-sh-group-meta = { $n ->
        [one] { $n } server
       *[other] { $n } servers
    } · your group
ui-sh-group-note = Shared as a list of its servers. Group settings (DNS, routing, overrides) aren't included.
ui-sh-item-label = { $name } · { $proto } · { $i } of { $n }
ui-sh-all = { $n ->
        [one] The one server
       *[other] All { $n } servers
    }
ui-sh-list-desc = One link per line · foxy:// where there's no one-line standard
ui-sh-copy-list = Copy list
ui-sh-save-txt = Save .txt…
ui-sh-sub-meta = Subscription · { $n ->
        [one] { $n } server
       *[other] { $n } servers
    }
ui-sh-sub-warn = Anyone with this link uses your { $name } plan.
ui-sh-sub-url = Subscription URL
ui-sh-sub-url-desc = Works in any app that reads subscriptions
ui-sh-copy-url = Copy URL
ui-sh-copy-as = Copy as
ui-sh-os = Share…
ui-sh-os-list = Share list…
ui-sh-os-url = Share URL…
ui-sh-hide = Hide secrets
ui-sh-show = Show secrets
ui-sh-too-big = Too large for one QR code: the certificates alone are several kilobytes. Use the file below.
ui-sh-full-hint = Click anywhere or press Esc to close
ui-sh-back = Back to Share
ui-sh-prev = Previous server
ui-sh-next = Next server
ui-sh-format = Format
ui-sh-open-full = Show QR code full screen: { $what }
ui-sh-close-full = Close full-screen QR code
ui-sh-preview = { $format } preview, read-only
ui-sh-save-ext = Save { $ext }…
ui-sh-hint-clash = One entry for the proxies: list.
ui-sh-hint-outbound = One object for the outbounds array.
ui-sh-hint-endpoint = One object for the endpoints array.
ui-sh-fmt-clash = Clash / mihomo YAML
ui-sh-fmt-singbox = sing-box JSON
ui-sh-fmt-xray = Xray JSON
ui-sh-fail = Couldn't share: { $error }
ui-sh-m-copy-link = Copy share link
ui-sh-m-copy-foxy = Copy Foxy link
ui-sh-m-show-qr = Show QR code
ui-sh-m-save-qr = Save QR image…
ui-sh-m-copy-as = Copy as { $format }
ui-sh-m-all = All share options…
ui-sh-qr-too-big = Too large for one QR code
ui-sh-awg-no-singbox = sing-box has no AmneziaWG. Use Clash / mihomo or the .conf.

# Command palette
ui-pal-ph = Type a command, server or setting
ui-pal-results = Results
ui-pal-actions = Actions
ui-pal-servers = Servers
ui-pal-connected = connected
ui-pal-disconnected = disconnected
ui-pal-add = Add server or subscription
ui-pal-add-sub = Paste, QR, file or manual
ui-pal-speed = Run speed test
ui-pal-speed-sub = Through { $name }
ui-pal-latency = Test latency of all servers
ui-pal-logs = View logs
ui-pal-logs-sub = Live log
ui-pal-settings = Open settings
ui-pal-settings-sub = Or type a setting name here to jump to it
ui-pal-on = On
ui-pal-off = Off
ui-pal-nothing = Nothing matches “{ $q }”.
ui-pal-move = move
ui-pal-run = run
ui-pal-close = close
ui-pal-anywhere = anywhere
ui-pal-done-disconnected = Disconnected from { $name }.
ui-pal-done-connecting = Connecting to { $name }…
ui-pal-done-already = Already connected to { $name }.
ui-pal-done-speed = Speed test started.
ui-pal-done-latency = { $n ->
        [one] Testing { $n } server…
       *[other] Testing { $n } servers…
    }
ui-pal-done-on = { $name } is on. Undo in Settings.
ui-pal-done-off = { $name } is off. Undo in Settings.
ui-pal-no-server = No server yet · opens Add

# Live log sheet
ui-log-title = Live log
ui-log-paused = Paused
ui-log-level = Log level
ui-log-all = All levels
ui-log-info-up = Info and up
ui-log-warn-up = Warnings and up
ui-log-errors = Errors only
ui-log-clear = Clear log
ui-log-pause = Pause log
ui-log-follow = Auto-scroll
ui-log-open-folder = Open logs folder
ui-log-folder-fail = Couldn’t open the logs folder: { $error }
ui-log-close = Close log
ui-log-cleared = Log cleared. New lines appear here.
ui-log-nothing = Nothing at this level yet.
ui-log-copy-hint = Ctrl+C copies the lines shown.
ui-log-fail = Couldn’t read the log:
ui-log-none = The Foxy service isn’t running, so there’s no log to show.
ui-log-exported = Log saved as { $file }. Secrets and server hosts are hidden.
ui-log-export-fail = Couldn’t export the log: { $error }
ui-log-clear-fail = Couldn’t clear the log: { $error }
ui-log-copied = { $count ->
        [one] Copied { $count } line.
       *[other] Copied { $count } lines.
    }

# Speed test card
ui-speed-sub-tunnel = Download, upload, ping and jitter, through the tunnel.
ui-speed-sub-direct = Download, upload, ping and jitter on your direct connection.
ui-speed-phase-ping = MEASURING PING
ui-speed-phase-down = DOWNLOAD
ui-speed-phase-up = UPLOAD
ui-speed-legend-down = Download
ui-speed-legend-up = Upload
ui-speed-retest = Retest speed
ui-speed-res-down = ↓ DOWN
ui-speed-res-up = ↑ UP
ui-speed-res-ping = PING
ui-speed-res-jitter = JITTER
ui-speed-fail-title = Test server unreachable
ui-speed-fail-sub = The last test timed out. Your network may be blocking the test host. Try again.
ui-speed-off-title = Speed test is off
ui-speed-failed = The speed test failed
ui-speed-note-through = Through { $name } · { $when }
ui-speed-note-direct-done = Direct, no VPN · { $when }
ui-speed-now = just now
ui-speed-min-ago = { $n } min ago
ui-asset-pending = Connecting while the rule set downloads…
ui-speed-not-measured = not measured
ui-speed-results = Speed test results
ui-speed-h-ago = { $n } h ago

## Add › Scan a QR code
ui-qr-source = QR source
ui-qr-screen = Screen
ui-qr-camera = Camera
ui-qr-hint-screen = Select the part of your screen that shows the QR code.
ui-qr-hint-camera = Hold the QR code inside the frame.
ui-qr-hint-auto = Show the QR code anywhere on your screens.
ui-qr-not-in-set = That code isn't part of this set. Show the next part, or start over.
ui-qr-looking = Looking for a QR code…
ui-qr-pick = Pick an area of the screen
ui-qr-scan-area = Scan this area
ui-qr-pick-help = Drag over the code, or move the selection with the arrow keys (Shift resizes, Ctrl is finer) and press Enter. Escape leaves the picker.
ui-qr-local = Scanned on this device only.
ui-qr-paste-instead = Paste the code's text instead
ui-qr-frame-screen = Screen scan area
ui-qr-frame-camera = Camera preview
ui-qr-selection = Selection area, { $x }, { $y }, { $w } by { $h }
ui-qr-monitor = Screen
ui-qr-camera-pick = Camera
ui-qr-starting = Starting the camera…
ui-qr-denied = Windows is blocking camera access for Foxy.
ui-qr-open-settings = Open camera settings
ui-qr-nocam = No camera found. Use the Screen tab or paste the code's text.
ui-qr-camera-failed = The camera stopped: { $error }
ui-qr-capture-failed = Couldn't capture the screen: { $error }
ui-qr-none-in-area = No QR code in this area. Pick a larger one.
ui-qr-part-progress = Part { $have } of { $n } scanned. Show the next part.
ui-qr-new-set = These parts are from another code, so the earlier parts were dropped. Part { $have } of { $n } scanned.
ui-qr-part-done = Part { $i }, scanned
ui-qr-part-todo = Part { $i }, not scanned yet
ui-qr-parts = Parts
ui-qr-start-over = Start over
ui-qr-mismatch = These parts don't match. Scan them again.
ui-qr-newer = This code needs a newer Foxy.
ui-qr-scanned = QR code scanned.
ui-sh-part = Foxy link · part { $i } of { $n }
ui-sh-prev-part = Previous part
ui-sh-next-part = Next part
ui-sh-pause = Pause the parts
ui-sh-play = Play the parts
ui-sh-parts-note = Scan every part with Foxy: Add › Scan a QR code joins them.

# Server editor: server picker (dialerProxy) and the Sockopt summary
ui-ed-none = None
ui-ed-missing-server = Missing server
ui-ed-defaults = Defaults

# Main screen: the ping tile while its last refresh failed; log selection; speed test progress bar
ui-stat-stale = stale
ui-log-copied-sel = Copied selection
ui-speed-bar-ping = Ping
ui-speed-left = { $n } s left
ui-speed-progress = { $n ->
        [one] { $phase }, { $n } second left
       *[other] { $phase }, { $n } seconds left
    }
ui-speed-progress-label = Speed test progress

# L3 routing (engine per server)
ui-set-l3-routing = Rules on these tunnels
ui-set-l3-all = All rules
ui-set-l3-ip = IP rules only
ui-set-l3-routing-hint = All rules: every rule works, and Foxy routes every packet of these tunnels itself, which takes about 3× the CPU. IP rules only: no extra CPU, IP rules become the tunnel's routes; domain, app and block rules are skipped, and live info says so.
ui-set-tun-core = Engine that runs them
ui-set-tun-core-hint = With All rules, sing-box or Xray routes these tunnels' packets. Not used with IP rules only.
notice-l3-ip-only = IP rules only: domain, app and block rules are skipped on this server.
notice-traffic-mode-local = Traffic mode is set to local proxy ports, but this server always tunnels the whole system.
notice-traffic-mode-system = Traffic mode is set to system proxy, but this server always tunnels the whole system.
notice-ovpn-skipped = Some options in this OpenVPN profile aren't supported yet and were skipped.
notice-l3-ip-coarse = This server's IP rules are many small ranges: the smallest direct ones go through the tunnel, since the system takes a limited number of routes.
l3q-title = Apply routing rules to AmneziaWG and system VPNs?
l3q-body = These tunnels can follow your IP rules at no CPU cost. Domain, app and block rules need Foxy to route every packet itself, which takes about 3× the CPU.
l3q-all = All rules
l3q-all-sub = Domain, app, IP and block rules. About 3× the CPU.
l3q-ip = IP rules only
l3q-ip-sub = No extra CPU. Domain, app and block rules are skipped.
ui-set-l3-heading = AmneziaWG, IKEv2, L2TP and SSTP
l3q-foot = Asked once. Closing it means IP rules only. You can change it later in Settings › Routing.
l3q-dismiss = Close (IP rules only)
l3q-saved = Rules on these tunnels: { $choice }.
l3q-change = Change
ui-set-l3-saved = Saved. A connected tunnel reconnects now.
ui-info-engine = Engine
usub-answer-expired = Subscription expired
usub-answer-expired-d = The provider says it needs renewing. Your servers stay.
usub-answer-disabled = Subscription disabled
usub-answer-disabled-d = The provider has disabled it. Foxy checks again every 6 hours.
usub-answer-not-found = Subscription not found
usub-answer-not-found-d = The provider doesn't recognise this link. After three tries Foxy stops updating it.
usub-answer-gone = Subscription removed
usub-answer-gone-d = The provider removed it for good. Your servers stay; you can delete the subscription in its settings.
usub-answer-maintenance-d = Updates resume when the provider is back. Your servers keep working.
usub-answer-open = Details
usub-answer-update = Update now
usub-answer-maintenance = Provider under maintenance
# foxyctl (the command-line client): human output only, JSON is never translated
cli-unreachable = Couldn't reach Foxy. Start it, or check that foxyctl sits next to foxy.exe.
cli-not-running = Foxy isn't running (--no-start).
cli-no-app = Foxy isn't installed next to foxyctl ({ $path }).
cli-not-foxy = The control pipe isn't served by this Foxy, so foxyctl won't talk to it.
cli-version-mismatch = This foxyctl doesn't match the running Foxy. Restart Foxy (Quit from the tray, then start it).
cli-lost = Lost contact with Foxy.
cli-unexpected = Foxy gave an unexpected answer.
cli-not-found = Nothing matches “{ $query }”.
cli-group-not-found = No group or subscription matches “{ $query }”.
cli-ambiguous = “{ $query }” matches more than one. Use a number from the list, or id:<id>:
cli-group-needs-server = --group narrows a server name: give the server too.
cli-nothing-selected = No server is selected yet. Name one: foxyctl connect <server>
cli-timeout = Gave up after { $secs } s (Foxy goes on trying).
cli-connecting = Connecting to { $name }…
cli-connected = Connected to { $name }.
cli-connect-failed = Couldn't connect: { $reason }
cli-disconnected = Disconnected.
cli-none-reachable = No server in this subscription answered the latency test.
cli-state-disconnected = Disconnected
cli-state-connecting = Connecting
cli-state-connected = Connected
cli-state-error = Failed
cli-k-state = State
cli-k-error = Error
cli-k-service = Service
cli-k-server = Server
cli-k-protocol = Protocol
cli-k-group = Group
cli-k-exit-ip = Exit IP
cli-k-traffic = Traffic
cli-k-uptime = Uptime
cli-k-latency = Latency
cli-k-app = Foxy
cli-col-latency = LATENCY
cli-col-protocol = PROTOCOL
cli-col-group = GROUP
cli-col-name = NAME
cli-col-servers = SERVERS
cli-col-data = DATA
cli-failed-short = failed
cli-no-servers = No servers.
cli-no-subs = No subscriptions yet. Add one: foxyctl subscription add <url>
cli-no-logs = This build has no live log.
cli-https-only = A subscription URL starts with https://.
cli-not-subscription = That URL isn't a subscription. To add share links, use foxyctl import.
cli-sub-added = Added { $name } ({ $n ->
        [one] { $n } server
       *[other] { $n } servers
    }).
cli-sub-updated = Updated { $name }.
cli-sub-removed = Removed { $name }.
cli-confirm-remove = Remove { $name } and its { $n ->
        [one] { $n } server
       *[other] { $n } servers
    }? [y/N]
cli-remove-needs-yes = Not removed: confirm with --yes when stdin isn't a terminal.
cli-cancelled = Cancelled.
cli-imported = Added { $n ->
        [one] { $n } server
       *[other] { $n } servers
    } to { $group }.
cli-import-what = Give a share link, a file, or - to read stdin.
cli-speed-ping = Ping
cli-speed-download = Download
cli-speed-upload = Upload
cli-secs-left = { $n ->
        [one] { $n } second left
       *[other] { $n } seconds left
    }
cli-speed-result = Ping { $ping } ms (jitter { $jitter } ms) · Download { $down } · Upload { $up }
cli-qr-too-big = This link is too long for one QR code; share the link instead.
cli-qr-no-room = The QR code needs a terminal at least as wide as the code, with colours; printed the link only.
cli-update-failed = { $n } of { $total } subscriptions couldn't be updated.
cli-busy = Foxy is already doing that; try again when it has finished.

# Share via scan (receive from / send to another device)
ui-add-receive = Receive from another device
ui-add-receive-hint = Send from Foxy on your phone
ui-rx-how = In Foxy on your phone, open Send to a device, then scan this QR code or type the code below.
ui-rx-qr-label = QR code to send a link to this device
ui-rx-or-open = Or type this code:
ui-rx-waiting = Waiting… code expires in { $time }
ui-rx-expired = This code has expired
ui-rx-new-code = Show a new code
ui-rx-same-wifi = Both devices must be on the same Wi-Fi. Nothing goes through the internet, and what you send is encrypted.
ui-rx-confirm = Nothing is added until you confirm it on this screen.
ui-rx-no-lan = Connect to Wi-Fi or Ethernet to receive
ui-rx-no-lan-hint = The other device has to be on the same network as this one.
ui-rx-firewall = If Windows asks whether Foxy may use the network, allow private networks so the other device can reach this computer.
ui-tx-title = Send to a device
ui-tx-row-desc = To Foxy on a TV or computer on your Wi-Fi
ui-tx-how = On the other device open Add › Receive from another device, then scan the code it shows.
ui-tx-not-code = This isn't a Foxy receive code, or it points outside your network. Nothing was sent.
ui-tx-ask = Send { $name } to this device?
ui-tx-sealed = Encrypted for that device only, over your Wi-Fi. It confirms before adding anything.
ui-tx-send = Send
ui-tx-sending = Sending…
ui-tx-sent = Sent
ui-tx-sent-hint = Confirm it on the other device to add it there.
ui-tx-failed = Couldn't reach the device
ui-tx-failed-hint = Check that both are on the same Wi-Fi and the code is still on its screen.
ui-tx-scan-again = Scan again
ui-tx-done = Done
ui-rx-code-label = Code: { $code }
ui-add-send-hint = Type or scan the code another device shows
ui-tx-how-type = On the other device open Add › Receive from another device, then type the code it shows.
ui-tx-code-or = Or type the code from the other device
ui-tx-code = Code from the other device
ui-tx-code-ph = 8 digits
ui-tx-searching = Searching this Wi-Fi for Foxy…
ui-tx-found = { $count ->
    [one] 1 Foxy device waiting on this Wi-Fi
   *[other] { $count } Foxy devices waiting on this Wi-Fi
}
ui-tx-none = No Foxy device found yet. Open Receive from another device on it.
ui-tx-not-found = No device on this Wi-Fi shows that code. Check the digits, and that both are on the same Wi-Fi.
ui-tx-unconfirmed = It may have arrived. Check the other device before sending again.
ui-tx-too-long = This is too long to send to a device. Send a subscription URL or a shorter link instead.
ui-tx-what = What to send
ui-tx-what-ph = Subscription URL, server link or config text
ui-tx-ask-any = Send to this device?
ui-lat-na = n/a
ui-geo-title = Provider routing files
ui-geo-waiting = Waiting
ui-geo-done = Done
ui-geo-mb = { $done } / { $total } MB
ui-geo-close-note = You can close this sheet: the download goes on, and Connect waits for it.
ui-geo-failed = Couldn't download { $file }: { $why }
ui-geo-default-note = With the default geo files, rules naming tags they don't have are skipped.
ui-geo-getting = Getting routing files…
ui-geo-processing = Processing…
ui-geo-updating = Updating routing files…
ui-geo-update-failed = Couldn't update routing files; using the previous ones.
ui-geo-retry = Retry download
ui-geo-use-default = Use default files
ui-geo-update-title = Routing files didn't update
ui-geo-update-body = { $provider }'s { $file } couldn't be downloaded: { $why }. Your servers still work with the files from { $date }.
ui-geo-keep = Keep the files from { $date }
ui-geo-keep-hint = Foxy tries again at the next weekly check.
ui-geo-default = Use the default geo files
ui-geo-default-hint = Rules naming tags the default files don't have are skipped.
ui-geo-first-title = Routing files didn't download
ui-geo-first-body = { $provider }'s { $file } couldn't be downloaded: { $why }. Its servers can't connect until it downloads or you use the default files.
ui-upd-check = Check for updates
ui-upd-checking = Checking…
ui-upd-latest = Up to date
ui-upd-available = { $version } available
ui-upd-install = Update
ui-upd-downloading = Downloading { $version }…
ui-upd-uac = Windows will ask for administrator permission to install the update.
ui-upd-package = Update Foxy through your package manager.
ui-upd-release-page = Release page
ui-upd-failed = Couldn't check for updates: { $why }
ui-upd-apply-failed = The update didn't install: { $why }. Foxy { $version } is unchanged.
ui-upd-unsigned = This release isn't signed, so Foxy won't install it.
ui-upd-bad-signature = The release's signature doesn't match, so Foxy won't install it.
ui-upd-bad-hash = The download doesn't match the release's checksum, so Foxy won't install it.
ui-upd-updated = Updated to { $version }.
