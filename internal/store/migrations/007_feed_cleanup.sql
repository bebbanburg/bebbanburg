-- Feeds an audit of the published bundle found redundant (95-100% inside another
-- list of the same category at an equal or higher score), stale, or wrong.
DELETE FROM feeds WHERE name IN (
 'is-vpn', 'jhassine-datacenters', 'ipsum-3', 'nginx-bad-ips', 'et-compromised',
 'firehol-level1', 'firehol-level2', 'firehol-webclient', 'protonvpn-exits',
 'proxies-thespeedx-http', 'proxies-thespeedx-socks4', 'proxies-thespeedx-socks5', 'proxies-monosans',
 'ipdeny-geo-v4', 'ipdeny-geo-v6', 'salesforce-ja3', 'trisul-ja3', 'satori-ua', 'crowdsec-bad-ua'
) OR name LIKE 'osvpn-%' OR name LIKE 'gluetun-%';

-- Verification lists a bot catalogue registered a second time under its own name.
-- Catalogues are re-read on the next update so their bots point at the seeded list.
DELETE FROM feeds WHERE origin <> 'seed' AND kind = 'bot_ip'
 AND url IN (SELECT url FROM feeds WHERE origin = 'seed');
UPDATE feeds SET last_success = NULL, etag = '', last_modified = '' WHERE kind = 'bots';

INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, category, score, param, license, note, origin, last_attempt, last_success, last_count, last_error, etag, last_modified) VALUES
 ('gluetun-servers', 'ip', 'json-tar', 'https://codeload.github.com/qdm12/gluetun-servers/tar.gz/refs/heads/main', 1, 24, 'vpn', 25, 'pkg/servers/', 'MIT', 'qdm12/gluetun-servers: server IPs of every provider gluetun supports, one download', 'seed', NULL, NULL, 0, '', '', '');

DELETE FROM bot_policy WHERE category = 'iot-device';
DELETE FROM weights WHERE code = 'ua-iot-device';

DELETE FROM ip_ranges WHERE feed NOT IN (SELECT name FROM feeds);
DELETE FROM asn_ranges WHERE feed NOT IN (SELECT name FROM feeds);
DELETE FROM bots WHERE feed <> 'manual' AND feed NOT IN (SELECT name FROM feeds);
DELETE FROM known_fingerprints WHERE feed NOT IN (SELECT name FROM feeds);
DELETE FROM tcp_signatures WHERE feed NOT IN (SELECT name FROM feeds);
DELETE FROM country_ranges WHERE feed NOT IN (SELECT name FROM feeds);

-- Real browsers no bot pattern may match: regional browsers, in-app browsers, WebViews, older iOS.
INSERT INTO ua_canaries (ua, note) VALUES
 ('Mozilla/5.0 (Linux; U; Android 13; zh-cn; V2219A Build/TP1A.220624.014) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/109.0.5414.86 MQQBrowser/16.1 Mobile Safari/537.36', 'QQ Browser Android'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 QQBrowser/19.2.0.0', 'QQ Browser Windows'),
 ('Mozilla/5.0 (Linux; U; Android 13; en-US; SM-A145F Build/TP1A.220624.014) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/123.0.6312.80 UCBrowser/13.9.0.1330 Mobile Safari/537.36', 'UC Browser'),
 ('Mozilla/5.0 (Linux; Android 12; HarmonyOS; NOH-AN00; HMSCore 6.14.0.302) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.5735.196 HuaweiBrowser/15.0.6.302 Mobile Safari/537.36', 'Huawei Browser'),
 ('Mozilla/5.0 (Linux; U; Android 14; zh-cn; 23116PN5BC Build/UKQ1.230804.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/118.0.0.0 Mobile Safari/537.36 XiaoMi/MiuiBrowser/19.1.20', 'Xiaomi Browser'),
 ('Mozilla/5.0 (Linux; Android 14; V2309A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 VivoBrowser/22.3.4.0', 'vivo Browser'),
 ('Mozilla/5.0 (Linux; U; Android 14; zh-cn; PJZ110 Build/UKQ1.230924.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/115.0.5790.168 Mobile Safari/537.36 HeyTapBrowser/40.10.0.1', 'OPPO HeyTap Browser'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 YaBrowser/26.10.0.0 Safari/537.36', 'Yandex Browser Windows'),
 ('Mozilla/5.0 (Linux; arm_64; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 YaBrowser/26.10.1.0 Mobile Safari/537.36', 'Yandex Browser Android'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Whale/4.40.300.0 Safari/537.36', 'Naver Whale'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Vivaldi/7.9', 'Vivaldi'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/108.0.0.0 Safari/537.36 SE 2.X MetaSr 1.0', 'Sogou Explorer'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 QIHU 360SE', '360 Browser'),
 ('Mozilla/5.0 (Linux; Android 10; M40SE(M5T3) Build/QP1A.190711.020; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/80.0.3987.132 Safari/537.36 SogouMSE,SogouMobileBrowser/6.1.5', 'Sogou Mobile Browser'),
 ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36 EdgA/158.0.0.0', 'Edge Android'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 EdgiOS/158.0.0.0 Mobile/15E148 Safari/605.1.15', 'Edge iOS'),
 ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36 OPR/95.0.0.0', 'Opera Android'),
 ('Opera/9.80 (Android; Opera Mini/90.0.2254/191.334; U; en) Presto/2.12.423 Version/12.16', 'Opera Mini'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 DuckDuckGo/7 Safari/605.1.15', 'DuckDuckGo iOS'),
 ('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile DuckDuckGo/5 Safari/537.36', 'DuckDuckGo Android'),
 ('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Focus/150.0 Chrome/158.0.0.0 Mobile Safari/537.36', 'Firefox Focus'),
 ('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36 (Ecosia android@158.0.0.0)', 'Ecosia'),
 ('Mozilla/5.0 (Linux; Android 11; KFTRWI) AppleWebKit/537.36 (KHTML, like Gecko) Silk/131.4.1 like Chrome/131.0.6778.260 Safari/537.36', 'Amazon Silk'),
 ('Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Safari/537.36', 'Samsung tablet'),
 ('Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.0.0 Mobile/15E148 Safari/604.1', 'Chrome iPad'),
 ('Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240805.005; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36', 'Android WebView'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22G86 [FBAN/FBIOS;FBAV/530.0.0.40.84;FBBV/700000000;FBDV/iPhone16,2;FBMD/iPhone;FBSN/iOS;FBSV/18.6;FBSS/3;FBID/phone;FBLC/en_US;FBOP/80]', 'Facebook iOS'),
 ('Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/530.0.0.48.74;]', 'Facebook Android'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 400.0.0.25.110 (iPhone16,2; iOS 18_6; en_US; en; scale=3.00; 1290x2796; 800000000)', 'Instagram'),
 ('Mozilla/5.0 (Linux; Android 14; 23116PN5BC Build/UKQ1.230804.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.103 Mobile Safari/537.36 XWEB/1300333 MMWEBSDK/20241103 MMWEBID/1234 MicroMessenger/8.0.54.2760(0x28003637) WeChat/arm64 Weixin NetType/WIFI Language/zh_CN ABI/arm64', 'WeChat'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari Line/14.20.0', 'LINE'),
 ('Mozilla/5.0 (Linux; Android 14; SM-S911N Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36 KAKAOTALK/25.9.0 (INAPP)', 'KakaoTalk'),
 ('Mozilla/5.0 (Linux; Android 14; SM-A546B Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36 trill_370504 JsSdk/1.0 NetType/WIFI Channel/googleplay AppName/musical_ly app_version/37.5.4 ByteLocale/en ByteFullLocale/en Region/US BytedanceWebview/d8a21c6', 'TikTok'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Snapchat/13.60.0.42 (like Safari/8618.2.12.10.4, panda)', 'Snapchat'),
 ('Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240805.005; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36 [Pinterest/Android]', 'Pinterest'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/392.0.792384912 Mobile/15E148 Safari/604.1', 'Google app iOS'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 17_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.7 Mobile/15E148 Safari/604.1', 'Safari iOS 17'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_10 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1', 'Safari iOS 16'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 15_8_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.6 Mobile/15E148 Safari/604.1', 'Safari iOS 15'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 13_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0.5 Mobile/15E148 Safari/604.1', 'Safari iOS 13'),
 ('Mozilla/5.0 (Linux; Android 8.1.0; SM-J260F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.5414.118 Mobile Safari/537.36', 'Chrome old Android'),
 ('Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36', 'Chrome Windows 7'),
 ('Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0', 'Firefox ESR Ubuntu')
ON CONFLICT DO NOTHING;
