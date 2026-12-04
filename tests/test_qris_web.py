from __future__ import annotations

import base64
import io
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
API_DIR = ROOT_DIR / 'api'
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

import index as web_app  # noqa: E402
import analyze as vercel_analyze  # noqa: E402
import docs as vercel_docs  # noqa: E402
import health as vercel_health  # noqa: E402
import qris_engine  # noqa: E402


def tlv(tag: str, val: str) -> str:
    return f'{tag}{len(val):02d}{val}'


def sign_qris(body: str) -> str:
    base = f'{body}6304'
    return f'{base}{qris_engine.compute_crc16_ccitt(base)}'


SHOPEE_REAL = (
    '00020101021126610016ID.CO.SHOPEE.WWW01189360091800230223530208230223530303UMI'
    '51440014ID.CO.QRIS.WWW0215ID10265163524850303UMI5204581753033605802ID'
    '5913Chick n booth6010PEKALONGAN61055118262070703A016304B9ED'
)


class QrisWebAndSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = web_app.app.test_client()

    def test_health_and_docs_include_credit_and_security_headers(self) -> None:
        res = self.client.get('/api/health')
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertTrue(body['ok'])
        self.assertEqual(body['credit']['author'], 'Xnuvers007')
        self.assertEqual(body['credit']['github'], 'https://github.com/Xnuvers007')
        self.assertEqual(res.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(res.headers.get('X-Frame-Options'), 'DENY')
        self.assertEqual(res.headers.get('Access-Control-Allow-Origin'), '*')

        docs_res = self.client.get('/api/docs')
        self.assertEqual(docs_res.status_code, 200)
        self.assertEqual(docs_res.get_json()['credit']['github'], 'https://github.com/Xnuvers007')

    def test_frontend_static_routes_and_csp_credit(self) -> None:
        with self.client.get('/') as html_res:
            self.assertEqual(html_res.status_code, 200)
            html = html_res.get_data(as_text=True)
            self.assertIn('Created by', html)
            self.assertIn('Xnuvers007', html)
            self.assertIn('https://github.com/Xnuvers007', html)
            self.assertIn('https://qris-henna.vercel.app/', html)
            self.assertIn('application/ld+json', html)
            self.assertIn('og:image', html)
            self.assertNotIn('DOMAIN-ANDA.vercel.app', html)
            csp = html_res.headers.get('Content-Security-Policy', '')
            self.assertIn("script-src 'self'", csp)
            self.assertNotIn("'unsafe-inline'", csp)
            perm = html_res.headers.get('Permissions-Policy', '')
            self.assertIn('camera=(self)', perm)
            self.assertIn('capture-scan-btn', html)
            self.assertIn('native-camera-input', html)
        with self.client.get('/styles.css') as css_res:
            self.assertEqual(css_res.status_code, 200)
        with self.client.get('/app.js') as js_res:
            self.assertEqual(js_res.status_code, 200)
        with self.client.get('/favicon.svg') as fav_res:
            self.assertEqual(fav_res.status_code, 200)
        with self.client.get('/og-image.png') as og_res:
            self.assertEqual(og_res.status_code, 200)
        with self.client.get('/robots.txt') as rob_res:
            self.assertEqual(rob_res.status_code, 200)
            self.assertIn('Sitemap: https://qris-henna.vercel.app/sitemap.xml', rob_res.get_data(as_text=True))
        with self.client.get('/sitemap.xml') as sm_res:
            self.assertEqual(sm_res.status_code, 200)
            self.assertIn('<loc>https://qris-henna.vercel.app/</loc>', sm_res.get_data(as_text=True))

    def test_real_shopeepay_qris_is_green_valid_no_truncation(self) -> None:
        res = self.client.post('/api/analyze', json={'payload': SHOPEE_REAL})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data['ok'])
        r = data['result']
        self.assertEqual(r['riskLevel'], 'low')
        self.assertIn('VALID', r['riskStatus'])
        self.assertEqual(r['merchantName'], 'Chick n booth')
        self.assertEqual(r['postalInfo']['province'], 'Jawa Tengah')
        self.assertEqual(r['accounts'][0]['mpanAccountPart'], '0023022353')
        self.assertEqual(r['accounts'][0]['mpanSofCode'], '0')
        self.assertTrue(r['crcValid'])

    def test_umi_impersonation_and_postal_mismatch(self) -> None:
        scam = sign_qris(
            tlv('00', '01')
            + tlv('01', '11')
            + tlv('26', tlv('00', 'ID.CO.SHOPEE.WWW') + tlv('01', '936009180012345678') + tlv('03', 'UMI'))
            + tlv('51', tlv('00', 'ID.CO.QRIS.WWW') + tlv('02', 'ID1026123456789') + tlv('03', 'UMI'))
            + tlv('52', '5817')
            + tlv('53', '360')
            + tlv('58', 'ID')
            + tlv('59', 'CS DANA KAGET')
            + tlv('60', 'SURABAYA')
            + tlv('61', '10110')
        )
        res = self.client.get('/api/analyze', query_string={'payload': scam})
        self.assertEqual(res.status_code, 200)
        r = res.get_json()['result']
        self.assertEqual(r['riskLevel'], 'medium')
        self.assertTrue(any('penyamaran' in w.lower() for w in r['warnings']))
        self.assertTrue(any('zona kode pos' in w.lower() for w in r['warnings']))

    def test_tampered_crc_is_high_risk(self) -> None:
        bad = SHOPEE_REAL.replace('Chick n booth', 'Scam  n booth')
        res = self.client.post('/api/analyze', json={'payload': bad})
        r = res.get_json()['result']
        self.assertFalse(r['crcValid'])
        self.assertEqual(r['riskLevel'], 'high')

    def test_cpm_and_quishing_detection(self) -> None:
        aid = bytes.fromhex('A0000006021010')
        label = b'DANA QRIS BAYAR'
        pan = bytes.fromhex('1234567890123452')
        inner = bytes([0x4F, len(aid)]) + aid + bytes([0x50, len(label)]) + label + bytes([0x5A, len(pan)]) + pan
        raw_cpm = bytes([0x85, 0x05]) + b'CPV01' + bytes([0x61, len(inner)]) + inner
        cpm_res = self.client.post('/api/analyze', json={'payload': base64.b64encode(raw_cpm).decode()})
        cpm_json = cpm_res.get_json()['result']
        self.assertTrue(cpm_json['isCpm'])
        self.assertEqual(cpm_json['apps'][0]['maskedPan'], '123456******3452')

        url_res = self.client.post('/api/analyze', json={'payload': 'https://bri-resmi.example.com/app.apk'})
        url_json = url_res.get_json()['result']
        self.assertTrue(url_json['isUrl'])
        self.assertTrue(any('.APK' in f for f in url_json['urlFlags']))

    def test_ssrf_blocks_private_loopback_metadata_and_bad_schemes(self) -> None:
        blocked_urls = [
            'file:///etc/passwd',
            'ftp://example.com/qris.png',
            'http://user:pass@example.com/qris.png',
            'http://127.0.0.1/qris.png',
            'http://169.254.169.254/latest/meta-data/',
            'http://10.0.0.5/qris.png',
            'http://192.168.1.1/qris.png',
            'http://localhost:5000/favicon.svg',
            'http://[::1]/qris.png',
            'https://example.com:6379/qris.png',
        ]
        for bad_url in blocked_urls:
            res = self.client.post('/api/analyze', json={'url': bad_url})
            self.assertEqual(res.status_code, 400, f'URL seharusnya diblokir: {bad_url}')
            self.assertFalse(res.get_json()['ok'])

        # Simulate public DNS resolving to loopback ::ffff:127.0.0.1
        with patch('qris_engine.socket.getaddrinfo', return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::ffff:127.0.0.1', 443, 0, 0))]):
            res = self.client.post('/api/analyze', json={'url': 'https://evil-dns.example/qr.png'})
            self.assertEqual(res.status_code, 400)
            self.assertIn('SSRF', res.get_json()['error'])

        # Simulate public HTTP 302 redirect targeting cloud metadata 169.254.169.254
        class FakeRedirectResp:
            status_code = 302
            headers = {'location': 'http://169.254.169.254/latest/meta-data/'}
            extensions = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def stream(self, *_args, **_kwargs):
                return FakeRedirectResp()

        with (
            patch('qris_engine.socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]),
            patch('qris_engine.httpx.Client', FakeClient),
        ):
            res = self.client.post('/api/analyze', json={'url': 'https://public-redirector.example/qr.png'})
            self.assertEqual(res.status_code, 400)
            self.assertIn('SSRF', res.get_json()['error'])

    def test_rejects_non_image_upload_and_decodes_valid_upload_and_url(self) -> None:
        bad_upload = self.client.post(
            '/api/analyze',
            data={'file': (io.BytesIO(b'not-an-image<script>alert(1)</script>'), 'evil.png')},
            content_type='multipart/form-data',
        )
        self.assertEqual(bad_upload.status_code, 400)
        self.assertFalse(bad_upload.get_json()['ok'])

        # Generate valid QR PNG using local OpenCV / qrcode or live qrserver roundtrip check
        # Using deterministic generated QR via Pillow/qrcode if available or qrserver image fetch
        import httpx

        resp = httpx.get(
            f'https://api.qrserver.com/v1/create-qr-code/?size=280x280&data={SHOPEE_REAL}',
            timeout=10.0,
        )
        self.assertEqual(resp.status_code, 200)
        png_bytes = resp.content

        up_res = self.client.post(
            '/api/analyze',
            data={'file': (io.BytesIO(png_bytes), 'qris.png')},
            content_type='multipart/form-data',
        )
        self.assertEqual(up_res.status_code, 200)
        up_json = up_res.get_json()
        self.assertEqual(up_json['inputSource'], 'upload')
        self.assertEqual(up_json['result']['merchantName'], 'Chick n booth')

        # Also test public image URL end-to-end with patched fetch check or real HTTPS image URL
        url_res = self.client.post(
            '/api/analyze',
            json={'url': f'https://api.qrserver.com/v1/create-qr-code/?size=240x240&data={SHOPEE_REAL}'},
        )
        self.assertEqual(url_res.status_code, 200)
        url_json = url_res.get_json()
        self.assertEqual(url_json['inputSource'], 'url')
        self.assertEqual(url_json['result']['merchantName'], 'Chick n booth')

    def test_dedicated_vercel_route_entrypoints_work_with_full_or_stripped_path(self) -> None:
        health_c = vercel_health.app.test_client()
        for path in ('/api/health', '/'):
            r = health_c.get(path)
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.get_json()['ok'])
            self.assertEqual(r.headers.get('Access-Control-Allow-Origin'), '*')

        docs_c = vercel_docs.app.test_client()
        for path in ('/api/docs', '/'):
            r = docs_c.get(path)
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.get_json()['ok'])

        analyze_c = vercel_analyze.app.test_client()
        for path in ('/api/analyze', '/'):
            r = analyze_c.post(path, json={'payload': SHOPEE_REAL})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.get_json()['result']['merchantName'], 'Chick n booth')
            opt = analyze_c.options(path)
            self.assertEqual(opt.status_code, 204)
            self.assertEqual(opt.headers.get('Access-Control-Allow-Origin'), '*')

    def test_fraud_report_contacts_for_dana_bri_and_orderkuota(self) -> None:
        # 1. DANA QRIS (must include official web/email/call center & warn no WA CS)
        dana_qris = sign_qris(
            tlv('00', '01')
            + tlv('01', '11')
            + tlv('26', tlv('00', 'ID.DANA.WWW') + tlv('01', '936009153123456789') + tlv('03', 'UMI'))
            + tlv('51', tlv('00', 'ID.CO.QRIS.WWW') + tlv('02', 'ID1026999888777') + tlv('03', 'UMI'))
            + tlv('52', '5817')
            + tlv('53', '360')
            + tlv('58', 'ID')
            + tlv('59', 'TOKO PENIPU TEST')
            + tlv('60', 'JAKARTA')
        )
        dana_res = self.client.post('/api/analyze', json={'payload': dana_qris}).get_json()['result']
        report = dana_res['fraudReport']
        self.assertEqual(report['issuers'][0]['email'], 'help@dana.id')
        self.assertEqual(report['issuers'][0]['callCenter'], '1500445')
        self.assertEqual(report['issuers'][0]['website'], 'https://www.dana.id')
        self.assertIsNone(report['issuers'][0]['whatsappUrl'])
        self.assertIn('WhatsApp', report['issuers'][0]['note'])
        self.assertIn('TOKO PENIPU TEST', report['draftText'])
        self.assertIn('ID1026999888777', report['draftText'])
        auth_webs = [a['website'] for a in report['authorities']]
        self.assertIn('https://iasc.ojk.go.id', auth_webs)
        self.assertIn('https://cekrekening.id', auth_webs)

        # 2. BRI QRIS (must expose verified Sabrina WA + email callbri@bri.co.id)
        bri_qris = sign_qris(
            tlv('00', '01')
            + tlv('01', '11')
            + tlv('26', tlv('00', 'ID.CO.BRI.WWW') + tlv('01', '936000020123456789') + tlv('03', 'UKE'))
            + tlv('51', tlv('00', 'ID.CO.QRIS.WWW') + tlv('02', 'ID1026111222333') + tlv('03', 'UKE'))
            + tlv('52', '5411')
            + tlv('53', '360')
            + tlv('58', 'ID')
            + tlv('59', 'WARUNG BRI')
            + tlv('60', 'BANDUNG')
        )
        bri_report = self.client.post('/api/analyze', json={'payload': bri_qris}).get_json()['result']['fraudReport']
        self.assertEqual(bri_report['issuers'][0]['email'], 'callbri@bri.co.id')
        self.assertEqual(bri_report['issuers'][0]['whatsappUrl'], 'https://wa.me/628121214017')

        # 3. OrderKuota GUID sharing NNS 93600815 resolves OrderKuota specifically
        ok_qris = sign_qris(
            tlv('00', '01')
            + tlv('01', '11')
            + tlv('26', tlv('00', 'COM.ORDERKUOTA.WWW') + tlv('01', '936008150098765432') + tlv('03', 'UMI'))
            + tlv('51', tlv('00', 'ID.CO.QRIS.WWW') + tlv('02', 'ID1026444555666') + tlv('03', 'UMI'))
            + tlv('52', '5816')
            + tlv('53', '360')
            + tlv('58', 'ID')
            + tlv('59', 'OK STORE')
            + tlv('60', 'SURABAYA')
        )
        ok_report = self.client.post('/api/analyze', json={'payload': ok_qris}).get_json()['result']['fraudReport']
        self.assertEqual(ok_report['issuers'][0]['key'], 'orderkuota')
        self.assertEqual(ok_report['issuers'][0]['email'], 'cs@orderkuota.com')


if __name__ == '__main__':
    unittest.main(verbosity=2)
