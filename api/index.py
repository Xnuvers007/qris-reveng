from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import httpx
from flask import Flask, Response, jsonify, request, send_from_directory
from PIL import Image, UnidentifiedImageError
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

API_DIR = Path(__file__).resolve().parent
ROOT_DIR = API_DIR.parent
PUBLIC_DIR = ROOT_DIR / 'public'

if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from qris_engine import (  # noqa: E402
    MAX_IMAGE_BYTES,
    SafeUrlValidationError,
    analyze_qris_payload,
    decode_qr_from_bytes,
    fetch_safe_image_from_url,
)

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 6 * 1024 * 1024  # 6 MB multipart ceiling
app.config['JSON_SORT_KEYS'] = False

CREDIT = {
    'author': 'Xnuvers007',
    'github': 'https://github.com/Xnuvers007',
    'notice': 'Created by Xnuvers007',
}


def _apply_security_headers(response: Response, *, force_api_cors: bool = False) -> Response:
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    response.headers.setdefault('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()')
    response.headers.setdefault('X-XSS-Protection', '0')

    if force_api_cors or request.path.startswith('/api/'):
        response.headers['Access-Control-Allow-Origin'] = '*'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Accept'
        response.headers.setdefault('Cache-Control', 'no-store')
    else:
        response.headers.setdefault(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
            "media-src 'self' blob:; connect-src 'self'; font-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )
    return response


def _configure_flask_app(target_app: Flask, *, is_api_only: bool = False) -> Flask:
    target_app.config['MAX_CONTENT_LENGTH'] = 6 * 1024 * 1024  # 6 MB multipart ceiling
    target_app.config['JSON_SORT_KEYS'] = False

    @target_app.before_request
    def _handle_cors_preflight() -> tuple[str, int] | None:
        if request.method == 'OPTIONS' and (is_api_only or request.path.startswith('/api/')):
            return '', 204
        return None

    @target_app.after_request
    def _after_request_headers(response: Response) -> Response:
        return _apply_security_headers(response, force_api_cors=is_api_only)

    @target_app.errorhandler(RequestEntityTooLarge)
    def _handle_too_large(_err: RequestEntityTooLarge) -> tuple[Response, int]:
        return jsonify({'ok': False, 'error': 'Ukuran upload melebihi batas maksimal 6 MB.', 'credit': CREDIT}), 413

    @target_app.errorhandler(HTTPException)
    def _handle_http_exception(err: HTTPException) -> tuple[Response, int]:
        return jsonify({'ok': False, 'error': err.description or 'Permintaan tidak valid.', 'credit': CREDIT}), err.code or 400

    @target_app.errorhandler(Exception)
    def _handle_unexpected_error(_err: Exception) -> tuple[Response, int]:
        return jsonify({'ok': False, 'error': 'Kesalahan internal server.', 'credit': CREDIT}), 500

    return target_app


_configure_flask_app(app, is_api_only=False)


@app.get('/')
def serve_index() -> Response:
    return send_from_directory(PUBLIC_DIR, 'index.html')


@app.get('/styles.css')
def serve_css() -> Response:
    return send_from_directory(PUBLIC_DIR, 'styles.css')


@app.get('/app.js')
def serve_js() -> Response:
    return send_from_directory(PUBLIC_DIR, 'app.js')


@app.get('/favicon.svg')
def serve_favicon() -> Response:
    return send_from_directory(PUBLIC_DIR, 'favicon.svg', mimetype='image/svg+xml')


@app.get('/og-image.png')
def serve_og_image() -> Response:
    return send_from_directory(PUBLIC_DIR, 'og-image.png', mimetype='image/png')


@app.get('/robots.txt')
def serve_robots() -> Response:
    return send_from_directory(PUBLIC_DIR, 'robots.txt', mimetype='text/plain')


@app.get('/sitemap.xml')
def serve_sitemap() -> Response:
    return send_from_directory(PUBLIC_DIR, 'sitemap.xml', mimetype='application/xml')


@app.get('/api/health')
def api_health() -> Response:
    return jsonify(
        {
            'ok': True,
            'service': 'QRIS Forensic Reverse Engineer API',
            'status': 'healthy',
            'credit': CREDIT,
        }
    )


@app.get('/api/docs')
def api_docs() -> Response:
    base_url = request.url_root.rstrip('/')
    return jsonify(
        {
            'ok': True,
            'name': 'QRIS Reverse Engineer & Anti-Fraud API',
            'version': '2.0.0',
            'baseUrl': base_url,
            'credit': CREDIT,
            'endpoints': [
                {
                    'method': 'GET',
                    'path': '/api/analyze',
                    'url': f'{base_url}/api/analyze',
                    'query': {
                        'payload': 'Raw EMVCo QRIS / CPM / URL string',
                        'url': 'Public HTTP/HTTPS image URL (.jpg, .png, .webp, etc.)',
                    },
                },
                {
                    'method': 'POST',
                    'path': '/api/analyze',
                    'contentTypes': ['application/json', 'multipart/form-data'],
                    'jsonBody': {
                        'payload': 'Optional raw QRIS string',
                        'url': 'Optional public image URL (alias: image_url)',
                    },
                    'formFields': {
                        'file': 'Uploaded QR image file (max 5 MB; PNG/JPEG/WEBP/GIF/BMP)',
                        'payload': 'Optional raw QRIS string',
                        'url': 'Optional public image URL',
                    },
                },
                {
                    'method': 'GET',
                    'path': '/api/health',
                    'description': 'Healthcheck status',
                },
            ],
        }
    )


def _format_response(analysis: dict[str, Any], *, input_source: str, decode_method: str | None = None) -> dict[str, Any]:
    return {
        'ok': bool(analysis.get('ok')),
        'inputSource': input_source,
        'decodeMethod': decode_method,
        'credit': CREDIT,
        'result': analysis,
    }


@app.route('/api/analyze', methods=['GET', 'POST'])
def api_analyze() -> tuple[Response, int] | Response:
    raw_payload = ''
    image_url = ''
    uploaded_bytes: bytes | None = None

    if request.method == 'GET':
        raw_payload = str(request.args.get('payload') or request.args.get('qris') or '').strip()
        image_url = str(request.args.get('url') or request.args.get('image_url') or '').strip()
    else:
        if request.files and 'file' in request.files:
            file_storage = request.files['file']
            if file_storage and file_storage.filename is not None:
                uploaded_bytes = file_storage.read(MAX_IMAGE_BYTES + 1)
                if len(uploaded_bytes) > MAX_IMAGE_BYTES:
                    return jsonify({'ok': False, 'error': 'Ukuran file melebihi batas maksimal 5 MB.', 'credit': CREDIT}), 413

        content_type = (request.content_type or '').lower()
        if 'application/json' in content_type:
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return jsonify({'ok': False, 'error': 'Body JSON tidak valid.', 'credit': CREDIT}), 400
            raw_payload = str(data.get('payload') or data.get('qris') or '').strip()
            image_url = str(data.get('url') or data.get('image_url') or '').strip()
        else:
            raw_payload = raw_payload or str(request.form.get('payload') or request.form.get('qris') or '').strip()
            image_url = image_url or str(request.form.get('url') or request.form.get('image_url') or '').strip()

    try:
        if uploaded_bytes is not None:
            if not uploaded_bytes:
                return jsonify({'ok': False, 'error': 'File gambar kosong.', 'credit': CREDIT}), 400
            decoded_text, method = decode_qr_from_bytes(uploaded_bytes)
            if not decoded_text:
                return (
                    jsonify(
                        {
                            'ok': False,
                            'error': 'QR Code tidak terbaca dari file gambar tersebut. Pastikan gambar jelas dan tidak terpotong.',
                            'credit': CREDIT,
                        }
                    ),
                    422,
                )
            analysis = analyze_qris_payload(decoded_text)
            return jsonify(_format_response(analysis, input_source='upload', decode_method=method))

        if image_url:
            fetched_bytes = fetch_safe_image_from_url(image_url)
            decoded_text, method = decode_qr_from_bytes(fetched_bytes)
            if not decoded_text:
                return (
                    jsonify(
                        {
                            'ok': False,
                            'error': 'QR Code tidak terbaca dari gambar URL tersebut.',
                            'credit': CREDIT,
                        }
                    ),
                    422,
                )
            analysis = analyze_qris_payload(decoded_text)
            return jsonify(_format_response(analysis, input_source='url', decode_method=method))

        if raw_payload:
            analysis = analyze_qris_payload(raw_payload)
            if not analysis.get('ok'):
                return jsonify({'ok': False, 'error': analysis.get('reason', 'Payload tidak valid.'), 'credit': CREDIT}), 400
            return jsonify(_format_response(analysis, input_source='text', decode_method='text'))

        return (
            jsonify(
                {
                    'ok': False,
                    'error': 'Kirim salah satu input: upload file gambar (file), URL gambar (url / image_url), atau string payload QRIS (payload).',
                    'credit': CREDIT,
                }
            ),
            400,
        )
    except SafeUrlValidationError as exc:
        return jsonify({'ok': False, 'error': exc.message, 'credit': CREDIT}), 400
    except httpx.HTTPError:
        return jsonify({'ok': False, 'error': 'Gagal mengunduh gambar dari URL (timeout atau server tujuan tidak merespon).', 'credit': CREDIT}), 502
    except (UnidentifiedImageError, Image.DecompressionBombError) as exc:
        msg = (
            'Resolusi gambar terlalu besar untuk diproses dengan aman.'
            if isinstance(exc, Image.DecompressionBombError)
            else 'File bukan gambar valid atau rusak.'
        )
        return jsonify({'ok': False, 'error': msg, 'credit': CREDIT}), 400
    except ValueError as exc:
        return jsonify({'ok': False, 'error': str(exc), 'credit': CREDIT}), 400
    except Exception:
        return jsonify({'ok': False, 'error': 'Terjadi kesalahan saat memproses permintaan.', 'credit': CREDIT}), 500


def create_route_app(target_path: str, view_func: Any, methods: list[str]) -> Flask:
    """Create a dedicated Flask WSGI app for a single Vercel /api/* endpoint."""
    route_app = Flask(f'vercel_{target_path.strip("/")}')
    _configure_flask_app(route_app, is_api_only=True)
    for rule in (target_path, f'{target_path}/', '/'):
        route_app.add_url_rule(rule, view_func=view_func, methods=methods)
    return route_app


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
