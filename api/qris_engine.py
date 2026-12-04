from __future__ import annotations

import base64
import io
import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from PIL import Image, ImageOps, ImageSequence

# Prevent decompression bomb DoS attacks on malformed/malicious images.
Image.MAX_IMAGE_PIXELS = 25_000_000

MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_PAYLOAD_CHARS = 16_384
ALLOWED_IMAGE_FORMATS = {'PNG', 'JPEG', 'JPG', 'WEBP', 'GIF', 'BMP'}
ALLOWED_URL_PORTS = {None, 80, 443}
MAX_REDIRECT_HOPS = 3

ROOT_TAG_LABELS = {
    '00': 'Payload Format Indicator',
    '01': 'Tipe Inisiasi QR',
    '52': 'Merchant Category Code (MCC)',
    '53': 'Kode Mata Uang',
    '54': 'Nominal Transaksi',
    '55': 'Indikator Tip / Biaya',
    '56': 'Nominal Tip Tetap',
    '57': 'Persentase Tip (%)',
    '58': 'Kode Negara',
    '59': 'Nama Merchant',
    '60': 'Kota / Lokasi Merchant',
    '61': 'Kode Pos',
    '62': 'Data Tambahan Transaksi',
    '63': 'Checksum (CRC16)',
    '64': 'Informasi Bahasa Lokal Merchant',
}

ADDITIONAL_TAG_LABELS = {
    '01': 'Nomor Tagihan / Bill',
    '02': 'Nomor HP Terkait',
    '03': 'Label Toko / Store',
    '04': 'Label Loyalitas',
    '05': 'Reference Label / Trx ID',
    '06': 'Label Pelanggan',
    '07': 'ID Terminal / Kasir',
    '08': 'Tujuan Transaksi',
    '09': 'Permintaan Data Pelanggan',
    '10': 'NPWP / ID Pajak Merchant (Tax ID)',
    '11': 'Saluran Merchant (Channel)',
    '50': 'Template Ekstensi Domestik (50)',
    '99': 'Template Proprietary / ASPI (99)',
}

SUB_TAG_ACCOUNT_LABELS = {
    '00': 'GUID / Domain PJSP',
    '01': 'MPAN Merchant',
    '02': 'Merchant ID / NMID',
    '03': 'Kriteria Usaha',
}

LANGUAGE_TEMPLATE_LABELS = {
    '00': 'Bahasa (ISO 639)',
    '01': 'Nama Merchant Lokal',
    '02': 'Kota Merchant Lokal',
}

MPAN_SOF_MAP = {
    '0': 'Unspecified (Umum)',
    '1': 'Debit',
    '2': 'Kredit',
    '3': 'Uang Elektronik / E-Money',
}

COUNTRY_NAME_MAP = {
    'ID': 'Indonesia',
    'TH': 'Thailand',
    'MY': 'Malaysia',
    'SG': 'Singapura',
    'JP': 'Jepang',
    'CN': 'Tiongkok',
    'KR': 'Korea Selatan',
    'PH': 'Filipina',
    'VN': 'Vietnam',
    'BN': 'Brunei',
    'HK': 'Hong Kong',
    'AU': 'Australia',
    'US': 'Amerika Serikat',
    'SA': 'Arab Saudi',
    'AE': 'Uni Emirat Arab',
}

NNS_PJSP_MAP = {
    '93600002': 'Bank BRI',
    '93600008': 'Bank Mandiri (Livin)',
    '93600009': 'Bank BNI',
    '93600011': 'Bank Danamon',
    '93600013': 'Bank Permata',
    '93600014': 'Bank BCA',
    '93600016': 'Bank Maybank Indonesia',
    '93600019': 'Bank Panin',
    '93600022': 'Bank CIMB Niaga',
    '93600023': 'Bank UOB Indonesia',
    '93600028': 'Bank OCBC NISP',
    '93600031': 'Citibank N.A. Indonesia',
    '93600046': 'Bank DBS Indonesia',
    '93600110': 'Bank BJB',
    '93600111': 'Bank DKI',
    '93600113': 'Bank Jateng (BPD Jawa Tengah)',
    '93600114': 'Bank Jatim',
    '93600115': 'Bank Jambi',
    '93600121': 'Bank Lampung',
    '93600122': 'Bank Kalsel',
    '93600123': 'Bank Kalbar',
    '93600128': 'Bank NTB Syariah',
    '93600129': 'Bank BPD Bali',
    '93600130': 'Bank NTT',
    '93600147': 'Bank Muamalat',
    '93600152': 'Bank Shinhan Indonesia',
    '93600153': 'Bank Sinarmas',
    '93600161': 'Bank Ganesha',
    '93600167': 'Bank QNB Indonesia',
    '93600200': 'Bank BTN',
    '93600213': 'Bank BTPN / Jenius',
    '93600425': 'Bank BJB Syariah',
    '93600426': 'Bank Mega',
    '93600441': 'Bank KB Bukopin',
    '93600451': 'Bank Syariah Indonesia (BSI)',
    '93600485': 'Bank MNC Internasional (MotionBanking)',
    '93600490': 'Bank Neo Commerce (BNC)',
    '93600494': 'Bank Raya Indonesia',
    '93600501': 'Bank Digital BCA (blu)',
    '93600503': 'Bank Nationalnobu (Nobu)',
    '93600521': 'Bank KB Bukopin Syariah',
    '93600523': 'Bank Sahabat Sampoerna (BSS)',
    '93600535': 'Bank SeaBank Indonesia',
    '93600542': 'Bank Jago',
    '93600547': 'Bank BTPN Syariah',
    '93600553': 'Bank Mayora (hibank)',
    '93600555': 'Bank Index Selindo',
    '93600564': 'Bank Mandiri Taspen',
    '93600567': 'Allo Bank Indonesia',
    '93600777': 'Finpay (PT Finnet Indonesia)',
    '93600811': 'OttoCash (PT Transaksi Artha Gemilang)',
    '93600812': 'KasPro (PT Solusi Pasti Indonesia)',
    '93600813': 'GPay Digital Asia (Gaja / Jalin)',
    '93600814': 'Netzme (PT Netzme Kreasi Indonesia)',
    '93600815': 'Fastpay / SpeedCash / InterActive QRIS',
    '93600816': 'MotionPay / SPIN (MNC Teknologi Nusantara)',
    '93600818': 'Paydia (PT Datacell Infomedia)',
    '93600820': 'PAC Cash (PT Sarana Pactindo)',
    '93600822': 'AstraPay (PT Astra Digital Arta)',
    '93600898': 'Telkom Indonesia (QREN / t-money)',
    '93600899': 'DOKU (PT Nusa Satu Inti Artha)',
    '93600911': 'LinkAja (Fintek Karya Nusantara)',
    '93600912': 'OVO (Visionet Internasional)',
    '93600914': 'GoPay (Dompet Anak Bangsa)',
    '93600915': 'DANA (Espay Debit Indonesia Koe)',
    '93600916': 'GudangVoucher (PT Buana Media Teknologi)',
    '93600917': 'PayTren (PT Veritra Sentosa Internasional)',
    '93600918': 'ShopeePay (Airpay International Indonesia)',
    '93600919': 'BluePay',
    '93600920': 'i.Saku (PT Indomarco Prismatama)',
    '93600921': 'Saldomu (PT Mitra Pembayaran Elektronik)',
    '93600922': 'Ezeelink Indonesia',
}

AGGREGATOR_NNS_SET = {
    '93600777',
    '93600814',
    '93600815',
    '93600818',
    '93600898',
    '93600899',
    '93600916',
    '93600921',
    '93600922',
}

AGGREGATOR_DOMAIN_RE = re.compile(
    r'(?:midtrans|xendit|doku|orderkuota|okeconnect|fastpay|interactive|finpay|paydia|netzme|nicepay|faspay|gudangvoucher|durianpay|oyindonesia)',
    re.IGNORECASE,
)

REVERSE_DOMAIN_MAP = {
    'id.co.qris.www': 'QRIS Nasional BI / ASPI (Tag 51)',
    'com.go-jek.www': 'GoPay / Gojek',
    'id.co.gopay.www': 'GoPay Indonesia',
    'id.dana.www': 'DANA Indonesia',
    'com.ovo.www': 'OVO',
    'id.co.ovo.www': 'OVO Indonesia',
    'id.co.shopee.www': 'ShopeePay Indonesia',
    'id.co.linkaja.www': 'LinkAja',
    'id.co.bri.www': 'Bank BRI (BRImo / Merchant)',
    'id.co.bca.www': 'Bank BCA (Merchant BCA)',
    'id.co.bankmandiri.www': 'Bank Mandiri (Livin Merchant)',
    'id.co.bni.www': 'Bank BNI',
    'id.co.bankbsi.www': 'Bank Syariah Indonesia (BSI)',
    'id.co.cimbniaga.www': 'Bank CIMB Niaga',
    'id.co.permatabank.www': 'Bank Permata',
    'id.co.nobubank.www': 'Bank Nationalnobu (Nobu)',
    'com.nobubank.www': 'Bank Nationalnobu (Nobu)',
    'com.midtrans.www': 'Midtrans Payment Gateway',
    'id.co.xendit.www': 'Xendit Payment Gateway',
    'com.doku.www': 'DOKU Payment Gateway',
    'com.telkom.www': 'Telkom Indonesia (QREN / Finpay)',
    'id.co.btn.www': 'Bank BTN',
    'id.co.btpn.www': 'Bank BTPN / Jenius',
    'com.danamon.www': 'Bank Danamon',
    'com.seabank.www': 'Bank SeaBank Indonesia',
    'com.jago.www': 'Bank Jago',
    'com.allobank.www': 'Allo Bank Indonesia',
    'com.orderkuota.www': 'OrderKuota / OkeConnect Aggregator',
    'id.co.okeconnect.www': 'OkeConnect Aggregator',
    'id.co.flip.www': 'Flip Indonesia',
    'com.kaspro.www': 'KasPro / Digiasia',
    'id.co.finpay.www': 'Finpay (PT Finnet Indonesia)',
    'id.co.interactive.www': 'InterActive QRIS',
    'id.co.fastpay.www': 'Fastpay QRIS (Bimasakti)',
    'id.netzme.www': 'Netzme Kreasi Indonesia',
    'id.co.astrapay.www': 'AstraPay Indonesia',
    'id.co.ottocash.www': 'OttoCash',
    'id.co.paydia.www': 'Paydia Indonesia',
    'id.co.bcadigital.www': 'Bank Digital BCA (blu)',
    'id.co.bankraya.www': 'Bank Raya Indonesia',
    'com.bankneo.www': 'Bank Neo Commerce (BNC)',
    'id.co.motionpay.www': 'MotionPay (MNC)',
    'id.co.gudangvoucher.www': 'GudangVoucher',
    'th.co.bot': 'Cross-Border Thailand (PromptPay)',
    'my.co.paynet': 'Cross-Border Malaysia (DuitNow QR)',
    'sg.com.nets': 'Cross-Border Singapura (NETS / PayNow)',
}

PJSP_OFFICIAL_CONTACTS: dict[str, dict[str, Any]] = {
    'dana': {
        'name': 'DANA Indonesia (PT Espay Debit Indonesia Koe)',
        'website': 'https://www.dana.id',
        'email': 'help@dana.id',
        'callCenter': '1500445',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Menu Pusat Resolusi DIANA di aplikasi DANA',
        'note': 'DANA tidak memiliki layanan CS/pengaduan via WhatsApp. Waspada nomor WA palsu.',
    },
    'gopay': {
        'name': 'GoPay (PT Dompet Anak Bangsa)',
        'website': 'https://gopay.co.id',
        'email': 'customerservice@gopay.co.id',
        'callCenter': '1500729',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Menu Bantuan / Hubungi Kami di aplikasi GoPay atau Gojek',
        'note': 'WhatsApp GoPay hanya untuk broadcast info & tidak melayani pengaduan/komplain.',
    },
    'ovo': {
        'name': 'OVO (PT Visionet Internasional)',
        'website': 'https://www.ovo.id',
        'email': 'cs@ovo.id',
        'callCenter': '1500696',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Menu Pusat Bantuan di aplikasi OVO',
        'note': 'OVO tidak melayani pengaduan melalui nomor WhatsApp.',
    },
    'shopeepay': {
        'name': 'ShopeePay (PT Airpay International Indonesia)',
        'website': 'https://help.shopee.co.id',
        'email': None,
        'callCenter': '1500702 / (021) 39500300',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Live Chat 24 jam di menu Pusat Bantuan aplikasi Shopee / ShopeePay',
        'note': 'Sampaikan NMID & MPAN merchant saat melapor melalui Live Chat ShopeePay.',
    },
    'linkaja': {
        'name': 'LinkAja (PT Fintek Karya Nusantara)',
        'website': 'https://www.linkaja.id',
        'email': None,
        'callCenter': '021-80602109',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Live Chat menu Akun > Pusat Bantuan di aplikasi LinkAja',
        'note': None,
    },
    'bri': {
        'name': 'Bank BRI',
        'website': 'https://www.bri.co.id',
        'email': 'callbri@bri.co.id',
        'callCenter': '1500017 / 14017',
        'whatsapp': '0812-1214-017',
        'whatsappUrl': 'https://wa.me/628121214017',
        'appSupport': 'Menu Pusat Bantuan di aplikasi BRImo',
        'note': None,
    },
    'bca': {
        'name': 'Bank BCA',
        'website': 'https://www.bca.co.id',
        'email': 'halobca@bca.co.id',
        'callCenter': '1500888',
        'whatsapp': '0811-1500-998',
        'whatsappUrl': 'https://wa.me/628111500998',
        'appSupport': 'Aplikasi haloBCA',
        'note': 'Ketik #HaloBCA saat menghubungi WhatsApp resmi centang biru/hijau BCA.',
    },
    'mandiri': {
        'name': 'Bank Mandiri',
        'website': 'https://www.bankmandiri.co.id',
        'email': 'mandiricare@bankmandiri.co.id',
        'callCenter': '14000 / +62-21-52997777',
        'whatsapp': '0811-84-14000',
        'whatsappUrl': 'https://wa.me/628118414000',
        'appSupport': 'Aplikasi Livin by Mandiri',
        'note': None,
    },
    'bni': {
        'name': 'Bank BNI',
        'website': 'https://www.bni.co.id',
        'email': 'bnicall@bni.co.id',
        'callCenter': '1500046 / +62-21-30500046',
        'whatsapp': '0811-588-1946',
        'whatsappUrl': 'https://wa.me/628115881946',
        'appSupport': 'Aplikasi wondr / BNI Mobile Banking',
        'note': None,
    },
    'bsi': {
        'name': 'Bank Syariah Indonesia (BSI)',
        'website': 'https://www.bankbsi.co.id',
        'email': 'contactus@bankbsi.co.id',
        'callCenter': '14040 / +62-21-80639999',
        'whatsapp': '0815-8411-4040',
        'whatsappUrl': 'https://wa.me/6281584114040',
        'appSupport': 'Aplikasi BYOND by BSI',
        'note': None,
    },
    'cimb': {
        'name': 'Bank CIMB Niaga',
        'website': 'https://www.cimbniaga.co.id',
        'email': '14041@cimbniaga.co.id',
        'callCenter': '14041',
        'whatsapp': '+62 811-9781-4041',
        'whatsappUrl': 'https://wa.me/6281197814041',
        'appSupport': 'Fitur Ask OCTO di aplikasi OCTO Mobile',
        'note': None,
    },
    'permata': {
        'name': 'Permata Bank',
        'website': 'https://www.permatabank.com',
        'email': 'care@permatabank.co.id',
        'callCenter': '1500111',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Aplikasi PermataME',
        'note': 'WhatsApp Permata hanya layanan informasi satu arah; gunakan email/call center untuk pengaduan.',
    },
    'danamon': {
        'name': 'Bank Danamon',
        'website': 'https://www.danamon.co.id',
        'email': 'hellodanamon@danamon.co.id',
        'callCenter': '1500090',
        'whatsapp': '0858-1150-0090',
        'whatsappUrl': 'https://wa.me/6285811500090',
        'appSupport': 'Aplikasi D-Bank PRO',
        'note': None,
    },
    'nobu': {
        'name': 'Nobu Bank (PT Bank Nationalnobu Tbk)',
        'website': 'https://www.nobubank.com',
        'email': 'nobucall@nobubank.com',
        'callCenter': '1500278',
        'whatsapp': '0811-8512-728',
        'whatsappUrl': 'https://wa.me/628118512728',
        'appSupport': None,
        'note': None,
    },
    'seabank': {
        'name': 'SeaBank Indonesia',
        'website': 'https://www.seabank.co.id',
        'email': 'cs@seabank.co.id',
        'callCenter': '1500130 / +6221-50867070',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Live Chat 24 jam di aplikasi SeaBank',
        'note': None,
    },
    'jago': {
        'name': 'Bank Jago',
        'website': 'https://www.jago.com',
        'email': 'tanya@jago.com',
        'callCenter': '1500746 / +6221-30000746',
        'whatsapp': '0817-000-7460',
        'whatsappUrl': 'https://wa.me/628170007460',
        'appSupport': None,
        'note': None,
    },
    'allobank': {
        'name': 'Allo Bank Indonesia',
        'website': 'https://www.allobank.com',
        'email': 'allocare@allobank.com',
        'callCenter': '08041104110',
        'whatsapp': '0822-0822-4110',
        'whatsappUrl': 'https://wa.me/6282208224110',
        'appSupport': None,
        'note': None,
    },
    'blu': {
        'name': 'blu by BCA Digital',
        'website': 'https://blubybcadigital.id',
        'email': 'haloblu@bcadigital.co.id',
        'callCenter': '1500668',
        'whatsapp': '0811-6500-668',
        'whatsappUrl': 'https://wa.me/628116500668',
        'appSupport': None,
        'note': None,
    },
    'bnc': {
        'name': 'Bank Neo Commerce (neobank)',
        'website': 'https://www.bankneocommerce.co.id',
        'email': 'customercare@bankneo.co.id',
        'callCenter': '1500190',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Live Chat "Curhat ke Neo" di aplikasi neobank',
        'note': None,
    },
    'bankraya': {
        'name': 'Bank Raya Indonesia',
        'website': 'https://bankraya.co.id',
        'email': 'sapa-raya@bankraya.co.id',
        'callCenter': '1500494',
        'whatsapp': '0812-1000-0494',
        'whatsappUrl': 'https://wa.me/6281210000494',
        'appSupport': None,
        'note': None,
    },
    'btn': {
        'name': 'Bank BTN',
        'website': 'https://www.btn.co.id',
        'email': 'btncontactcenter@btn.co.id',
        'callCenter': '150286 / 1500286',
        'whatsapp': '0877-7150-0286',
        'whatsappUrl': 'https://wa.me/6287771500286',
        'appSupport': None,
        'note': None,
    },
    'jenius': {
        'name': 'Bank BTPN / Jenius (SMBC Indonesia)',
        'website': 'https://www.jenius.com',
        'email': 'jenius-help@smbci.com',
        'callCenter': '1500365',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Chat NIX di aplikasi Jenius',
        'note': 'Jenius tidak melayani pengaduan via WhatsApp reguler.',
    },
    'maybank': {
        'name': 'Maybank Indonesia',
        'website': 'https://www.maybank.co.id',
        'email': 'customercare@maybank.co.id',
        'callCenter': '1500611',
        'whatsapp': '+62 811-1055-1000',
        'whatsappUrl': 'https://wa.me/6281110551000',
        'appSupport': None,
        'note': None,
    },
    'ocbc': {
        'name': 'Bank OCBC',
        'website': 'https://www.ocbc.id',
        'email': None,
        'callCenter': '1500999',
        'whatsapp': '+62 812-1500-999',
        'whatsappUrl': 'https://wa.me/628121500999',
        'appSupport': 'Menu Feedback di aplikasi OCBC mobile',
        'note': None,
    },
    'mega': {
        'name': 'Bank Mega',
        'website': 'https://www.bankmega.com',
        'email': 'corsec@bankmega.com',
        'callCenter': '0804 1500 010',
        'whatsapp': '+62 822-0822-5000',
        'whatsappUrl': 'https://wa.me/6282208225000',
        'appSupport': None,
        'note': None,
    },
    'kbbank': {
        'name': 'KB Bank (Bukopin)',
        'website': 'https://www.kbbank.co.id',
        'email': None,
        'callCenter': '0811794417',
        'whatsapp': '+62 878-6359-7302',
        'whatsappUrl': 'https://wa.me/6287863597302',
        'appSupport': None,
        'note': None,
    },
    'bjb': {
        'name': 'Bank BJB',
        'website': 'https://www.bankbjb.co.id',
        'email': 'bjbcare@bankbjb.co.id',
        'callCenter': '14049',
        'whatsapp': '+62 811-2023-373',
        'whatsappUrl': 'https://wa.me/628112023373',
        'appSupport': None,
        'note': None,
    },
    'dki': {
        'name': 'Bank DKI',
        'website': 'https://www.bankjakarta.co.id',
        'email': 'customercare@bankjakarta.co.id',
        'callCenter': '1500351',
        'whatsapp': '0819-0150-0351',
        'whatsappUrl': 'https://wa.me/6281901500351',
        'appSupport': None,
        'note': None,
    },
    'jatim': {
        'name': 'Bank Jatim',
        'website': 'https://www.bankjatim.co.id',
        'email': 'info@bankjatim.co.id',
        'callCenter': '14044',
        'whatsapp': '0811-3222-2505',
        'whatsappUrl': 'https://wa.me/6281132222505',
        'appSupport': None,
        'note': None,
    },
    'fastpay': {
        'name': 'Fastpay (PT Bimasakti Multi Sinergi)',
        'website': 'https://www.fastpay.co.id',
        'email': 'support@fastpay.co.id',
        'callCenter': '031-8535799',
        'whatsapp': '0813-857-85799',
        'whatsappUrl': 'https://wa.me/6281385785799',
        'appSupport': 'Live Chat di aplikasi / website Fastpay',
        'note': None,
    },
    'interactive': {
        'name': 'InterActive QRIS',
        'website': 'https://interactive.co.id',
        'email': None,
        'callCenter': None,
        'whatsapp': '0819-7713-2323',
        'whatsappUrl': 'https://wa.me/6281977132323',
        'appSupport': None,
        'note': 'Layanan QRIS 09.00–17.00 WIB.',
    },
    'orderkuota': {
        'name': 'OrderKuota',
        'website': 'https://orderkuota.com',
        'email': 'cs@orderkuota.com',
        'callCenter': '(021) 50205008',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Live Chat aplikasi OrderKuota & Telegram @orderkuota (https://t.me/orderkuota)',
        'note': 'OrderKuota tidak memiliki layanan CS resmi via WhatsApp.',
    },
    'doku': {
        'name': 'DOKU (PT Nusa Satu Inti Artha)',
        'website': 'https://help.doku.com',
        'email': 'care@doku.com',
        'callCenter': '1500963',
        'whatsapp': '0812-1100-4059',
        'whatsappUrl': 'https://wa.me/6281211004059',
        'appSupport': None,
        'note': None,
    },
    'midtrans': {
        'name': 'Midtrans Payment Gateway',
        'website': 'https://midtrans.com',
        'email': 'support@midtrans.com',
        'callCenter': '+62 804 140 1099',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': None,
        'note': None,
    },
    'xendit': {
        'name': 'Xendit Payment Gateway',
        'website': 'https://www.xendit.co',
        'email': 'help@xendit.co',
        'callCenter': None,
        'whatsapp': '+62 813-8474-8739',
        'whatsappUrl': 'https://wa.me/6281384748739',
        'appSupport': None,
        'note': None,
    },
    'finpay': {
        'name': 'Finpay (PT Finnet Indonesia)',
        'website': 'https://www.finpay.id',
        'email': 'care@finpay.id',
        'callCenter': '+62 811-1445-77',
        'whatsapp': '+62 811-1445-770',
        'whatsappUrl': 'https://wa.me/628111445770',
        'appSupport': None,
        'note': None,
    },
    'netzme': {
        'name': 'Netzme Kreasi Indonesia',
        'website': 'https://netzme.id',
        'email': 'support@netzme.id',
        'callCenter': '+62 819-1800-7794',
        'whatsapp': '+62 822-1010-4045',
        'whatsappUrl': 'https://wa.me/6282210104045',
        'appSupport': None,
        'note': None,
    },
    'astrapay': {
        'name': 'AstraPay',
        'website': 'https://www.astrapay.com',
        'email': None,
        'callCenter': '1500793',
        'whatsapp': '0815-1150-0793',
        'whatsappUrl': 'https://wa.me/6281511500793',
        'appSupport': None,
        'note': None,
    },
    'ottocash': {
        'name': 'OttoCash',
        'website': 'https://ottocash.id',
        'email': 'halo@ottocash.id',
        'callCenter': None,
        'whatsapp': '0811-1375-65',
        'whatsappUrl': 'https://wa.me/62811137565',
        'appSupport': None,
        'note': None,
    },
    'kaspro': {
        'name': 'KasPro',
        'website': None,
        'email': 'support@kaspro.id',
        'callCenter': '(021) 30053390',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': None,
        'note': None,
    },
    'isaku': {
        'name': 'i.Saku (Indomaret)',
        'website': 'https://i-saku.com',
        'email': 'cs@i-saku.com',
        'callCenter': '1500280',
        'whatsapp': None,
        'whatsappUrl': None,
        'appSupport': 'Live Chat 24 jam di aplikasi i.saku',
        'note': None,
    },
}

NNS_TO_CONTACT_KEY = {
    '93600002': 'bri',
    '93600008': 'mandiri',
    '93600009': 'bni',
    '93600011': 'danamon',
    '93600013': 'permata',
    '93600014': 'bca',
    '93600016': 'maybank',
    '93600022': 'cimb',
    '93600028': 'ocbc',
    '93600110': 'bjb',
    '93600111': 'dki',
    '93600114': 'jatim',
    '93600200': 'btn',
    '93600213': 'jenius',
    '93600426': 'mega',
    '93600441': 'kbbank',
    '93600451': 'bsi',
    '93600490': 'bnc',
    '93600494': 'bankraya',
    '93600501': 'blu',
    '93600503': 'nobu',
    '93600535': 'seabank',
    '93600542': 'jago',
    '93600567': 'allobank',
    '93600777': 'finpay',
    '93600811': 'ottocash',
    '93600812': 'kaspro',
    '93600814': 'netzme',
    '93600815': 'fastpay',
    '93600822': 'astrapay',
    '93600899': 'doku',
    '93600911': 'linkaja',
    '93600912': 'ovo',
    '93600914': 'gopay',
    '93600915': 'dana',
    '93600918': 'shopeepay',
    '93600920': 'isaku',
}

DOMAIN_TO_CONTACT_KEY = {
    'id.dana.www': 'dana',
    'com.go-jek.www': 'gopay',
    'id.co.gopay.www': 'gopay',
    'com.ovo.www': 'ovo',
    'id.co.ovo.www': 'ovo',
    'id.co.shopee.www': 'shopeepay',
    'id.co.linkaja.www': 'linkaja',
    'id.co.bri.www': 'bri',
    'id.co.bca.www': 'bca',
    'id.co.bankmandiri.www': 'mandiri',
    'id.co.bni.www': 'bni',
    'id.co.bankbsi.www': 'bsi',
    'id.co.cimbniaga.www': 'cimb',
    'id.co.permatabank.www': 'permata',
    'com.danamon.www': 'danamon',
    'id.co.nobubank.www': 'nobu',
    'com.nobubank.www': 'nobu',
    'com.seabank.www': 'seabank',
    'com.jago.www': 'jago',
    'com.allobank.www': 'allobank',
    'id.co.bcadigital.www': 'blu',
    'com.bankneo.www': 'bnc',
    'id.co.bankraya.www': 'bankraya',
    'id.co.btn.www': 'btn',
    'id.co.btpn.www': 'jenius',
    'com.orderkuota.www': 'orderkuota',
    'id.co.fastpay.www': 'fastpay',
    'id.co.interactive.www': 'interactive',
    'com.doku.www': 'doku',
    'com.midtrans.www': 'midtrans',
    'id.co.xendit.www': 'xendit',
    'id.co.finpay.www': 'finpay',
    'id.netzme.www': 'netzme',
    'id.co.astrapay.www': 'astrapay',
    'id.co.ottocash.www': 'ottocash',
    'com.kaspro.www': 'kaspro',
}

NATIONAL_FRAUD_AUTHORITIES = [
    {
        'name': 'IASC (Indonesia Anti-Scam Centre — OJK & Satgas PASTI)',
        'role': 'Percepatan pemblokiran rekening/wallet penipu & penyelamatan dana',
        'website': 'https://iasc.ojk.go.id',
        'email': None,
        'callCenter': None,
        'whatsapp': None,
        'whatsappUrl': None,
    },
    {
        'name': 'Otoritas Jasa Keuangan (Kontak OJK 157)',
        'role': 'Pengaduan resmi layanan sistem pembayaran & jasa keuangan',
        'website': 'https://kontak157.ojk.go.id',
        'email': 'konsumen@ojk.go.id',
        'callCenter': '157',
        'whatsapp': '081-157-157-157',
        'whatsappUrl': 'https://wa.me/6281157157157',
    },
    {
        'name': 'Bank Indonesia (BICARA 131)',
        'role': 'Perlindungan konsumen sistem pembayaran & QRIS nasional',
        'website': 'https://www.bi.go.id',
        'email': 'bicara@bi.go.id',
        'callCenter': '1500131',
        'whatsapp': None,
        'whatsappUrl': None,
    },
    {
        'name': 'CekRekening.id (Kemkomdigi)',
        'role': 'Cek riwayat & laporkan rekening/e-wallet indikasi penipuan',
        'website': 'https://cekrekening.id',
        'email': 'kontak@komdigi.go.id',
        'callCenter': None,
        'whatsapp': None,
        'whatsappUrl': None,
    },
]

CRITERIA_MAP = {
    'UMI': 'UMI — Usaha Mikro / Perorangan',
    'UKE': 'UKE — Usaha Kecil',
    'UME': 'UME — Usaha Menengah',
    'UBE': 'UBE — Usaha Besar / Korporasi',
    'URE': 'URE — Reguler / Umum',
    'PSO': 'PSO — Layanan Publik / Pemerintahan',
    'BLU': 'BLU — Badan Layanan Umum',
    'DON': 'DON — Donasi / Sosial / Rumah Ibadah',
}

TIP_INDICATOR_MAP = {
    '01': 'Opsional — pembeli diminta input tip',
    '02': 'Biaya/Tip tetap (Tag 56)',
    '03': 'Biaya/Tip persentase (Tag 57)',
}

NETWORK_PAN_TAGS = {
    '02': 'Visa',
    '03': 'Visa',
    '04': 'Mastercard',
    '05': 'Mastercard',
    '06': 'EMVCo',
    '07': 'EMVCo',
    '08': 'EMVCo',
    '09': 'Discover',
    '10': 'Discover',
    '11': 'American Express',
    '12': 'American Express',
    '13': 'JCB',
    '14': 'JCB',
    '15': 'UnionPay',
    '16': 'UnionPay',
}

MCC_MAP = {
    '4111': 'Transportasi Komuter / Penumpang / Feri',
    '4121': 'Taksi & Transportasi Penumpang',
    '4215': 'Jasa Kurir & Ekspedisi Pengiriman',
    '4722': 'Agen Perjalanan & Operator Tur',
    '4812': 'Toko Perangkat Telekomunikasi / Ponsel',
    '4814': 'Jasa Telekomunikasi / Isi Pulsa & Data',
    '4829': 'Transfer Dana / Money Transfer',
    '4900': 'Utilitas (Listrik / Air / Gas / Sanitasi)',
    '5199': 'Grosir Barang Dagangan Umum',
    '5211': 'Toko Material / Bahan Bangunan',
    '5311': 'Department Store / Toserba',
    '5331': 'Toko Serba Ada / Variety Store',
    '5399': 'Barang Dagangan Umum / Retail',
    '5411': 'Supermarket / Minimarket / Toko Kelontong',
    '5441': 'Toko Kue / Permen / Camilan',
    '5462': 'Toko Roti / Bakery',
    '5499': 'Toko Makanan / Minuman / Jajanan',
    '5511': 'Dealer & Servis Mobil / Kendaraan Bermotor',
    '5533': 'Toko Suku Cadang & Aksesoris Kendaraan',
    '5541': 'SPBU / Pengisian Bahan Bakar',
    '5611': 'Toko Pakaian Pria & Aksesoris',
    '5621': 'Toko Pakaian Wanita',
    '5651': 'Toko Pakaian / Fashion Keluarga',
    '5661': 'Toko Sepatu & Alas Kaki',
    '5691': 'Toko Pakaian Pria & Wanita',
    '5712': 'Toko Furnitur & Perlengkapan Rumah',
    '5722': 'Toko Peralatan Rumah Tangga',
    '5732': 'Toko Elektronik',
    '5734': 'Toko Software / Aplikasi / Produk Digital',
    '5811': 'Katering / Penyedia Makanan',
    '5812': 'Restoran / Rumah Makan / Kafe',
    '5813': 'Bar / Kedai Minuman / Hiburan Malam',
    '5814': 'Makanan Cepat Saji / Warung / Kaki Lima',
    '5815': 'Konten Digital (Media / Buku / Musik)',
    '5816': 'Game & Konten Gaming Digital (Top-up / Voucher)',
    '5817': 'Aplikasi Digital / Software Berlangganan',
    '5818': 'Marketplace / Toko Barang Digital Multi-Kategori',
    '5912': 'Apotek / Toko Obat',
    '5921': 'Toko Minuman Kemasan',
    '5941': 'Toko Perlengkapan Olahraga',
    '5942': 'Toko Buku / Alat Tulis',
    '5944': 'Toko Perhiasan / Emas / Jam Tangan',
    '5945': 'Toko Mainan / Game & Hobi',
    '5947': 'Toko Kado / Suvenir / Aksesoris',
    '5968': 'Layanan Berlangganan / Kontinuitas',
    '5969': 'Direct Marketing / Penjualan Online',
    '5977': 'Toko Kosmetik & Perawatan Kulit',
    '5993': 'Toko Rokok / Cerutu / Vape',
    '5999': 'Toko Ritel Khusus / Serba Ada',
    '6012': 'Lembaga Keuangan / Fintech / Dompet Digital',
    '6300': 'Layanan Asuransi',
    '7011': 'Hotel / Penginapan / Resor',
    '7210': 'Jasa Laundry / Cuci Pakaian',
    '7230': 'Salon Kecantikan / Barbershop',
    '7298': 'Spa Kesehatan & Kecantikan',
    '7299': 'Jasa Pribadi / Layanan Lainnya',
    '7311': 'Jasa Periklanan / Digital Marketing',
    '7372': 'Jasa Pemrograman / IT / Layanan Digital',
    '7399': 'Jasa Bisnis & Layanan Profesional',
    '7523': 'Area Parkir & Garasi Berbayar',
    '7538': 'Bengkel Otomotif / Servis Kendaraan',
    '7832': 'Bioskop / Teater Film',
    '7993': 'Arena Hiburan / Arkade Video Game',
    '7994': 'Wahana Video Game / Hiburan Keluarga',
    '7997': 'Klub Keanggotaan / Olahraga / Gym',
    '7999': 'Jasa Rekreasi & Hiburan Lainnya',
    '8011': 'Praktik Dokter / Klinik Medis',
    '8021': 'Klinik Gigi',
    '8062': 'Rumah Sakit',
    '8099': 'Layanan Kesehatan / Klinik',
    '8211': 'Sekolah Dasar & Menengah',
    '8220': 'Universitas / Perguruan Tinggi',
    '8299': 'Sekolah / Pendidikan / Kursus',
    '8398': 'Organisasi Sosial / Amal / Donasi / Masjid',
    '8661': 'Organisasi Keagamaan',
    '8999': 'Jasa Profesional Lainnya',
    '9222': 'Pembayaran Denda / Administrasi Pemerintah',
    '9311': 'Pembayaran Pajak / Retribusi Daerah',
    '9399': 'Layanan Pemerintahan',
}

CURRENCY_MAP = {
    '360': 'IDR (Rupiah Indonesia)',
    '764': 'THB (Baht Thailand)',
    '458': 'MYR (Ringgit Malaysia)',
    '702': 'SGD (Dolar Singapura)',
    '392': 'JPY (Yen Jepang)',
    '156': 'CNY (Yuan Tiongkok)',
    '410': 'KRW (Won Korea Selatan)',
    '608': 'PHP (Peso Filipina)',
    '704': 'VND (Dong Vietnam)',
    '096': 'BND (Dolar Brunei)',
    '344': 'HKD (Dolar Hong Kong)',
    '901': 'TWD (Dolar Taiwan)',
    '036': 'AUD (Dolar Australia)',
    '840': 'USD (Dolar AS)',
    '978': 'EUR (Euro)',
    '826': 'GBP (Pound Sterling)',
    '682': 'SAR (Riyal Arab Saudi)',
    '784': 'AED (Dirham UEA)',
}

POSTAL_PREFIX_PROVINCE = [
    (10, 14, 'DKI Jakarta', '1'),
    (15, 15, 'Tangerang / Banten', '1'),
    (16, 16, 'Bogor / Depok (Jawa Barat)', '1'),
    (17, 17, 'Bekasi (Jawa Barat)', '1'),
    (20, 23, 'Sumatera Utara / Aceh', '2'),
    (24, 24, 'Aceh', '2'),
    (25, 27, 'Sumatera Barat', '2'),
    (28, 29, 'Riau / Kep. Riau', '2'),
    (30, 33, 'Sumatera Selatan / Bangka Belitung', '3'),
    (34, 35, 'Lampung', '3'),
    (36, 37, 'Jambi', '3'),
    (38, 39, 'Bengkulu', '3'),
    (40, 46, 'Jawa Barat / Banten', '4'),
    (55, 55, 'DI Yogyakarta', '5'),
    (50, 59, 'Jawa Tengah', '5'),
    (60, 69, 'Jawa Timur', '6'),
    (70, 72, 'Kalimantan Selatan', '7'),
    (73, 74, 'Kalimantan Tengah', '7'),
    (75, 77, 'Kalimantan Timur / Utara', '7'),
    (78, 79, 'Kalimantan Barat', '7'),
    (80, 82, 'Bali', '8'),
    (83, 84, 'NTB', '8'),
    (85, 87, 'NTT', '8'),
    (90, 92, 'Sulawesi Selatan / Barat', '9'),
    (93, 93, 'Sulawesi Tenggara', '9'),
    (94, 94, 'Sulawesi Tengah', '9'),
    (95, 96, 'Sulawesi Utara / Gorontalo', '9'),
    (97, 97, 'Maluku / Maluku Utara', '9'),
    (98, 99, 'Papua & Papua Barat', '9'),
]

CITY_POSTAL_ZONES = [
    (re.compile(r'\b(?:JAKARTA|JAKPUS|JAKSEL|JAKTIM|JAKBAR|JAKUT|BOGOR|DEPOK|BEKASI|TANGERANG)\b', re.I), '1'),
    (re.compile(r'\b(?:MEDAN|ACEH|BANDA ACEH|PADANG|PEKANBARU|BATAM)\b', re.I), '2'),
    (re.compile(r'\b(?:PALEMBANG|LAMPUNG|BANDAR LAMPUNG|JAMBI|BENGKULU|PANGKAL\s*PINANG)\b', re.I), '3'),
    (re.compile(r'\b(?:BANDUNG|CIMAHI|CIREBON|TASIKMALAYA|GARUT|SUKABUMI|SERANG|CILEGON)\b', re.I), '4'),
    (re.compile(r'\b(?:SEMARANG|SOLO|SURAKARTA|PEKALONGAN|TEGAL|MAGELANG|PURWOKERTO|YOGYAKARTA|JOGJA|SLEMAN|BANTUL)\b', re.I), '5'),
    (re.compile(r'\b(?:SURABAYA|MALANG|SIDOARJO|GRESIK|KEDIRI|JEMBER|BANYUWANGI|MADIUN)\b', re.I), '6'),
    (re.compile(r'\b(?:PONTIANAK|BANJARMASIN|BALIKPAPAN|SAMARINDA|PALANGKARAYA|TARAKAN)\b', re.I), '7'),
    (re.compile(r'\b(?:DENPASAR|BADUNG|GIANYAR|MATARAM|KUPANG)\b', re.I), '8'),
    (re.compile(r'\b(?:MAKASSAR|MANADO|PALU|KENDARI|GORONTALO|AMBON|TERNATE|JAYAPURA|SORONG)\b', re.I), '9'),
]

IMPERSONATION_KEYWORD_RE = re.compile(
    r'\b(?:BANK\s+(?:BRI|BCA|BNI|MANDIRI|BSI|INDONESIA)|(?:BRI|BCA|BNI|MANDIRI|OVO|DANA|GOPAY|SHOPEE|SHOPEEPAY|LINKAJA)\s*(?:OFFICIAL|RESMI|CENTER|CS)|DANA\s*KAGET|BEA\s*CUKAI|PAJAK\s*RI|DJP|POLRI|PLN\s*RESMI|PERTAMINA|KOMINFO|OJK|UNDIAN|HADIAH|GIVEAWAY|SLOT|GACOR|JUDI|PINJOL)\b',
    re.IGNORECASE,
)

SUSPICIOUS_MERCHANT_TEXT_RE = re.compile(
    r'(?:https?://|wa\.me/|bit\.ly/|t\.me/|\b(?:undian|hadiah|giveaway|kaget|gacor|slot\d+|admin\s*cs)\b)',
    re.IGNORECASE,
)


def compute_crc16_ccitt(data_str: str = '') -> str:
    crc = 0xFFFF
    for byte in str(data_str).encode('utf-8'):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f'{crc:04X}'


def parse_emv_tlv(raw: str = '') -> dict[str, Any]:
    s = str(raw or '').strip()
    nodes: list[dict[str, Any]] = []
    i = 0
    while i + 4 <= len(s):
        tag = s[i : i + 2]
        len_str = s[i + 2 : i + 4]
        if not tag.isdigit() or not len_str.isdigit():
            return {'nodes': nodes, 'error': f'Format TLV tidak valid di posisi {i}'}
        length = int(len_str)
        val_start = i + 4
        val_end = val_start + length
        if val_end > len(s):
            return {'nodes': nodes, 'error': f'Panjang tag {tag} melebihi akhir payload'}
        nodes.append({'tag': tag, 'length': length, 'value': s[val_start:val_end]})
        i = val_end
    if i != len(s):
        return {'nodes': nodes, 'error': f'Sisa karakter tidak terbaca di akhir payload ({len(s) - i} char)'}
    return {'nodes': nodes, 'error': None}


def lookup_pjsp_by_nns(pan_or_id: str = '') -> dict[str, str] | None:
    digits = re.sub(r'\D', '', str(pan_or_id or ''))
    if not digits.startswith('93600') or len(digits) < 8:
        return None
    prefix8 = digits[:8]
    if prefix8 in NNS_PJSP_MAP:
        return {'nns': prefix8, 'name': NNS_PJSP_MAP[prefix8]}
    return {'nns': prefix8, 'name': f'PJSP Terdaftar BI (Kode NNS {prefix8})'}


def lookup_pjsp_by_domain(guid: str = '') -> str:
    clean = str(guid or '').strip()
    lower = clean.lower()
    if not lower:
        return ''
    if lower in REVERSE_DOMAIN_MAP:
        return REVERSE_DOMAIN_MAP[lower]
    parts = [p for p in clean.split('.') if p]
    if len(parts) >= 2:
        rev = '.'.join(reversed(parts))
        return re.sub(r'^www\.', '', rev, flags=re.IGNORECASE)
    return clean


def validate_luhn_check_digit(num_str: str = '') -> bool | None:
    digits = re.sub(r'\D', '', str(num_str or ''))
    if len(digits) < 10:
        return None
    total = 0
    should_double = False
    for ch in reversed(digits):
        d = int(ch)
        if should_double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        should_double = not should_double
    return total % 10 == 0


def parse_nmid_metadata(nmid: str = '') -> dict[str, Any] | None:
    clean = str(nmid or '').strip().upper()
    if not clean:
        return None
    series_match = re.match(r'^ID(\d{2})', clean)
    return {
        'raw': clean,
        'length': len(clean),
        'isIdPrefix': clean.startswith('ID'),
        'seriesCode': series_match.group(1) if series_match else '',
        'isStandardLength': bool(re.match(r'^ID\d{13}$', clean)),
    }


def resolve_indonesian_postal_zone(postal_code: str = '') -> dict[str, Any] | None:
    clean = str(postal_code or '').strip()
    if not re.match(r'^\d{5}$', clean):
        return None
    prefix2 = int(clean[:2])
    for p_min, p_max, province, zone_digit in POSTAL_PREFIX_PROVINCE:
        if p_min <= prefix2 <= p_max:
            return {
                'postalCode': clean,
                'prefix2': prefix2,
                'province': province,
                'zoneDigit': zone_digit,
            }
    return None


def check_city_postal_consistency(city: str = '', postal_info: dict[str, Any] | None = None) -> str:
    if not city or not postal_info:
        return ''
    for pattern, expected_zone in CITY_POSTAL_ZONES:
        if pattern.search(city) and postal_info['zoneDigit'] != expected_zone:
            return (
                f"Kota (*{city}*) berada di zona kode pos awal `{expected_zone}xxxx`, "
                f"tetapi kode pos QR tercatat `{postal_info['postalCode']}` ({postal_info['province']})."
            )
    return ''


def parse_merchant_account_block(tag_num: str, raw_value: str) -> dict[str, Any]:
    sub = parse_emv_tlv(raw_value)
    sub_map = {n['tag']: n['value'] for n in sub['nodes']}
    guid = sub_map.get('00', '')
    merchant_pan = sub_map.get('01', '')
    merchant_id = sub_map.get('02', '')
    criteria = sub_map.get('03', '')

    nns_info = lookup_pjsp_by_nns(merchant_pan) or lookup_pjsp_by_nns(merchant_id)
    domain_label = lookup_pjsp_by_domain(guid)
    pan_digits = re.sub(r'\D', '', merchant_pan)
    id_digits = re.sub(r'\D', '', merchant_id)
    ends_with_id = len(id_digits) >= 4 and pan_digits.endswith(id_digits)
    luhn_check = validate_luhn_check_digit(pan_digits) if len(pan_digits) >= 16 else None
    mpan_luhn_valid = None if ends_with_id else luhn_check

    mpan_sof_code = ''
    mpan_sof_label = ''
    mpan_account_part = ''
    mpan_check_digit = ''

    if pan_digits.startswith('93600') and len(pan_digits) > 9:
        mpan_sof_code = pan_digits[8]
        mpan_sof_label = MPAN_SOF_MAP.get(mpan_sof_code, f'RFU ({mpan_sof_code})')
        if mpan_luhn_valid is True:
            mpan_account_part = pan_digits[8:-1]
            mpan_check_digit = pan_digits[-1]
        else:
            mpan_account_part = pan_digits[8:]

    return {
        'tag': tag_num,
        'guid': guid,
        'domainLabel': domain_label,
        'merchantPan': merchant_pan,
        'mpanLuhnValid': mpan_luhn_valid,
        'mpanEndsWithMerchantId': ends_with_id,
        'mpanSofCode': mpan_sof_code,
        'mpanSofLabel': mpan_sof_label,
        'mpanAccountPart': mpan_account_part,
        'mpanCheckDigit': mpan_check_digit,
        'merchantId': merchant_id,
        'criteria': criteria,
        'criteriaLabel': CRITERIA_MAP.get(criteria.upper(), criteria),
        'nnsInfo': nns_info,
        'subTags': sub['nodes'],
    }


def extract_embedded_qris(text: str = '') -> str:
    s = str(text or '').strip()
    if not s:
        return ''
    match = re.search(r'000201[^\r\n]*6304[0-9A-Fa-f]{4}(?=[\s\r\n]|$)', s)
    if match:
        return match.group(0).strip()
    fallback = re.search(r'000201[^\r\n]*', s)
    return fallback.group(0).strip() if fallback else s


def format_consumer_request_flags(val: str = '') -> str:
    flags = []
    upper = str(val or '').upper()
    if 'A' in upper:
        flags.append('Alamat (A)')
    if 'M' in upper:
        flags.append('No. HP (M)')
    if 'E' in upper:
        flags.append('Email (E)')
    return ', '.join(flags) if flags else val


def parse_ber_tlv(data: bytes, offset: int = 0, end: int | None = None) -> list[dict[str, Any]]:
    limit = len(data) if end is None else end
    items: list[dict[str, Any]] = []
    i = offset
    while i < limit:
        first_tag = data[i]
        i += 1
        if first_tag in (0x00, 0xFF):
            continue
        tag_bytes = [first_tag]
        if (first_tag & 0x1F) == 0x1F:
            while i < limit:
                nxt = data[i]
                i += 1
                tag_bytes.append(nxt)
                if (nxt & 0x80) == 0:
                    break
        if i >= limit:
            break
        len_byte = data[i]
        i += 1
        length = len_byte
        if len_byte & 0x80:
            num_len = len_byte & 0x7F
            if num_len == 0 or num_len > 3 or i + num_len > limit:
                break
            length = 0
            for _ in range(num_len):
                length = (length << 8) | data[i]
                i += 1
        if i + length > limit:
            break
        tag_hex = bytes(tag_bytes).hex().upper()
        is_constructed = (first_tag & 0x20) != 0
        val_bytes = data[i : i + length]
        items.append(
            {
                'tag': tag_hex,
                'length': length,
                'valueBytes': val_bytes,
                'children': parse_ber_tlv(data, i, i + length) if is_constructed else [],
            }
        )
        i += length
    return items


def mask_pan(pan_raw: str = '') -> str:
    digits = re.sub(r'\D', '', str(pan_raw or ''))
    if len(digits) >= 10:
        return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"
    if len(pan_raw) >= 6:
        return f"{pan_raw[:2]}{'*' * (len(pan_raw) - 4)}{pan_raw[-2:]}"
    return '***'


def try_parse_emv_cpm(raw: str = '') -> dict[str, Any] | None:
    clean = str(raw or '').strip()
    if len(clean) < 12 or len(clean) % 4 == 1 or not re.match(r'^[A-Za-z0-9+/=_-]+$', clean):
        return None
    try:
        b64 = clean.replace('-', '+').replace('_', '/')
        padded = b64 + '=' * ((4 - len(b64) % 4) % 4)
        buf = base64.b64decode(padded, validate=True)
        if len(buf) < 7 or buf[0] != 0x85 or buf[1] != 0x05:
            return None
        fmt = buf[2:7].decode('ascii', errors='strict')
        if not re.match(r'^CPV\d{2}$', fmt):
            return None

        root = parse_ber_tlv(buf)
        apps = []
        for node in root:
            if node['tag'] == '61':
                sub_map = {c['tag']: c['valueBytes'] for c in node['children']}
                aid_hex = sub_map['4F'].hex().upper() if '4F' in sub_map else ''
                label = (
                    re.sub(r'[^\x20-\x7E]', '', sub_map['50'].decode('utf-8', errors='ignore')).strip()
                    if '50' in sub_map
                    else ''
                )
                pan_hex = re.sub(r'F+$', '', sub_map['5A'].hex().upper()) if '5A' in sub_map else ''
                apps.append(
                    {
                        'aid': aid_hex,
                        'label': label,
                        'maskedPan': mask_pan(pan_hex) if pan_hex else '',
                    }
                )
        return {
            'ok': True,
            'isQris': False,
            'isCpm': True,
            'raw': clean,
            'formatVersion': fmt,
            'apps': apps,
            'riskStatus': '🔴 RAHASIA (QRIS Mode Pembeli / CPM)',
        }
    except Exception:
        return None


def analyze_non_qris_payload(raw: str = '') -> dict[str, Any] | None:
    cpm = try_parse_emv_cpm(raw)
    if cpm:
        return cpm

    url_match = re.match(
        r'^(?:(?:https?|intent|market)://\S+|(?:bit\.ly|s\.id|tinyurl\.com|cutt\.ly|rebrand\.ly|shorturl\.at|is\.gd|wa\.me|t\.me)/\S+)',
        raw,
        re.IGNORECASE,
    )
    if url_match:
        normalized = raw if re.match(r'^[a-z][a-z0-9+.-]*://', raw, re.IGNORECASE) else f'https://{raw}'
        url_flags = []
        host = ''
        pathname = ''
        try:
            parsed = urlparse(normalized)
            host = (parsed.hostname or '').lower()
            pathname = parsed.path or ''
        except Exception:
            pass

        if re.search(r'\.apk(?:$|\?)', pathname, re.I) or re.search(r'\.apk(?:$|\?)', raw, re.I):
            url_flags.append('Tautan mengarah ke unduhan file .APK — sangat rawan malware/penipuan!')
        if re.search(r'(?:^|\.)(?:bit\.ly|s\.id|tinyurl\.com|cutt\.ly|rebrand\.ly|shorturl\.at|is\.gd|t\.co|ow\.ly)$', host, re.I):
            url_flags.append('Menggunakan pemendek tautan (shortlink) yang menyembunyikan alamat tujuan asli.')
        if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', host) or 'xn--' in host:
            url_flags.append('Host memakai alamat IP mentah atau Punycode (xn--).')
        if re.search(r'(?:bri|bca|bni|mandiri|bsi|dana|ovo|gopay|shopee|qris|kaget|undian|hadiah)', host, re.I) and not re.search(
            r'(?:bri\.co\.id|bca\.co\.id|bni\.co\.id|bankmandiri\.co\.id|bankbsi\.co\.id|dana\.id|ovo\.id|gojek\.com|gopay\.co\.id|shopee\.co\.id|qris\.id|bi\.go\.id)$',
            host,
            re.I,
        ):
            url_flags.append('Domain menyerupai merek bank/e-wallet/QRIS namun bukan domain resmi!')

        return {
            'ok': True,
            'isQris': False,
            'isUrl': True,
            'raw': raw,
            'urlHost': host,
            'urlFlags': url_flags,
            'riskStatus': '🔴 BUKAN QRIS (Tautan URL / Quishing)',
            'reason': 'QR ini BUKAN QRIS pembayaran, melainkan tautan URL / deep-link.',
        }

    if raw.upper().startswith('WIFI:'):
        ssid_m = re.search(r'S:([^;]*)', raw, re.I)
        ssid = ssid_m.group(1) if ssid_m else '-'
        return {
            'ok': True,
            'isQris': False,
            'nonQrisType': 'Wi-Fi',
            'raw': raw,
            'riskStatus': '⚪ BUKAN QRIS (Konfigurasi Wi-Fi)',
            'reason': f'QR ini adalah konfigurasi koneksi Wi-Fi (SSID: {ssid}), bukan QRIS pembayaran.',
        }

    if raw.upper().startswith('BEGIN:VCARD'):
        return {
            'ok': True,
            'isQris': False,
            'nonQrisType': 'vCard',
            'raw': raw,
            'riskStatus': '⚪ BUKAN QRIS (Kartu Kontak vCard)',
            'reason': 'QR ini adalah kartu kontak (vCard), bukan QRIS pembayaran.',
        }

    return None


def build_raw_tlv_tree(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tree = []
    for n in nodes:
        tag = n['tag']
        tag_int = int(tag)
        is_account = 26 <= tag_int <= 51
        is_network = 2 <= tag_int <= 25
        is_extension = 80 <= tag_int <= 99
        is_composite = is_account or is_extension or tag in {'62', '64'}
        label = (
            ROOT_TAG_LABELS.get(tag)
            or (
                'NMID / Switching Nasional'
                if tag == '51'
                else 'Merchant Account Info'
                if is_account
                else f"PAN Jaringan ({NETWORK_PAN_TAGS.get(tag, tag)})"
                if is_network
                else 'Template Ekstensi Unreserved'
                if is_extension
                else f'Tag {tag}'
            )
        )
        entry: dict[str, Any] = {
            'tag': tag,
            'length': n['length'],
            'label': label,
            'value': n['value'],
            'children': [],
        }
        if is_composite:
            sub = parse_emv_tlv(n['value'])
            if not sub['error'] and sub['nodes']:
                for s in sub['nodes']:
                    s_tag = s['tag']
                    if tag == '62':
                        s_label = ADDITIONAL_TAG_LABELS.get(s_tag, f'Sub-Tag {s_tag}')
                    elif tag == '64':
                        s_label = LANGUAGE_TEMPLATE_LABELS.get(s_tag, f'Sub-Tag {s_tag}')
                    elif is_extension:
                        s_label = 'GUID / Domain' if s_tag == '00' else f'Data Spesifik ({s_tag})'
                    else:
                        s_label = SUB_TAG_ACCOUNT_LABELS.get(s_tag, f'Sub-Tag {s_tag}')

                    child_entry: dict[str, Any] = {
                        'tag': s_tag,
                        'length': s['length'],
                        'label': s_label,
                        'value': s['value'],
                        'children': [],
                    }
                    if tag == '62' and int(s_tag) >= 50:
                        deep = parse_emv_tlv(s['value'])
                        if not deep['error'] and deep['nodes']:
                            child_entry['children'] = [
                                {
                                    'tag': d['tag'],
                                    'length': d['length'],
                                    'label': f'Sub-Tag {d["tag"]}',
                                    'value': d['value'],
                                    'children': [],
                                }
                                for d in deep['nodes']
                            ]
                    entry['children'].append(child_entry)
        tree.append(entry)
    return tree


def analyze_qris_payload(raw_payload: str = '') -> dict[str, Any]:
    raw = extract_embedded_qris(raw_payload)
    if not raw:
        return {'ok': False, 'isQris': False, 'reason': 'Payload QR kosong.'}
    if len(raw) > MAX_PAYLOAD_CHARS:
        return {'ok': False, 'isQris': False, 'reason': 'Payload terlalu panjang (maks 16 KB).'}

    non_qris = analyze_non_qris_payload(raw)
    if non_qris:
        return non_qris

    parsed = parse_emv_tlv(raw)
    nodes = parsed['nodes']
    error = parsed['error']
    if not nodes or not any(n['tag'] == '00' for n in nodes):
        return {
            'ok': True,
            'isQris': False,
            'isUrl': False,
            'raw': raw,
            'riskStatus': '⚪ BUKAN QRIS EMVCo',
            'reason': error or 'QR ini bukan payload standar EMVCo / QRIS Indonesia.',
        }

    root_map = {n['tag']: n['value'] for n in nodes}

    crc_idx = raw.rfind('6304')
    crc_provided = root_map.get('63', '')
    crc_computed = ''
    crc_valid = False
    if crc_idx >= 0 and crc_idx + 8 == len(raw):
        crc_computed = compute_crc16_ccitt(raw[: crc_idx + 4])
        crc_valid = crc_computed == crc_provided.upper()

    accounts: list[dict[str, Any]] = []
    network_pans: list[dict[str, Any]] = []
    unreserved_templates: list[dict[str, Any]] = []

    for n in nodes:
        tag_int = int(n['tag'])
        if 2 <= tag_int <= 25:
            network_pans.append(
                {
                    'tag': n['tag'],
                    'network': NETWORK_PAN_TAGS.get(n['tag'], f"Jaringan Tag {n['tag']}"),
                    'value': n['value'],
                }
            )
        elif 26 <= tag_int <= 51:
            accounts.append(parse_merchant_account_block(n['tag'], n['value']))
        elif 80 <= tag_int <= 99:
            sub = parse_emv_tlv(n['value'])
            sub_map = {s['tag']: s['value'] for s in sub['nodes']}
            guid = sub_map.get('00', '')
            unreserved_templates.append(
                {
                    'tag': n['tag'],
                    'guid': guid,
                    'domainLabel': lookup_pjsp_by_domain(guid) if guid else '',
                    'subTags': [] if sub['error'] else sub['nodes'],
                    'rawValue': n['value'],
                }
            )

    additional_nodes = parse_emv_tlv(root_map.get('62', '')).get('nodes', []) if '62' in root_map else []
    additional_info = []
    for n in additional_nodes:
        display_val = n['value']
        sub_tags: list[dict[str, Any]] = []
        if n['tag'] == '09':
            display_val = format_consumer_request_flags(n['value'])
        elif int(n['tag']) >= 50:
            nested = parse_emv_tlv(n['value'])
            if not nested['error'] and nested['nodes']:
                sub_tags = nested['nodes']
                display_val = ', '.join(f"{s['tag']}={s['value']}" for s in nested['nodes'])
        additional_info.append(
            {
                'tag': n['tag'],
                'label': ADDITIONAL_TAG_LABELS.get(n['tag'], f"Sub-Tag {n['tag']}"),
                'value': display_val,
                'rawValue': n['value'],
                'subTags': sub_tags,
            }
        )

    local_nodes = parse_emv_tlv(root_map.get('64', '')).get('nodes', []) if '64' in root_map else []
    local_map = {n['tag']: n['value'] for n in local_nodes}

    initiation_code = root_map.get('01', '')
    if initiation_code == '11':
        initiation_label = 'QRIS Statis (nominal diisi manual oleh pembeli)'
    elif initiation_code == '12':
        initiation_label = 'QRIS Dinamis (nominal dikunci oleh sistem)'
    elif initiation_code:
        initiation_label = f'Kode {initiation_code}'
    else:
        initiation_label = 'Tidak tercantum'

    country_code = root_map.get('58', '').upper()
    country_label = f"{country_code} ({COUNTRY_NAME_MAP[country_code]})" if country_code in COUNTRY_NAME_MAP else (country_code or '-')
    mcc_code = root_map.get('52', '')
    mcc_label = MCC_MAP.get(mcc_code, f'Kode MCC {mcc_code}' if mcc_code else 'Tidak tercantum')
    currency_code = root_map.get('53', '')
    currency_label = CURRENCY_MAP.get(currency_code, f'Kode {currency_code}' if currency_code else 'Tidak tercantum')

    raw_amount = root_map.get('54', '')
    formatted_amount = ''
    if raw_amount:
        try:
            num_amount = float(raw_amount)
            if currency_code == '360':
                val_str = f'{int(num_amount):,}'.replace(',', '.') if num_amount.is_integer() else f'{num_amount:,.2f}'
                formatted_amount = f'Rp {val_str}'
            else:
                formatted_amount = f'{currency_code} {raw_amount}'
        except ValueError:
            formatted_amount = raw_amount

    tag51 = next((a for a in accounts if a['tag'] == '51'), None)
    acquirer_accounts = [a for a in accounts if a['tag'] != '51']
    primary_acquirer = acquirer_accounts[0] if acquirer_accounts else tag51

    nmid = (
        (tag51['merchantId'] if tag51 and tag51['merchantId'] else '')
        or next((a['merchantId'] for a in accounts if re.match(r'^ID\d+', a['merchantId'], re.I)), '')
        or (primary_acquirer['merchantId'] if primary_acquirer else '')
    )
    criteria_code = (
        (tag51['criteria'] if tag51 and tag51['criteria'] else '')
        or next((a['criteria'] for a in accounts if a['criteria']), '')
    )
    criteria_upper = criteria_code.upper()
    criteria_label = CRITERIA_MAP.get(criteria_upper, criteria_code or 'Tidak tercantum')

    issuers = []
    aggregator_labels = []
    seen_agg = set()
    for acc in acquirer_accounts:
        parts = []
        if acc['domainLabel']:
            parts.append(acc['domainLabel'])
        if acc['nnsInfo']:
            parts.append(f"{acc['nnsInfo']['name']} [NNS: {acc['nnsInfo']['nns']}]")
        if parts:
            issuers.append(f"Tag {acc['tag']}: {' • '.join(parts)}")
        if acc['nnsInfo'] and acc['nnsInfo']['nns'] in AGGREGATOR_NNS_SET:
            lbl = acc['nnsInfo']['name']
            if lbl not in seen_agg:
                seen_agg.add(lbl)
                aggregator_labels.append(lbl)
        elif acc['guid'] and AGGREGATOR_DOMAIN_RE.search(acc['guid']):
            lbl = acc['domainLabel'] or acc['guid']
            if lbl not in seen_agg:
                seen_agg.add(lbl)
                aggregator_labels.append(lbl)

    if tag51 and tag51['nnsInfo']:
        issuers.append(f"Tag 51: {tag51['nnsInfo']['name']} [NNS: {tag51['nnsInfo']['nns']}]")

    postal_code = root_map.get('61', '')
    postal_info = resolve_indonesian_postal_zone(postal_code) if country_code == 'ID' else None
    postal_mismatch = check_city_postal_consistency(root_map.get('60', ''), postal_info) if country_code == 'ID' else ''

    warnings: list[str] = []
    advisories: list[str] = []

    if error:
        warnings.append(f'Struktur TLV payload tidak utuh ({error}).')
    if root_map.get('00') and root_map.get('00') != '01':
        warnings.append(f"Versi Payload Format Indicator tidak standar ({root_map['00']}, seharusnya 01).")
    if not crc_provided or not crc_valid:
        warnings.append(
            f"Checksum CRC16 tidak cocok ({crc_provided or 'kosong'} vs seharusnya {crc_computed or '?'}). Hati-hati QR hasil edit/palsu!"
        )

    if country_code == 'ID':
        for acc in acquirer_accounts:
            pan_digits = re.sub(r'\D', '', acc['merchantPan'])
            if len(pan_digits) >= 16 and not pan_digits.startswith('93600'):
                warnings.append(f"MPAN pada Tag {acc['tag']} ({acc['merchantPan']}) tidak memakai awalan NNS standar BI 93600.")
        if not nmid:
            warnings.append('NMID Nasional (Tag 51.02) tidak ditemukan — QRIS domestik resmi BI umumnya memiliki NMID.')
        if postal_code and not re.match(r'^\d{5}$', postal_code.strip()):
            warnings.append(f'Format kode pos Indonesia tidak standar 5 digit ({postal_code}).')
        elif postal_mismatch:
            warnings.append(postal_mismatch.replace('*', '').replace('`', ''))
    elif country_code:
        warnings.append(f'QRIS lintas negara ({country_label}) — pastikan negara tujuan dan nilai tukar mata uang di aplikasi bayar.')

    acq_crit = next((a['criteria'].upper() for a in acquirer_accounts if a['criteria']), '')
    if tag51 and tag51['criteria'] and acq_crit and tag51['criteria'].upper() != acq_crit:
        warnings.append(f"Kriteria usaha berbeda antara Tag Acquirer ({acq_crit}) dan Tag 51 ({tag51['criteria'].upper()}).")

    combined_name = ' '.join(v for v in [root_map.get('59', ''), local_map.get('01', '')] if v)
    purpose_text = next((i['value'] for i in additional_info if i['tag'] == '08'), '')
    if criteria_upper == 'UMI' and IMPERSONATION_KEYWORD_RE.search(combined_name):
        warnings.append(
            f"Skala usaha tercatat UMI (Usaha Mikro/Perorangan), namun nama merchant mengandung kata brand/instansi/resmi ({root_map.get('59') or local_map.get('01')}) — waspada penyamaran!"
        )
    elif SUSPICIOUS_MERCHANT_TEXT_RE.search(combined_name) or SUSPICIOUS_MERCHANT_TEXT_RE.search(purpose_text):
        warnings.append('Nama merchant atau keterangan transaksi mengandung pola tautan/kata rawan penipuan.')

    if initiation_code == '11' and raw_amount:
        warnings.append(f'Tag 01 bertipe Statis (11) tetapi menyisipkan Tag 54 nominal ({formatted_amount}).')
    if any(k in root_map for k in ('55', '56', '57')):
        tip_tags = '/'.join(k for k in ('55', '56', '57') if k in root_map)
        warnings.append(f'Terdapat pengaturan biaya/tip tambahan di QR (Tag {tip_tags}).')
    if any(n['tag'] == '09' for n in additional_nodes):
        val09 = next((n['value'] for n in additional_nodes if n['tag'] == '09'), '')
        warnings.append(f'Merchant meminta data pribadi pembeli ({format_consumer_request_flags(val09)}).')
    if not accounts:
        warnings.append('Tidak ditemukan Tag Account Merchant (26–51) di payload.')

    if criteria_upper == 'UMI' and not IMPERSONATION_KEYWORD_RE.search(combined_name):
        advisories.append('Skala UMI (Usaha Mikro / Perorangan) — wajar untuk UMKM/warung; pastikan nama merchant sesuai penjual tujuan.')
    if aggregator_labels:
        advisories.append(f"Diproses via Payment Gateway / Aggregator ({', '.join(aggregator_labels)}) — pastikan identitas toko/penjual asli.")
    extra_id = [
        f"No. HP ({n['value']})" if n['tag'] == '02' else f"Tax ID/NPWP ({n['value']})"
        for n in additional_nodes
        if n['tag'] in ('02', '10')
    ]
    if extra_id:
        advisories.append(f"Tersedia jejak tambahan dari merchant: {', '.join(extra_id)}.")

    has_critical = (
        bool(error)
        or (bool(root_map.get('00')) and root_map.get('00') != '01')
        or not crc_provided
        or not crc_valid
        or not accounts
    )
    risk_level = 'high' if has_critical else 'medium' if warnings else 'low'
    risk_status = (
        '🔴 WASPADA TINGGI (Indikasi Tampering / Tidak Standar)'
        if has_critical
        else '🟡 PERLU VERIFIKASI (Ada Anomali / Cek Ulang)'
        if warnings
        else '🟢 VALID (Struktur BI / EMVCo Terverifikasi)'
    )

    issuer_contacts: list[dict[str, Any]] = []
    seen_contact_keys: set[str] = set()
    for acc in acquirer_accounts + ([tag51] if tag51 else []):
        if not acc:
            continue
        guid_lower = acc['guid'].strip().lower()
        nns_val = acc['nnsInfo']['nns'] if acc.get('nnsInfo') else ''
        contact_key = DOMAIN_TO_CONTACT_KEY.get(guid_lower) or NNS_TO_CONTACT_KEY.get(nns_val)
        if contact_key and contact_key in PJSP_OFFICIAL_CONTACTS and contact_key not in seen_contact_keys:
            seen_contact_keys.add(contact_key)
            issuer_contacts.append({'key': contact_key, 'nns': nns_val, **PJSP_OFFICIAL_CONTACTS[contact_key]})

    primary_issuer_name = (
        issuer_contacts[0]['name']
        if issuer_contacts
        else (primary_acquirer['nnsInfo']['name'] if primary_acquirer and primary_acquirer.get('nnsInfo') else None)
        or (primary_acquirer['domainLabel'] if primary_acquirer and primary_acquirer.get('domainLabel') else 'Penerbit / PJSP Terkait')
    )
    primary_mpan = (primary_acquirer['merchantPan'] if primary_acquirer and primary_acquirer.get('merchantPan') else '-')
    primary_mid = (primary_acquirer['merchantId'] if primary_acquirer and primary_acquirer.get('merchantId') else '-')
    primary_nns = (primary_acquirer['nnsInfo']['nns'] if primary_acquirer and primary_acquirer.get('nnsInfo') else '-')
    terminal_id = next((i['value'] for i in additional_info if i['tag'] == '07'), '-')

    report_subject = f"[LAPORAN PENIPUAN QRIS] Permohonan Pemblokiran Merchant {root_map.get('59', '-')} (NMID: {nmid or '-'})"
    report_draft = '\n'.join(
        [
            f'Yth. Tim Keamanan & Layanan Pelanggan {primary_issuer_name},',
            '',
            'Saya ingin melaporkan dan memohon peninjauan / pemblokiran terhadap merchant QRIS berikut karena terindikasi melakukan penipuan:',
            '',
            f"- Nama Merchant   : {root_map.get('59', '-')}",
            f"- Kota / Kode Pos : {root_map.get('60', '-')} ({postal_code or '-'})",
            f"- NMID Nasional   : {nmid or '-'}",
            f"- Skala Usaha     : {criteria_upper or '-'}",
            f"- PJSP / NNS      : {primary_issuer_name} (NNS: {primary_nns})",
            f"- MPAN Merchant   : {primary_mpan}",
            f"- Merchant ID     : {primary_mid}",
            f"- Terminal ID     : {terminal_id}",
            f"- Payload CRC16   : {crc_provided or '-'} ({'VALID' if crc_valid else 'TIDAK VALID'})",
            '',
            'Kronologi singkat & bukti transaksi:',
            '[Tuliskan kronologi, tanggal/jam transaksi, nominal transfer, dan lampirkan bukti resi/chat penipuan]',
            '',
            'Mohon tindak lanjut pemblokiran akun merchant tersebut agar tidak memakan korban lain. Terima kasih.',
        ]
    )

    fraud_report = {
        'subject': report_subject,
        'draftText': report_draft,
        'issuers': issuer_contacts,
        'authorities': NATIONAL_FRAUD_AUTHORITIES,
    }

    return {
        'ok': True,
        'isQris': True,
        'raw': raw,
        'parseError': error,
        'payloadFormat': root_map.get('00', ''),
        'initiationCode': initiation_code,
        'initiationLabel': initiation_label,
        'merchantName': root_map.get('59', '-'),
        'merchantCity': root_map.get('60', '-'),
        'postalCode': postal_code,
        'postalInfo': postal_info,
        'countryCode': country_code or '-',
        'countryLabel': country_label,
        'localLanguage': local_map.get('00', ''),
        'localName': local_map.get('01', ''),
        'localCity': local_map.get('02', ''),
        'mccCode': mcc_code,
        'mccLabel': mcc_label,
        'currencyCode': currency_code,
        'currencyLabel': currency_label,
        'rawAmount': raw_amount,
        'formattedAmount': formatted_amount,
        'tipIndicator': root_map.get('55', ''),
        'tipIndicatorLabel': TIP_INDICATOR_MAP.get(root_map.get('55', ''), root_map.get('55', '')),
        'tipFixed': root_map.get('56', ''),
        'tipPercent': root_map.get('57', ''),
        'nmid': nmid,
        'nmidInfo': parse_nmid_metadata(nmid),
        'criteriaCode': criteria_upper,
        'criteriaLabel': criteria_label,
        'issuers': issuers,
        'accounts': accounts,
        'networkPans': network_pans,
        'unreservedTemplates': unreserved_templates,
        'additionalInfo': additional_info,
        'crcProvided': crc_provided,
        'crcComputed': crc_computed,
        'crcValid': crc_valid,
        'riskLevel': risk_level,
        'riskStatus': risk_status,
        'warnings': warnings,
        'advisories': advisories,
        'fraudReport': fraud_report,
        'tlvTree': build_raw_tlv_tree(nodes),
    }


def _prepare_image_variants(image_bytes: bytes) -> list[tuple[str, Image.Image]]:
    img = Image.open(io.BytesIO(image_bytes))
    img.verify()
    img = Image.open(io.BytesIO(image_bytes))
    if (img.format or '').upper() not in ALLOWED_IMAGE_FORMATS:
        raise ValueError('Format gambar tidak didukung. Gunakan PNG, JPEG, WEBP, GIF, atau BMP.')

    # Take first frame cleanly for animated GIF/WEBP
    frame = next(ImageSequence.Iterator(img)).copy()
    if frame.mode in ('RGBA', 'LA') or (frame.mode == 'P' and 'transparency' in frame.info):
        rgba = frame.convert('RGBA')
        bg = Image.new('RGB', rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.split()[-1])
        base = bg
    else:
        base = frame.convert('RGB')

    std = ImageOps.expand(base, border=24, fill=(255, 255, 255))
    gray = ImageOps.autocontrast(std.convert('L'))
    w, h = gray.size
    if max(w, h) < 900:
        scale = 900 / max(w, h)
        gray_scaled = gray.resize((max(1, int(w * scale)), max(1, int(h * scale))), Image.Resampling.BICUBIC)
    else:
        gray_scaled = gray
    thresh = gray_scaled.point(lambda p: 255 if p > 128 else 0)
    cw, ch = std.size
    crop_box = (int(cw * 0.12), int(ch * 0.12), int(cw * 0.88), int(ch * 0.88))
    center_crop = ImageOps.expand(std.crop(crop_box), border=24, fill=(255, 255, 255))
    return [('standard', std), ('enhanced', gray_scaled), ('threshold', thresh), ('center-crop', center_crop)]


def decode_qr_from_bytes(image_bytes: bytes) -> tuple[str, str]:
    if not image_bytes or len(image_bytes) > MAX_IMAGE_BYTES:
        raise ValueError('Ukuran file gambar kosong atau melebihi batas 5 MB.')

    variants = _prepare_image_variants(image_bytes)

    # 1. Preferred Vercel serverless decoder: zxing-cpp (self-contained C++ wheels, no apt-get needed)
    try:
        import zxingcpp  # type: ignore

        for label, pil_img in variants:
            results = zxingcpp.read_barcodes(pil_img)
            for item in results:
                txt = str(getattr(item, 'text', '') or '').strip()
                if txt:
                    return txt, f'zxing-cpp ({label})'
    except ImportError:
        pass

    # 2. Local fallback when OpenCV is available (e.g. local Windows dev)
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        detector = cv2.QRCodeDetector()
        for label, pil_img in variants:
            arr = np.array(pil_img.convert('RGB'))
            val, _, _ = detector.detectAndDecode(arr)
            if val and val.strip():
                return val.strip(), f'opencv ({label})'
    except ImportError:
        pass

    # 3. Last-resort HTTPS QR decode fallback if native wheel missing locally
    for label, pil_img in variants[:2]:
        buf = io.BytesIO()
        pil_img.save(buf, format='PNG')
        try:
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(
                    'https://api.qrserver.com/v1/read-qr-code/',
                    files={'file': ('qris.png', buf.getvalue(), 'image/png')},
                )
            if resp.status_code == 200:
                payload = resp.json()
                sym = payload[0]['symbol'][0] if payload and payload[0].get('symbol') else {}
                data_txt = str(sym.get('data') or '').strip()
                if data_txt and not sym.get('error'):
                    return data_txt, f'qrserver ({label})'
        except Exception:
            continue

    return '', ''


@dataclass(frozen=True)
class SafeUrlValidationError(ValueError):
    message: str


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.split('%')[0])
    except ValueError:
        return True
    if getattr(ip_obj, 'ipv4_mapped', None):
        ip_obj = ip_obj.ipv4_mapped  # unwrap ::ffff:127.0.0.1
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_safe_external_url(raw_url: str) -> str:
    url = str(raw_url or '').strip()
    if not url or len(url) > 2048:
        raise SafeUrlValidationError('URL gambar tidak valid atau terlalu panjang.')

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ('http', 'https'):
        raise SafeUrlValidationError('Hanya skema http:// atau https:// yang diizinkan.')
    if parsed.username or parsed.password:
        raise SafeUrlValidationError('Kredensial di dalam URL tidak diizinkan.')
    if parsed.port not in ALLOWED_URL_PORTS:
        raise SafeUrlValidationError('Hanya port standar HTTP (80) dan HTTPS (443) yang diizinkan.')

    host = (parsed.hostname or '').strip().lower()
    if not host:
        raise SafeUrlValidationError('Hostname URL tidak ditemukan.')
    if host in {'localhost', 'localhost.localdomain'} or host.endswith(('.local', '.internal', '.localhost', '.arpa')):
        raise SafeUrlValidationError('Akses ke host lokal/internal diblokir demi keamanan.')
    if re.match(r'^(?:\d+|0x[0-9a-f]+|0[0-7]+)$', host):
        raise SafeUrlValidationError('Format IP numerik/hex/oktal diblokir demi keamanan (proteksi SSRF).')

    try:
        ipaddress.ip_address(host.split('%')[0])
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal:
        if _is_blocked_ip(host):
            raise SafeUrlValidationError('Akses ke alamat IP privat/lokal/metadata diblokir (proteksi SSRF).')
        return url

    try:
        addr_info = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme.lower() == 'https' else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SafeUrlValidationError('Domain gambar tidak dapat di-resolve.') from exc

    resolved_ips = {info[4][0] for info in addr_info if info and info[4]}
    if not resolved_ips:
        raise SafeUrlValidationError('Alamat IP domain gambar tidak ditemukan.')
    for ip_str in resolved_ips:
        if _is_blocked_ip(ip_str):
            raise SafeUrlValidationError('Akses ke alamat IP privat/lokal/metadata diblokir (proteksi SSRF).')

    return url


def fetch_safe_image_from_url(raw_url: str) -> bytes:
    current_url = validate_safe_external_url(raw_url)
    headers = {
        'User-Agent': 'QRIS-Forensic-Inspector/1.0 (+https://github.com/Xnuvers007)',
        'Accept': 'image/png,image/jpeg,image/webp,image/gif,image/*;q=0.8',
    }

    with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(10.0, connect=5.0)) as client:
        for _ in range(MAX_REDIRECT_HOPS + 1):
            with client.stream('GET', current_url, headers=headers) as resp:
                stream = resp.extensions.get('network_stream')
                if stream is not None and hasattr(stream, 'get_extra_info'):
                    peer = stream.get_extra_info('peername')
                    if peer and peer[0] and _is_blocked_ip(str(peer[0])):
                        raise SafeUrlValidationError('Koneksi ke alamat IP internal diblokir (proteksi DNS rebinding).')

                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get('location')
                    if not loc:
                        raise ValueError('Redirect URL kosong.')
                    current_url = validate_safe_external_url(urljoin(current_url, loc))
                    continue

                if resp.status_code != 200:
                    raise ValueError(f'Gagal mengunduh gambar dari URL (HTTP {resp.status_code}).')

                content_type = (resp.headers.get('content-type') or '').split(';')[0].strip().lower()
                if content_type and not (content_type.startswith('image/') or content_type == 'application/octet-stream'):
                    raise ValueError(f'URL bukan file gambar (Content-Type: {content_type}).')

                content_len = resp.headers.get('content-length')
                if content_len and content_len.isdigit() and int(content_len) > MAX_IMAGE_BYTES:
                    raise ValueError('Ukuran gambar dari URL melebihi batas maksimal 5 MB.')

                chunks = bytearray()
                for chunk in resp.iter_bytes(chunk_size=32_768):
                    chunks.extend(chunk)
                    if len(chunks) > MAX_IMAGE_BYTES:
                        raise ValueError('Ukuran gambar dari URL melebihi batas maksimal 5 MB.')
                return bytes(chunks)

    raise ValueError('Terlalu banyak redirect pada URL gambar.')
