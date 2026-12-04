(() => {
  'use strict';

  const SAMPLE_QRIS =
    '00020101021126610016ID.CO.SHOPEE.WWW01189360091800230223530208230223530303UMI51440014ID.CO.QRIS.WWW0215ID10265163524850303UMI5204581753033605802ID5913Chick n booth6010PEKALONGAN61055118262070703A016304B9ED';

  let activeTab = 'upload';
  let selectedFile = null;
  let previewObjectUrl = null;
  let lastApiResponse = null;
  let cameraStream = null;
  let cameraFacingMode = 'environment';
  let liveScanTimer = null;
  let liveScanBusy = false;

  const form = document.getElementById('qris-form');
  const fileInput = document.getElementById('file-input');
  const dropzone = document.getElementById('dropzone');
  const dropzoneEmpty = document.getElementById('dropzone-empty');
  const dropzonePreview = document.getElementById('dropzone-preview');
  const previewImg = document.getElementById('preview-img');
  const previewName = document.getElementById('preview-name');
  const clearFileBtn = document.getElementById('clear-file-btn');
  const startCamBtn = document.getElementById('start-cam-btn');
  const nativeCameraInput = document.getElementById('native-camera-input');
  const cameraIdle = document.getElementById('camera-idle');
  const cameraLive = document.getElementById('camera-live');
  const cameraVideo = document.getElementById('camera-video');
  const cameraBadge = document.getElementById('camera-badge');
  const captureScanBtn = document.getElementById('capture-scan-btn');
  const switchCamBtn = document.getElementById('switch-cam-btn');
  const stopCamBtn = document.getElementById('stop-cam-btn');
  const urlInput = document.getElementById('url-input');
  const payloadInput = document.getElementById('payload-input');
  const loadSampleBtn = document.getElementById('load-sample-btn');
  const submitBtn = document.getElementById('submit-btn');
  const statusEl = document.getElementById('form-status');
  const errorBox = document.getElementById('error-box');
  const resultSection = document.getElementById('result-section');
  const tabBtns = document.querySelectorAll('.tab-btn');
  const tabPanels = document.querySelectorAll('.tab-panel');

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, val] of Object.entries(props)) {
      if (key === 'className') node.className = val;
      else if (key === 'text') node.textContent = val;
      else if (key === 'type' || key === 'href' || key === 'target' || key === 'rel') node.setAttribute(key, val);
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function setTab(tab) {
    if (tab !== 'camera') {
      stopCamera();
    }
    activeTab = tab;
    tabBtns.forEach((btn) => {
      const isMatch = btn.dataset.tab === tab;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-selected', String(isMatch));
    });
    tabPanels.forEach((panel) => {
      panel.classList.toggle('is-active', panel.id === `panel-${tab}`);
    });
  }

  function setPreviewFile(file) {
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = null;
    }
    selectedFile = file || null;
    if (!selectedFile) {
      dropzoneEmpty.classList.remove('hidden');
      dropzonePreview.classList.add('hidden');
      previewImg.removeAttribute('src');
      previewName.textContent = '';
      fileInput.value = '';
      return;
    }
    previewObjectUrl = URL.createObjectURL(selectedFile);
    previewImg.src = previewObjectUrl;
    previewName.textContent = `${selectedFile.name || 'clipboard-image.png'} (${(selectedFile.size / 1024).toFixed(1)} KB)`;
    dropzoneEmpty.classList.add('hidden');
    dropzonePreview.classList.remove('hidden');
  }

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.classList.remove('hidden');
    resultSection.classList.add('hidden');
  }

  function hideError() {
    errorBox.classList.add('hidden');
    errorBox.textContent = '';
  }

  function kvRow(label, valueNodeOrText) {
    const valNode =
      typeof valueNodeOrText === 'string'
        ? el('div', { className: 'kv-val', text: valueNodeOrText })
        : el('div', { className: 'kv-val' }, valueNodeOrText);
    return el('div', { className: 'kv-row' }, [el('div', { className: 'kv-key', text: label }), valNode]);
  }

  function renderCpmResult(res, envelope) {
    const banner = el('div', { className: 'status-banner level-high' }, [
      el('div', {}, [
        el('p', { className: 'status-title', text: 'PERINGATAN KEAMANAN: QRIS MODE PEMBELI (EMVCo CPM)' }),
        el('p', {
          className: 'status-sub',
          text: `Format ${res.formatVersion || 'CPV01'} • JANGAN bagikan screenshot QR ini ke orang lain karena saldo akun/kartu dapat ditagih langsung.`,
        }),
      ]),
    ]);

    const appCard = el('div', { className: 'card' }, [
      el('h3', { className: 'section-title', text: 'Aplikasi Pembayaran Terdeteksi' }),
      ...(res.apps && res.apps.length
        ? res.apps.map((app, i) =>
            el('div', { className: 'acc-item' }, [
              el('div', { className: 'acc-head', text: `Aplikasi #${i + 1}: ${app.label || 'Tidak berlabel'}` }),
              el('div', { className: 'acc-meta' }, [
                el('span', { text: `AID: ${app.aid || '-'}` }),
                el('span', { text: `PAN/Token (Disensor): ${app.maskedPan || '-'}` }),
              ]),
            ])
          )
        : [el('p', { className: 'field-hint', text: `Metode scan: ${envelope.decodeMethod || '-'}` })]),
    ]);

    resultSection.append(banner, appCard);
  }

  function renderNonQrisResult(res, envelope) {
    const title = res.isUrl
      ? 'PERINGATAN: BUKAN QRIS PEMBAYARAN (TAUTAN URL)'
      : `QR BUKAN STANDAR QRIS (${res.nonQrisType || 'Teks Biasa'})`;

    const banner = el('div', { className: `status-banner ${res.isUrl ? 'level-high' : 'level-medium'}` }, [
      el('div', {}, [
        el('p', { className: 'status-title', text: title }),
        el('p', { className: 'status-sub', text: res.reason || 'Bukan payload QRIS EMVCo.' }),
      ]),
    ]);

    const detail = el('div', { className: 'card' }, [
      el('h3', { className: 'section-title', text: 'Detail Isi QR' }),
      el('div', { className: 'kv-list' }, [
        ...(res.urlHost ? [kvRow('Host / Domain', el('code', { text: res.urlHost }))] : []),
        kvRow('Isi Mentah', el('code', { text: String(res.raw || '').slice(0, 600) })),
        ...(envelope.decodeMethod ? [kvRow('Metode Scan', envelope.decodeMethod)] : []),
      ]),
      ...(res.urlFlags && res.urlFlags.length
        ? [
            el('ul', { className: 'note-list note-warn' }, res.urlFlags.map((flag) => el('li', { text: flag }))),
          ]
        : []),
    ]);

    resultSection.append(banner, detail);
  }

  function renderTlvTree(nodes) {
    const wrap = el('div', { className: 'tlv-list' });
    for (const n of nodes || []) {
      wrap.appendChild(
        el('div', { className: 'tlv-node' }, [
          el('strong', { text: `${n.tag} (${n.length}) ${n.label}: ` }),
          el('code', { text: n.value }),
        ])
      );
      for (const c of n.children || []) {
        wrap.appendChild(
          el('div', { className: 'tlv-node tlv-child' }, [
            el('strong', { text: `${c.tag} (${c.length}) ${c.label}: ` }),
            el('code', { text: c.value }),
          ])
        );
        for (const d of c.children || []) {
          wrap.appendChild(
            el('div', { className: 'tlv-node tlv-deep' }, [
              el('strong', { text: `${d.tag} (${d.length}): ` }),
              el('code', { text: d.value }),
            ])
          );
        }
      }
    }
    return wrap;
  }

  function renderQrisResult(res, envelope) {
    const levelClass = `level-${res.riskLevel || 'medium'}`;
    const copyJsonBtn = el('button', { type: 'button', className: 'ghost-btn small', text: 'Salin JSON API' });
    copyJsonBtn.addEventListener('click', async () => {
      if (!lastApiResponse) return;
      try {
        await navigator.clipboard.writeText(JSON.stringify(lastApiResponse, null, 2));
        copyJsonBtn.textContent = 'Tersalin!';
        setTimeout(() => {
          copyJsonBtn.textContent = 'Salin JSON API';
        }, 1500);
      } catch {
        copyJsonBtn.textContent = 'Gagal salin';
      }
    });

    const banner = el('div', { className: `status-banner ${levelClass}` }, [
      el('div', {}, [
        el('p', { className: 'status-title', text: res.riskStatus }),
        el('p', {
          className: 'status-sub',
          text: `Sumber input: ${envelope.inputSource || '-'} • Metode baca: ${envelope.decodeMethod || '-'}`,
        }),
      ]),
      copyJsonBtn,
    ]);

    const crcBadge = res.crcValid
      ? el('span', { className: 'badge badge-ok', text: `VALID (${res.crcProvided})` })
      : el('span', {
          className: 'badge badge-danger',
          text: `TIDAK VALID (isi: ${res.crcProvided || '-'}, hitung: ${res.crcComputed || '-'})`,
        });

    const postalSuffix = res.postalCode
      ? ` (${res.postalCode}${res.postalInfo ? ` — ${res.postalInfo.province}` : ''})`
      : '';
    const nmidInfoText = res.nmid
      ? `${res.nmid} (${res.nmidInfo?.length || res.nmid.length} char${
          res.nmidInfo?.seriesCode ? ` • Seri PTEN ID${res.nmidInfo.seriesCode}` : ''
        })`
      : 'Tidak tercantum';

    const identityCard = el('div', { className: 'card' }, [
      el('h3', { className: 'section-title', text: 'Identitas Merchant & Wilayah' }),
      el('div', { className: 'kv-list' }, [
        kvRow('Nama Merchant', res.merchantName),
        ...(res.localName || res.localLanguage
          ? [kvRow('Nama Lokal', `${res.localName || '-'}${res.localLanguage ? ` (Bahasa: ${res.localLanguage})` : ''}`)]
          : []),
        ...(res.localCity ? [kvRow('Kota Lokal', res.localCity)] : []),
        kvRow('Kota & Wilayah', `${res.merchantCity}${postalSuffix} • ${res.countryLabel || res.countryCode}`),
        kvRow('NMID Nasional', el('code', { text: nmidInfoText })),
        kvRow('Skala Usaha', res.criteriaLabel),
        kvRow('Kategori (MCC)', `${res.mccLabel}${res.mccCode ? ` (${res.mccCode})` : ''}`),
      ]),
    ]);

    const trxCard = el('div', { className: 'card' }, [
      el('h3', { className: 'section-title', text: 'Transaksi & Keamanan Payload' }),
      el('div', { className: 'kv-list' }, [
        kvRow('Tipe QRIS', res.initiationLabel),
        kvRow('Mata Uang', res.currencyLabel),
        kvRow('Nominal Kunci', res.formattedAmount || 'Bebas / diisi pembeli'),
        ...(res.tipIndicator || res.tipFixed || res.tipPercent
          ? [
              kvRow(
                'Biaya / Tip',
                `${res.tipIndicatorLabel || '-'}${res.tipFixed ? ` • Tetap: ${res.tipFixed}` : ''}${
                  res.tipPercent ? ` • ${res.tipPercent}%` : ''
                }`
              ),
            ]
          : []),
        kvRow('CRC16-CCITT', crcBadge),
      ]),
    ]);

    const issuerNodes = (res.accounts || []).map((acc) => {
      const luhnText =
        acc.mpanLuhnValid === true
          ? 'Luhn Valid'
          : acc.mpanEndsWithMerchantId
            ? 'Format ID PJSP / Non-Luhn'
            : acc.mpanLuhnValid === false
              ? 'Format Khusus PJSP / Non-Luhn'
              : '';
      const metaItems = [];
      if (acc.guid) metaItems.push(`GUID: ${acc.guid}`);
      if (acc.merchantPan) metaItems.push(`MPAN: ${acc.merchantPan}${luhnText ? ` (${luhnText})` : ''}`);
      if (acc.mpanAccountPart) metaItems.push(`Acct ID: ${acc.mpanAccountPart}`);
      if (acc.mpanSofLabel) metaItems.push(`SoF: ${acc.mpanSofCode} (${acc.mpanSofLabel})`);
      if (acc.mpanCheckDigit) metaItems.push(`Check Digit: ${acc.mpanCheckDigit}`);
      if (acc.merchantId) metaItems.push(`Merchant ID: ${acc.merchantId}`);
      if (acc.criteria) metaItems.push(`Kriteria: ${acc.criteria}`);
      const titleParts = [`Tag ${acc.tag}`];
      if (acc.domainLabel) titleParts.push(acc.domainLabel);
      if (acc.nnsInfo) titleParts.push(`${acc.nnsInfo.name} [NNS ${acc.nnsInfo.nns}]`);

      return el('div', { className: 'acc-item' }, [
        el('div', { className: 'acc-head', text: titleParts.join(' • ') }),
        el(
          'div',
          { className: 'acc-meta' },
          metaItems.map((txt) => el('span', { text: txt }))
        ),
      ]);
    });

    const issuerCard = el('div', { className: 'card' }, [
      el('h3', { className: 'section-title', text: 'Penerbit / PJSP Acquirer (Tag 26–51)' }),
      ...(issuerNodes.length ? issuerNodes : [el('p', { className: 'field-hint', text: 'Tidak ada data akun merchant.' })]),
    ]);

    const riskChildren = [];
    if (res.warnings && res.warnings.length) {
      riskChildren.push(
        el(
          'ul',
          { className: 'note-list note-warn' },
          res.warnings.map((w) => el('li', { text: w }))
        )
      );
    } else {
      riskChildren.push(
        el('p', {
          className: 'status-sub',
          text: `Struktur TLV & CRC16 valid. Tetap pastikan Nama Merchant (${res.merchantName}) sesuai penjual tujuan.`,
        })
      );
    }
    if (res.advisories && res.advisories.length) {
      riskChildren.push(
        el(
          'ul',
          { className: 'note-list note-adv' },
          res.advisories.map((a) => el('li', { text: `Info: ${a}` }))
        )
      );
    }
    const riskCard = el('div', { className: 'card' }, [
      el('h3', { className: 'section-title', text: 'Analisis Anti-Penipuan & Verifikasi' }),
      ...riskChildren,
    ]);

    resultSection.append(banner, el('div', { className: 'grid-2' }, [identityCard, trxCard]), issuerCard);

    if (res.additionalInfo && res.additionalInfo.length) {
      resultSection.appendChild(
        el('div', { className: 'card' }, [
          el('h3', { className: 'section-title', text: 'Data Tambahan Transaksi (Tag 62)' }),
          el(
            'div',
            { className: 'kv-list' },
            res.additionalInfo.map((info) => kvRow(`${info.label} (${info.tag})`, el('code', { text: info.value })))
          ),
        ])
      );
    }

    if ((res.networkPans && res.networkPans.length) || (res.unreservedTemplates && res.unreservedTemplates.length)) {
      const extraRows = [];
      for (const np of res.networkPans || []) {
        extraRows.push(kvRow(`Tag ${np.tag} (${np.network})`, el('code', { text: np.value })));
      }
      for (const ut of res.unreservedTemplates || []) {
        const subText = ut.subTags && ut.subTags.length
          ? ut.subTags.map((s) => `${s.tag}=${s.value}`).join(', ')
          : ut.rawValue;
        extraRows.push(kvRow(`Tag ${ut.tag}${ut.domainLabel ? ` (${ut.domainLabel})` : ''}`, el('code', { text: subText })));
      }
      resultSection.appendChild(
        el('div', { className: 'card' }, [
          el('h3', { className: 'section-title', text: 'Jaringan Global & Ekstensi (Tag 02–25 / 80–99)' }),
          el('div', { className: 'kv-list' }, extraRows),
        ])
      );
    }

    resultSection.appendChild(riskCard);

    if (res.fraudReport) {
      resultSection.appendChild(renderFraudReportCard(res.fraudReport));
    }

    const rawDetails = el('details', { className: 'card raw-details' }, [
      el('summary', { text: 'Lihat Struktur TLV Mentah Rekursif (--raw)' }),
      renderTlvTree(res.tlvTree),
    ]);
    resultSection.appendChild(rawDetails);
  }

  function safeHref(url) {
    const s = String(url || '').trim();
    return /^https:\/\//i.test(s) ? s : '';
  }

  function buildMailtoHref(email, subject, body) {
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return '';
    return `mailto:${encodeURIComponent(email)}?subject=${encodeURIComponent(subject || '')}&body=${encodeURIComponent(body || '')}`;
  }

  function renderContactBox(item, subject, draftText, isAuthority = false) {
    const rows = [];
    if (item.role) {
      rows.push(el('p', { className: 'report-role', text: item.role }));
    }

    const metaBits = [];
    if (item.callCenter) metaBits.push(`Call Center: ${item.callCenter}`);
    if (item.email) metaBits.push(`Email: ${item.email}`);
    if (item.whatsapp) metaBits.push(`WhatsApp: ${item.whatsapp}`);
    if (item.appSupport) metaBits.push(`Aplikasi: ${item.appSupport}`);
    if (metaBits.length) {
      rows.push(
        el(
          'div',
          { className: 'acc-meta' },
          metaBits.map((txt) => el('span', { text: txt }))
        )
      );
    }

    if (item.note) {
      rows.push(el('p', { className: 'report-note', text: item.note }));
    }

    const actions = [];
    const webHref = safeHref(item.website);
    if (webHref) {
      actions.push(
        el('a', {
          className: 'ghost-btn xs',
          href: webHref,
          target: '_blank',
          rel: 'noopener noreferrer',
          text: 'Web Resmi',
        })
      );
    }

    const mailHref = buildMailtoHref(item.email, subject, draftText);
    if (mailHref) {
      actions.push(
        el('a', {
          className: 'ghost-btn xs',
          href: mailHref,
          text: 'Kirim Email Resmi',
        })
      );
    }

    const waBase = safeHref(item.whatsappUrl);
    if (waBase) {
      const waHref = isAuthority
        ? waBase
        : `${waBase}?text=${encodeURIComponent(draftText || '')}`;
      actions.push(
        el('a', {
          className: 'ghost-btn xs',
          href: waHref,
          target: '_blank',
          rel: 'noopener noreferrer',
          text: 'WhatsApp Resmi',
        })
      );
    }

    if (actions.length) {
      rows.push(el('div', { className: 'report-actions' }, actions));
    }

    const headerTitle = item.nns ? `${item.name} [NNS ${item.nns}]` : item.name;
    return el('div', { className: 'acc-item' }, [
      el('div', { className: 'acc-head', text: headerTitle }),
      ...rows,
    ]);
  }

  function renderFraudReportCard(report) {
    const issuers = Array.isArray(report.issuers) ? report.issuers : [];
    const authorities = Array.isArray(report.authorities) ? report.authorities : [];
    const subject = report.subject || '';
    const draftText = report.draftText || '';

    const draftArea = el('textarea', { className: 'report-draft' });
    draftArea.rows = 8;
    draftArea.readOnly = true;
    draftArea.value = draftText;

    const copyDraftBtn = el('button', {
      type: 'button',
      className: 'ghost-btn small',
      text: 'Salin Draft Laporan',
    });
    copyDraftBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(draftArea.value);
        copyDraftBtn.textContent = 'Draft Tersalin!';
        setTimeout(() => {
          copyDraftBtn.textContent = 'Salin Draft Laporan';
        }, 1600);
      } catch {
        copyDraftBtn.textContent = 'Gagal salin';
      }
    });

    const issuerBlocks = issuers.length
      ? issuers.map((iss) => renderContactBox(iss, subject, draftText, false))
      : [
          el('p', {
            className: 'field-hint',
            text: 'Kontak penerbit tidak cocok otomatis; gunakan saluran otoritas nasional di bawah (IASC OJK / BI / CekRekening.id).',
          }),
        ];

    const authGrid = el(
      'div',
      { className: 'auth-grid' },
      authorities.map((auth) => renderContactBox(auth, subject, draftText, true))
    );

    return el('div', { className: 'card report-card' }, [
      el('div', { className: 'section-title' }, [
        el('span', { text: 'Laporkan & Blokir Merchant Penipu' }),
        copyDraftBtn,
      ]),
      el('p', {
        className: 'field-hint report-intro',
        text: 'Jika merchant ini terbukti menipu, segera laporkan agar akun/NMID diblokir melalui saluran resmi penerbit dan otoritas nasional berikut:',
      }),
      el('h4', { className: 'report-subhead', text: 'Kontak Resmi Penerbit PJSP Terdeteksi' }),
      ...issuerBlocks,
      el('h4', { className: 'report-subhead', text: 'Draft Laporan Siap Kirim (Otomatis Terisi Data QRIS)' }),
      draftArea,
      el('h4', { className: 'report-subhead', text: 'Otoritas Nasional Pemblokiran & Anti-Scam' }),
      authGrid,
    ]);
  }

  function renderResult(envelope) {
    lastApiResponse = envelope;
    resultSection.replaceChildren();
    const res = envelope.result || {};
    if (res.isCpm) renderCpmResult(res, envelope);
    else if (!res.isQris) renderNonQrisResult(res, envelope);
    else renderQrisResult(res, envelope);

    resultSection.classList.remove('hidden');
    resultSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => setTab(btn.dataset.tab));
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) {
      setPreviewFile(fileInput.files[0]);
    }
  });

  clearFileBtn.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    setPreviewFile(null);
  });

  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('is-dragover');
  });

  dropzone.addEventListener('dragleave', () => {
    dropzone.classList.remove('is-dragover');
  });

  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('is-dragover');
    if (e.dataTransfer?.files && e.dataTransfer.files[0]) {
      setPreviewFile(e.dataTransfer.files[0]);
    }
  });

  document.addEventListener('paste', (e) => {
    const items = e.clipboardData?.items || [];
    for (const item of items) {
      if (item.type && item.type.startsWith('image/')) {
        const blob = item.getAsFile();
        if (blob) {
          setTab('upload');
          setPreviewFile(blob);
          break;
        }
      }
    }
  });

  loadSampleBtn.addEventListener('click', () => {
    payloadInput.value = SAMPLE_QRIS;
    payloadInput.focus();
  });

  // Auto-detect current deployment origin for REST API curl snippets & canonical link
  (function syncOriginUrls() {
    const origin = window.location?.origin;
    if (!origin || origin === 'null') return;
    ['cmd-upload', 'cmd-url', 'cmd-payload'].forEach((id) => {
      const node = document.getElementById(id);
      if (node && node.textContent) {
        node.textContent = node.textContent.replace(/https:\/\/qris-henna\.vercel\.app/g, origin);
      }
    });
  })();

  document.querySelectorAll('.copy-cmd').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent);
        btn.textContent = 'Disalin!';
        setTimeout(() => {
          btn.textContent = 'Salin';
        }, 1400);
      } catch {
        btn.textContent = 'Gagal';
      }
    });
  });

  async function runAnalyzeRequest(fetchOpts, progressText = 'Membaca & menganalisa QRIS...') {
    hideError();
    submitBtn.disabled = true;
    if (captureScanBtn) captureScanBtn.disabled = true;
    statusEl.textContent = progressText;

    try {
      const res = await fetch('/api/analyze', fetchOpts);
      const json = await res.json().catch(() => null);
      if (!res.ok || !json || !json.ok) {
        throw new Error((json && json.error) || `Permintaan gagal (HTTP ${res.status}).`);
      }
      renderResult(json);
      statusEl.textContent = 'Selesai.';
    } catch (err) {
      statusEl.textContent = '';
      showError(err.message || 'Gagal menghubungi server.');
    } finally {
      submitBtn.disabled = false;
      if (captureScanBtn) captureScanBtn.disabled = false;
    }
  }

  function stopCamera() {
    if (liveScanTimer) {
      clearInterval(liveScanTimer);
      liveScanTimer = null;
    }
    liveScanBusy = false;
    if (cameraStream) {
      cameraStream.getTracks().forEach((track) => track.stop());
      cameraStream = null;
    }
    if (cameraVideo) {
      cameraVideo.srcObject = null;
    }
    if (cameraLive) cameraLive.classList.add('hidden');
    if (cameraIdle) cameraIdle.classList.remove('hidden');
  }

  function snapshotVideoToFile() {
    const vw = cameraVideo?.videoWidth || 0;
    const vh = cameraVideo?.videoHeight || 0;
    if (!vw || !vh) return Promise.resolve(null);

    const maxDim = 1600;
    const scale = Math.min(1, maxDim / Math.max(vw, vh));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(vw * scale));
    canvas.height = Math.max(1, Math.round(vh * scale));
    const ctx = canvas.getContext('2d');
    if (!ctx) return Promise.resolve(null);
    ctx.drawImage(cameraVideo, 0, 0, canvas.width, canvas.height);

    return new Promise((resolve) => {
      canvas.toBlob(
        (blob) => {
          if (!blob) return resolve(null);
          resolve(new File([blob], `camera-qris-${Date.now()}.jpg`, { type: 'image/jpeg' }));
        },
        'image/jpeg',
        0.92
      );
    });
  }

  async function captureAndScanFromCamera() {
    if (!cameraStream) {
      return showError('Kamera belum aktif. Klik "Buka Kamera Live" atau pakai "Foto Pakai Kamera HP".');
    }
    const file = await snapshotVideoToFile();
    if (!file) {
      return showError('Frame kamera belum siap. Tunggu sebentar lalu coba cekrek lagi.');
    }
    stopCamera();
    setPreviewFile(file);
    setTab('upload');
    const fd = new FormData();
    fd.append('file', file, file.name);
    await runAnalyzeRequest({ method: 'POST', body: fd }, 'Foto berhasil diambil! Mengunggah & memindai QRIS...');
  }

  async function startLiveBarcodeAutoScan() {
    if (!('BarcodeDetector' in window)) {
      cameraBadge.textContent = 'Kamera siap • Klik Cekrek untuk scan';
      return;
    }
    let detector;
    try {
      detector = new window.BarcodeDetector({ formats: ['qr_code'] });
    } catch {
      cameraBadge.textContent = 'Kamera siap • Klik Cekrek untuk scan';
      return;
    }

    cameraBadge.textContent = 'Auto-scan QR aktif • Arahkan ke QRIS';
    liveScanTimer = setInterval(async () => {
      if (liveScanBusy || !cameraStream || cameraVideo.readyState < 2) return;
      liveScanBusy = true;
      try {
        const codes = await detector.detect(cameraVideo);
        const rawValue = codes && codes[0] && String(codes[0].rawValue || '').trim();
        if (rawValue) {
          const snapshot = await snapshotVideoToFile();
          stopCamera();
          if (snapshot) {
            setPreviewFile(snapshot);
            setTab('upload');
          }
          await runAnalyzeRequest(
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ payload: rawValue }),
            },
            'QR tertangkap kamera! Menganalisa payload...'
          );
        }
      } catch {
        // Ignore single-frame detection errors while scanning
      } finally {
        liveScanBusy = false;
      }
    }, 450);
  }

  async function startCamera(facing = cameraFacingMode) {
    hideError();
    if (!window.isSecureContext || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      return showError(
        'Kamera live memerlukan koneksi HTTPS atau browser modern. Gunakan tombol "Foto Pakai Kamera HP" di bawah.'
      );
    }

    stopCamera();
    cameraFacingMode = facing;
    if (startCamBtn) startCamBtn.disabled = true;

    try {
      cameraStream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: facing },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });
      cameraVideo.srcObject = cameraStream;
      await cameraVideo.play().catch(() => {});
      cameraIdle.classList.add('hidden');
      cameraLive.classList.remove('hidden');
      startLiveBarcodeAutoScan();
    } catch (err) {
      stopCamera();
      const name = err && err.name;
      if (name === 'NotAllowedError' || name === 'PermissionDeniedError') {
        showError('Izin kamera ditolak oleh browser. Aktifkan izin kamera atau gunakan "Foto Pakai Kamera HP".');
      } else if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
        showError('Perangkat kamera tidak ditemukan di perangkat ini.');
      } else if (name === 'NotReadableError') {
        showError('Kamera sedang dipakai oleh aplikasi lain.');
      } else {
        showError('Gagal membuka kamera live. Coba gunakan tombol "Foto Pakai Kamera HP".');
      }
    } finally {
      if (startCamBtn) startCamBtn.disabled = false;
    }
  }

  if (startCamBtn) {
    startCamBtn.addEventListener('click', () => startCamera(cameraFacingMode));
  }
  if (switchCamBtn) {
    switchCamBtn.addEventListener('click', () => {
      const nextFacing = cameraFacingMode === 'environment' ? 'user' : 'environment';
      startCamera(nextFacing);
    });
  }
  if (stopCamBtn) {
    stopCamBtn.addEventListener('click', stopCamera);
  }
  if (captureScanBtn) {
    captureScanBtn.addEventListener('click', captureAndScanFromCamera);
  }
  if (nativeCameraInput) {
    nativeCameraInput.addEventListener('change', async () => {
      const file = nativeCameraInput.files && nativeCameraInput.files[0];
      if (!file) return;
      if (file.size > 5 * 1024 * 1024) {
        nativeCameraInput.value = '';
        return showError('Ukuran foto kamera maksimal 5 MB.');
      }
      setPreviewFile(file);
      setTab('upload');
      const fd = new FormData();
      fd.append('file', file, file.name || `camera-qris-${Date.now()}.jpg`);
      await runAnalyzeRequest({ method: 'POST', body: fd }, 'Mengunggah foto kamera & memindai QRIS...');
      nativeCameraInput.value = '';
    });
  }
  window.addEventListener('pagehide', stopCamera);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();

    let fetchOpts;
    if (activeTab === 'upload') {
      if (!selectedFile) {
        return showError('Silakan pilih atau tempel gambar QRIS terlebih dahulu.');
      }
      if (selectedFile.size > 5 * 1024 * 1024) {
        return showError('Ukuran gambar maksimal 5 MB.');
      }
      const fd = new FormData();
      fd.append('file', selectedFile, selectedFile.name || 'qris.png');
      fetchOpts = { method: 'POST', body: fd };
    } else if (activeTab === 'camera') {
      return captureAndScanFromCamera();
    } else if (activeTab === 'url') {
      const u = urlInput.value.trim();
      if (!u) return showError('Masukkan URL gambar QRIS (http:// atau https://).');
      // Auto-detect if user accidentally pasted raw EMVCo QRIS payload in URL tab
      if (/^000201/.test(u)) {
        fetchOpts = {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ payload: u }),
        };
      } else {
        fetchOpts = {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: u }),
        };
      }
    } else {
      const p = payloadInput.value.trim();
      if (!p) return showError('Tempel string payload QRIS terlebih dahulu.');
      fetchOpts = {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: p }),
      };
    }

    await runAnalyzeRequest(fetchOpts);
  });
})();
